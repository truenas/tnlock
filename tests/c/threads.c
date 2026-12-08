/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * tnl_threads <lib.so> [rounds] checks contexts on many threads of one
 * process (S1.1, S1.2), as an NFS server uses them. Each round forks a child
 * whose 8 threads each attach a context and loop over an exclusive open, an
 * exclusive lock and a durable lease open, while a shared word checks
 * exclusion. The child is killed partway through the round, once it has
 * made an exclusive open and lock, and a witness process stays attached
 * throughout. A round that has not made both within 10 s fails the run. At
 * the end an exclusive open and lock of each file must succeed within 1.5 s
 * and leave no state after the close (S1.5, S1.6).
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "peer.h"
#include "shmdir.h"

#define NTHREADS 8
/* How long a round may go without an exclusive open and lock before the
 * run calls it a hang. */
#define ROUND_HANG_MS 10000

struct shared {
	_Atomic int open_holder;
	_Atomic int lock_holder;
	_Atomic uint64_t wins[2];	/* exclusive opens and locks */
	_Atomic uint64_t ops;
	_Atomic uint64_t bad;
	_Atomic uint64_t errs;
	_Atomic int first_err;
};

static struct shared *shared_mem;
static char path[128];

/* Whether a round that began with these counts of exclusive opens and
 * locks has made one of each. */
static int round_won(uint64_t opens, uint64_t locks)
{
	return atomic_load(&shared_mem->wins[0]) != opens &&
	       atomic_load(&shared_mem->wins[1]) != locks;
}

static void err(int status)
{
	int expected = 0;

	atomic_fetch_add(&shared_mem->errs, 1);
	atomic_compare_exchange_strong(&shared_mem->first_err, &expected, status);
}

static void *worker(void *arg)
{
	int id = (int)(intptr_t)arg + 1;
	uint64_t cookie = 1;
	tnl_ctx *ctx;
	tnl_open_res res, lock_file_res;
	treq lock_file_req = { .file = { 8, 2 }, .access = TNL_READ | TNL_WRITE,
			    .share = 7 };
	int status = api.attach(path, &ctx);

	/* An attach error is a negative errno, and an open result is a positive
	 * code. */
	if (status != 0) {
		err(status);
		return NULL;
	}
	if ((status = api_open(ctx, &lock_file_req, &lock_file_res)) != TNL_OK) {
		err(status);
		return NULL;
	}
	for (;;) {
		treq exclusive_req = { .file = { 8, 1 }, .access = TNL_WRITE,
				    .share = 0 };
		tnl_lock_req lock = { .handle = lock_file_res.handle, .owner = lock_file_res.handle,
				      .off = 0, .len = 100,
				      .flags = TNL_LK_EXCL };
		treq durable_req = {
			.file = { 8, 3 }, .access = TNL_READ, .share = 7,
			.client = { (uint64_t)id, 0 },
			.lease = { (uint64_t)id, 1 },
			.want = TNL_CACHE_READ | TNL_CACHE_HANDLE,
			.flags = TNL_OPEN_DURABLE,
			.cookie = ((uint64_t)getpid() << 24) + cookie++,
		};
		int status = api_open(ctx, &exclusive_req, &res);

		if (status == TNL_OK) {
			atomic_fetch_add(&shared_mem->wins[0], 1);
			if (atomic_exchange(&shared_mem->open_holder, id) != 0)
				atomic_fetch_add(&shared_mem->bad, 1);
			spin_us(5);
			atomic_store(&shared_mem->open_holder, 0);
			if ((status = api.close(ctx, res.handle, NULL)) != TNL_OK)
				err(status);
		} else if (status != TNL_SHARING_VIOLATION) {
			err(status);
		}
		status = api_lock(ctx, &lock, NULL, NULL);
		if (status == TNL_OK) {
			atomic_fetch_add(&shared_mem->wins[1], 1);
			if (atomic_exchange(&shared_mem->lock_holder, id) != 0)
				atomic_fetch_add(&shared_mem->bad, 1);
			spin_us(5);
			atomic_store(&shared_mem->lock_holder, 0);
			lock.flags = 0;
			if ((status = api_unlock(ctx, &lock)) != TNL_OK)
				err(status);
		} else if (status != TNL_LOCK_CONFLICT) {
			err(status);
		}
		status = api_open(ctx, &durable_req, &res);
		if (status == TNL_OK) {
			if ((status = api.close(ctx, res.handle, NULL)) != TNL_OK)
				err(status);
		} else {
			err(status);
		}
		atomic_fetch_add(&shared_mem->ops, 3);
	}
	return NULL;
}

static volatile pid_t kids[3];	/* the round's child, witness and daemon */

/* A call that never returns fails the run instead of hanging it. The alarm
 * is set again for each round and for the checks at the end, so a run of
 * many rounds is not taken for a hang. */
#define HANG_S 120

static void on_alarm(int sig)
{
	static const char message[] = "FAIL threads: no progress in 120 s (hang)\n";

	(void)sig;
	for (int i = 0; i < 3; i++)
		if (kids[i] > 0)
			kill(kids[i], SIGKILL);
	shmdir_remove();
	if (write(1, message, sizeof(message) - 1) < 0)
		_exit(1);
	_exit(1);
}

static void child(void)
{
	pthread_t threads[NTHREADS];

	for (int i = 0; i < NTHREADS; i++)
		pthread_create(&threads[i], NULL, worker, (void *)(intptr_t)i);
	for (;;)
		pause();
}

int main(int argc, char **argv)
{
	tnl_config cfg = { .size = sizeof(cfg), .max_files = 4096,
			   .break_timeout_ms = 200 };
	int rounds = argc > 2 ? atoi(argv[2]) : 20, bad = 0, witness_pipe[2];
	pid_t daemon_pid = 0, witness_pid;
	tnl_ctx *ctx = NULL;
	char attached = 0;

	signal(SIGALRM, on_alarm);
	alarm(HANG_S);
	if (argc < 2) {
		fprintf(stderr, "usage: tnl_threads <lib.so> [rounds]\n");
		return 2;
	}
	api_load(argv[1]);
	shared_mem = mmap(NULL, sizeof(*shared_mem), PROT_READ | PROT_WRITE,
			  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (shared_mem == MAP_FAILED)
		return 2;
	snprintf(path, sizeof(path), "%s/region",
		 shmdir_make("/dev/shm/tnl-threads"));
	if (api.info() & TNL_INFO_DAEMON) {
		kids[2] = daemon_pid = fork();
		if (daemon_pid == 0)
			_exit(api.serve(path, &cfg) == 0 ? 0 : 1);
		for (int i = 0; i < 5000 && api.attach(path, &ctx) != 0; i++)
			usleep(1000);
		if (ctx == NULL)
			return 2;
		api.detach(ctx);
		ctx = NULL;
	} else if (api.serve(path, &cfg) != 0) {
		return 2;
	}
	if (pipe(witness_pipe) != 0)
		return 2;
	kids[1] = witness_pid = fork();
	if (witness_pid == 0) {
		attached = api.attach(path, &ctx) == 0;
		if (write(witness_pipe[1], &attached, 1) != 1 || !attached)
			_exit(1);
		for (;;)
			pause();
	}
	if (read(witness_pipe[0], &attached, 1) != 1 || !attached)
		return 2;
	for (int i = 0; i < rounds; i++) {
		uint64_t opens = atomic_load(&shared_mem->wins[0]);
		uint64_t locks = atomic_load(&shared_mem->wins[1]);
		uint64_t deadline = now_ms() + ROUND_HANG_MS;
		pid_t pid;

		alarm(HANG_S);
		pid = kids[0] = fork();
		if (pid == 0)
			child();
		usleep(50000 + (useconds_t)(rand() % 100000));
		/* The kill waits for the round's first exclusive open and lock,
		 * so that a slow round still tests something. */
		while (!round_won(opens, locks) && now_ms() < deadline)
			usleep(1000);
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		kids[0] = 0;
		/* A killed holder's flag is not a violation. */
		atomic_store(&shared_mem->open_holder, 0);
		atomic_store(&shared_mem->lock_holder, 0);
		if (!round_won(opens, locks)) {
			printf("  round %d: no exclusive open and lock in %d ms\n", i,
			       ROUND_HANG_MS);
			bad++;
			break;
		}
	}
	alarm(HANG_S);
	if (api.attach(path, &ctx) != 0)
		return 2;
	for (int ino = 1; ino <= 3; ino++) {
		tnl_fileid file_id = { .fsid = 8, .ino = (uint64_t)ino };
		treq req = { .file = file_id,
				   .access = TNL_READ | TNL_WRITE | TNL_ACC_DELETE,
				   .share = 0 };
		tnl_lock_req lock = { .owner = 1, .off = 0, .len = UINT64_MAX,
				      .flags = TNL_LK_EXCL };
		tnl_open_res res;
		tnl_file_info info;
		uint64_t end = 0;
		int status;

		/* S1.6: conflicts with dead owners clear within 1 s. */
		for (int attempt = 0; attempt < 150; attempt++) {
			status = api_open(ctx, &req, &res);
			if (status == TNL_OK)
				break;
			usleep(10000);
			end++;
		}
		if (status != TNL_OK) {
			printf("  file %d: exclusive open gave %d\n", ino, status);
			bad++;
			continue;
		}
		lock.handle = res.handle;
		if ((status = api_lock(ctx, &lock, NULL, NULL)) != TNL_OK) {
			printf("  file %d: exclusive lock gave %d\n", ino, status);
			bad++;
		}
		api.close(ctx, res.handle, NULL);
		status = api.file_info(ctx, &file_id, &info);
		if (status != TNL_NOT_FOUND) {
			printf("  file %d: state left (%d, opens %u)\n", ino, status,
			       info.opens);
			bad++;
		}
	}
	if (atomic_load(&shared_mem->bad)) {
		printf("  %llu exclusion violations\n",
		       (unsigned long long)atomic_load(&shared_mem->bad));
		bad++;
	}
	if (atomic_load(&shared_mem->errs)) {
		printf("  %llu unexpected results, first %d\n",
		       (unsigned long long)atomic_load(&shared_mem->errs),
		       atomic_load(&shared_mem->first_err));
		bad++;
	}
	kill(witness_pid, SIGKILL);
	waitpid(witness_pid, NULL, 0);
	kids[1] = 0;
	api.detach(ctx);
	api.shutdown(path);
	if (daemon_pid != 0)
		waitpid(daemon_pid, NULL, 0);
	printf("%s threads %s: %d rounds, %llu calls, %d problems\n",
	       bad ? "FAIL" : "PASS", api.name(), rounds,
	       (unsigned long long)atomic_load(&shared_mem->ops), bad);
	return bad ? 1 : 0;
}
