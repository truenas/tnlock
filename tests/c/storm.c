/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * storm <lib.so> [seconds] runs a crash storm through the public ABI. Peers
 * run random opens, leases, breaks, locks and records on a few files while
 * one of them is killed every 5-35 ms, and a shared word checks their
 * exclusive opens and locks. Then every dead owner must have ended (S1.5,
 * S1.6). Only orphans may remain, with their locks (S6.2) but no waiters,
 * and exclusive opens and locks must succeed. No OWNED record may remain,
 * nor any state after the last close, nor a slot in use in any table
 * (S11.4). The calls counted are those that succeeded. 2 s without one
 * fails the run, and so do final checks that do not end within 60 s. The
 * storm goes on past its seconds until a peer has made an exclusive open
 * and an exclusive lock, and fails if that takes 30 s more.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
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

#define NPEER 8
#define NFILE 6
#define NAMESPACE 3
/* How long the storm may go on past its seconds while no peer has made an
 * exclusive open and an exclusive lock. */
#define HANG_MS 30000

/* The call counts and the exclusion check, which the peers share. */
struct shm {
	_Atomic uint64_t ops[NPEER];	/* calls that succeeded */
	_Atomic int holder[2];		/* id of the peer inside, or 0 */
	_Atomic uint64_t wins[2];	/* times a peer got inside */
	_Atomic uint64_t viol;
	_Atomic unsigned char dead[1 << 16];	/* killed peer ids */
};

static struct shm *SHARED;

/* The watchdog's report and the processes it must kill. */
static char hang_msg[160];
static pid_t hang_kill[2];

static uint32_t rnd(uint32_t *state)
{
	*state = *state * 1103515245u + 12345u;
	return *state >> 8;
}

static void ack_breaks(tnl_ctx *ctx)
{
	tnl_event events[8];
	int count = api.events(ctx, events, 8, 0);

	for (int i = 0; i < count; i++)
		if (events[i].type == TNL_EV_BREAK && (events[i].flags & TNL_EVF_ACK))
			api.break_ack(ctx, &events[i].file, events[i].kind, &events[i].client,
				      &events[i].lease, events[i].to);
}

/* A killed holder leaves its id behind, which is not a violation. */
static void enter(int which, int id)
{
	int prev = atomic_exchange(&SHARED->holder[which], id);

	if (prev != 0 && !atomic_load(&SHARED->dead[prev]))
		atomic_fetch_add(&SHARED->viol, 1);
	atomic_fetch_add(&SHARED->wins[which], 1);
}

static void leave(int which, int id)
{
	atomic_compare_exchange_strong(&SHARED->holder[which], &id, 0);
}

/* Takes an exclusive open and an exclusive lock, each if it can, and
 * returns how many of its calls succeeded. */
static int exclusive(tnl_ctx *ctx, int id, uint64_t lock_handle)
{
	treq req = { .file = { 77, 100 }, .access = TNL_WRITE,
			   .share = 0 };
	tnl_lock_req lock = { .handle = lock_handle, .owner = lock_handle, .off = 0,
			      .len = 10, .flags = TNL_LK_EXCL };
	tnl_open_res res;
	int done = 0;

	if (api_open(ctx, &req, &res) == TNL_OK) {
		enter(0, id);
		spin_us(5);
		leave(0, id);
		done += 1 + (api.close(ctx, res.handle, NULL) == TNL_OK);
	}
	if (lock_handle != 0 && api_lock(ctx, &lock, NULL, NULL) == TNL_OK) {
		enter(1, id);
		spin_us(5);
		leave(1, id);
		lock.flags = 0;
		done += 1 + (api_unlock(ctx, &lock) == TNL_OK);
	}
	return done;
}

static void peer(const char *path, int peer_slot, int id)
{
	static const uint32_t accesses[4] = { TNL_READ, TNL_READ | TNL_WRITE, TNL_READ, TNL_WRITE };
	static const uint32_t shares[4] = { 7, 7, TNL_READ, TNL_READ | TNL_WRITE };
	uint32_t seed = (uint32_t)getpid() * 2654435761u | 1;
	uint64_t handles[8] = { 0 }, cookie = 1, lock_handle = 0;
	treq lock_file_req = { .file = { 77, 101 }, .access = TNL_READ | TNL_WRITE,
			      .share = 7 };
	tnl_open_res lock_file_res;
	tnl_ctx *ctx;
	char value[200];

	memset(value, peer_slot, sizeof(value));
	if (api.attach(path, &ctx) != 0)
		_exit(1);
	if (api_open(ctx, &lock_file_req, &lock_file_res) == TNL_OK)
		lock_handle = lock_file_res.handle;
	for (;;) {
		unsigned slot = rnd(&seed) % 8, what = rnd(&seed) % 10;
		tnl_fileid file_id = { .fsid = 77, .ino = rnd(&seed) % NFILE };
		int done = 0;

		ack_breaks(ctx);
		if (rnd(&seed) % 8 == 0) {
			done = exclusive(ctx, id, lock_handle);
		} else if (what < 4 && handles[slot] == 0) {
			unsigned mode = rnd(&seed) % 4;
			treq req = {
				.file = file_id, .access = accesses[mode], .share = shares[mode],
				.client = { (uint64_t)peer_slot + 1, 0 },
				.lease = { (uint64_t)peer_slot + 1, slot + 1 },
				.want = (rnd(&seed) & 1) ? 7 : 3,
			};
			tnl_open_res res;

			if (rnd(&seed) & 1) {
				req.flags |= TNL_OPEN_DURABLE;
				req.cookie = ((uint64_t)getpid() << 20) | cookie++;
				req.blob = value;
				req.blob_len = 64;
				req.durable_ms = 100000;
			}
			if (rnd(&seed) % 8 == 0)
				req.flags |= T_BREAK_HANDLE;
			if (rnd(&seed) % 16 == 0)
				req.flags |= T_RECALL;
			treq_fit(&req);
			if (api_open(ctx, &req, &res) == TNL_OK) {
				handles[slot] = res.handle;
				done = 1;
			}
		} else if (what < 6 && handles[slot] != 0) {
			done = api.close(ctx, handles[slot], NULL) == TNL_OK;
			handles[slot] = 0;
		} else if (what < 8 && handles[slot] != 0) {
			tnl_lock_req lock = {
				.handle = handles[slot], .owner = handles[slot],
				.off = rnd(&seed) % 64,
				.len = 1 + rnd(&seed) % 32,
				.flags = rnd(&seed) % 4,
			};

			if (api_lock(ctx, &lock, NULL, NULL) == TNL_OK) {
				done = 1;
				if (rnd(&seed) & 1)
					done += api_unlock(ctx, &lock) == TNL_OK;
			}
		} else if (what == 8 && handles[slot] != 0) {
			done = api.break_read(ctx, handles[slot], NULL) == TNL_OK;
		} else {
			tnl_key key = { (uint64_t)peer_slot, rnd(&seed) % 16 };
			int status;

			if (rnd(&seed) & 1)
				status = api.rec_put(ctx, NAMESPACE, &key,
						     DATUM(value, sizeof(value)), TNL_REC_OWNED);
			else
				status = api.rec_del(ctx, NAMESPACE, &key);
			done = status == TNL_OK;
		}
		atomic_fetch_add_explicit(&SHARED->ops[peer_slot], done, memory_order_relaxed);
	}
}

static pid_t spawn(const char *path, int peer_slot, int id)
{
	pid_t pid = fork();

	if (pid == 0)
		peer(path, peer_slot, id);
	return pid;
}

/* Whether a peer has made an exclusive open and an exclusive lock. */
static int won(void)
{
	return atomic_load(&SHARED->wins[0]) && atomic_load(&SHARED->wins[1]);
}

static uint64_t total_ops(void)
{
	uint64_t total = 0;

	for (int i = 0; i < NPEER; i++)
		total += atomic_load(&SHARED->ops[i]);
	return total;
}

/* The final checks must end, so a call that never returns is a failure and
 * not a gate that waits for ever. */
static void hung(int sig)
{
	size_t len = 0;

	(void)sig;
	for (int i = 0; i < 2; i++)
		if (hang_kill[i] > 0)
			kill(hang_kill[i], SIGKILL);
	shmdir_remove();
	while (hang_msg[len])
		len++;
	if (write(1, hang_msg, len) < 0)
		_exit(1);
	_exit(1);
}

/* Checks the state that the dead peers left, and returns the number of
 * problems. */
static int check(tnl_ctx *ctx)
{
	static const uint64_t inos[] = { 0, 1, 2, 3, 4, 5, 100, 101 };
	int bad = 0;

	for (int slot = 0; slot < (int)(sizeof(inos) / sizeof(inos[0])); slot++) {
		int ino = (int)inos[slot];
		tnl_fileid file_id = { .fsid = 77, .ino = inos[slot] };
		treq req = {
			.file = file_id, .access = TNL_READ | TNL_WRITE | TNL_ACC_DELETE,
			.share = 0, .client = { 999, 0 },
		};
		tnl_open_res res;
		tnl_lock_req lock = { .owner = 1, .off = 0, .len = UINT64_MAX,
				      .flags = TNL_LK_EXCL };
		tnl_file_info info;
		int status = api.file_info(ctx, &file_id, &info);

		/* Orphans keep their locks (S6.2) until the open below. */
		if (status == TNL_OK && (info.opens != info.orphans ||
					 (info.orphans == 0 && info.locks) ||
					 info.waiters)) {
			printf("  file %d: opens %u orphans %u locks %u "
			       "waiters %u\n", ino, info.opens, info.orphans,
			       info.locks, info.waiters);
			bad++;
		} else if (status != TNL_OK && status != TNL_NOT_FOUND) {
			printf("  file %d: file_info gave %d\n", ino, status);
			bad++;
		}
		status = api_open(ctx, &req, &res);
		if (status != TNL_OK) {
			printf("  file %d: exclusive open gave %d\n", ino, status);
			bad++;
			continue;
		}
		lock.handle = res.handle;
		status = api_lock(ctx, &lock, NULL, NULL);
		if (status != TNL_OK) {
			printf("  file %d: exclusive lock gave %d\n", ino, status);
			bad++;
		}
		status = api.close(ctx, res.handle, NULL);
		if (status != TNL_OK) {
			printf("  file %d: close gave %d\n", ino, status);
			bad++;
		}
		status = api.file_info(ctx, &file_id, &info);
		if (status != TNL_NOT_FOUND) {
			printf("  file %d: state left after the last close "
			       "(%d, opens %u)\n", ino, status, info.opens);
			bad++;
		}
	}
	for (int slot = 0; slot < NPEER; slot++) {
		for (uint64_t i = 0; i < 16; i++) {
			tnl_key key = { (uint64_t)slot, i };
			char buf[256];
			uint32_t len = sizeof(buf);
			int status = api.rec_get(ctx, NAMESPACE, &key, buf, &len);

			if (status != TNL_NOT_FOUND) {
				printf("  record %d/%llu left (%d)\n", slot,
				       (unsigned long long)i, status);
				bad++;
			}
		}
	}
	return bad;
}

/*
 * Once every owner but the checker and the witness has ended and check()
 * has opened and closed each file, nothing is left (S11.4). There is no
 * file, open, lock, record or waiter, and no slot in use in any table but
 * the contexts' and the cookie index's. A dead peer's change that was half
 * undone shows here as a slot left in use. A library without
 * tnl_stats_get() skips this check.
 */
static int check_empty(tnl_ctx *ctx)
{
	tnl_stats stats;
	int bad = 0;

	if (api.stats_get == NULL)
		return 0;
	memset(&stats, 0, sizeof(stats));
	stats.size = sizeof(stats);
	if (api.stats_get(ctx, &stats) != TNL_OK) {
		printf("  tnl_stats_get failed\n");
		return 1;
	}
	if (stats.files || stats.opens || stats.orphans || stats.locks || stats.records ||
	    stats.waiters || stats.breaks) {
		printf("  left: %llu files, %llu opens, %llu orphans, %llu locks, "
		       "%llu records, %llu waiters, %llu breaks\n",
		       (unsigned long long)stats.files, (unsigned long long)stats.opens,
		       (unsigned long long)stats.orphans, (unsigned long long)stats.locks,
		       (unsigned long long)stats.records, (unsigned long long)stats.waiters,
		       (unsigned long long)stats.breaks);
		bad++;
	}
	for (uint32_t table = 0; table < stats.ntables && table < TNL_STATS_TABLES; table++) {
		const char *name = stats.tables[table].name;

		/* The contexts are the checker's and the witness's. Durable
		 * cookie entries are hints that a crash may leave, and they go
		 * when their bucket is next walked. */
		if (strstr(name, "context") || strstr(name, "ctx") ||
		    strstr(name, "cookie"))
			continue;
		if (stats.tables[table].used != 0) {
			printf("  table %.16s: %llu slots left in use\n", name,
			       (unsigned long long)stats.tables[table].used);
			bad++;
		}
	}
	/* Kills and races damage nothing, so no call refused a value of the
	 * region (S11.4). A library that does not count refusals fills less
	 * of the struct. */
	if (stats.size >= offsetof(tnl_stats, n_refused) + sizeof(stats.n_refused) &&
	    stats.n_refused != 0) {
		printf("  %llu values of the region refused\n",
		       (unsigned long long)stats.n_refused);
		bad++;
	}
	return bad;
}

int main(int argc, char **argv)
{
	char path[128];
	pid_t pids[NPEER], daemon_pid = 0, witness_pid;
	int witness_pipe[2], ids[NPEER], next_id = 0;
	char witness_ok = 0;
	tnl_config cfg = { .size = sizeof(cfg), .max_files = 4096,
			   .break_timeout_ms = 200 };
	tnl_ctx *ctx = NULL;
	int secs = 3, kills = 0, bad = 0;
	uint32_t seed = 4242;
	uint64_t end, last, last_ms, stall = 0;

	setvbuf(stdout, NULL, _IONBF, 0);
	if (argc < 2) {
		fprintf(stderr, "usage: storm <lib.so> [seconds]\n");
		return 2;
	}
	if (argc > 2) {
		/* atoi() would read text, "5s" or an empty word as 0, which
		 * gives no kill and a pass. */
		char *rest = NULL;
		long parsed = strtol(argv[2], &rest, 10);

		if (rest == argv[2] || *rest != 0 || parsed < 1 || parsed > 3600) {
			fprintf(stderr, "storm: seconds must be 1 to 3600, not %s\n",
				argv[2]);
			return 2;
		}
		secs = (int)parsed;
	}
	api_load(argv[1]);
	SHARED = mmap(NULL, sizeof(*SHARED), PROT_READ | PROT_WRITE,
		      MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (SHARED == MAP_FAILED)
		return 2;
	snprintf(path, sizeof(path), "%s/region",
		 shmdir_make("/dev/shm/tnl-storm"));
	if (api.info() & TNL_INFO_DAEMON) {
		daemon_pid = fork();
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
	/* A witness stays attached, so no variant can start afresh. */
	if (pipe(witness_pipe) != 0)
		return 2;
	witness_pid = fork();
	if (witness_pid == 0) {
		char attached = api.attach(path, &ctx) == 0;

		if (write(witness_pipe[1], &attached, 1) != 1 || !attached)
			_exit(1);
		for (;;)
			pause();
	}
	if (read(witness_pipe[0], &witness_ok, 1) != 1 || !witness_ok)
		return 2;
	for (int i = 0; i < NPEER; i++) {
		ids[i] = ++next_id;
		pids[i] = spawn(path, i, ids[i]);
	}
	/* The storm goes on past its seconds until a peer has made an
	 * exclusive open and an exclusive lock, for at most HANG_MS more. */
	end = now_ms() + (uint64_t)secs * 1000;
	last = 0;
	last_ms = now_ms();
	while ((now_ms() < end || !won()) && now_ms() < end + HANG_MS &&
	       next_id < (1 << 16) - 1) {
		int victim = (int)(rnd(&seed) % NPEER);
		uint64_t total;

		usleep(5000 + rnd(&seed) % 30000);
		atomic_store(&SHARED->dead[ids[victim]], 1);
		kill(pids[victim], SIGKILL);
		waitpid(pids[victim], NULL, 0);
		kills++;
		ids[victim] = ++next_id;
		pids[victim] = spawn(path, victim, ids[victim]);
		total = total_ops();
		if (total != last) {
			last = total;
			last_ms = now_ms();
		} else if (now_ms() - last_ms > stall) {
			stall = now_ms() - last_ms;
		}
	}
	for (int i = 0; i < NPEER; i++) {
		atomic_store(&SHARED->dead[ids[i]], 1);
		kill(pids[i], SIGKILL);
		waitpid(pids[i], NULL, 0);
	}
	snprintf(hang_msg, sizeof(hang_msg), "  the final checks hung for "
		 "60 s\nFAIL storm %s: %d kills, %llu calls that succeeded, hung\n",
		 api.name(), kills, (unsigned long long)total_ops());
	hang_kill[0] = witness_pid;
	hang_kill[1] = daemon_pid;
	signal(SIGALRM, hung);
	alarm(60);
	if (stall > 2000) {
		printf("  no call succeeded for %llu ms\n",
		       (unsigned long long)stall);
		bad++;
	}
	if (atomic_load(&SHARED->viol)) {
		printf("  %llu exclusion violations\n",
		       (unsigned long long)atomic_load(&SHARED->viol));
		bad++;
	}
	if (!won()) {
		printf("  no progress in %d ms past the storm's time: %llu exclusive opens, "
		       "%llu exclusive locks\n", HANG_MS,
		       (unsigned long long)atomic_load(&SHARED->wins[0]),
		       (unsigned long long)atomic_load(&SHARED->wins[1]));
		bad++;
	}
	if (api.attach(path, &ctx) != 0)
		return 2;
	/* S1.6: each death is noticed within 1 s while tnlock is in use. */
	end = now_ms() + 1500;
	while (now_ms() < end) {
		for (int ino = 0; ino < NFILE; ino++) {
			tnl_fileid file_id = { .fsid = 77, .ino = (uint64_t)ino };
			tnl_file_info info;

			api.file_info(ctx, &file_id, &info);
		}
		usleep(50000);
	}
	bad += check(ctx);
	bad += check_empty(ctx);
	kill(witness_pid, SIGKILL);
	waitpid(witness_pid, NULL, 0);
	api.detach(ctx);
	api.shutdown(path);
	if (daemon_pid != 0)
		waitpid(daemon_pid, NULL, 0);
	/* The storm is its kills, so a run with none tested nothing. */
	if (kills == 0) {
		fprintf(stderr, "storm: no kill happened\n");
		bad++;
	}
	printf("%s storm %s: %d kills, %llu calls that succeeded, %d problems\n",
	       bad ? "FAIL" : "PASS", api.name(), kills,
	       (unsigned long long)total_ops(), bad);
	return bad ? 1 : 0;
}
