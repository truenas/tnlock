/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * tnl_fork <lib.so> [opens] checks that a fork() does not wait while
 * another thread's last detach ends the process's owner with many opens,
 * since a server may fork for each connection. The child must attach
 * and open while that end goes on. The test fails if the fork took a
 * quarter of the end's time or more, or if the child failed. With a
 * library whose daemon ends owners it skips, with exit status 77.
 * The fork falls well inside the end only if the end takes END_MIN_US or
 * more. A shorter end repeats the run with twice the opens, as long as
 * that stays within MAX_OPENS. Past that the test fails, since it cannot
 * tell whether the fork waited.
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#include "peer.h"
#include "shmdir.h"

/* How long the run waits for its thread to start or its child to end. A
 * fork that copied a lock that another thread held would hang its child. */
#define HANG_US 30000000
/* How long the end must take. The fork starts about 2 ms into it. */
#define END_MIN_US 20000
/* The most opens of a run. Its region of 1.25 times as many files is
 * about the size of the default one (DEFAULT_MAX_FILES in
 * crates/core/src/layout.rs). */
#define MAX_OPENS 800000

static tnl_ctx *ctx;
static _Atomic int started;
static uint64_t end_us;

/* The child is an owner of its own while its parent's owner ends. */
static void child(const char *path)
{
	treq req = { .file = { .fsid = 1, .ino = 1 }, .access = TNL_READ,
			   .share = 7 };
	tnl_open_res res;
	tnl_ctx *child_ctx;
	int ok;

	if (api.attach(path, &child_ctx) != 0)
		_exit(1);
	ok = api_open(child_ctx, &req, &res) == TNL_OK &&
	     api.close(child_ctx, res.handle, NULL) == TNL_OK;
	api.detach(child_ctx);
	_exit(ok ? 0 : 1);
}

/* Waits up to HANG_US for the child to end, and kills it after that. */
static int wait_child(pid_t pid, int *wait_status)
{
	uint64_t deadline = now_us() + HANG_US;

	while (waitpid(pid, wait_status, WNOHANG) == 0) {
		if (now_us() > deadline) {
			kill(pid, SIGKILL);
			waitpid(pid, wait_status, 0);
			return 0;
		}
		usleep(1000);
	}
	return 1;
}

static void *ender(void *arg)
{
	uint64_t start;

	(void)arg;
	start = now_us();
	atomic_store(&started, 1);
	api.detach(ctx);
	end_us = now_us() - start;
	return NULL;
}

/* One run with `opens` opens in a new region at `path`. It gives 2 if the
 * region or an open fails, 1 if the ending thread does not start, and 0
 * otherwise, with the fork's time and the child's wait status. */
static int run(const char *path, int opens, uint64_t *fork_us, int *wait_status)
{
	tnl_config cfg = { .size = sizeof(cfg), .max_files = (uint32_t)(opens + opens / 4),
			   .break_timeout_ms = 200 };
	uint64_t start, deadline;
	pthread_t thread;
	pid_t pid;

	if (api.serve(path, &cfg) != 0 || api.attach(path, &ctx) != 0)
		return 2;
	for (int i = 0; i < opens; i++) {
		treq req = { .file = { .fsid = 1, .ino = (uint64_t)i + 1 },
				   .access = TNL_READ, .share = 7 };
		tnl_open_res res;
		int status = api_open(ctx, &req, &res);

		if (status != TNL_OK) {
			fprintf(stderr, "tnl_fork: open %d: %d\n", i, status);
			return 2;
		}
	}
	atomic_store(&started, 0);
	if (pthread_create(&thread, NULL, ender, NULL) != 0)
		return 2;
	deadline = now_us() + HANG_US;
	while (!atomic_load(&started)) {
		if (now_us() > deadline) {
			fprintf(stderr, "tnl_fork: the ending thread did not start\n");
			return 1;
		}
	}
	/* This puts the fork well inside the end. */
	usleep(2000);
	start = now_us();
	pid = fork();
	if (pid == 0)
		child(path);
	*fork_us = now_us() - start;
	if (!wait_child(pid, wait_status))
		fprintf(stderr, "tnl_fork: the child did not end in %d s\n", HANG_US / 1000000);
	pthread_join(thread, NULL);
	api.shutdown(path);
	printf("tnl_fork: %d opens, end %llu us, fork %llu us, child %s\n", opens,
	       (unsigned long long)end_us, (unsigned long long)*fork_us,
	       WIFEXITED(*wait_status) && WEXITSTATUS(*wait_status) == 0 ? "ok" : "failed");
	return 0;
}

int main(int argc, char **argv)
{
	int opens = argc > 2 ? atoi(argv[2]) : 100000, wait_status = 0, status;
	uint64_t fork_us = 0;
	const char *dir;
	char path[128];

	if (argc < 2 || opens < 1 || opens > MAX_OPENS) {
		fprintf(stderr, "usage: tnl_fork <lib.so> [opens, from 1 to %d]\n", MAX_OPENS);
		return 2;
	}
	api_load(argv[1]);
	if (api.info() & TNL_INFO_DAEMON) {
		printf("tnl_fork: skipped, a daemon ends owners\n");
		return 77;
	}
	dir = shmdir_make("/dev/shm/tnl-fork");
	for (int round = 0;; round++) {
		snprintf(path, sizeof(path), "%s/region%d", dir, round);
		status = run(path, opens, &fork_us, &wait_status);
		if (status != 0)
			return status;
		/* A child that failed fails the test, whatever the end took. */
		if (!WIFEXITED(wait_status) || WEXITSTATUS(wait_status) != 0)
			return 1;
		if (end_us >= END_MIN_US)
			break;
		if (opens > MAX_OPENS / 2) {
			fprintf(stderr, "tnl_fork: %d opens ended in under %d ms, so the test "
				"cannot tell whether the fork waited for the end\n", opens,
				END_MIN_US / 1000);
			return 1;
		}
		opens *= 2;
		fprintf(stderr, "tnl_fork: the end took under %d ms, so the run repeats "
			"with %d opens\n", END_MIN_US / 1000, opens);
	}
	return fork_us * 4 < end_us ? 0 : 1;
}
