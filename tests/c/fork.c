/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * tnl_fork <lib.so> [opens] checks that a fork() does not wait while
 * another thread's last detach ends the process's owner with many opens,
 * since an SMB server may fork for each connection. The child must attach
 * and open while that end goes on. The test fails if the fork took a
 * quarter of the end's time or more, or if the child failed. With a
 * library whose daemon ends owners it skips, with exit status 77.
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

int main(int argc, char **argv)
{
	tnl_config cfg = { .size = sizeof(cfg), .max_files = 1 << 17,
			   .break_timeout_ms = 200 };
	int opens = argc > 2 ? atoi(argv[2]) : 100000, wait_status = 0;
	uint64_t start, fork_us, deadline;
	char path[128];
	pthread_t thread;
	pid_t pid;

	if (argc < 2) {
		fprintf(stderr, "usage: tnl_fork <lib.so> [opens]\n");
		return 2;
	}
	api_load(argv[1]);
	if (api.info() & TNL_INFO_DAEMON) {
		printf("tnl_fork: skipped, a daemon ends owners\n");
		return 77;
	}
	snprintf(path, sizeof(path), "%s/region",
		 shmdir_make("/dev/shm/tnl-fork"));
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
	fork_us = now_us() - start;
	if (!wait_child(pid, &wait_status))
		fprintf(stderr, "tnl_fork: the child did not end in %d s\n", HANG_US / 1000000);
	pthread_join(thread, NULL);
	api.shutdown(path);
	printf("tnl_fork: %d opens, end %llu us, fork %llu us, child %s\n", opens,
	       (unsigned long long)end_us, (unsigned long long)fork_us,
	       WIFEXITED(wait_status) && WEXITSTATUS(wait_status) == 0 ? "ok" : "failed");
	if (end_us < 20000) {
		fprintf(stderr, "tnl_fork: the end was too short to tell\n");
		return 2;
	}
	if (!WIFEXITED(wait_status) || WEXITSTATUS(wait_status) != 0)
		return 1;
	return fork_us * 4 < end_us ? 0 : 1;
}
