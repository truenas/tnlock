/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * tnl_endcost measures what ending an owner costs while other opens exist.
 * usage: tnl_endcost <lib.so> <held opens> [rounds]
 * A holder process keeps <held opens> opens on distinct files. Then, for
 * each round, a child attaches, opens one file, detaches, and reports the
 * time of tnl_detach (S1.5). Another child opens a file exclusively and
 * is killed, and the test measures the time from SIGKILL to a successful
 * conflicting open (S1.6).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../tests/c/peer.h"
#include "../tests/c/shmdir.h"

/* How long the tool waits for its daemon to come up, in 1 ms tries. */
#define UP_TRIES 5000

static uint64_t now_ns(void)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return (uint64_t)now.tv_sec * 1000000000ull + (uint64_t)now.tv_nsec;
}

static int cmp_u64(const void *left_ptr, const void *right_ptr)
{
	uint64_t left = *(const uint64_t *)left_ptr, right = *(const uint64_t *)right_ptr;

	return left < right ? -1 : left > right;
}

static void report(const char *what, uint64_t *samples, int count)
{
	qsort(samples, (size_t)count, sizeof(*samples), cmp_u64);
	printf("%-16s p50 %10.3f ms  max %10.3f ms\n", what,
	       (double)samples[count / 2] / 1e6, (double)samples[count - 1] / 1e6);
}

/* The holder opens `held` files, writes a byte to write_fd once they are
 * open, and keeps them until read_fd reaches its end. */
static void holder(const char *path, long held, int write_fd, int read_fd)
{
	tnl_ctx *ctx;
	char byte = 1;

	if (api.attach(path, &ctx) != 0)
		_exit(1);
	for (long i = 0; i < held; i++) {
		treq req = { .file = { 5, (uint64_t)i + 1 },
				   .access = TNL_READ, .share = 7 };
		tnl_open_res res;

		if (api_open(ctx, &req, &res) != TNL_OK)
			_exit(2);
	}
	if (write(write_fd, &byte, 1) != 1)
		_exit(3);
	while (read(read_fd, &byte, 1) > 0)
		;
	_exit(0);
}

int main(int argc, char **argv)
{
	char path[128];
	tnl_config cfg = { .size = sizeof(cfg), .max_files = 1 << 20 };
	long held;
	int rounds, ready_pipe[2], stop_pipe[2];
	uint64_t *detach_times, *reopen_times;
	pid_t daemon_pid = 0, holder_pid;
	tnl_ctx *ctx = NULL;
	char byte;

	if (argc < 3) {
		fprintf(stderr, "usage: tnl_endcost <lib.so> <held opens> "
			"[rounds]\n");
		return 2;
	}
	api_load(argv[1]);
	held = atol(argv[2]);
	rounds = argc > 3 ? atoi(argv[3]) : 20;
	detach_times = calloc((size_t)rounds, sizeof(*detach_times));
	reopen_times = calloc((size_t)rounds, sizeof(*reopen_times));
	snprintf(path, sizeof(path), "%s/region",
		 shmdir_make("/dev/shm/tnl-endcost"));
	if (api.info() & TNL_INFO_DAEMON) {
		daemon_pid = fork();
		if (daemon_pid == 0)
			_exit(api.serve(path, &cfg) == 0 ? 0 : 1);
		for (int i = 0; i < UP_TRIES && api.attach(path, &ctx) != 0; i++)
			usleep(1000);
	} else if (api.serve(path, &cfg) == 0) {
		api.attach(path, &ctx);
	}
	if (ctx == NULL)
		return 2;
	if (pipe(ready_pipe) != 0 || pipe(stop_pipe) != 0)
		return 2;
	holder_pid = fork();
	if (holder_pid == 0) {
		close(stop_pipe[1]);
		holder(path, held, ready_pipe[1], stop_pipe[0]);
	}
	close(stop_pipe[0]);
	if (read(ready_pipe[0], &byte, 1) != 1) {
		fprintf(stderr, "holder failed\n");
		return 2;
	}
	for (int i = 0; i < rounds; i++) {
		int child_pipe[2];
		pid_t pid;
		uint64_t killed_at;
		treq req = { .file = { 6, 1 }, .access = TNL_READ | TNL_WRITE,
				   .share = 0 };
		tnl_open_res res;

		/* Time the detach of an owner with one open. */
		if (pipe(child_pipe) != 0)
			return 2;
		pid = fork();
		if (pid == 0) {
			tnl_ctx *child_ctx;
			uint64_t detach_ns;

			if (api.attach(path, &child_ctx) != 0 ||
			    api_open(child_ctx, &req, &res) != TNL_OK)
				_exit(1);
			detach_ns = now_ns();
			api.detach(child_ctx);
			detach_ns = now_ns() - detach_ns;
			_exit(write(child_pipe[1], &detach_ns,
				    sizeof(detach_ns)) == sizeof(detach_ns) ? 0
									  : 1);
		}
		if (read(child_pipe[0], &detach_times[i],
			 sizeof(detach_times[i])) != sizeof(detach_times[i]))
			return 2;
		waitpid(pid, NULL, 0);
		close(child_pipe[0]);
		close(child_pipe[1]);
		/* Time the death of an owner that holds an exclusive open. */
		if (pipe(child_pipe) != 0)
			return 2;
		pid = fork();
		if (pid == 0) {
			tnl_ctx *child_ctx;

			if (api.attach(path, &child_ctx) != 0 ||
			    api_open(child_ctx, &req, &res) != TNL_OK)
				_exit(1);
			if (write(child_pipe[1], &byte, 1) != 1)
				_exit(1);
			for (;;)
				pause();
		}
		if (read(child_pipe[0], &byte, 1) != 1)
			return 2;
		killed_at = now_ns();
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		while (api_open(ctx, &req, &res) != TNL_OK) {
			if (now_ns() - killed_at > 5000000000ull) {
				fprintf(stderr, "no recovery after 5 s\n");
				return 1;
			}
		}
		reopen_times[i] = now_ns() - killed_at;
		api.close(ctx, res.handle, NULL);
		close(child_pipe[0]);
		close(child_pipe[1]);
	}
	printf("%s, %ld other opens, %d rounds\n", api.name(), held, rounds);
	report("detach", detach_times, rounds);
	report("kill to reopen", reopen_times, rounds);
	close(stop_pipe[1]);
	waitpid(holder_pid, NULL, 0);
	api.detach(ctx);
	api.shutdown(path);
	if (daemon_pid != 0)
		waitpid(daemon_pid, NULL, 0);
	return 0;
}
