/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * tnl_revoke measures what tnl_fsid_revoke (S11.6) costs over many files.
 * usage: tnl_revoke <lib.so> <files> [rounds] [contexts]
 * <contexts> contexts, 1 by default, open <files> distinct files of fsid
 * 1 in turn, each with a lease of its own that has read, write and handle
 * caching. Each round times a revoke of fsid 2, which has no files, so it
 * costs the walk alone. Then one revoke of fsid 1's grants breaks every
 * one of them and sends an event to each holder. One more finds them all
 * broken already.
 */
#define _GNU_SOURCE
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

static double revoke_ms(tnl_ctx *ctx, uint64_t fsid, uint32_t flags,
			tnl_revoke_res *revoked)
{
	uint64_t elapsed = now_ns();
	int status = api.fsid_revoke(ctx, fsid, flags, revoked);

	elapsed = now_ns() - elapsed;
	if (status != TNL_OK) {
		fprintf(stderr, "tnl_fsid_revoke: %d\n", status);
		exit(1);
	}
	return (double)elapsed / 1e6;
}

int main(int argc, char **argv)
{
	char path[128];
	tnl_config cfg = { .size = sizeof(cfg), .max_files = 1 << 20 };
	tnl_ctx *ctx = NULL, **hold;
	tnl_revoke_res revoked;
	pid_t daemon_pid = 0;
	long files;
	int rounds, contexts;
	double best = 0;

	if (argc < 3) {
		fprintf(stderr, "usage: tnl_revoke <lib.so> <files> [rounds] "
			"[contexts]\n");
		return 2;
	}
	api_load(argv[1]);
	files = atol(argv[2]);
	rounds = argc > 3 ? atoi(argv[3]) : 5;
	contexts = argc > 4 ? atoi(argv[4]) : 1;
	if (api.fsid_revoke == NULL) {
		fprintf(stderr, "the library lacks tnl_fsid_revoke\n");
		return 2;
	}
	snprintf(path, sizeof(path), "%s/region",
		 shmdir_make("/dev/shm/tnl-revoke"));
	if (api.info() & TNL_INFO_DAEMON) {
		daemon_pid = fork();
		if (daemon_pid == 0)
			_exit(api.serve(path, &cfg) == 0 ? 0 : 1);
		for (int i = 0; i < UP_TRIES && api.attach(path, &ctx) != 0; i++)
			usleep(1000);
	} else if (api.serve(path, &cfg) == 0) {
		api.attach(path, &ctx);
	}
	hold = calloc((size_t)(contexts > 0 ? contexts : 1), sizeof(*hold));
	if (ctx == NULL || contexts < 1 || hold == NULL)
		return 2;
	hold[0] = ctx;
	for (int i = 1; i < contexts; i++)
		if (api.attach(path, &hold[i]) != 0)
			return 2;
	for (long i = 0; i < files; i++) {
		treq req = {
			.file = { .fsid = 1, .ino = (uint64_t)i + 1, .gen = 1 },
			.client = { 1, 0 }, .lease = { 1, (uint64_t)i + 1 },
			.access = TNL_ACC_READ_DATA, .share = 7,
			.want = TNL_CACHE_READ | TNL_CACHE_WRITE | TNL_CACHE_HANDLE,
		};
		tnl_open_res res;

		if (api_open(hold[i % contexts], &req, &res) != TNL_OK ||
		    res.granted != req.want) {
			fprintf(stderr, "open %ld failed\n", i);
			return 1;
		}
	}
	printf("%s, %ld files with an open and a grant each, %d contexts\n",
	       api.name(), files, contexts);
	for (int i = 0; i < rounds; i++) {
		double elapsed_ms = revoke_ms(ctx, 2, TNL_REVOKE_GRANTS |
					     TNL_REVOKE_ORPHANS, &revoked);

		if (i == 0 || elapsed_ms < best)
			best = elapsed_ms;
		printf("walk, no file of the fsid   %8.1f ms\n", elapsed_ms);
	}
	printf("walk, best of %d             %8.1f ms\n", rounds, best);
	best = revoke_ms(ctx, 1, TNL_REVOKE_GRANTS, &revoked);
	printf("break every grant            %8.1f ms (%llu grants)\n", best,
	       (unsigned long long)revoked.grants);
	best = revoke_ms(ctx, 1, TNL_REVOKE_GRANTS, &revoked);
	printf("again, all broken            %8.1f ms (%llu grants)\n", best,
	       (unsigned long long)revoked.grants);
	for (int i = contexts - 1; i >= 0; i--)
		api.detach(hold[i]);
	api.shutdown(path);
	if (daemon_pid != 0)
		waitpid(daemon_pid, NULL, 0);
	return 0;
}
