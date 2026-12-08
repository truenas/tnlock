/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * tnl_size measures the memory a direct variant's region takes.
 * usage: tnl_size <lib.so> <opens>
 * It makes a region with the default config, which allows 1 << 20 files
 * and 4096 processes. It then holds <opens> durable opens on distinct
 * files, each with a 300-byte blob and a lease with read, write and
 * handle caching. It prints the region file's size and its allocated
 * bytes before and after.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../tests/c/peer.h"
#include "../tests/c/shmdir.h"

#define MIB 1048576.0
/* stat's st_blocks counts 512-byte blocks. */
#define BLOCK_BYTES 512.0

static void show(const char *path, const char *when)
{
	struct stat file_stat;

	if (stat(path, &file_stat) != 0) {
		printf("%-6s no region file at %s\n", when, path);
		return;
	}
	printf("%-6s size %8.1f MiB, allocated %8.1f MiB\n", when,
	       (double)file_stat.st_size / MIB,
	       (double)file_stat.st_blocks * BLOCK_BYTES / MIB);
}

int main(int argc, char **argv)
{
	char path[128], blob[300];
	tnl_config cfg = { .size = sizeof(cfg) };
	tnl_ctx *ctx;
	long opens;

	if (argc < 3) {
		fprintf(stderr, "usage: tnl_size <lib.so> <opens>\n");
		return 2;
	}
	api_load(argv[1]);
	opens = atol(argv[2]);
	if (api.info() & TNL_INFO_DAEMON) {
		fprintf(stderr, "tnl_size needs a direct variant\n");
		return 2;
	}
	snprintf(path, sizeof(path), "%s/region",
		 shmdir_make("/dev/shm/tnl-size"));
	if (api.serve(path, &cfg) != 0 || api.attach(path, &ctx) != 0)
		return 2;
	printf("%s\n", api.name());
	show(path, "empty");
	memset(blob, 1, sizeof(blob));
	for (long i = 0; i < opens; i++) {
		treq req = {
			.file = { 9, (uint64_t)i + 1 }, .access = TNL_READ | TNL_WRITE,
			.share = 7, .client = { 1, 0 },
			.lease = { 1, (uint64_t)i + 1 },
			.want = TNL_CACHE_READ | TNL_CACHE_WRITE | TNL_CACHE_HANDLE,
			.flags = TNL_OPEN_DURABLE, .cookie = (uint64_t)i + 1,
			.blob = blob, .blob_len = sizeof(blob),
		};
		tnl_open_res res;

		if (api_open(ctx, &req, &res) != TNL_OK) {
			printf("open %ld failed\n", i);
			break;
		}
	}
	show(path, "opens");
	api.detach(ctx);
	api.shutdown(path);
	return 0;
}
