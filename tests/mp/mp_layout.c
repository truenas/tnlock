/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * mp_layout <lib.so>: the layout a peer can rewrite.
 *
 * The layout lives in the region's fixed block, and every table, stripe,
 * bucket array and process slot is found and bounded by it alone
 * (valid_idx, slot_ptr). Any attached process can write it. The header
 * keeps the block with a checksum, and the region's last 4096 bytes keep
 * a second copy with its own (SPEC S10.9). An attach takes the header's
 * copy if its checksum agrees, or else the end copy, and refuses a region
 * whose copies both fail.
 *
 * The detector is the attach's own answer. A peer inverts one word of the
 * header's layout and reads it back, and a fresh attach must still
 * succeed, from the end copy, with the library's warning that it took
 * that copy. Then it inverts the same word of the end copy, and a fresh
 * attach must refuse the region. The control is the attach of a sound
 * region, which must succeed, so a refusal for some other reason cannot
 * be mistaken for the check working.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>

#include "mp.h"
#include "peer.h"
#include "shmdir.h"

/* The words of the layout this test rewrites, by their offset in the
 * header. struct Layout in crates/core/src/layout.rs starts at 24. */
#define LAYOUT_FIRST 32
#define LAYOUT_WORDS 48

/* The second copy starts this far from the region's end. Its words are
 * the header's from the version at 8 on, so a word of the header at `off`
 * is at `off - 8` in the copy (struct Fixed in crates/core/src/fixed.rs). */
#define END_COPY 4096
#define END_SHIFT 8

/* The word at `off` of the header's copy of the fixed block, and the same
 * word of the end copy, in a region mapped from `start` to `end`. */
static volatile uint32_t *header_word(unsigned long start, unsigned long off)
{
	return (volatile uint32_t *)(start + off);
}

static volatile uint32_t *end_word(unsigned long end, unsigned long off)
{
	return (volatile uint32_t *)(end - END_COPY + off - END_SHIFT);
}

/* Writes the inverse of the end copy's word at `off` over that word of the
 * header, and with `both` over the end copy's too, from a mapping of an
 * attach. The end copy's word is the one a header-only change left as it
 * was. It returns 0 unless each word reads back as written, since a write
 * that changed nothing would make the attach after it prove nothing. */
static int corrupt_layout(const char *path, unsigned long off, int both)
{
	unsigned long start = 0, end = 0;
	tnl_ctx *ctx;
	int ok;

	if (api.attach(path, &ctx) != 0)
		return 0;
	ok = mp_region_range(path, &start, &end) && off + 4 <= end - start &&
	     end - start > END_COPY;
	if (ok) {
		uint32_t changed = ~*end_word(end, off);

		mp_allow_writes();
		*header_word(start, off) = changed;
		if (both)
			*end_word(end, off) = changed;
		ok = *header_word(start, off) == changed &&
		     (!both || *end_word(end, off) == changed);
	}
	api.detach(ctx);
	return ok;
}

/* The words of the warning the library gives when it attaches from the
 * end copy (crates/core/src/fixed.rs). */
#define END_COPY_WARNING "uses the copy at the region's end"

/* Attaches the region at `path`, and says in `warned` whether the library
 * warned on stderr that it took the end copy. What the library wrote is
 * passed on to stderr. */
static int attach_watched(const char *path, tnl_ctx **ctx, int *warned)
{
	char text[4096];
	int saved = dup(2), pipe_fds[2], status;
	ssize_t len;

	*warned = 0;
	if (saved < 0 || pipe2(pipe_fds, O_CLOEXEC) != 0)
		return -errno;
	dup2(pipe_fds[1], 2);
	close(pipe_fds[1]);
	status = api.attach(path, ctx);
	dup2(saved, 2);
	close(saved);
	len = read(pipe_fds[0], text, sizeof(text) - 1);
	close(pipe_fds[0]);
	if (len > 0) {
		text[len] = 0;
		*warned = strstr(text, END_COPY_WARNING) != NULL;
		fputs(text, stderr);
	}
	return status;
}

int main(int argc, char **argv)
{
	tnl_config cfg = { .size = sizeof(cfg), .max_files = 1 << 12,
			   .max_procs = 64 };
	char path[128];
	tnl_ctx *ctx;
	int status, warned;

	if (argc < 2) {
		fprintf(stderr, "usage: mp_layout <lib.so>\n");
		return 2;
	}
	setvbuf(stdout, NULL, _IONBF, 0);
	api_load(argv[1]);
	snprintf(path, sizeof(path), "%s/region",
		 shmdir_make("/dev/shm/tnl-mp-layout"));
	if (api.serve(path, &cfg) != 0) {
		MP_OK(0, "the region could not be made");
		return mp_done("mp_layout");
	}

	/* The control is that a sound region attaches. */
	status = api.attach(path, &ctx);
	MP_OK(status == 0, "a sound region did not attach: %d", status);
	if (status != 0) {
		api.shutdown(path);
		return mp_done("mp_layout");
	}
	api.detach(ctx);
	printf("  control: a sound region attaches\n");

	/*
	 * Now a peer rewrites the layout, one word at a time. The checksum
	 * covers every word of the block, including the config inputs that
	 * layout_sound takes as they are, so a change to any word must be
	 * caught.
	 */
	int tried = 0, kept = 0, refused = 0;
	/* one directory for every attempt, with a region file each */
	const char *dir = shmdir_make("/dev/shm/tnl-mp-layout2");

	for (unsigned long off = LAYOUT_FIRST;
	     off < LAYOUT_FIRST + 4 * LAYOUT_WORDS; off += 4) {
		char attempt_path[128];

		snprintf(attempt_path, sizeof(attempt_path), "%s/region%lu", dir, off);
		if (api.serve(attempt_path, &cfg) != 0)
			continue;
		if (!corrupt_layout(attempt_path, off, 0)) {
			api.shutdown(attempt_path);
			continue;
		}
		tried++;
		status = attach_watched(attempt_path, &ctx, &warned);
		MP_OK(status == 0,
		      "+%lu in the header alone was refused (%d): the end copy was not used",
		      off, status);
		if (status != 0) {
			api.shutdown(attempt_path);
			continue;
		}
		MP_OK(warned, "+%lu in the header alone attached with no warning that the end "
			      "copy was used", off);
		kept += warned;
		api.detach(ctx);
		if (!corrupt_layout(attempt_path, off, 1)) {
			MP_OK(0, "+%lu could not be rewritten in both copies", off);
			api.shutdown(attempt_path);
			continue;
		}
		status = api.attach(attempt_path, &ctx);
		MP_OK(status == -EUCLEAN,
		      "+%lu in both copies was not refused with -EUCLEAN: %d", off, status);
		if (status == 0)
			api.detach(ctx);
		else
			refused++;
		api.shutdown(attempt_path);
	}
	printf("  %d of %d words changed in the header alone attached from the end copy\n",
	       kept, tried);
	printf("  %d of %d words changed in both copies were refused at attach\n",
	       refused, tried);
	MP_OK(tried == LAYOUT_WORDS,
	      "only %d of the %d layout words could be corrupted", tried,
	      LAYOUT_WORDS);
	api.shutdown(path);
	return mp_done("mp_layout");
}
