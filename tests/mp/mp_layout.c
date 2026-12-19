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
 * attach must refuse the region, with the library's warning that both
 * copies fail. The control is the attach of a sound region, which must
 * succeed, so a refusal for some other reason cannot be mistaken for the
 * check working. The test reads what the library says at each attach and
 * checks it, so a run that passes leaves none of those warnings in its
 * output.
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

/* What the library says when it attaches from the end copy, and when it
 * refuses a region whose copies both fail (crates/core/src/fixed.rs). */
#define END_COPY_WARNING "uses the copy at the region's end"
#define BOTH_COPIES_WARNING "both copies of a region's fixed block fail their checksums"

/* Attaches the region at `path`, and puts in `said` what the library
 * wrote on stderr meanwhile, instead of passing it on. */
static int attach_said(const char *path, tnl_ctx **ctx, char *said, size_t size)
{
	int saved = dup(2), pipe_fds[2], status;
	size_t len = 0;
	ssize_t got;

	said[0] = 0;
	if (saved < 0)
		return -errno;
	if (pipe2(pipe_fds, O_CLOEXEC) != 0) {
		status = -errno;
		close(saved);
		return status;
	}
	dup2(pipe_fds[1], 2);
	close(pipe_fds[1]);
	status = api.attach(path, ctx);
	/* With stderr back, no writer holds the pipe, so the reads below end
	 * once they have what the attach wrote. */
	dup2(saved, 2);
	close(saved);
	while (len < size - 1 && (got = read(pipe_fds[0], said + len, size - 1 - len)) > 0)
		len += (size_t)got;
	said[len] = 0;
	close(pipe_fds[0]);
	return status;
}

/* Whether `said` is one line that holds `words`. */
static int said_once(const char *said, const char *words)
{
	const char *newline = strchr(said, '\n');

	return strstr(said, words) != NULL && newline != NULL && newline[1] == 0;
}

/* Writes the inverse of the end copy's word at `off` over that word of the
 * header, and with `both` over the end copy's too, from a mapping of an
 * attach. What that attach said is in `said`. The end copy's word is the
 * one a header-only change left as it was. It returns 0 unless each word
 * reads back as written, since a write that changed nothing would make the
 * attach after it prove nothing. */
static int corrupt_layout(const char *path, unsigned long off, int both, char *said, size_t size)
{
	unsigned long start = 0, end = 0;
	tnl_ctx *ctx;
	int ok;

	if (attach_said(path, &ctx, said, size) != 0)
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

int main(int argc, char **argv)
{
	tnl_config cfg = { .size = sizeof(cfg), .max_files = 1 << 12,
			   .max_procs = 64 };
	char path[128], said[4096];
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

	/* The control is that a sound region attaches, and says nothing. */
	status = attach_said(path, &ctx, said, sizeof(said));
	MP_OK(status == 0, "a sound region did not attach: %d", status);
	if (status != 0) {
		api.shutdown(path);
		return mp_done("mp_layout");
	}
	MP_OK(said[0] == 0, "a sound region's attach said: %s", said);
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
		if (!corrupt_layout(attempt_path, off, 0, said, sizeof(said))) {
			api.shutdown(attempt_path);
			continue;
		}
		MP_OK(said[0] == 0, "+%lu: the attach of the sound region said: %s", off, said);
		tried++;
		status = attach_said(attempt_path, &ctx, said, sizeof(said));
		MP_OK(status == 0,
		      "+%lu in the header alone was refused (%d): the end copy was not used",
		      off, status);
		if (status != 0) {
			api.shutdown(attempt_path);
			continue;
		}
		warned = said_once(said, END_COPY_WARNING);
		MP_OK(warned, "+%lu in the header alone attached without one warning that the "
			      "end copy was used: %s", off, said);
		kept += warned;
		api.detach(ctx);
		if (!corrupt_layout(attempt_path, off, 1, said, sizeof(said))) {
			MP_OK(0, "+%lu could not be rewritten in both copies", off);
			api.shutdown(attempt_path);
			continue;
		}
		MP_OK(said_once(said, END_COPY_WARNING),
		      "+%lu: the attach that rewrote the end copy gave not one warning that it "
		      "used that copy: %s", off, said);
		status = attach_said(attempt_path, &ctx, said, sizeof(said));
		MP_OK(status == -EUCLEAN,
		      "+%lu in both copies was not refused with -EUCLEAN: %d", off, status);
		if (status == 0) {
			api.detach(ctx);
		} else {
			refused++;
			MP_OK(said_once(said, BOTH_COPIES_WARNING),
			      "+%lu in both copies was refused without one warning that both "
			      "fail: %s", off, said);
		}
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
