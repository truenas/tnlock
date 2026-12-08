/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * Shared parts of the multi-process memory-safety tests. They find the
 * region's mapping, report a fault against its guards, and keep the words
 * that the peers share.
 */
#ifndef TNL_MP_H
#define TNL_MP_H

#include <fcntl.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <execinfo.h>
#include <signal.h>
#include <sys/mman.h>
#include <unistd.h>

#include "shmdir.h"

/* ---- reporting ---- */

static int mp_fails;
static int mp_skips;

/* The exit status of a run that skipped, which tests/mp/run.sh counts as
 * a skip. */
#define MP_SKIPPED 77

#define MP_OK(cond, ...)                                                  \
	do {                                                              \
		if (!(cond)) {                                            \
			printf("  FAIL %s:%d: ", __FILE__, __LINE__);     \
			printf(__VA_ARGS__);                              \
			printf("\n");                                     \
			mp_fails++;                                       \
		}                                                         \
	} while (0)

#define MP_SKIP(...)                                                      \
	do {                                                              \
		printf("  SKIP ");                                        \
		printf(__VA_ARGS__);                                      \
		printf("\n");                                             \
		mp_skips++;                                               \
	} while (0)

/* A run that skipped did not check what it was run for, so it must not
 * read as a pass. A failure outranks a skip. */
static inline int mp_done(const char *name)
{
	if (mp_fails != 0) {
		printf("FAIL %s\n", name);
		return 1;
	}
	if (mp_skips != 0) {
		printf("SKIP %s\n", name);
		return MP_SKIPPED;
	}
	printf("PASS %s\n", name);
	return 0;
}

/* ---- the region's mapping ---- */

/*
 * Finds the range at which this process maps the region, by matching
 * `path` in /proc/self/maps. It returns 0 if the region is not mapped.
 */
static inline int mp_region_range(const char *path, unsigned long *start,
			   unsigned long *end)
{
	char line[4096];
	FILE *maps = fopen("/proc/self/maps", "re");
	int got = 0;

	if (maps == NULL)
		return 0;
	while (fgets(line, sizeof(line), maps) != NULL) {
		unsigned long map_start, map_end;
		char *map_path = strchr(line, '/');

		if (map_path == NULL || strstr(map_path, path) == NULL)
			continue;
		if (sscanf(line, "%lx-%lx", &map_start, &map_end) != 2)
			continue;
		/* The region is the largest mapping that matches, not a lock
		 * file. */
		if (map_end - map_start > *end - *start || got == 0) {
			*start = map_start;
			*end = map_end;
			got = 1;
		}
	}
	fclose(maps);
	return got;
}

/*
 * The library maps the region with an inaccessible guard of at least
 * this many bytes on each side (SPEC S10.8).
 */
#define MP_GUARD (2ul << 20)

/*
 * Gives this thread the right to write the region where write protection
 * is on (SPEC S10.8), as a bug that sets the thread's rights could. A peer
 * that writes the region on purpose calls it first. glibc's pkey_set()
 * faults on a CPU without protection keys, so pkey_alloc() asks first.
 */
static inline void mp_allow_writes(void)
{
	int probe = pkey_alloc(0, 0);

	if (probe < 0)
		return;
	pkey_free(probe);
	for (int key = 1; key < 16; key++)
		pkey_set(key, 0);
}

/* ---- turning a fault into a report ---- */

static unsigned long mp_r_start, mp_r_end;

/*
 * Says where a fault landed, which is the point of the guards. An address
 * in a guard is a read or write past an end of the region, and any other
 * address is a different defect, such as a wild pointer.
 */
static inline void mp_fault(int sig, siginfo_t *info, void *context)
{
	unsigned long address = (unsigned long)info->si_addr;
	char buf[256];
	int len;

	(void)context;
	if (mp_r_end != 0 && address >= mp_r_end && address < mp_r_end + MP_GUARD)
		len = snprintf(buf, sizeof(buf),
			       "\n  FAULT sig %d at %#lx: %lu bytes PAST THE "
			       "END of the region (%#lx-%#lx)\n",
			       sig, address, address - mp_r_end, mp_r_start, mp_r_end);
	else if (mp_r_start != 0 && address < mp_r_start &&
		 address >= mp_r_start - MP_GUARD)
		len = snprintf(buf, sizeof(buf),
			       "\n  FAULT sig %d at %#lx: %lu bytes BEFORE THE "
			       "START of the region (%#lx-%#lx)\n",
			       sig, address, mp_r_start - address, mp_r_start, mp_r_end);
	else if (mp_r_start != 0 && address >= mp_r_start && address < mp_r_end)
		len = snprintf(buf, sizeof(buf),
			       "\n  FAULT sig %d at %#lx: inside the region at "
			       "+%#lx\n", sig, address, address - mp_r_start);
	else
		len = snprintf(buf, sizeof(buf),
			       "\n  FAULT sig %d at %#lx: outside the region "
			       "(%#lx-%#lx): a wild address\n",
			       sig, address, mp_r_start, mp_r_end);
	if (write(2, buf, (size_t)len) != len)
		_exit(3);
	{
		void *frames[24];
		int depth = backtrace(frames, 24);

		if (write(2, "  where:\n", 9) != 9)
			_exit(3);
		backtrace_symbols_fd(frames, depth, 2);
	}
	/* _exit() runs no atexit handler, so the region goes here */
	shmdir_remove();
	_exit(4);
}

static inline void mp_catch_faults(unsigned long start, unsigned long end)
{
	struct sigaction action;

	mp_r_start = start;
	mp_r_end = end;
	memset(&action, 0, sizeof(action));
	action.sa_sigaction = mp_fault;
	action.sa_flags = SA_SIGINFO | SA_NODEFER | SA_RESETHAND;
	sigaction(SIGSEGV, &action, NULL);
	sigaction(SIGBUS, &action, NULL);
}

/* ---- words every peer sees ---- */

struct mp_shm {
	_Atomic uint64_t calls;
	_Atomic uint64_t wrong;
	_Atomic uint64_t faults;
	_Atomic int stop;
	_Atomic int ready;
};

static inline struct mp_shm *mp_shm_new(void)
{
	struct mp_shm *shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
				     MAP_SHARED | MAP_ANONYMOUS, -1, 0);

	if (shared == MAP_FAILED)
		return NULL;
	memset(shared, 0, sizeof(*shared));
	return shared;
}

#endif
