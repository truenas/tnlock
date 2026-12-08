/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * mp_guard <lib.so> [seconds] [seed] [front|back]: the region's edges.
 *
 * Neither AddressSanitizer nor Valgrind memcheck detects a read past a
 * shared mapping, since both put redzones only around the heap, the stack
 * and globals. The kernel may put another mapping next to the region, and
 * then an out-of-range slot index reads that memory and returns a value.
 * The library maps the region between two inaccessible guards (SPEC
 * S10.8), so such a read faults instead.
 *
 * It proves the guard works first, in a child that reads one byte past
 * the end and must die of a fault. Without that control a clean run
 * would say nothing. Then a peer writes garbage over one half of the
 * region while this process works, and no call here may touch a guard.
 *
 * The property is memory safety, not liveness. A peer that corrupts a
 * lock word can wedge the region, since shared memory gives a root peer
 * that power. So a wedge of this process's calls is reported as WEDGED
 * and is not a failure. The alarm below is what tells the two apart. The
 * peer itself must leave once told to stop, because only its exit status
 * can report a fault in it (check_peer).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <time.h>

#include "mp.h"
#include "peer.h"
#include "shmdir.h"

static unsigned long region_start, region_end;
static pid_t scribbler_pid;

/* Once told to stop, the peer has one batch of writes to finish and a
 * detach to make, which takes far less than this. So does this process's
 * own detach, unless the peer wedged it. */
#define PEER_EXIT_SECONDS 30
#define PEER_NAPS_PER_SECOND 100

static void say(const char *text)
{
	size_t len = strlen(text);

	if (write(1, text, len) != (ssize_t)len)
		_exit(3);
}

/*
 * Says where the call is stuck and leaves, rather than hanging until
 * something kills the test. A peer that has already ended must have ended
 * well, since its exit status is its only report of a fault.
 */
static void wedged(int sig)
{
	void *frames[32];
	int depth, wait_status = 0, failed = mp_fails != 0;

	(void)sig;
	say("  WEDGED: a call did not return, which a corrupt lock word can do\n");
	depth = backtrace(frames, 32);
	backtrace_symbols_fd(frames, depth, 1);
	if (scribbler_pid > 0 && waitpid(scribbler_pid, &wait_status, WNOHANG) == scribbler_pid &&
	    !(WIFEXITED(wait_status) && WEXITSTATUS(wait_status) == 0)) {
		say("  FAIL: the scribbling peer ended with a signal or an error "
		    "(2: it could not attach, 4: it faulted and said where above)\n");
		failed = 1;
	}
	/* _exit() runs no atexit handler, so the region goes here */
	shmdir_remove();
	say(failed ? "FAIL mp_guard\n" : "PASS mp_guard\n");
	_exit(failed);
}

/* The control: one byte past the region must fault. */
static int guard_bites(void)
{
	pid_t pid = fork();
	int wait_status = 0;

	if (pid == 0) {
		volatile char *past_end = (volatile char *)region_end;

		(void)*past_end;
		_exit(0);	/* The read went through, so there is no guard. */
	}
	waitpid(pid, &wait_status, 0);
	return WIFSIGNALED(wait_status) &&
	       (WTERMSIG(wait_status) == SIGSEGV || WTERMSIG(wait_status) == SIGBUS);
}

/* A peer that writes garbage over one half of the region. */
static void scribbler(const char *path, struct mp_shm *shared, uint64_t seed,
		      int front)
{
	unsigned long start = 0, end = 0;
	uint64_t noise = seed;
	tnl_ctx *ctx;

	if (api.attach(path, &ctx) != 0)
		_exit(2);
	if (!mp_region_range(path, &start, &end))
		_exit(2);
	mp_allow_writes();
	if (front) {
		/* The front half starts past the header's first page, which
		 * mp_layout tests. It holds the rest of the header (free lists,
		 * high-water marks), the process slots, stripes, buckets, slot
		 * tables and most of the log blocks (compute_layout in
		 * layout.rs). */
		end = start + (end - start) / 2;
		start += 4096;
	} else {
		/* The back half holds the other log blocks, the name slots, and
		 * the contexts with their undo logs and slot caches, which come
		 * last. */
		start += (end - start) / 2;
	}
	while (!atomic_load(&shared->stop)) {
		for (int i = 0; i < 256; i++) {
			unsigned long off;

			noise ^= noise << 13;
			noise ^= noise >> 7;
			noise ^= noise << 17;
			off = start + (noise % ((end - start) / 8)) * 8;
			*(volatile uint64_t *)off = (i & 1) ? ~0ull : noise;
		}
		usleep(200);
	}
	api.detach(ctx);
	_exit(0);
}

/*
 * The peer's exit status is its only report of a fault in its own attach
 * or detach, so it is read with a bound. A peer that does not leave in
 * time fails the run as well.
 */
static void check_peer(pid_t pid)
{
	struct timespec nap = { .tv_nsec = 1000000000 / PEER_NAPS_PER_SECOND };
	int wait_status = 0;
	pid_t got = 0;

	for (int naps = 0; naps < PEER_EXIT_SECONDS * PEER_NAPS_PER_SECOND;
	     naps++) {
		got = waitpid(pid, &wait_status, WNOHANG);
		if (got != 0)
			break;
		nanosleep(&nap, NULL);
	}
	if (got == 0) {
		kill(pid, SIGKILL);
		waitpid(pid, &wait_status, 0);
		MP_OK(0, "the scribbling peer did not leave within %d s of "
			 "being told to stop",
		      PEER_EXIT_SECONDS);
	} else if (got < 0) {
		MP_OK(0, "waitpid for the scribbling peer: %s", strerror(errno));
	} else if (WIFSIGNALED(wait_status)) {
		MP_OK(0, "the scribbling peer died of signal %d",
		      WTERMSIG(wait_status));
	} else {
		MP_OK(WEXITSTATUS(wait_status) == 0,
		      "the scribbling peer exited with %d (2: it could not attach, "
		      "4: it faulted and said where above)",
		      WEXITSTATUS(wait_status));
	}
}

int main(int argc, char **argv)
{
	tnl_config cfg = { .size = sizeof(cfg), .max_files = 1 << 12,
			   .max_procs = 64, .break_timeout_ms = 200 };
	int secs = argc > 2 ? atoi(argv[2]) : 3;
	uint64_t seed = argc > 3 ? strtoull(argv[3], NULL, 0) : 0;
	int front = argc > 4 && strcmp(argv[4], "front") == 0;
	struct mp_shm *shared;
	char path[128];
	tnl_ctx *ctx;
	unsigned long len;
	void *frame[1];
	time_t start;
	pid_t pid;

	if (argc < 2) {
		fprintf(stderr, "usage: mp_guard <lib.so> [seconds] "
				"[seed] [front|back]\n");
		return 2;
	}
	setvbuf(stdout, NULL, _IONBF, 0);
	api_load(argv[1]);
	if (seed == 0)
		seed = (uint64_t)time(NULL) * 2654435761u + (uint64_t)getpid();
	seed |= 1;
	printf("  seed %llu, %s half (the seed fixes the bytes written, "
	       "not when)\n",
	       (unsigned long long)seed, front ? "front" : "back");
	shared = mp_shm_new();
	if (shared == NULL)
		return 2;
	snprintf(path, sizeof(path), "%s/region",
		 shmdir_make("/dev/shm/tnl-mp-guard"));
	if (api.serve(path, &cfg) != 0 || api.attach(path, &ctx) != 0)
		return 2;
	if (!mp_region_range(path, &region_start, &region_end)) {
		MP_SKIP("the region's mapping is not in /proc/self/maps");
		api.detach(ctx);
		api.shutdown(path);
		return mp_done("mp_guard");
	}
	len = region_end - region_start;
	printf("  region %#lx-%#lx (%lu MiB)\n", region_start, region_end, len >> 20);
	if (!guard_bites()) {
		MP_OK(0, "no guard after the region (S10.8): this test would "
			 "pass without detecting anything");
		api.detach(ctx);
		api.shutdown(path);
		return mp_done("mp_guard");
	}
	printf("  control: a read one byte past the region faults\n");
	/* from here a fault is reported with its address, not just a signal */
	mp_catch_faults(region_start, region_end);
	/* backtrace() loads libgcc at its first call, which a signal handler
	 * must not do. */
	backtrace(frame, 1);

	pid = fork();
	if (pid < 0) {
		MP_OK(0, "fork: %s", strerror(errno));
		api.detach(ctx);
		api.shutdown(path);
		return mp_done("mp_guard");
	}
	if (pid == 0) {
		/* The peer must not outlive the parent, which may die on the
		 * guard. */
		prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
		scribbler(path, shared, seed, front);
	}
	scribbler_pid = pid;

	/* The work below takes `secs` seconds, so twice that plus a margin
	 * means a call is not coming back. */
	signal(SIGALRM, wedged);
	alarm((unsigned)secs * 2 + 10);
	start = time(NULL);
	while (time(NULL) - start < secs) {
		for (int i = 0; i < 64; i++) {
			tnl_open_req req = {
				.kind = TNL_KIND_SMB2,
				.file = { .fsid = 1, .ino = (uint64_t)i + 1 },
				.args.smb2 = { .access = TNL_ACC_READ_DATA,
					    .share = 7 },
			};
			tnl_open_res res;
			tnl_file_info info;
			uint64_t token;
			int done = 0;

			if (api.open(ctx, &req, &res) == TNL_OK) {
				tnl_lock_req lock = {
					.handle = res.handle, .owner = 7,
					.len = 64, .kind = TNL_LOCK_WINDOWS,
				};

				done = 1 + (api.io_check(ctx, res.handle, 7, 0, 64, 1) == TNL_OK);
				done += api.lock(ctx, &lock, &token, NULL) == TNL_OK;
				done += api.lock_test(ctx, &lock, NULL) == TNL_OK;
				done += api.unlock(ctx, &lock) == TNL_OK;
				done += api.close(ctx, res.handle, NULL) == TNL_OK;
			}
			done += api.file_info(ctx, &req.file, &info) == TNL_OK;
			atomic_fetch_add(&shared->calls, done);
		}
	}
	alarm(0);
	atomic_store(&shared->stop, 1);
	check_peer(pid);
	printf("  %llu calls succeeded while a peer scribbled the %s half\n",
	       (unsigned long long)atomic_load(&shared->calls),
	       front ? "front" : "back");
	MP_OK(atomic_load(&shared->calls) > 0, "no call succeeded");
	/* The detach walks this process's state, which the peer may have
	 * corrupted, so a wedge there is reported as one too. */
	alarm(PEER_EXIT_SECONDS);
	api.detach(ctx);
	alarm(0);
	api.shutdown(path);
	return mp_done("mp_guard");
}
