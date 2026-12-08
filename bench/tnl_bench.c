/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * tnl_bench loads one tnlock variant and runs a workload from SPEC.md with
 * N clients, each with its own context. The clients are processes, or
 * threads with -T.
 *
 * For each client count it prints iterations per second, latency
 * percentiles from a sample of 1 in 16 iterations, and per iteration the
 * CPU time, instructions and cycles of the clients and the daemon, with
 * all their threads. The counters run only during the measured window.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <inttypes.h>
#include <linux/perf_event.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "tnlock.h"
#include "../tests/c/shmdir.h"

/* A tnl_datum of `n` bytes at `p`, for the calls that take bytes. */
#define DATUM(p, n) ((tnl_datum){ .data = (p), .len = (n) })

#define MAX_CLIENTS 256
#define HIST_BUCKETS 512
#define NCOUNTERS 4

struct api {
	const char *(*name)(void);
	uint32_t (*info)(void);
	int (*serve)(const char *, const tnl_config *);
	int (*shutdown)(const char *);
	int (*attach)(const char *, tnl_ctx **);
	void (*detach)(tnl_ctx *);
	int (*open)(tnl_ctx *, const tnl_open_req *, tnl_open_res *);
	int (*close)(tnl_ctx *, uint64_t, tnl_close_res *);
	int (*lock)(tnl_ctx *, const tnl_lock_req *, uint64_t *,
		    tnl_lock_req *);
	int (*unlock)(tnl_ctx *, const tnl_lock_req *);
	int (*io_check)(tnl_ctx *, uint64_t, uint64_t, uint64_t, uint64_t,
			tnl_bool);
	int (*rec_put)(tnl_ctx *, uint32_t, const tnl_key *, tnl_datum,
		       uint32_t);
	int (*rec_get)(tnl_ctx *, uint32_t, const tnl_key *, void *,
		       uint32_t *);
	int (*rec_del)(tnl_ctx *, uint32_t, const tnl_key *);
	uint64_t (*moves)(tnl_ctx *);
	uint64_t (*name_key)(const tnl_fileid *, tnl_datum, uint32_t);
};

enum workload {
	LOAD_PAIR, LOAD_HOT, LOAD_HOTLEASE, LOAD_LOCK, LOAD_IO, LOAD_REC, LOAD_NAMED, WORKLOADS
};
static const char *workload_names[WORKLOADS] = {
	"pair", "hot", "hotlease", "lock", "io", "rec", "named",
};
static const unsigned workload_calls[WORKLOADS] = { 2, 2, 2, 2, 1, 3, 4 };

struct client_stats {
	_Atomic uint64_t iters;
	uint64_t errs;
	int first_err;
	int err_step;
	_Atomic int done;
	uint32_t hist[HIST_BUCKETS];
} __attribute__((aligned(128)));

struct control {
	_Atomic int armed;	/* children start once counters are open */
	_Atomic int ready;	/* how many clients have attached and set up */
	_Atomic int phase;	/* 0 to warm up, 1 to measure, 2 to stop */
	int pad;
	struct client_stats stats[MAX_CLIENTS];
};

static struct api api;
static struct control *control;
static enum workload workload = LOAD_PAIR;
static const char *path_base = "/dev/shm/tnl-bench";
static int threads_mode;
/* -N builds a path of the given length from repeats of this. */
#define NAME_PART "/mnt/tank/share/projects/q4/"
/* The most CPUs a -C or -D list names. */
#define MAX_CPUS 1024
/* The pair, io and rec workloads cycle through NSLOTS files, ranges or
 * keys, and an io range is SLOT_BYTES long. */
#define NSLOTS 1024
#define SLOT_BYTES 65536
/* A named open's path is like a share's, 64 bytes long. Each client has a
 * directory of its own, and each file's name ends in its slot in hex. */
#define NAMED_DIR "/mnt/tank/share/projects/q4/client%03d/"
#define NAMED_STEM "Quarterly report "
#define NAMED_EXT ".docx"
#define SLOT_DIGITS 4
#define NAMED_PATH_BYTES 128
/* How long the bench waits for its daemon to come up, in 1 ms tries, and
 * for a client or the daemon to end, in 10 ms tries. */
#define UP_TRIES 10000
#define END_TRIES 1000
#define DAEMON_END_TRIES 500
/* A rec_get that returns TNL_OK with the wrong length fails as this. */
#define WRONG_LEN (-1000)
/* A tnl_moves or tnl_name_key of 0, which turns the open's check off,
 * fails as this. */
#define ZERO_MOVES_OR_KEY (-1001)

static int client_cpus[MAX_CPUS], client_cpu_count;
static int daemon_cpus[MAX_CPUS], daemon_cpu_count;
static uint32_t shards;
static double secs = 2.0, warm = 0.5;
static uint8_t blob[300];
/* With -N, pair opens name their file with a path of this many bytes
 * (S11.1). */
static uint32_t name_len;
static char name_buf[TNL_PATH_MAX];

static uint64_t now_ns(void)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return (uint64_t)now.tv_sec * 1000000000ull + (uint64_t)now.tv_nsec;
}

static unsigned hist_bucket(uint64_t latency_ns)
{
	unsigned top_bit, bucket;

	if (latency_ns < 8)
		return (unsigned)latency_ns;
	top_bit = 63 - (unsigned)__builtin_clzll(latency_ns);
	bucket = (top_bit - 2) * 8 + (unsigned)((latency_ns >> (top_bit - 3)) & 7);
	return bucket < HIST_BUCKETS ? bucket : HIST_BUCKETS - 1;
}

static uint64_t hist_value(unsigned bucket)
{
	if (bucket < 8)
		return bucket;
	return (uint64_t)(8 + bucket % 8) << (bucket / 8 + 2 - 3);
}

static void *sym(void *handle, const char *name)
{
	void *ptr = dlsym(handle, name);

	if (ptr == NULL) {
		fprintf(stderr, "missing symbol %s\n", name);
		exit(2);
	}
	return ptr;
}

static void load(const char *lib)
{
	void *handle = dlopen(lib, RTLD_NOW | RTLD_LOCAL);

	if (handle == NULL) {
		fprintf(stderr, "dlopen %s: %s\n", lib, dlerror());
		exit(2);
	}
	*(void **)&api.name = sym(handle, "tnl_name");
	*(void **)&api.info = sym(handle, "tnl_info");
	*(void **)&api.serve = sym(handle, "tnl_serve");
	*(void **)&api.shutdown = sym(handle, "tnl_shutdown");
	*(void **)&api.attach = sym(handle, "tnl_attach");
	*(void **)&api.detach = sym(handle, "tnl_detach");
	*(void **)&api.open = sym(handle, "tnl_open");
	*(void **)&api.close = sym(handle, "tnl_close");
	*(void **)&api.lock = sym(handle, "tnl_lock");
	*(void **)&api.unlock = sym(handle, "tnl_unlock");
	*(void **)&api.io_check = sym(handle, "tnl_io_check");
	*(void **)&api.rec_put = sym(handle, "tnl_rec_put");
	*(void **)&api.rec_get = sym(handle, "tnl_rec_get");
	*(void **)&api.rec_del = sym(handle, "tnl_rec_del");
	*(void **)&api.moves = sym(handle, "tnl_moves");
	*(void **)&api.name_key = sym(handle, "tnl_name_key");
}

static int parse_cpus(const char *list, int *out, int max)
{
	int count = 0;

	while (*list != '\0' && count < max) {
		char *end;
		long first = strtol(list, &end, 10), last = first;

		if (*end == '-')
			last = strtol(end + 1, &end, 10);
		for (long i = first; i <= last && count < max; i++)
			out[count++] = (int)i;
		list = (*end == ',') ? end + 1 : end;
	}
	return count;
}

static void pin(const int *cpus, int count, int id)
{
	cpu_set_t set;

	if (count == 0)
		return;
	CPU_ZERO(&set);
	CPU_SET(cpus[id % count], &set);
	sched_setaffinity(0, sizeof(set), &set);
}

/* Per client state of a workload. */
struct client_state {
	tnl_ctx *ctx;
	int k;
	uint64_t handle;
	tnl_open_req req;
	uint8_t buf[TNL_REC_MAX];
	/* The named workload's directory, its file's path, the name at the
	 * path's end, and where the slot's digits are in the path. */
	tnl_fileid parent;
	char path[NAMED_PATH_BYTES];
	tnl_datum name;
	char *digits;
};

static void fail(struct client_stats *stats, int status, int step)
{
	if (stats->errs++ == 0) {
		stats->first_err = status;
		stats->err_step = step;
	}
}

/* Writes `slot` as SLOT_DIGITS hex digits at `at`. */
static void put_slot(char *at, uint64_t slot)
{
	for (int i = SLOT_DIGITS - 1; i >= 0; i--, slot >>= 4)
		at[i] = "0123456789abcdef"[slot & 15];
}

/* The named workload's path to a file of the client's own directory. */
static void named_setup(struct client_state *state)
{
	int dir_len = snprintf(state->path, sizeof(state->path), NAMED_DIR, state->k);
	int len = dir_len + snprintf(state->path + dir_len, sizeof(state->path) - (size_t)dir_len,
				     NAMED_STEM "%0*x" NAMED_EXT, SLOT_DIGITS, 0);

	/* The directory's id is one that none of the client's files has. */
	state->parent = (tnl_fileid){ .fsid = 1, .ino = ~(uint64_t)state->k, .gen = 1 };
	state->req.path = DATUM(state->path, (uint64_t)len);
	state->name = DATUM(state->path + dir_len, (uint64_t)(len - dir_len));
	state->digits = state->path + dir_len + strlen(NAMED_STEM);
}

static int setup(struct client_state *state)
{
	tnl_open_res res;
	/* every workload's open is an SMB2 CREATE */
	tnl_open_req open_req = {
		.kind = TNL_KIND_SMB2,
		.args.smb2 = { .access = TNL_ACC_READ_DATA | TNL_ACC_WRITE_DATA,
			    .share = TNL_READ | TNL_WRITE | TNL_DELETE },
	};
	int status;

	memset(&state->req, 0, sizeof(state->req));
	state->req.kind = TNL_KIND_SMB2;
	switch (workload) {
	case LOAD_PAIR:
	case LOAD_NAMED:
		/* a durable open with a lease (RequestedOplockLevel 0xff) */
		state->req.file.fsid = 1;
		state->req.client.hi = (uint64_t)state->k + 1;
		state->req.blob = (tnl_datum){ .data = blob, .len = sizeof(blob) };
		state->req.flags = TNL_OPEN_DURABLE;
		state->req.args.smb2.access = TNL_ACC_READ_DATA | TNL_ACC_WRITE_DATA;
		state->req.args.smb2.share = TNL_READ | TNL_WRITE | TNL_DELETE;
		state->req.args.smb2.oplock = 0xff;
		state->req.args.smb2.key.hi = (uint64_t)state->k + 1;
		state->req.args.smb2.lease_state =
			TNL_CACHE_READ | TNL_CACHE_HANDLE | TNL_CACHE_WRITE;
		if (workload == LOAD_NAMED)
			named_setup(state);
		else if (name_len > 0)
			state->req.path = (tnl_datum){ .data = name_buf,
						       .len = name_len };
		return 0;
	case LOAD_HOT:
	case LOAD_HOTLEASE:
		state->req.file.fsid = 1;
		state->req.file.ino = 1;
		state->req.args.smb2.access = TNL_ACC_READ_DATA;
		state->req.args.smb2.share = TNL_READ | TNL_WRITE | TNL_DELETE;
		if (workload == LOAD_HOTLEASE) {
			state->req.client.hi = (uint64_t)state->k + 1;
			state->req.args.smb2.oplock = 0xff;
			state->req.args.smb2.key.hi = (uint64_t)state->k + 1;
			state->req.args.smb2.lease_state = TNL_CACHE_READ;
		}
		return 0;
	case LOAD_LOCK:
	case LOAD_IO:
		open_req.file.fsid = 1;
		open_req.file.ino = (workload == LOAD_LOCK) ? 2 : 3;
		status = api.open(state->ctx, &open_req, &res);
		if (status != TNL_OK)
			return status;
		state->handle = res.handle;
		return 0;
	case LOAD_REC:
	case WORKLOADS:
		return 0;
	}
	return 0;
}

static void teardown(struct client_state *state)
{
	if (state->handle != 0)
		api.close(state->ctx, state->handle, NULL);
}

static void iter(struct client_state *state, struct client_stats *stats, uint64_t iteration)
{
	tnl_open_res res;
	tnl_lock_req lock;
	tnl_key key;
	uint32_t len;
	int status;

	switch (workload) {
	case LOAD_NAMED:
		/* A server reads the moves before its lookup of the name (S11.1),
		 * and passes the name's key with the open (S3.8). */
		put_slot(state->digits, iteration & (NSLOTS - 1));
		state->req.moves = api.moves(state->ctx);
		state->req.name_key = api.name_key(&state->parent, state->name, 0);
		if (state->req.moves == 0 || state->req.name_key == 0)
			fail(stats, ZERO_MOVES_OR_KEY, 4);
		/* fall through */
	case LOAD_PAIR:
		state->req.file.ino = ((uint64_t)state->k << 32) | (iteration & (NSLOTS - 1));
		state->req.args.smb2.key.lo = iteration & (NSLOTS - 1);
		state->req.cookie = iteration + 1;
		status = api.open(state->ctx, &state->req, &res);
		if (status != TNL_OK) {
			fail(stats, status, 1);
			return;
		}
		if (res.granted != state->req.args.smb2.lease_state)
			fail(stats, (int)res.granted, 2);
		status = api.close(state->ctx, res.handle, NULL);
		if (status != TNL_OK)
			fail(stats, status, 3);
		return;
	case LOAD_HOT:
	case LOAD_HOTLEASE:
		status = api.open(state->ctx, &state->req, &res);
		if (status != TNL_OK) {
			fail(stats, status, 1);
			return;
		}
		if (res.granted != state->req.args.smb2.lease_state)
			fail(stats, (int)res.granted, 2);
		status = api.close(state->ctx, res.handle, NULL);
		if (status != TNL_OK)
			fail(stats, status, 3);
		return;
	case LOAD_LOCK:
		lock = (tnl_lock_req){
			.handle = state->handle, .owner = state->handle,
			.off = (uint64_t)state->k * 4096, .len = 4096,
			.flags = TNL_LK_EXCL, .kind = TNL_LOCK_WINDOWS,
		};
		status = api.lock(state->ctx, &lock, NULL, NULL);
		if (status != TNL_OK) {
			fail(stats, status, 1);
			return;
		}
		status = api.unlock(state->ctx, &lock);
		if (status != TNL_OK)
			fail(stats, status, 2);
		return;
	case LOAD_IO:
		status = api.io_check(state->ctx, state->handle, state->handle,
				      (iteration & (NSLOTS - 1)) * SLOT_BYTES, SLOT_BYTES, 0);
		if (status != TNL_OK)
			fail(stats, status, 1);
		return;
	case LOAD_REC:
		key.hi = (uint64_t)state->k + 1;
		key.lo = iteration & (NSLOTS - 1);
		status = api.rec_put(state->ctx, 1, &key, DATUM(blob, sizeof(blob)), 0);
		if (status != TNL_OK) {
			fail(stats, status, 1);
			return;
		}
		len = sizeof(state->buf);
		status = api.rec_get(state->ctx, 1, &key, state->buf, &len);
		if (status != TNL_OK || len != sizeof(blob))
			fail(stats, status != TNL_OK ? status : WRONG_LEN, 2);
		status = api.rec_del(state->ctx, 1, &key);
		if (status != TNL_OK)
			fail(stats, status, 3);
		return;
	case WORKLOADS:
		return;
	}
}

static void wait_flag(_Atomic int *flag, int target)
{
	while (atomic_load(flag) < target)
		usleep(200);
}

static int client(int id, const char *path)
{
	struct client_stats *stats = &control->stats[id];
	struct client_state *state = calloc(1, sizeof(*state));
	uint64_t iteration = 0;
	int status;

	wait_flag(&control->armed, 1);
	pin(client_cpus, client_cpu_count, id);
	state->k = id;
	status = api.attach(path, &state->ctx);
	if (status != 0) {
		fail(stats, status, 0);
		atomic_fetch_add(&control->ready, 1);
		atomic_store(&stats->done, 1);
		return 1;
	}
	status = setup(state);
	if (status != 0)
		fail(stats, status, 0);
	atomic_fetch_add(&control->ready, 1);
	/* armed is 2 once every client is ready. Phase 0 is the warm-up. */
	wait_flag(&control->armed, 2);
	for (;;) {
		if ((iteration & 15) == 0) {
			int phase = atomic_load_explicit(&control->phase,
							 memory_order_relaxed);

			if (phase == 2)
				break;
			if (phase == 1) {
				uint64_t start = now_ns();

				iter(state, stats, iteration);
				stats->hist[hist_bucket(now_ns() - start)]++;
			} else {
				iter(state, stats, iteration);
			}
		} else {
			iter(state, stats, iteration);
		}
		iteration++;
		atomic_store_explicit(&stats->iters, iteration, memory_order_relaxed);
		if (stats->errs > 100000)
			break;
	}
	teardown(state);
	api.detach(state->ctx);
	free(state);
	atomic_store(&stats->done, 1);
	return 0;
}

struct targ {
	int k;
	const char *path;
};

static void *client_thread(void *arg)
{
	struct targ *task = arg;

	client(task->k, task->path);
	return NULL;
}

static int perf_open(uint32_t type, uint64_t config, pid_t pid, int user)
{
	struct perf_event_attr attr;

	memset(&attr, 0, sizeof(attr));
	attr.size = sizeof(attr);
	attr.type = type;
	attr.config = config;
	attr.disabled = 1;
	attr.inherit = 1;
	attr.exclude_hv = 1;
	attr.exclude_kernel = user ? 1 : 0;
	return (int)syscall(SYS_perf_event_open, &attr, pid, -1, -1,
			    PERF_FLAG_FD_CLOEXEC);
}

struct perf_counters {
	int fd[NCOUNTERS];
};

static const char *const counter_names[NCOUNTERS] = {
	"task-clock", "cycles", "instructions", "instructions:u"
};

/* Set when a counter fails to open. Its column would read 0, as if free. */
static int counter_failed;

static void open_counters(struct perf_counters *counters, pid_t pid)
{
	counters->fd[0] = perf_open(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_TASK_CLOCK,
				    pid, 0);
	counters->fd[1] = perf_open(PERF_TYPE_HARDWARE, PERF_COUNT_HW_CPU_CYCLES,
				    pid, 0);
	counters->fd[2] = perf_open(PERF_TYPE_HARDWARE, PERF_COUNT_HW_INSTRUCTIONS,
				    pid, 0);
	counters->fd[3] = perf_open(PERF_TYPE_HARDWARE, PERF_COUNT_HW_INSTRUCTIONS,
				    pid, 1);
	for (int j = 0; j < NCOUNTERS; j++) {
		if (counters->fd[j] < 0) {
			fprintf(stderr, "tnl_bench: cannot count %s of %d: %s"
				" (kernel counts need root, or"
				" perf_event_paranoid 1 or less)\n",
				counter_names[j], (int)pid, strerror(errno));
			counter_failed = 1;
		}
	}
}

static void ioctl_counters(struct perf_counters *counters, int count, unsigned long req)
{
	for (int i = 0; i < count; i++)
		for (int j = 0; j < NCOUNTERS; j++)
			if (counters[i].fd[j] >= 0)
				ioctl(counters[i].fd[j], req, 0);
}

static void sum_counters(struct perf_counters *counters, int count, uint64_t *sum)
{
	for (int i = 0; i < count; i++) {
		for (int j = 0; j < NCOUNTERS; j++) {
			uint64_t value = 0;

			if (counters[i].fd[j] >= 0 &&
			    read(counters[i].fd[j], &value, sizeof(value)) == sizeof(value))
				sum[j] += value;
			if (counters[i].fd[j] >= 0)
				close(counters[i].fd[j]);
		}
	}
}

static uint64_t percentile(const uint64_t *hist, uint64_t total, double fraction)
{
	uint64_t want = (uint64_t)(fraction * (double)total), run = 0;

	for (unsigned bucket = 0; bucket < HIST_BUCKETS; bucket++) {
		run += hist[bucket];
		if (run > want)
			return hist_value(bucket);
	}
	return hist_value(HIST_BUCKETS - 1);
}

static void sleep_s(double seconds)
{
	struct timespec remaining = {
		.tv_sec = (time_t)seconds,
		.tv_nsec = (long)((seconds - (double)(time_t)seconds) * 1e9),
	};

	while (nanosleep(&remaining, &remaining) != 0 && errno == EINTR)
		;
}

static int run(int clients, FILE *csv)
{
	char path[256];
	tnl_config cfg = { .size = sizeof(cfg), .shards = shards };
	pid_t pids[MAX_CLIENTS + 1];
	pthread_t thread_ids[MAX_CLIENTS];
	struct targ thread_args[MAX_CLIENTS];
	struct perf_counters perf[MAX_CLIENTS + 1];
	int counted = 0, status;
	pid_t daemon_pid = 0;
	uint64_t iters_before = 0, iters_after = 0, start_ns, end_ns;
	uint64_t sum[NCOUNTERS] = { 0 }, errs = 0;
	uint64_t *hist = calloc(HIST_BUCKETS, sizeof(uint64_t)), samples = 0;
	int first_err = 0, err_step = 0, stuck = 0;

	snprintf(path, sizeof(path), "%s/r%d", shmdir_path, clients);
	memset(control, 0, sizeof(*control));
	if (api.info() & TNL_INFO_DAEMON) {
		daemon_pid = fork();
		if (daemon_pid == 0) {
			wait_flag(&control->armed, 1);
			pin(daemon_cpus, daemon_cpu_count, 0);
			if (daemon_cpu_count > 1) {
				cpu_set_t set;

				CPU_ZERO(&set);
				for (int i = 0; i < daemon_cpu_count; i++)
					CPU_SET(daemon_cpus[i], &set);
				sched_setaffinity(0, sizeof(set), &set);
			}
			_exit(api.serve(path, &cfg) == 0 ? 0 : 1);
		}
		open_counters(&perf[counted++], daemon_pid);
	}
	if (threads_mode) {
		open_counters(&perf[counted++], 0);
	}
	if (daemon_pid != 0) {
		tnl_ctx *probe;
		int tries;

		atomic_store(&control->armed, 1);
		for (tries = 0; tries < UP_TRIES; tries++) {
			if (api.attach(path, &probe) == 0) {
				api.detach(probe);
				break;
			}
			usleep(1000);
		}
		if (tries == UP_TRIES) {
			fprintf(stderr, "daemon at %s never came up\n", path);
			kill(daemon_pid, SIGKILL);
			waitpid(daemon_pid, NULL, 0);
			return 1;
		}
		atomic_store(&control->armed, 0);
	} else {
		status = api.serve(path, &cfg);
		if (status != 0) {
			fprintf(stderr, "tnl_serve %s: %d\n", path, status);
			return 1;
		}
	}
	for (int id = 0; id < clients; id++) {
		if (threads_mode) {
			thread_args[id] = (struct targ){ .k = id, .path = path };
			pthread_create(&thread_ids[id], NULL, client_thread,
				       &thread_args[id]);
			continue;
		}
		pids[id] = fork();
		if (pids[id] == 0)
			_exit(client(id, path));
		open_counters(&perf[counted++], pids[id]);
	}
	atomic_store(&control->armed, 1);
	while (atomic_load(&control->ready) < clients)
		usleep(500);
	atomic_store(&control->armed, 2);
	sleep_s(warm);
	for (int id = 0; id < clients; id++)
		iters_before += atomic_load(&control->stats[id].iters);
	ioctl_counters(perf, counted, PERF_EVENT_IOC_ENABLE);
	start_ns = now_ns();
	atomic_store(&control->phase, 1);
	sleep_s(secs);
	atomic_store(&control->phase, 2);
	end_ns = now_ns();
	ioctl_counters(perf, counted, PERF_EVENT_IOC_DISABLE);
	for (int id = 0; id < clients; id++)
		iters_after += atomic_load(&control->stats[id].iters);
	sum_counters(perf, counted, sum);
	for (int id = 0; id < clients; id++) {
		if (threads_mode) {
			pthread_join(thread_ids[id], NULL);
			continue;
		}
		for (int waited = 0; waited < END_TRIES && !atomic_load(&control->stats[id].done);
		     waited++)
			usleep(10000);
		if (!atomic_load(&control->stats[id].done)) {
			kill(pids[id], SIGKILL);
			stuck++;
		}
		waitpid(pids[id], NULL, 0);
	}
	status = api.shutdown(path);
	if (daemon_pid != 0) {
		int wait_status = 0;

		for (int waited = 0; waited < DAEMON_END_TRIES; waited++) {
			if (waitpid(daemon_pid, &wait_status, WNOHANG) == daemon_pid)
				break;
			usleep(10000);
			if (waited == DAEMON_END_TRIES - 1) {
				kill(daemon_pid, SIGKILL);
				waitpid(daemon_pid, &wait_status, 0);
				stuck++;
			}
		}
	}
	for (int id = 0; id < clients; id++) {
		struct client_stats *stats = &control->stats[id];

		errs += stats->errs;
		if (stats->errs != 0 && first_err == 0) {
			first_err = stats->first_err;
			err_step = stats->err_step;
		}
		for (unsigned bucket = 0; bucket < HIST_BUCKETS; bucket++) {
			hist[bucket] += stats->hist[bucket];
			samples += stats->hist[bucket];
		}
	}
	{
		double elapsed = (double)(end_ns - start_ns) / 1e9;
		double iters = (double)(iters_after - iters_before);
		double rate = iters / elapsed;

		printf("%-14s %-9s %4d  %11.0f it/s %11.0f calls/s  "
		       "cpu %7.0f ns/it  insn %7.0f/it (user %7.0f)  "
		       "cyc %7.0f/it  p50 %6" PRIu64 " p99 %7" PRIu64
		       " p999 %8" PRIu64 " ns  errs %" PRIu64,
		       api.name(), workload_names[workload], clients, rate,
		       rate * workload_calls[workload], (double)sum[0] / iters,
		       (double)sum[2] / iters, (double)sum[3] / iters,
		       (double)sum[1] / iters, percentile(hist, samples, 0.50),
		       percentile(hist, samples, 0.99), percentile(hist, samples, 0.999), errs);
		if (errs != 0)
			printf(" (first %d at step %d)", first_err, err_step);
		if (stuck != 0)
			printf(" STUCK %d", stuck);
		if (counter_failed)
			printf(" NOCOUNT");
		printf("\n");
		fflush(stdout);
		if (csv != NULL) {
			fprintf(csv,
				"%s,%s,%d,%s,%.0f,%.0f,%.1f,%.1f,%.1f,%.1f,"
				"%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64
				",%d\n",
				api.name(), workload_names[workload], clients,
				threads_mode ? "threads" : "procs", rate,
				rate * workload_calls[workload], (double)sum[0] / iters,
				(double)sum[2] / iters, (double)sum[3] / iters,
				(double)sum[1] / iters, percentile(hist, samples, 0.50),
				percentile(hist, samples, 0.99), percentile(hist, samples, 0.999),
				errs, stuck);
			fflush(csv);
		}
	}
	free(hist);
	return (errs != 0 || stuck != 0 || counter_failed) ? 1 : 0;
}

static void usage(void)
{
	fprintf(stderr,
		"usage: tnl_bench -l lib.so [-w pair|hot|hotlease|lock|io|rec|named]\n"
		"  [-c 1,4,14,28,56,112] [-t secs] [-W warmup] [-T threads]\n"
		"  [-C client cpus] [-D daemon cpus] [-S shards]\n"
		"  [-p path prefix] [-o csv] [-N path bytes of pair opens]\n");
	exit(2);
}

int main(int argc, char **argv)
{
	const char *lib = NULL, *counts = "1,4,14,28,56,112", *out = NULL;
	FILE *csv = NULL;
	int opt, status = 0;

	while ((opt = getopt(argc, argv, "l:w:c:t:W:TC:D:S:p:o:N:")) != -1) {
		switch (opt) {
		case 'l': lib = optarg; break;
		case 'w':
			for (workload = 0; workload < WORKLOADS; workload++)
				if (strcmp(optarg, workload_names[workload]) == 0)
					break;
			if (workload == WORKLOADS)
				usage();
			break;
		case 'c': counts = optarg; break;
		case 't': secs = atof(optarg); break;
		case 'W': warm = atof(optarg); break;
		case 'T': threads_mode = 1; break;
		case 'C': client_cpu_count = parse_cpus(optarg, client_cpus, MAX_CPUS); break;
		case 'D': daemon_cpu_count = parse_cpus(optarg, daemon_cpus, MAX_CPUS); break;
		case 'S': shards = (uint32_t)atoi(optarg); break;
		case 'p': path_base = optarg; break;
		case 'o': out = optarg; break;
		case 'N':
			name_len = (uint32_t)atoi(optarg);
			if (name_len > TNL_PATH_MAX)
				usage();
			for (uint32_t i = 0; i < name_len; i++)
				name_buf[i] = NAME_PART[i % (sizeof(NAME_PART) - 1)];
			break;
		default: usage();
		}
	}
	shmdir_make(path_base);
	if (lib == NULL)
		usage();
	load(lib);
	memset(blob, 0x5a, sizeof(blob));
	control = mmap(NULL, sizeof(*control), PROT_READ | PROT_WRITE,
		       MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (control == MAP_FAILED)
		return 2;
	/* Open every counter before any run, so that none reads 0 for want
	 * of rights. */
	{
		struct perf_counters probe;

		open_counters(&probe, 0);
		for (int j = 0; j < NCOUNTERS; j++)
			if (probe.fd[j] >= 0)
				close(probe.fd[j]);
		if (counter_failed)
			return 1;
	}
	if (out != NULL)
		csv = fopen(out, "a");
	while (*counts != '\0') {
		char *end;
		int clients = (int)strtol(counts, &end, 10);

		if (clients < 1 || clients > MAX_CLIENTS)
			usage();
		status |= run(clients, csv);
		counts = (*end == ',') ? end + 1 : end;
	}
	if (csv != NULL)
		fclose(csv);
	return status;
}
