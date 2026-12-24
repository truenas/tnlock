/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* tnl_conform's tests of attaching, doorbells and shutdown (S1, S9.1,
 * S10). */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/fsuid.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "bindspy.h"
#include "conform.h"

/* Makes a region at path whose 4 process slots hold owners that died without
 * detaching. Owner i left an exclusive open of file 10 + i and two
 * records. */
static int serve_dead_owners(const char *path)
{
	tnl_config cfg = {
		.size = sizeof(cfg), .max_files = 4096, .max_procs = 4,
	};
	tnl_ctx *ctx = NULL;
	int status = api.serve(path, &cfg);

	if (status != 0)
		return status;
	for (int i = 0; i < 4; i++) {
		tnl_key own = { 70, i }, free_ = { 71, i };
		pid_t pid = fork();
		int wait_status = -1;

		if (pid == 0) {
			treq req = oreq(10 + i, TNL_READ | TNL_WRITE, 0);
			tnl_open_res res;

			if (api.attach(path, &ctx) != 0)
				_exit(1);
			if (api_open(ctx, &req, &res) != TNL_OK ||
			    api.rec_put(ctx, 1, &own, DATUM("o", 1), TNL_REC_OWNED) ||
			    api.rec_put(ctx, 1, &free_, DATUM("f", 1), 0))
				_exit(2);
			_exit(0);
		}
		waitpid(pid, &wait_status, 0);
		if (wait_status != 0)
			return -1;
	}
	return 0;
}

/*
 * S10.1, S10.7: a config of 36 bytes sets a file's caps, and a request past
 * one gets TNL_RESOURCES. A pad that is not 0 gives -EINVAL.
 */
void t_caps(void)
{
	tnl_config cfg = {
		.size = sizeof(cfg), .max_files = 4096, .max_procs = 8,
		.file_locks = 4, .file_streams = 2,
	};
	char path[200], bad[200];
	tnl_ctx *ctx = NULL;
	tnl_open_res res;
	treq req = oreq(1, TNL_ACC_READ_DATA | TNL_ACC_WRITE_DATA, SHARE_ALL);

	snprintf(path, sizeof(path), "%s/caps", region_dir);
	snprintf(bad, sizeof(bad), "%s/caps-pad", region_dir);
	EQ(sizeof(cfg), 36);
	cfg.pad = 1;
	EQ(api.serve(bad, &cfg), -EINVAL);
	cfg.pad = 0;
	EQ(api.serve(path, &cfg), 0);
	EQ(api.attach(path, &ctx), 0);
	if (ctx == NULL)
		return;
	EQ(api_open(ctx, &req, &res), TNL_OK);
	for (int i = 0; i < 4; i++) {
		tnl_lock_req lock = lk(res.handle, 10 * (uint64_t)i, 1, TNL_LK_EXCL);

		EQ(api_lock(ctx, &lock, NULL, NULL), TNL_OK);
	}
	tnl_lock_req lock = lk(res.handle, 100, 1, TNL_LK_EXCL);
	EQ(api_lock(ctx, &lock, NULL, NULL), TNL_RESOURCES);
	for (uint64_t stream = 1; stream <= 3; stream++) {
		treq req_stream = req;
		tnl_open_res res_stream;

		req_stream.file.stream = stream;
		EQ(api_open(ctx, &req_stream, &res_stream), stream <= 2 ? TNL_OK : TNL_RESOURCES);
	}
	api.detach(ctx);
	api.shutdown(path);
}

/* S1.5, S1.6, S10.4: with every process slot held by a dead owner and no
 * live process left to end them, an attach still succeeds within 1 second.
 * The dead owners have then ended, so their opens and owned records are
 * gone. */
void t_attach_full(void)
{
	char path[200];
	tnl_ctx *ctx = NULL;
	uint64_t start_ms;
	int status;

	snprintf(path, sizeof(path), "%s/full", region_dir);
	status = serve_dead_owners(path);
	EQ(status, 0);
	if (status != 0)
		return;
	start_ms = now_ms();
	status = api.attach(path, &ctx);
	EQ(status, 0);
	EXPECT(now_ms() - start_ms < 1000, "the attach took %llu ms",
	       (unsigned long long)(now_ms() - start_ms));
	for (int i = 0; i < 4 && status == 0; i++) {
		treq req = oreq(10 + i, TNL_READ | TNL_WRITE, 0);
		tnl_key own = { 70, i }, free_ = { 71, i };
		tnl_open_res res;
		char value[8];
		uint32_t len = sizeof(value);

		EQ(api_open(ctx, &req, &res), TNL_OK);
		EQ(api.rec_get(ctx, 1, &own, value, &len), TNL_NOT_FOUND);
		len = sizeof(value);
		EQ(api.rec_get(ctx, 1, &free_, value, &len), TNL_OK);
	}
	if (status == 0)
		api.detach(ctx);
	api.shutdown(path);
}

struct att_arg {
	const char *path;
	pthread_barrier_t *bar;
	tnl_ctx *ctx;
	int rc;
};

static void *attach_thread(void *arg)
{
	struct att_arg *job = arg;

	pthread_barrier_wait(job->bar);
	job->rc = api.attach(job->path, &job->ctx);
	return NULL;
}

/* S1.1, S1.4, S3.2: threads that attach at once, to a region and to one
 * whose process table is full of dead owners, each get a context. The
 * contexts of one region share one owner, and share modes still apply
 * between their opens. */
void t_attach_threads(void)
{
	enum { THREADS = 6 };
	struct att_arg jobs[THREADS + 1];
	pthread_t threads[THREADS + 1];
	pthread_barrier_t barrier;
	treq req = oreq(20, TNL_READ | TNL_WRITE, 0);
	tnl_open_res res, res2;
	char path[200];
	int ok = 1;

	snprintf(path, sizeof(path), "%s/full2", region_dir);
	EQ(serve_dead_owners(path), 0);
	pthread_barrier_init(&barrier, NULL, THREADS + 1);
	for (int i = 0; i <= THREADS; i++) {
		jobs[i] = (struct att_arg){ .path = i < THREADS ? cur_region() : path,
					    .bar = &barrier, .rc = -1 };
		pthread_create(&threads[i], NULL, attach_thread, &jobs[i]);
	}
	for (int i = 0; i <= THREADS; i++) {
		pthread_join(threads[i], NULL);
		EQ(jobs[i].rc, 0);
		ok &= jobs[i].rc == 0;
	}
	pthread_barrier_destroy(&barrier);
	if (ok) {
		/* The contexts share one owner, so a handle opened through one
		 * context closes through another after it excluded that
		 * context's open. */
		for (int i = 1; i < THREADS; i++) {
			EQ(api_open(jobs[0].ctx, &req, &res), TNL_OK);
			EQ(api_open(jobs[i].ctx, &req, &res2), TNL_SHARING_VIOLATION);
			EQ(api.close(jobs[i].ctx, res.handle, NULL), TNL_OK);
		}
		req = oreq(10, TNL_READ | TNL_WRITE, 0);
		EQ(api_open(jobs[THREADS].ctx, &req, &res), TNL_OK);
	}
	for (int i = 0; i <= THREADS; i++)
		if (jobs[i].rc == 0)
			api.detach(jobs[i].ctx);
	api.shutdown(path);
}

/* The calling thread's filesystem ids and effective capabilities. */
struct creds {
	uint32_t fsuid, fsgid, eff[2];
};

static struct creds creds(void)
{
	struct __user_cap_header_struct header = { _LINUX_CAPABILITY_VERSION_3, 0 };
	struct __user_cap_data_struct data[2];
	struct creds result;

	memset(data, 0, sizeof(data));
	syscall(SYS_capget, &header, data);
	result.fsuid = setfsuid(-1);
	result.fsgid = setfsgid(-1);
	result.eff[0] = data[0].effective;
	result.eff[1] = data[1].effective;
	return result;
}

/* Puts a permitted capability in the calling thread's effective set. */
static int raise_cap(int cap)
{
	struct __user_cap_header_struct header = { _LINUX_CAPABILITY_VERSION_3, 0 };
	struct __user_cap_data_struct data[2];

	if (syscall(SYS_capget, &header, data) != 0)
		return -1;
	data[cap / 32].effective |= 1u << (cap % 32);
	return syscall(SYS_capset, &header, data);
}

/* What a process says, once, when it cannot fetch another's doorbell
 * (crates/core/src/bell.rs). */
#define NO_RING_NOTICE "this process cannot fetch the doorbells of other processes"

/* Reads the pipe at `fd` into `text` until its writers close it, as a
 * string of at most size - 1 bytes. */
static void read_pipe(int fd, char *text, size_t size)
{
	size_t len = 0;
	ssize_t got;

	while (len < size - 1) {
		got = read(fd, text + len, size - 1 - len);
		if (got < 0 && errno == EINTR)
			continue;
		if (got <= 0)
			break;
		len += (size_t)got;
	}
	text[len] = 0;
}

/* S9.1, S10.5: while its process's own ids reach the region, a call that
 * queues events makes the fd readable whatever its thread's effective ids
 * are, and leaves the thread's credentials as they were. A ring that
 * cannot be sent does not hold back the next one. */
void t_bell_ids(void)
{
	struct peer *holder = start(), *ringer = start();
	treq req4 = lreq(4, TNL_READ, SHARE_ALL, 4, TNL_CACHE_READ);
	tnl_open_res res;
	tnl_event events[16];
	char said[4096];
	const char *newline;
	pid_t child;
	int wait_status = -1, said_fds[2];

	if (geteuid() != 0) {
		skip("switching to an unprivileged user needs root");
		return;
	}
	if (holder == NULL || ringer == NULL)
		return;
	for (uint64_t ino = 1; ino <= 4; ino++) {
		treq req = lreq(ino, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_READ_WRITE);

		EQ(p_open(holder, 0, &req, &res), TNL_OK);
		EQ(res.granted, CACHE_READ_WRITE);
	}
	/* The thread runs as a client's user and then as root again, while the
	 * process's real and saved ids stay root. */
	child = fork();
	if (child == 0) {
		treq req1 = lreq(1, TNL_READ, SHARE_ALL, 2, TNL_CACHE_READ);
		treq req2 = lreq(2, TNL_READ, SHARE_ALL, 2, TNL_CACHE_READ);
		tnl_open_res child_res;
		struct creds before, after;
		tnl_ctx *ctx;
		int bad = 0;

		/* CAP_FOWNER opens no directory, and the fsuid moves with the
		 * effective uid. */
		if (api.attach(cur_region(), &ctx) != 0 ||
		    setresuid(-1, 65534, -1) != 0 || raise_cap(CAP_FOWNER) != 0)
			_exit(1);
		before = creds();
		bad |= api_open(ctx, &req1, &child_res) != TNL_BREAK_PENDING ? 2 : 0;
		after = creds();
		bad |= memcmp(&before, &after, sizeof(before)) != 0 ? 4 : 0;
		if (setresuid(-1, 0, -1) != 0)
			_exit(1);
		bad |= api_open(ctx, &req2, &child_res) != TNL_BREAK_PENDING ? 2 : 0;
		_exit(bad);
	}
	waitpid(child, &wait_status, 0);
	EXPECT(wait_status == 0,
	       "child status %#x (2: an open, 4: the caller's ids or capabilities changed)",
	       wait_status);
	EQ(p_poll_fd(holder, 2000), 1);
	EQ(p_events(holder, 0, events, 16, 0), 2);
	/* A process none of whose ids reach the region cannot ring. It says so
	 * once on its stderr, which comes here through a pipe to be checked. */
	if (pipe2(said_fds, O_CLOEXEC) != 0) {
		fails++;
		fprintf(stderr, "  pipe: %s\n", strerror(errno));
		return;
	}
	child = fork();
	if (child == 0) {
		treq req3 = lreq(3, TNL_READ, SHARE_ALL, 3, TNL_CACHE_READ);
		tnl_open_res child_res;
		tnl_ctx *ctx;

		if (dup2(said_fds[1], 2) != 2 || api.attach(cur_region(), &ctx) != 0 ||
		    setresgid(65534, 65534, 65534) != 0 ||
		    setresuid(65534, 65534, 65534) != 0)
			_exit(1);
		_exit(api_open(ctx, &req3, &child_res) == TNL_BREAK_PENDING ? 0 : 2);
	}
	close(said_fds[1]);
	read_pipe(said_fds[0], said, sizeof(said));
	close(said_fds[0]);
	waitpid(child, &wait_status, 0);
	EQ(wait_status, 0);
	newline = strchr(said, '\n');
	EXPECT(strstr(said, NO_RING_NOTICE) != NULL && newline != NULL && newline[1] == 0,
	       "the process that cannot ring did not say so once: %s", said);
	/* The next ring, by a process that can ring, still gets through. */
	EQ(p_open(ringer, 0, &req4, &res), TNL_BREAK_PENDING);
	EQ(p_poll_fd(holder, 2000), 1);
	EQ(p_events(holder, 0, events, 16, 0), 2);
}

struct fork_churn {
	const char *region;
	char scratch[220];
	atomic_int stop;
};

/* Attaches and detaches a region, and makes one and shuts it down, until
 * told to stop. It runs as the parent's other thread, so it is inside
 * those calls whenever its sibling forks. */
static void *fork_churn_thread(void *arg)
{
	struct fork_churn *job = arg;
	tnl_config cfg = {
		.size = sizeof(cfg), .max_files = 1024, .max_procs = 8,
	};

	while (!atomic_load(&job->stop)) {
		tnl_ctx *ctx;

		if (api.attach(job->region, &ctx) == 0)
			api.detach(ctx);
		if (api.serve(job->scratch, &cfg) == 0)
			api.shutdown(job->scratch);
	}
	return NULL;
}

/* The forked child attaches its parent's region twice and checks that a
 * share mode holds between the two contexts. Then it makes a region of its
 * own and shuts it down. SIGALRM ends a child that hangs. */
static int fork_child_main(const char *path, const char *own)
{
	tnl_config cfg = {
		.size = sizeof(cfg), .max_files = 1024, .max_procs = 8,
	};
	treq req = oreq(50, TNL_READ | TNL_WRITE, 0);
	tnl_open_res res;
	tnl_ctx *ctx1, *ctx2;

	alarm(5);
	if (api.attach(path, &ctx1) != 0 || api.attach(path, &ctx2) != 0)
		return 1;
	if (api_open(ctx1, &req, &res) != TNL_OK ||
	    api_open(ctx2, &req, &res) != TNL_SHARING_VIOLATION)
		return 2;
	api.detach(ctx1);
	api.detach(ctx2);
	if (api.serve(own, &cfg) != 0 || api.shutdown(own) != 0 ||
	    api.attach(own, &ctx1) >= 0)
		return 3;
	return 0;
}

/* The tests below run until they have done this much, and fail if that
 * takes longer than HANG_MS. */
#define FORK_CHILDREN 1500
#define CHURN_OPENS 30000
#define CHURN_REFUSED 30000
#define HANG_MS 30000

/* S1.3, S10.2: a child forked while other threads of its parent are
 * inside an attach, a detach or a shutdown can attach and shut down. */
void t_fork_attach(void)
{
	struct fork_churn jobs[3];
	uint64_t deadline = now_ms() + HANG_MS;
	pthread_t threads[3];
	int children = 0, started = 0, failed = 0;

	for (int i = 0; i < 3; i++) {
		jobs[i].region = cur_region();
		atomic_init(&jobs[i].stop, 0);
		snprintf(jobs[i].scratch, sizeof(jobs[i].scratch), "%s/forkscratch%d", region_dir,
			 i);
		if (pthread_create(&threads[i], NULL, fork_churn_thread, &jobs[i]) != 0)
			break;
		started++;
	}
	EXPECT(started == 3, "only %d threads", started);
	while (children < FORK_CHILDREN && now_ms() < deadline) {
		char own[220];
		int wait_status = -1;
		pid_t child;

		snprintf(own, sizeof(own), "%s/fork%d", region_dir, children);
		child = fork();
		if (child == 0)
			_exit(fork_child_main(cur_region(), own));
		waitpid(child, &wait_status, 0);
		unlink(own);
		if (wait_status != 0) {
			EXPECT(0, "child %d: status %#x (SIGALRM: it hung; "
				  "exit 1: attach, 2: share mode, 3: shutdown)",
			       children, wait_status);
			failed = 1;
			break;
		}
		children++;
	}
	for (int i = 0; i < started; i++) {
		atomic_store(&jobs[i].stop, 1);
		pthread_join(threads[i], NULL);
		unlink(jobs[i].scratch);
	}
	EXPECT(failed || children == FORK_CHILDREN, "only %d of %d children in %d ms", children,
	       FORK_CHILDREN, HANG_MS);
}

#define CHURN_THREADS 3

/* What the churning process and the prober share. */
struct churn_shared {
	atomic_int stop;
	/* The churn's opens that succeeded. */
	atomic_long opens;
};

struct churn {
	uint64_t deadline, ino;
	atomic_int *errs;
	struct churn_shared *shared;
};

static void *churn_thread(void *arg)
{
	struct churn *job = arg;

	while (!atomic_load(&job->shared->stop) && now_ms() < job->deadline) {
		treq req = oreq(job->ino, TNL_READ | TNL_WRITE, 0);
		tnl_open_res res;
		tnl_close_res close_res = { 0 };
		tnl_ctx *ctx;
		int status;

		if (api.attach(cur_region(), &ctx) != 0) {
			atomic_fetch_add(job->errs, 1);
			continue;
		}
		status = api_open(ctx, &req, &res);
		if (status == TNL_OK) {
			atomic_fetch_add(&job->shared->opens, 1);
			usleep(50);
			if (api.close(ctx, res.handle, &close_res) != TNL_OK)
				atomic_fetch_add(job->errs, 1);
		} else if (status != TNL_SHARING_VIOLATION) {
			atomic_fetch_add(job->errs, 1);
		}
		api.detach(ctx);
	}
	return NULL;
}

static int churn_main(struct churn_shared *shared, uint64_t deadline)
{
	atomic_int errs = 0;
	struct churn jobs[CHURN_THREADS];
	pthread_t threads[CHURN_THREADS];

	for (int i = 0; i < CHURN_THREADS; i++) {
		jobs[i] = (struct churn){ deadline, 40 + i, &errs, shared };
		if (pthread_create(&threads[i], NULL, churn_thread, &jobs[i]) != 0)
			return 4;
	}
	for (int i = 0; i < CHURN_THREADS; i++)
		pthread_join(threads[i], NULL);
	return (errs ? 1 : 0) | (atomic_load(&shared->opens) ? 0 : 2);
}

/* The result of a second open of a file while the first shares nothing,
 * or the first one's failure. S3.2 refuses the second open with
 * TNL_SHARING_VIOLATION (MS-FSA 2.1.5.1.2.2). */
static int conflicting_open(tnl_ctx *ctx)
{
	treq req = oreq(39, TNL_READ | TNL_WRITE, 0);
	tnl_open_res first, second;
	tnl_close_res close_res = { 0 };
	int status = api_open(ctx, &req, &first);

	if (status != TNL_OK)
		return status;
	status = api_open(ctx, &req, &second);
	if (status == TNL_OK)
		api.close(ctx, second.handle, &close_res);
	api.close(ctx, first.handle, &close_res);
	return status;
}

/* S1.5, S10.3: threads of a process attach and detach a region while
 * another process opens their files. A last detach in one thread while
 * another thread attaches ends neither that attachment nor the process's
 * liveness, so its opens keep conflicting and closing. */
void t_attach_churn(void)
{
	struct churn_shared *shared = mmap(NULL, sizeof(*shared), PROT_READ | PROT_WRITE,
					   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	uint64_t deadline = now_ms() + HANG_MS;
	long refused = 0, opens = 0;
	tnl_ctx *ctx;
	int wait_status = -1, conflict;
	pid_t child;

	if (shared == MAP_FAILED) {
		EXPECT(0, "mmap: %s", strerror(errno));
		return;
	}
	if (api.attach(cur_region(), &ctx) != 0) {
		EXPECT(0, "attach");
		munmap(shared, sizeof(*shared));
		return;
	}
	/* A library that lets in an open that conflicts cannot refuse a probe
	 * either, so the test ends here rather than wait out HANG_MS. */
	conflict = conflicting_open(ctx);
	if (conflict != TNL_SHARING_VIOLATION) {
		EXPECT(0, "an open that conflicts got %d, so no probe can be refused", conflict);
		api.detach(ctx);
		munmap(shared, sizeof(*shared));
		return;
	}
	child = fork();
	if (child == 0)
		_exit(churn_main(shared, deadline));
	while ((refused < CHURN_REFUSED || opens < CHURN_OPENS) && now_ms() < deadline) {
		for (int i = 0; i < CHURN_THREADS; i++) {
			treq req = oreq(40 + i, TNL_READ | TNL_WRITE, 0);
			tnl_open_res res;
			tnl_close_res close_res = { 0 };
			int status = api_open(ctx, &req, &res);

			if (status == TNL_OK)
				api.close(ctx, res.handle, &close_res);
			else if (status == TNL_SHARING_VIOLATION)
				refused++;
		}
		opens = atomic_load(&shared->opens);
	}
	atomic_store(&shared->stop, 1);
	waitpid(child, &wait_status, 0);
	api.detach(ctx);
	munmap(shared, sizeof(*shared));
	EXPECT(wait_status == 0, "churn status %#x (1: a call of its own failed, 2: no open)",
	       wait_status);
	EXPECT(refused >= CHURN_REFUSED && opens >= CHURN_OPENS,
	       "%ld of the churn's opens and %ld refusals of the probes in %d ms", opens,
	       refused, HANG_MS);
}

/* Counts the entries of dir other than . and .. */
static int entries(const char *dir)
{
	DIR *dir_stream = opendir(dir);
	struct dirent *entry;
	int count = 0;

	while (dir_stream != NULL && (entry = readdir(dir_stream)) != NULL)
		if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0)
			count++;
	if (dir_stream != NULL)
		closedir(dir_stream);
	return count;
}

/* S9.1, S10.2: a context's doorbell is not a file. While contexts are
 * attached, and after their process died unseen, the regions' directory
 * holds only the regions, and tnl_shutdown() leaves it empty. */
void t_bell_files(void)
{
	tnl_config cfg = {
		.size = sizeof(cfg), .max_files = 4096, .max_procs = 8,
	};
	char dir[200], region_a[220], region_b[220];
	pid_t child;
	int wait_status = -1;

	snprintf(dir, sizeof(dir), "%s/bellfiles", region_dir);
	snprintf(region_a, sizeof(region_a), "%s/a", dir);
	snprintf(region_b, sizeof(region_b), "%s/b", dir);
	if (mkdir(dir, 0700) != 0) {
		EXPECT(0, "mkdir %s: %s", dir, strerror(errno));
		return;
	}
	EQ(api.serve(region_a, &cfg), 0);
	EQ(api.serve(region_b, &cfg), 0);
	child = fork();
	if (child == 0) {
		tnl_ctx *ctx1, *ctx2, *ctx3;

		/* The child dies attached, and no process makes a call
		 * that would notice. */
		_exit(api.attach(region_a, &ctx1) || api.attach(region_a, &ctx2) ||
		      api.attach(region_b, &ctx3));
	}
	waitpid(child, &wait_status, 0);
	EQ(wait_status, 0);
	EQ(entries(dir), 2);
	EQ(api.shutdown(region_a), 0);
	EQ(entries(dir), 1);
	EQ(api.shutdown(region_b), 0);
	EQ(entries(dir), 0);
	unlink(region_a);
	unlink(region_b);
	rmdir(dir);
}

/* S10.2: tnl_shutdown() removes a region and no other file. A file that is
 * not a region stays, and the call gives -ENOENT. A link is not followed.
 * A region whose file lets others in is still a region. */
void t_shutdown_only(void)
{
	tnl_config cfg = {
		.size = sizeof(cfg), .max_files = 1024, .max_procs = 8,
	};
	char dir[200], path[220], region[220], buf[4096];
	struct stat stat_buf;
	int fd;

	snprintf(dir, sizeof(dir), "%s/only", region_dir);
	snprintf(path, sizeof(path), "%s/p", dir);
	snprintf(region, sizeof(region), "%s/q", dir);
	if (mkdir(dir, 0700) != 0) {
		EXPECT(0, "mkdir %s: %s", dir, strerror(errno));
		return;
	}
	EQ(api.shutdown(path), -ENOENT);
	/* An empty file stays, and so does one with data. */
	fd = open(path, O_CREAT | O_WRONLY, 0600);
	EXPECT(fd >= 0, "%s: %s", path, strerror(errno));
	EQ(api.shutdown(path), -ENOENT);
	memset(buf, 'x', sizeof(buf));
	EQ(write(fd, buf, sizeof(buf)), (long long)sizeof(buf));
	close(fd);
	EQ(api.shutdown(path), -ENOENT);
	EXPECT(stat(path, &stat_buf) == 0 && stat_buf.st_size == (off_t)sizeof(buf),
	       "the file changed: %s", strerror(errno));
	unlink(path);
	/* A directory stays. */
	EQ(mkdir(path, 0700), 0);
	EQ(api.shutdown(path), -ENOENT);
	EQ(rmdir(path), 0);
	/* Neither a link to a region nor the region goes. */
	EQ(api.serve(region, &cfg), 0);
	EQ(symlink(region, path), 0);
	EQ(api.shutdown(path), -ENOENT);
	EQ(lstat(path, &stat_buf), 0);
	EQ(stat(region, &stat_buf), 0);
	unlink(path);
	/* A region that others may read still goes. */
	EQ(chmod(region, 0644), 0);
	EQ(api.shutdown(region), 0);
	EXPECT(lstat(region, &stat_buf) != 0 && errno == ENOENT, "the region stays");
	EQ(rmdir(dir), 0);
}

/* S10.2, S1.5: a process that removes the region it is attached to stays
 * attached, so the processes still on the region see its opens. */
void t_shutdown_attached(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req = oreq(72, TNL_READ | TNL_WRITE, 0);
	tnl_open_res res;
	uint64_t end;
	int bad = 0, tries = 0, status;

	if (peer_a == NULL || peer_b == NULL)
		return;
	EQ(p_open(peer_a, 0, &req, &res), TNL_OK);
	EQ(p_shutdown(peer_a), 0);
	/* This runs longer than S1.6 allows for seeing a death, with calls that
	 * look for one. */
	end = now_ms() + 1500;
	while (now_ms() < end) {
		status = p_open(peer_b, 0, &req, &res);
		if (status != TNL_SHARING_VIOLATION)
			bad++;
		if (status == TNL_OK)
			p_close(peer_b, 0, res.handle, NULL);
		tries++;
		sleep_ms(20);
	}
	EXPECT(bad == 0, "%d of %d opens got past the open of the process that shut down", bad,
	       tries);
}

static int spied;

/* The bind_spy of t_bell_eventfd, which counts the sockets bound. */
static void spy(const char *path, const struct stat *stat_buf)
{
	(void)path;
	if (S_ISSOCK(stat_buf->st_mode))
		spied++;
}

/* The eventfd id of this process's descriptor fd, or -1 if it is not an
 * eventfd. */
static int eventfd_id(int fd)
{
	char path[64], line[128];
	FILE *file;
	int id = -1;

	snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", fd);
	file = fopen(path, "r");
	while (file != NULL && fgets(line, sizeof(line), file) != NULL)
		if (sscanf(line, "eventfd-id: %d", &id) == 1)
			break;
	if (file != NULL)
		fclose(file);
	return id;
}

/* Counts the sockets this process holds. */
static int nsockets(void)
{
	DIR *dir_stream = opendir("/proc/self/fd");
	struct dirent *entry;
	char target[64];
	int count = 0;

	if (dir_stream == NULL)
		return -1;
	while ((entry = readdir(dir_stream)) != NULL) {
		ssize_t len = readlinkat(dirfd(dir_stream), entry->d_name, target,
					 sizeof(target) - 1);

		if (len > 0) {
			target[len] = 0;
			count += strncmp(target, "socket:", 7) == 0;
		}
	}
	closedir(dir_stream);
	return count;
}

/* S9.1: a context's doorbell is an eventfd of its own process. An attach
 * binds no socket, each context has its own eventfd as its event fd, and
 * the fd is not readable while no event waits. */
void t_bell_eventfd(void)
{
	tnl_ctx *ctx1, *ctx2;
	int fd1, fd2, sockets_before = nsockets();

	spied = 0;
	bind_spy = spy;
	EQ(api.attach(cur_region(), &ctx1), 0);
	EQ(api.attach(cur_region(), &ctx2), 0);
	bind_spy = NULL;
	EQ(spied, 0);
	/* The spy sees path sockets bound through libc's bind(), and this check
	 * sees any socket. */
	EXPECT(sockets_before >= 0, "no /proc/self/fd");
	EQ(nsockets(), sockets_before);
	fd1 = api.event_fd(ctx1);
	fd2 = api.event_fd(ctx2);
	EXPECT(fd1 >= 0 && fd2 >= 0 && fd1 != fd2, "event fds %d and %d", fd1, fd2);
	EXPECT(eventfd_id(fd1) >= 0 && eventfd_id(fd2) >= 0 && eventfd_id(fd1) != eventfd_id(fd2),
	       "the event fds are no eventfds of their own");
	{
		struct pollfd poll_fd = { .fd = fd1, .events = POLLIN };

		EQ(poll(&poll_fd, 1, 0), 0);
	}
	api.detach(ctx1);
	api.detach(ctx2);
}
