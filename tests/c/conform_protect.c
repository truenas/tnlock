/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * S10.8: the config file, and write protection with protection keys. A
 * process reads its config once, at its first attach, so each case runs
 * in a process of its own. That is this program run again with
 * --protect, which protect_child() serves. The cases that need protection
 * keys skip on a CPU without them, where glibc's pkey_get() would fault.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "conform.h"

/* What a child exits with when a write faulted with SEGV_PKUERR, and with
 * a fault of another kind. */
#define KEY_FAULT 42
#define OTHER_FAULT 43
/* How long a child may take before it counts as hung. */
#define CHILD_MS 10000

/* ---- the child */

/* Whether `line` of /proc/self/maps or smaps maps the file `path`. */
static int maps_file(const char *line, const char *path)
{
	size_t len = strcspn(line, "\n"), path_len = strlen(path);

	return len > path_len && line[len - path_len - 1] == ' ' &&
	       memcmp(line + len - path_len, path, path_len) == 0;
}

/* Where this process maps the region at `path`, or 0. */
static unsigned long region_start(const char *path)
{
	char line[4096];
	FILE *maps = fopen("/proc/self/maps", "re");
	unsigned long start = 0, end;

	if (maps == NULL)
		return 0;
	while (fgets(line, sizeof(line), maps) != NULL)
		if (maps_file(line, path) &&
		    sscanf(line, "%lx-%lx", &start, &end) == 2)
			break;
	fclose(maps);
	return start;
}

/* The protection key of the mapping of the region at `path`, from
 * /proc/self/smaps. It is 0 for an untagged region, and -1 where smaps
 * shows no keys, as on a CPU without them. */
static int region_key(const char *path)
{
	char line[4096];
	FILE *smaps = fopen("/proc/self/smaps", "re");
	unsigned long start, end;
	int in_region = 0, key = -1;

	if (smaps == NULL)
		return -1;
	while (fgets(line, sizeof(line), smaps) != NULL) {
		if (sscanf(line, "%lx-%lx ", &start, &end) == 2) {
			if (in_region)
				break;
			in_region = maps_file(line, path);
		} else if (in_region &&
			   sscanf(line, "ProtectionKey: %d", &key) == 1) {
			break;
		}
	}
	fclose(smaps);
	return key;
}

static void on_fault(int sig, siginfo_t *info, void *context)
{
	(void)sig;
	(void)context;
	_exit(info->si_code == SEGV_PKUERR ? KEY_FAULT : OTHER_FAULT);
}

static void catch_faults(void)
{
	struct sigaction action;

	memset(&action, 0, sizeof(action));
	action.sa_sigaction = on_fault;
	action.sa_flags = SA_SIGINFO;
	sigaction(SIGSEGV, &action, NULL);
}

/* A write of what the region's first byte holds. */
static void touch(unsigned long start)
{
	*(volatile char *)start = *(volatile char *)start;
}

/* Outside a call, a thread may read the region but not write it. */
static int key;
static int outside(void)
{
	return pkey_get(key) == PKEY_DISABLE_WRITE;
}

static tnl_open_req file_req(uint64_t ino)
{
	tnl_open_req req;

	memset(&req, 0, sizeof(req));
	req.kind = TNL_KIND_SMB2;
	req.file = fid(ino);
	req.args.smb2.access = TNL_ACC_READ_DATA | TNL_ACC_WRITE_DATA;
	req.args.smb2.share = SHARE_ALL;
	return req;
}

static unsigned long stray_at;

static int write_cb(const tnl_file_list *file, void *arg)
{
	(void)file;
	(void)arg;
	touch(stray_at);
	return 1;
}

/* A callback runs without the right to write, and may make calls that
 * write. */
static int nested_cb(const tnl_file_list *file, void *arg)
{
	tnl_file_info file_info;
	tnl_key rec_key = ckey(7);

	if (!outside())
		return 101;
	if (api.file_info(arg, &file->file, &file_info) != TNL_OK)
		return 102;
	if (api.rec_put(arg, 1, &rec_key, DATUM("x", 1), 0) != TNL_OK)
		return 103;
	return outside() ? 0 : 104;
}

/* Each call leaves the thread with the right to read and not to write. */
static int windows(tnl_ctx *ctx)
{
	tnl_open_req req = file_req(1);
	tnl_open_res res;
	tnl_lock_req lock;
	tnl_file_info file_info;
	tnl_key rec_key = ckey(1);
	uint8_t value[8];
	uint32_t len = sizeof(value);
	tnl_event ev[4];

	if (api.open(ctx, &req, &res) != TNL_OK || !outside())
		return 101;
	if (api.io_check(ctx, res.handle, res.handle, 0, 4096, 0) != TNL_OK ||
	    !outside())
		return 102;
	lock = lk(res.handle, 0, 10, TNL_LK_EXCL);
	if (api_lock(ctx, &lock, NULL, NULL) != TNL_OK || !outside())
		return 103;
	if (api_unlock(ctx, &lock) != TNL_OK || !outside())
		return 104;
	if (api.file_info(ctx, &req.file, &file_info) != TNL_OK || !outside())
		return 105;
	if (api.rec_put(ctx, 1, &rec_key, DATUM("v", 1), 0) != TNL_OK ||
	    api.rec_get(ctx, 1, &rec_key, value, &len) != TNL_OK ||
	    api.rec_del(ctx, 1, &rec_key) != TNL_OK || !outside())
		return 106;
	if (api.forall(ctx, 0, NULL, nested_cb, ctx) != TNL_OK || !outside())
		return 107;
	if (api.events(ctx, ev, 4, 0) < 0 || api.moves(ctx) == 0 || !outside())
		return 108;
	if (api.close(ctx, res.handle, NULL) != TNL_OK || !outside())
		return 109;
	api.detach(ctx);
	return outside() ? 0 : 110;
}

static int pipe_fds[2];

/* The I/O check's fast path lets a thread made before the first attach
 * read the region, and the thread still cannot write it. */
static void *older(void *arg)
{
	struct { tnl_ctx *ctx; uint64_t handle; unsigned long start; } got;

	(void)arg;
	if (read(pipe_fds[0], &got, sizeof(got)) != sizeof(got))
		_exit(5);
	if (api.io_check(got.ctx, got.handle, got.handle, 0, 4096, 0) != TNL_OK)
		_exit(6);
	touch(got.start);
	_exit(1);
}

static int old_thread(const char *region)
{
	struct { tnl_ctx *ctx; uint64_t handle; unsigned long start; } sent;
	tnl_open_req req = file_req(1);
	tnl_open_res res;
	pthread_t thread;

	if (pipe(pipe_fds) != 0 ||
	    pthread_create(&thread, NULL, older, NULL) != 0)
		return 3;
	if (api.attach(region, &sent.ctx) != 0 ||
	    api.open(sent.ctx, &req, &res) != TNL_OK)
		return 4;
	sent.handle = res.handle;
	sent.start = region_start(region);
	if (write(pipe_fds[1], &sent, sizeof(sent)) != sizeof(sent))
		return 5;
	pthread_join(thread, NULL);
	return 1;
}

/*
 * Runs one case: tnl_conform <lib.so> --protect <case> <config> <region>.
 * It reads the config from <config>, attaches to <region>, and exits 0,
 * KEY_FAULT where a write must fault, or another status for a failure.
 * The case "report" prints the region's key.
 */
int protect_child(char **argv)
{
	const char *what = argv[3], *config = argv[4], *region = argv[5];
	tnl_ctx *ctx;
	tnl_open_req req = file_req(1);
	tnl_open_res res;
	pid_t pid;
	int status;

	api_load(argv[1]);
	if (api.config_file == NULL || api.config_file(config) != 0)
		return 2;
	catch_faults();
	if (strcmp(what, "old_thread") == 0)
		return old_thread(region);
	if (api.attach(region, &ctx) != 0)
		return 3;
	key = region_key(region);
	stray_at = region_start(region);
	if (strcmp(what, "report") == 0) {
		printf("key %d\n", key);
		api.detach(ctx);
		return 0;
	}
	if (key <= 0)
		return 4;
	if (strcmp(what, "windows") == 0)
		return windows(ctx);
	if (strcmp(what, "stray") == 0) {
		*(volatile char *)stray_at = (char)~*(volatile char *)stray_at;
		return 1;
	}
	if (strcmp(what, "callback") == 0) {
		if (api.open(ctx, &req, &res) != TNL_OK)
			return 5;
		return api.forall(ctx, 0, NULL, write_cb, NULL) == 1 ? 1 : 6;
	}
	if (strcmp(what, "fork") == 0) {
		pid = fork();
		if (pid == 0) {
			touch(stray_at);
			_exit(1);
		}
		if (pid < 0 || waitpid(pid, &status, 0) != pid)
			return 5;
		return WIFEXITED(status) ? WEXITSTATUS(status) : 6;
	}
	return 7;
}

/* ---- the parent */

/* The output of a child, and how it ended. */
struct child {
	char out[4096];
	char err[4096];
	int status;	/* the exit status, or -1 if it hung or was killed */
};

/* Reads what is there from `fd` into `buf`, and returns 0 at its end. */
static int drain(int fd, char *buf, size_t size, size_t *used)
{
	char scrap[512];
	ssize_t got;

	if (*used + 1 < size)
		got = read(fd, buf + *used, size - 1 - *used);
	else
		got = read(fd, scrap, sizeof(scrap));
	if (got <= 0)
		return 0;
	if (*used + 1 < size) {
		*used += (size_t)got;
		buf[*used] = '\0';
	}
	return 1;
}

/* Runs case `what` in a fresh process, with the config file `config`. */
static void run_child(const char *what, const char *config, struct child *child)
{
	int out[2], err[2], wait_status;
	size_t out_used = 0, err_used = 0;
	uint64_t deadline = now_ms() + CHILD_MS;
	struct pollfd fds[2];
	pid_t pid;

	memset(child, 0, sizeof(*child));
	child->status = -1;
	if (pipe(out) != 0 || pipe(err) != 0)
		return;
	pid = fork();
	if (pid == 0) {
		dup2(out[1], 1);
		dup2(err[1], 2);
		execl("/proc/self/exe", "tnl_conform", lib_path, "--protect",
		      what, config, cur_region(), (char *)NULL);
		_exit(127);
	}
	close(out[1]);
	close(err[1]);
	fds[0] = (struct pollfd){ .fd = out[0], .events = POLLIN };
	fds[1] = (struct pollfd){ .fd = err[0], .events = POLLIN };
	while ((fds[0].fd >= 0 || fds[1].fd >= 0) && now_ms() < deadline) {
		if (poll(fds, 2, 100) <= 0)
			continue;
		if (fds[0].revents &&
		    !drain(out[0], child->out, sizeof(child->out), &out_used))
			fds[0].fd = -1;
		if (fds[1].revents &&
		    !drain(err[0], child->err, sizeof(child->err), &err_used))
			fds[1].fd = -1;
	}
	if (fds[0].fd >= 0 || fds[1].fd >= 0)
		kill(pid, SIGKILL);
	close(out[0]);
	close(err[0]);
	if (waitpid(pid, &wait_status, 0) == pid && WIFEXITED(wait_status) &&
	    (fds[0].fd < 0 && fds[1].fd < 0))
		child->status = WEXITSTATUS(wait_status);
}

/* Whether this CPU and kernel have protection keys that tnlock uses. It
 * uses them only on x86_64 (crates/core/src/protect.rs), so a process on
 * another CPU has none, whatever pkey_alloc() can give. */
static int have_keys(void)
{
#if defined(__x86_64__)
	int probe = pkey_alloc(0, 0);

	if (probe < 0)
		return 0;
	pkey_free(probe);
	return 1;
#else
	return 0;
#endif
}

/* Makes `name` in the run's directory, a file holding `text` with `mode`,
 * owned by uid 1 when `other_owner` is set, and returns its path in
 * `path`. */
static int make_config(char *path, size_t size, const char *name,
		       const char *text, mode_t mode, int other_owner)
{
	int fd, ok;

	snprintf(path, size, "%s/%s", region_dir, name);
	unlink(path);
	fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	if (fd < 0)
		return 0;
	ok = write(fd, text, strlen(text)) == (ssize_t)strlen(text) &&
	     fchmod(fd, mode) == 0 &&
	     (!other_owner || geteuid() != 0 || fchown(fd, 1, 1) == 0);
	close(fd);
	return ok;
}

/* A config file a case reads, and what the library must make of it. */
struct config_case {
	const char *name;
	const char *text;	/* NULL for no file */
	mode_t mode;
	int other_owner;
	int link;		/* reached through a symbolic link */
	int fifo;		/* a FIFO in place of a file */
	int needs_root;		/* only root can make the file root's own */
	int off;		/* it turns protection off */
	int asks;		/* it asks for protection in so many words */
	int ignored;		/* the library warns that it ignores it */
};

/* The ignored files say "no", so that a library that read them anyway
 * would turn protection off. */
#define ASKS "[tnlock]\nwrite_protect = yes\n"
#define OFF "[tnlock]\nwrite_protect = no\n"

static const struct config_case config_cases[] = {
	{ .name = "missing" },
	{ .name = "yes", .text = ASKS, .mode = 0644, .needs_root = 1,
	  .asks = 1 },
	{ .name = "no", .text = OFF, .mode = 0644, .needs_root = 1, .off = 1 },
	{ .name = "no_setting", .text = "[tnlock]\nother = no\n",
	  .mode = 0644, .needs_root = 1 },
	{ .name = "other_section", .text = "[other]\nwrite_protect = no\n",
	  .mode = 0644, .needs_root = 1 },
	{ .name = "malformed", .text = "[tnlock\nwrite_protect = no\n",
	  .mode = 0644, .needs_root = 1, .ignored = 1 },
	{ .name = "not_boolean", .text = "[tnlock]\nwrite_protect = maybe\n",
	  .mode = 0644, .needs_root = 1, .ignored = 1 },
	{ .name = "other_owner", .text = OFF, .mode = 0644, .other_owner = 1,
	  .ignored = 1 },
	{ .name = "group_writes", .text = OFF, .mode = 0664, .needs_root = 1,
	  .ignored = 1 },
	{ .name = "others_write", .text = OFF, .mode = 0646, .needs_root = 1,
	  .ignored = 1 },
	{ .name = "symlink", .text = OFF, .mode = 0644, .link = 1,
	  .ignored = 1 },
	{ .name = "fifo", .mode = 0644, .fifo = 1, .ignored = 1 },
};

/* How many lines of `err` are tnlock's warnings. */
static int warnings(const char *err)
{
	int count = 0;

	for (const char *at = err; (at = strstr(at, "tnlock: ")) != NULL; at++)
		count++;
	return count;
}

/*
 * S10.8: protection is on unless the file turns it off. A missing file,
 * one without the setting, and one that is ignored leave it on. Where it
 * is on only by default, a process without protection keys says nothing.
 * Where the file asks for it in so many words, the process says why it
 * cannot be had. A file that is not root's own, that its group or others
 * may write, that is reached through a link, that is no regular file, that
 * does not parse, or whose write_protect is no boolean, is ignored with one
 * warning that names it. A FIFO does not hold up the attach.
 */
void t_protect_config(void)
{
	int keys = have_keys(), root = geteuid() == 0, skipped_root = 0;
	size_t count = sizeof(config_cases) / sizeof(config_cases[0]);

	if (api.config_file == NULL) {
		fails++;
		fprintf(stderr, "  the library lacks tnl_config_file\n");
		return;
	}
	for (size_t i = 0; i < count; i++) {
		const struct config_case *c = &config_cases[i];
		char name[64], file[256] = "", path[256], warned[300];
		struct child child;
		int child_key = -9;

		if (c->needs_root && !root) {
			skipped_root = 1;
			continue;
		}
		snprintf(name, sizeof(name), "%s.conf", c->name);
		snprintf(path, sizeof(path), "%s/%s", region_dir, name);
		unlink(path);
		if (c->text != NULL &&
		    !make_config(file, sizeof(file), c->link ? "target.conf" : name,
				 c->text, c->mode, c->other_owner)) {
			fails++;
			fprintf(stderr, "  %s: cannot make %s\n", c->name, path);
			continue;
		}
		if ((c->link && symlink(file, path) != 0) ||
		    (c->fifo && mkfifo(path, c->mode) != 0)) {
			fails++;
			fprintf(stderr, "  %s: cannot make %s\n", c->name, path);
			continue;
		}
		run_child("report", path, &child);
		sscanf(child.out, "key %d", &child_key);
		snprintf(warned, sizeof(warned), "tnlock: %s is ignored", path);
		EXPECT(child.status == 0, "%s: the child ended with %d: %s",
		       c->name, child.status, child.err);
		if (c->ignored)
			EXPECT(strstr(child.err, warned) != NULL &&
				       warnings(child.err) == 1,
			       "%s: not one warning that the file is ignored: %s",
			       c->name, child.err);
		else if (c->asks && !keys)
			EXPECT(strstr(child.err, "asks for write protection") &&
				       strstr(child.err, "protection keys") &&
				       warnings(child.err) == 1,
			       "%s: not one warning about protection keys: %s",
			       c->name, child.err);
		else
			EXPECT(warnings(child.err) == 0, "%s: a warning: %s",
			       c->name, child.err);
		if (!keys)
			EXPECT(child_key == -1, "%s: the region's key is %d",
			       c->name, child_key);
		else if (c->off)
			EXPECT(child_key == 0, "%s: the region's key is %d",
			       c->name, child_key);
		else
			EXPECT(child_key > 0, "%s: the region's key is %d",
			       c->name, child_key);
	}
	if (skipped_root)
		skip("making a config file owned by root needs root");
}

/*
 * S10.8, on a CPU with protection keys: with protection on, a stray write
 * to the region faults before it lands, and so does one from a listing's
 * callback, from a thread made before the first attach, and from a
 * forked child. A callback's nested calls work, and every call leaves the
 * thread able to read the region but not write it.
 */
void t_protect_keys(void)
{
	static const struct {
		const char *what;
		int want;
	} cases[] = {
		{ "stray", KEY_FAULT },	     { "windows", 0 },
		{ "callback", KEY_FAULT },   { "old_thread", KEY_FAULT },
		{ "fork", KEY_FAULT },
	};
	char config[256], before = 0, after = 0;
	struct child child;
	int fd;

	if (!have_keys()) {
		skip("needs a CPU and a kernel with protection keys (pku in "
		     "/proc/cpuinfo)");
		return;
	}
	if (geteuid() != 0) {
		skip("making a config file owned by root needs root");
		return;
	}
	if (!make_config(config, sizeof(config), "keys.conf",
			 "[tnlock]\nwrite_protect = yes\n", 0644, 0)) {
		fails++;
		return;
	}
	fd = open(cur_region(), O_RDONLY | O_CLOEXEC);
	EXPECT(fd >= 0 && pread(fd, &before, 1, 0) == 1, "read the region");
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		run_child(cases[i].what, config, &child);
		EXPECT(child.status == cases[i].want,
		       "%s: exit status %d, want %d: %s", cases[i].what,
		       child.status, cases[i].want, child.err);
	}
	EXPECT(fd >= 0 && pread(fd, &after, 1, 0) == 1 && after == before,
	       "the stray write landed");
	if (fd >= 0)
		close(fd);
}
