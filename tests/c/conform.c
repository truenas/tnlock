/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* tnl_conform is the conformance suite. Each test in conform_*.c checks the
 * rules its comment names. The usage is tnl_conform <lib.so> [test ...]. */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "conform.h"
#include "shmdir.h"

/* The private directory of this run's regions, which shmdir.h makes. */
const char *region_dir;
const char *lib_path;

uint32_t info;
int fails;
int skips;
struct peer peers[64];
int npeers;
static char path[256];
static pid_t daemon_pid;

const char *cur_region(void)
{
	return path;
}

#define EVQ 256

static struct evq {
	tnl_event ev[EVQ];
	int n;
} evq[64];

void sleep_ms(int ms)
{
	usleep((useconds_t)ms * 1000);
}

void skip(const char *why)
{
	printf("  skipped: %s\n", why);
	skips++;
}

struct peer *start(void)
{
	struct peer *proc = &peers[npeers++];
	int status = peer_start(proc, path);

	evq[proc - peers].n = 0;
	if (status != 0) {
		fails++;
		fprintf(stderr, "  peer attach failed: %d\n", status);
		return NULL;
	}
	return proc;
}

static int server_start(uint32_t break_ms)
{
	static int count;
	tnl_config cfg = {
		.size = sizeof(cfg), .max_files = 1 << 16, .max_procs = 512,
		.break_timeout_ms = break_ms ? break_ms : 300,
	};

	snprintf(path, sizeof(path), "%s/r%d", region_dir, count++);
	daemon_pid = 0;
	if (!(info & TNL_INFO_DAEMON))
		return api.serve(path, &cfg);
	daemon_pid = fork();
	if (daemon_pid == 0)
		_exit(api.serve(path, &cfg) == 0 ? 0 : 1);
	for (int i = 0; i < 5000; i++) {
		tnl_ctx *ctx;

		if (api.attach(path, &ctx) == 0) {
			api.detach(ctx);
			return 0;
		}
		sleep_ms(1);
	}
	return -ETIMEDOUT;
}

static void server_stop(void)
{
	for (int i = 0; i < npeers; i++)
		peer_kill(&peers[i]);
	npeers = 0;
	api.shutdown(path);
	if (daemon_pid != 0) {
		int wait_status;

		for (int i = 0; i < 300; i++) {
			if (waitpid(daemon_pid, &wait_status, WNOHANG) == daemon_pid)
				return;
			sleep_ms(10);
		}
		fprintf(stderr, "  daemon did not stop after tnl_shutdown\n");
		fails++;
		kill(daemon_pid, SIGKILL);
		waitpid(daemon_pid, &wait_status, 0);
	}
}

/* In an access, TNL_READ, TNL_WRITE and TNL_DELETE stand for
 * FILE_READ_DATA, FILE_WRITE_DATA and DELETE. Higher bits are NT rights as
 * they are (S3.1). */
uint32_t nt(uint32_t mask)
{
	return (mask & (TNL_READ | TNL_WRITE)) | (mask & TNL_DELETE ? TNL_ACC_DELETE : 0) |
	       (mask & ~7u);
}

treq oreq(uint64_t ino, uint32_t access, uint32_t share)
{
	return (treq){
		.file = { .fsid = 100, .ino = ino }, .access = nt(access),
		.share = share,
	};
}

treq lreq(uint64_t ino, uint32_t access, uint32_t share,
		  uint64_t key, uint32_t want)
{
	treq req = oreq(ino, access, share);

	req.client = ckey(key);
	req.lease = lkey(key);
	req.want = want;
	return req;
}

tnl_fileid fid(uint64_t ino)
{
	return (tnl_fileid){ .fsid = 100, .ino = ino };
}

/* The client key equals the lease key because an NFS4 grant's key is its
 * client twice, as in to_req(). One ack or release then serves every kind
 * of grant. */
tnl_key ckey(uint64_t key)
{
	return (tnl_key){ key, key };
}

tnl_key lkey(uint64_t key)
{
	return (tnl_key){ key, key };
}

tnl_lock_req lk(uint64_t handle, uint64_t off, uint64_t len, uint32_t flags)
{
	return (tnl_lock_req){
		.handle = handle, .owner = handle, .off = off, .len = len,
		.flags = flags,
	};
}

/* Reads one batch of proc's events, waiting up to ms, into its queue. */
static void read_events(struct peer *proc, int ms)
{
	struct evq *queue = &evq[proc - peers];
	tnl_event events[16];
	int count = p_events(proc, 0, events, 16, ms);

	for (int i = 0; i < count && queue->n < EVQ; i++)
		queue->ev[queue->n++] = events[i];
}

struct match {
	uint32_t type;
	uint64_t ino;	/* file {100, ino} of a break, or 0 for any file */
	uint64_t token;	/* token of a retry, or 0 for any token */
};

static int matches(const tnl_event *event, const struct match *pattern)
{
	if (event->type != pattern->type)
		return 0;
	if (pattern->type == TNL_EV_BREAK && pattern->ino != 0)
		return event->file.fsid == 100 && event->file.ino == pattern->ino;
	if (pattern->type == TNL_EV_RETRY && pattern->token != 0)
		return event->token == pattern->token;
	return 1;
}

static int take_event(struct peer *proc, const struct match *pattern, tnl_event *out,
		      int ms)
{
	uint64_t end = now_ms() + (uint64_t)ms;
	struct evq *queue = &evq[proc - peers];

	if (out != NULL)
		memset(out, 0, sizeof(*out));
	for (;;) {
		uint64_t now;

		for (int i = 0; i < queue->n; i++) {
			if (!matches(&queue->ev[i], pattern))
				continue;
			if (out != NULL)
				*out = queue->ev[i];
			memmove(&queue->ev[i], &queue->ev[i + 1],
				(size_t)(queue->n - i - 1) * sizeof(queue->ev[0]));
			queue->n--;
			return 1;
		}
		now = now_ms();
		if (now >= end || !proc->alive)
			return 0;
		read_events(proc, (int)(end - now < 100 ? end - now : 100));
	}
}

int wait_event(struct peer *proc, uint32_t type, tnl_event *out, int ms)
{
	struct match pattern = { .type = type };

	return take_event(proc, &pattern, out, ms);
}

int wait_break(struct peer *proc, uint64_t ino, tnl_event *out, int ms)
{
	struct match pattern = { .type = TNL_EV_BREAK, .ino = ino };

	return take_event(proc, &pattern, out, ms);
}

int wait_retry(struct peer *proc, uint64_t token, int ms)
{
	struct match pattern = { .type = TNL_EV_RETRY, .token = token };

	return take_event(proc, &pattern, NULL, ms);
}

static void read_events_for(struct peer *proc, int ms)
{
	uint64_t end = now_ms() + (uint64_t)ms, now;

	while ((now = now_ms()) < end && proc->alive)
		read_events(proc, (int)(end - now < 100 ? end - now : 100));
}

int no_break(struct peer *proc, uint64_t ino, int ms)
{
	struct match pattern = { .type = TNL_EV_BREAK, .ino = ino };
	struct evq *queue = &evq[proc - peers];

	read_events_for(proc, ms);
	for (int i = 0; i < queue->n; i++)
		if (matches(&queue->ev[i], &pattern))
			return 0;
	return 1;
}

int count_events(struct peer *proc, int ms)
{
	read_events_for(proc, ms);
	return evq[proc - peers].n;
}

int open_until(struct peer *proc, const treq *req, tnl_open_res *res,
	       int want, int timeout_ms)
{
	tnl_open_req open_req = to_req(req);

	return open_until_t(proc, &open_req, res, want, timeout_ms);
}

int open_until_t(struct peer *proc, const tnl_open_req *req, tnl_open_res *res,
		 int want, int timeout_ms)
{
	int status;

	WAIT_UNTIL(timeout_ms, (status = p_open_t(proc, 0, req, res)) == want);
	return status;
}

int probe(struct peer *proc, uint64_t ino, uint64_t key, tnl_open_res *res)
{
	treq req = lreq(ino, 0, SHARE_ALL, key, 0);
	int status = p_open(proc, 0, &req, res);

	if (status == TNL_OK)
		EQ(p_close(proc, 0, res->handle, NULL), TNL_OK);
	return status;
}

/* probe() for an NFS4 delegation, since keys are per protocol (S4.1). An
 * NFS4 OPEN reads or writes, so this one reads as the key's own client. */
int probe_recall(struct peer *proc, uint64_t ino, uint64_t key,
		 tnl_open_res *res)
{
	treq req = lreq(ino, TNL_READ, SHARE_ALL, key, 0);
	int status;

	req.flags = T_RECALL;
	status = p_open(proc, 0, &req, res);

	if (status == TNL_OK)
		EQ(p_close(proc, 0, res->handle, NULL), TNL_OK);
	return status;
}

int orphans(struct peer *proc, uint64_t ino)
{
	tnl_fileid file_id = fid(ino);
	tnl_file_info file_info;
	int status = p_file_info(proc, &file_id, &file_info);

	if (status == TNL_NOT_FOUND)
		return 0;
	return status == TNL_OK ? (int)file_info.orphans : -1;
}

int orphans_used(struct peer *proc, uint64_t ino)
{
	treq req = oreq(ino, 0, SHARE_ALL);
	tnl_open_res res;

	if (p_open(proc, 0, &req, &res) == TNL_OK)
		EQ(p_close(proc, 0, res.handle, NULL), TNL_OK);
	return orphans(proc, ino);
}

tnl_ctx *own_ctx(int have, const char *calls)
{
	tnl_ctx *ctx = NULL;
	int status;

	if (!have) {
		fails++;
		fprintf(stderr, "  the library lacks %s\n", calls);
		return NULL;
	}
	status = api.attach(cur_region(), &ctx);
	if (status != 0) {
		fails++;
		fprintf(stderr, "  no context of the test process: %d\n", status);
		return NULL;
	}
	return ctx;
}

int ctx_orphans(tnl_ctx *ctx, const tnl_fileid *file)
{
	tnl_file_info file_info;
	int status = api.file_info(ctx, file, &file_info);

	if (status == TNL_NOT_FOUND)
		return 0;
	return status == TNL_OK ? (int)file_info.orphans : -1;
}

int ctx_orphans_until(tnl_ctx *ctx, const tnl_fileid *file, int count, int ms, int maintain)
{
	uint64_t end = now_ms() + (uint64_t)ms;
	int found;

	while ((found = ctx_orphans(ctx, file)) != count && now_ms() < end) {
		if (maintain)
			api.maintain(ctx);
		sleep_ms(20);
	}
	return found;
}

int same_file(const tnl_fileid *first, const tnl_fileid *second)
{
	return memcmp(first, second, sizeof(*first)) == 0;
}

int ack(struct peer *proc, uint64_t ino, uint64_t key, uint32_t state)
{
	tnl_fileid file_id = fid(ino);
	tnl_key client = ckey(key), lease = lkey(key);

	return p_break_ack(proc, &file_id, &client, &lease, state);
}

int release(struct peer *proc, uint64_t ino, uint64_t key, uint32_t state)
{
	tnl_fileid file_id = fid(ino);
	tnl_key client = ckey(key), lease = lkey(key);

	return p_grant_release(proc, &file_id, &client, &lease, state);
}

int extend(struct peer *proc, uint64_t ino, uint64_t key, uint32_t ms)
{
	tnl_fileid file_id = fid(ino);
	tnl_key client = ckey(key), lease = lkey(key);

	return p_break_extend(proc, &file_id, &client, &lease, ms);
}

int reconnect(struct peer *proc, uint64_t key, uint64_t cookie,
	      tnl_reconnect_res *reconnect_res)
{
	tnl_key client = ckey(key);

	return p_reconnect(proc, &client, cookie, NULL, reconnect_res, NULL);
}

struct test {
	const char *name;
	void (*fn)(void);
	uint32_t break_ms;	/* break_timeout_ms, where 0 gives 300 */
};

#define TEST(name, break_ms) { #name, t_##name, break_ms }

static const struct test tests[] = {
	TEST(attach, 0),
	TEST(unprivileged, 0),
	TEST(dir_modes, 0),
	TEST(foreign_handle, 0),
	TEST(share_matrix, 0),
	TEST(attr_open, 10000),
	TEST(stat_classes, 0),
	TEST(write_caching_next_to_attribute_opens, 0),
	TEST(stat_overwrite, 0),
	TEST(kind_invalid, 0),
	TEST(kind_deny, 0),
	TEST(kind_upgrade, 10000),
	TEST(kind_io, 10000),
	TEST(kind_deleg, 10000),
	TEST(kind_local, 10000),
	TEST(kind_oplock, 10000),
	TEST(kind_locks, 0),
	TEST(invalid, 0),
	TEST(delete_pending, 0),
	TEST(delete_on_close, 0),
	TEST(delete_path, 0),
	TEST(file_waits_for_its_streams, 0),
	TEST(set_delete_break, 10000),
	TEST(break_hold, 0),
	TEST(delete_passes, 10000),
	TEST(orphan_delete_passes, 0),
	TEST(create_reserves_the_name, 0),
	TEST(dead_creator_frees_the_name, 10000),
	TEST(posix_open_holds_back_no_delete, 0),
	TEST(posix_lock_binds_no_io, 0),
	TEST(dir_change_breaks_leases, 0),
	TEST(dir_change_recalls_delegation, 0),
	TEST(open_below_breaks_and_counts, 0),
	TEST(open_below_holds_windows_opens, 0),
	TEST(open_after_a_move_gets_moved, 0),
	TEST(path_moving_meets_holds, 0),
	TEST(path_set_waits_for_a_hold, 0),
	TEST(wait_no_token, 10000),
	TEST(owner_end_delete, 0),
	TEST(grant_basic, 0),
	TEST(grant_limits, 10000),
	TEST(grant_promote, 10000),
	TEST(write_caching_break_and_ack, 10000),
	TEST(ack_rules, 10000),
	TEST(ack_delete_pending, 10000),
	TEST(handle_caching_break_ended_by_close, 0),
	TEST(share_conflict_takes_handle_then_write_caching, 10000),
	TEST(violation_breaks_handle_caching, 0),
	TEST(break_timeout, 10000),
	TEST(break_ms, 0),
	TEST(break_noack, 0),
	TEST(break_read, 10000),
	TEST(break_call, 10000),
	TEST(break_no_hold, 10000),
	TEST(wait_rules, 10000),
	TEST(break_lower, 10000),
	TEST(opens_wait_out_a_write_caching_break, 10000),
	TEST(recall, 10000),
	TEST(recall_outlive, 10000),
	TEST(recall_triggers, 10000),
	TEST(grant_release, 10000),
	TEST(break_extend, 0),
	TEST(courtesy, 10000),
	TEST(grace_end, 15000),
	TEST(orphan_deleg, 15000),
	TEST(orphan_purge, 10000),
	TEST(orphan_purge_ops, 10000),
	TEST(orphan_violation, 10000),
	TEST(orphan_which, 10000),
	TEST(durable_open_in_a_break_closes, 10000),
	TEST(reconnect, 0),
	TEST(no_handle, 0),
	TEST(owner_data, 0),
	TEST(reconnect_owner_data, 0),
	TEST(reconnect_breaking, 10000),
	TEST(orphan_expiry, 0),
	TEST(death_cleanup, 0),
	TEST(detach_cleanup, 0),
	TEST(locks_windows, 0),
	TEST(locks_posix, 0),
	TEST(posix_handles, 0),
	TEST(io_check, 0),
	TEST(io_own, 0),
	TEST(lock_wait, 0),
	TEST(ranges, 0),
	TEST(lock_own, 0),
	TEST(unlock_order, 0),
	TEST(lock_conflict, 0),
	TEST(lock_alloc, 0),
	TEST(lock_break, 10000),
	TEST(records, 0),
	TEST(events_fd, 10000),
	TEST(fork_stale, 0),
	TEST(fork_liveness, 0),
	TEST(attach_full, 0),
	TEST(caps, 0),
	TEST(attach_threads, 0),
	TEST(bell_ids, 10000),
	TEST(bell_files, 0),
	TEST(shutdown_only, 0),
	TEST(shutdown_attached, 0),
	TEST(bell_eventfd, 0),
	TEST(attach_churn, 0),
	TEST(fork_attach, 0),
	TEST(file_info, 0),
	TEST(ident_recycled, 0),
	TEST(ident_fsid, 0),
	TEST(ident_streams, 0),
	TEST(ident_pad, 0),
	TEST(stream_delete, 0),
	TEST(stream_hash, 0),
	TEST(open_once, 0),
	TEST(lease_oplock_key, 0),
	TEST(kind_keys, 0),
	TEST(wait_ms, 0),
	TEST(stream_opens, 0),
	TEST(revoke_grants, 10000),
	TEST(revoke_lower, 10000),
	TEST(revoke_orphans, 10000),
	TEST(revoke_keeps, 10000),
	TEST(stress_excl, 0),
	TEST(stress_mixed, 0),
	TEST(kill_storm, 0),
	TEST(event_burst, 10000),
	TEST(waiters_one_file, 10000),
	TEST(break_many_ctx, 10000),
	TEST(event_replace, 0),
	TEST(orphan_locks, 0),
	TEST(durable_open_in_a_break_makes_no_orphan, 10000),
	TEST(orphan_break_close, 10000),
	TEST(persist, 10000),
	TEST(home_moves, 10000),
	TEST(opens_wait_through_a_break_that_an_ack_starts_again, 10000),
	TEST(read_handle_break_keeps_no_other_key_back, 10000),
	TEST(close_makes_a_durable_open_an_orphan, 0),
	TEST(cancelled_wait_ends_its_hold, 10000),
	TEST(lease_break_goes_to_a_context_of_its_client, 0),
	TEST(unsent_lease_break_purges_the_orphan, 10000),
	TEST(names, 0),
	TEST(list_walk, 0),
	TEST(file_lists, 0),
	TEST(rec_list, 0),
	TEST(list_dead_owner, 0),
	TEST(stats, 10000),
	TEST(maintain, 0),
	TEST(purge_orphan, 0),
	TEST(proc_list, 0),
	TEST(serve, 0),
	TEST(protect_config, 0),
	/* tnlock protects regions only on x86_64 (crates/core/src/protect.rs).
	 * On another CPU protect_config checks that a region has no key. */
#if defined(__x86_64__)
	TEST(protect_keys, 0),
#endif
};

/* Whether a test has the name of `len` bytes at `name`. */
static int is_test(const char *name, size_t len)
{
	for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++)
		if (strlen(tests[i].name) == len && strncmp(name, tests[i].name, len) == 0)
			return 1;
	return 0;
}

/* Whether `name` is one of the words, separated by spaces, of `list`. */
static int listed(const char *list, const char *name)
{
	size_t name_len = strlen(name);

	for (list += strspn(list, " "); *list != 0; list += strspn(list, " ")) {
		size_t len = strcspn(list, " ");

		if (len == name_len && strncmp(list, name, len) == 0)
			return 1;
		list += len;
	}
	return 0;
}

int main(int argc, char **argv)
{
	int passed = 0, failed = 0, skipped = 0;
	size_t ntests = sizeof(tests) / sizeof(tests[0]);
	/* TNL_CONFORM_OMIT names tests, separated by spaces, that the run
	 * leaves out. A hosted runner's CPU may have no protection keys. So the
	 * checks on GitHub leave out protect_keys and run it on a CPU that QEMU
	 * emulates (.github/workflows/scripts/check.sh). */
	const char *omit = getenv("TNL_CONFORM_OMIT");

	if (argc < 2) {
		fprintf(stderr, "usage: tnl_conform <lib.so> [test ...]\n");
		return 2;
	}
	/* Each case of conform_protect.c runs here, in a process of its own. */
	if (argc == 6 && strcmp(argv[2], "--protect") == 0)
		return protect_child(argv);
	lib_path = argv[1];
	/* A misspelt test name would run nothing and pass, or leave out
	 * nothing. */
	for (int j = 2; j < argc; j++) {
		if (!is_test(argv[j], strlen(argv[j]))) {
			fprintf(stderr, "tnl_conform: no test %s\n", argv[j]);
			return 2;
		}
	}
	if (omit == NULL)
		omit = "";
	for (const char *word = omit + strspn(omit, " "); *word != 0;
	     word += strspn(word, " ")) {
		size_t len = strcspn(word, " ");

		if (!is_test(word, len)) {
			fprintf(stderr, "tnl_conform: TNL_CONFORM_OMIT names no test %.*s\n",
				(int)len, word);
			return 2;
		}
		word += len;
	}
	signal(SIGPIPE, SIG_IGN);
	region_dir = shmdir_make("/dev/shm/tnl-conform");
	api_load(argv[1]);
	info = api.info();
	peer_shm_init();
	printf("variant %s\n", api.name());
	if (omit[strspn(omit, " ")] != 0)
		printf("left out by TNL_CONFORM_OMIT: %s\n", omit);
	for (size_t i = 0; i < ntests; i++) {
		uint64_t started;
		int run = (argc == 2);

		for (int j = 2; j < argc; j++)
			if (strcmp(argv[j], tests[i].name) == 0)
				run = 1;
		if (!run || listed(omit, tests[i].name))
			continue;
		fails = 0;
		skips = 0;
		started = now_ms();
		if (server_start(tests[i].break_ms) != 0) {
			printf("FAIL %-20s (server did not start)\n",
			       tests[i].name);
			failed++;
			continue;
		}
		tests[i].fn();
		if (peer_failed())
			fails++;
		server_stop();
		printf("%s %-20s %5llu ms\n",
		       fails ? "FAIL" : skips ? "SKIP" : "pass", tests[i].name,
		       (unsigned long long)(now_ms() - started));
		fflush(stdout);
		if (fails)
			failed++;
		else if (skips)
			skipped++;
		else
			passed++;
	}
	printf("%d passed, %d failed, %d skipped\n", passed, failed, skipped);
	if (failed)
		return 1;
	/* A skip checked nothing, so it is no pass, and status 77 says so
	 * (CONTRIBUTING.md). A run that tested nothing did not pass. */
	if (skipped)
		return 77;
	if (passed == 0) {
		fprintf(stderr, "tnl_conform: no test passed\n");
		return 1;
	}
	return 0;
}
