/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * tnl_trace <lib.so> <seed> <calls> drives differential tests. It makes a
 * seeded random sequence of calls from three peers with two contexts each.
 * Each call prints one line with its arguments, its result and the outputs
 * SPEC.md fixes, and then the break events it caused, sorted by context.
 * Handles print as their number in open order. Tokens, retries and
 * lock-test conflicts do not print, because the variants may differ there.
 * Two variants that follow the spec print the same trace for a seed. For
 * that, a daemon variant must queue a call's events before the call
 * returns.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "peer.h"
#include "shmdir.h"

#define NPEERS 3
#define NCTX 2		/* contexts per peer process */
#define NFILES 4
#define MAX_HANDLES 256
#define MAX_COOKIES 1024
#define MAX_ACKS 64
#define SHARE_ALL (TNL_READ | TNL_WRITE | TNL_DELETE)
#define CACHE_ALL (TNL_CACHE_READ | TNL_CACHE_WRITE | TNL_CACHE_HANDLE)

struct hrec {
	uint64_t h;
	int id;
	int live;
};

struct ack {
	tnl_fileid file;
	tnl_key client, lease;
	uint32_t to;
};

static struct peer peers[NPEERS];
static struct hrec handles[NPEERS][MAX_HANDLES];
static int nhandles[NPEERS];
static struct ack acks[NPEERS][MAX_ACKS];
static int nacks[NPEERS];
static uint64_t cookies[MAX_COOKIES], cookie_clients[MAX_COOKIES];
static int ncookies;
static uint64_t next_cookie = 1;
static int next_id = 1;
static char path[128];
static uint32_t seed;
static int show_retry;	/* set by TNL_TRACE_RETRY to print retry events too */

static uint32_t rnd(void)
{
	seed ^= seed << 13;
	seed ^= seed >> 17;
	seed ^= seed << 5;
	return seed;
}

static int pick(int count)
{
	return (int)(rnd() % (uint32_t)count);
}

/* A status that this table lacks prints as its number, not as an errno. */
static const char *status_name(int status)
{
	static const char *const names[] = {
		[TNL_OK] = "OK",
		[TNL_SHARING_VIOLATION] = "SHARING_VIOLATION",
		[TNL_DELETE_PENDING] = "DELETE_PENDING",
		[TNL_BREAK_PENDING] = "BREAK_PENDING",
		[TNL_LOCK_CONFLICT] = "LOCK_CONFLICT",
		[TNL_NOT_LOCKED] = "NOT_LOCKED",
		[TNL_NOT_FOUND] = "NOT_FOUND",
		[TNL_EXISTS] = "EXISTS",
		[TNL_ACCESS_DENIED] = "ACCESS_DENIED",
		[TNL_INVALID] = "INVALID",
		[TNL_RANGE] = "RANGE",
		[TNL_TOO_BIG] = "TOO_BIG",
		[TNL_NOT_BREAKING] = "NOT_BREAKING",
		[TNL_UNAVAILABLE] = "UNAVAILABLE",
		[TNL_RESOURCES] = "RESOURCES",
		[TNL_MOVED] = "MOVED",
		[TNL_BUSY] = "BUSY",
	};
	static char buf[32];

	if (status >= 0 && status < (int)(sizeof(names) / sizeof(names[0])) &&
	    names[status] != NULL)
		return names[status];
	if (status < 0)
		snprintf(buf, sizeof(buf), "errno%d", -status);
	else
		snprintf(buf, sizeof(buf), "status%d", status);
	return buf;
}

static int add_handle(int peer, uint64_t handle)
{
	if (handle == 0 || nhandles[peer] >= MAX_HANDLES)
		return 0;
	handles[peer][nhandles[peer]] = (struct hrec){ .h = handle, .id = next_id, .live = 1 };
	nhandles[peer]++;
	return next_id++;
}

/* Picks one of `peer`'s live handles at random, or returns NULL when it
 * has none. */
static struct hrec *any_handle(int peer)
{
	int live = 0, which;

	for (int i = 0; i < nhandles[peer]; i++)
		live += handles[peer][i].live;
	if (live == 0)
		return NULL;
	which = pick(live);
	for (int i = 0; i < nhandles[peer]; i++)
		if (handles[peer][i].live && which-- == 0)
			return &handles[peer][i];
	return NULL;
}

static int cmp_ev(const void *left_ptr, const void *right_ptr)
{
	const tnl_event *left = left_ptr, *right = right_ptr;

	if (left->file.ino != right->file.ino)
		return left->file.ino < right->file.ino ? -1 : 1;
	if (left->client.hi != right->client.hi)
		return left->client.hi < right->client.hi ? -1 : 1;
	if (left->lease.lo != right->lease.lo)
		return left->lease.lo < right->lease.lo ? -1 : 1;
	return 0;
}

/* Prints every context's break events, and keeps those that need an ack. */
static void drain(void)
{
	for (int peer = 0; peer < NPEERS; peer++) {
		for (int ctx = 0; ctx < NCTX; ctx++) {
			tnl_event breaks[256], buf[16];
			int nbreaks = 0, got;

			while ((got = p_events(&peers[peer], ctx, buf, 16, 0)) > 0) {
				for (int i = 0; i < got && nbreaks < 256; i++) {
					if (buf[i].type == TNL_EV_BREAK)
						breaks[nbreaks++] = buf[i];
					else if (show_retry)
						printf("  ev p%d.%d retry\n", peer,
						       ctx);
				}
			}
			qsort(breaks, (size_t)nbreaks, sizeof(breaks[0]), cmp_ev);
			for (int i = 0; i < nbreaks; i++) {
				printf("  ev p%d.%d break f%llu c%llu l%llu "
				       "%x->%x e%u%s\n", peer, ctx,
				       (unsigned long long)breaks[i].file.ino,
				       (unsigned long long)breaks[i].client.hi,
				       (unsigned long long)breaks[i].lease.lo,
				       breaks[i].from, breaks[i].to, breaks[i].epoch,
				       (breaks[i].flags & TNL_EVF_ACK) ? " ack"
								   : "");
				if ((breaks[i].flags & TNL_EVF_ACK) &&
				    nacks[peer] < MAX_ACKS)
					acks[peer][nacks[peer]++] = (struct ack){
						breaks[i].file, breaks[i].client,
						breaks[i].lease, breaks[i].to };
			}
		}
	}
}

/* Starts `peer` with NCTX contexts (S1.1). */
static int start_peer(int peer)
{
	if (peer_start(&peers[peer], path) != 0)
		return -1;
	return NCTX > 1 ? p_attach2(&peers[peer]) : 0;
}

static void do_open(void)
{
	static const uint32_t accesses[] = { TNL_READ, TNL_READ | TNL_WRITE, TNL_WRITE,
					     TNL_READ | TNL_WRITE | TNL_ACC_DELETE,
					     TNL_ACC_DELETE,
					     TNL_READ | TNL_ACC_DELETE, 0 };
	static const uint32_t wants[] = { 0, TNL_CACHE_READ,
					  TNL_CACHE_READ | TNL_CACHE_HANDLE,
					  TNL_CACHE_READ | TNL_CACHE_WRITE, CACHE_ALL };
	int peer = pick(NPEERS), ctx = pick(NCTX), file = pick(NFILES), id = 0;
	char blob[16];
	treq req = {
		.file = { 200, (uint64_t)file + 1 },
		.access = accesses[pick(7)],
		.share = (uint32_t)pick(8),
	};
	tnl_open_res res = { 0 };
	int status;

	req.client = (tnl_key){ pick(4) == 0 ? (uint64_t)pick(NPEERS) + 1
					   : (uint64_t)peer + 1, 0 };
	if (pick(2)) {
		req.lease = (tnl_key){ 0, (uint64_t)pick(3) + 1 };
		req.want = wants[pick(5)];
	}
	if ((req.access & TNL_DELETE) && pick(4) == 0)
		req.flags |= TNL_OPEN_DELETE_ON_CLOSE;
	if (pick(3) == 0) {
		req.flags |= TNL_OPEN_DURABLE;
		req.cookie = next_cookie++;
		memset(blob, (int)req.cookie, sizeof(blob));
		req.blob = blob;
		req.blob_len = sizeof(blob);
		req.durable_ms = 600000;
	}
	if (pick(10) == 0)
		req.flags |= TNL_OPEN_TRUNCATE;
	if (pick(10) == 0)
		req.flags |= T_BREAK_HANDLE;
	if (pick(10) == 0)
		req.flags |= T_RECALL;
	treq_fit(&req);
	status = p_open(&peers[peer], ctx, &req, &res);
	if (status == TNL_OK) {
		id = add_handle(peer, res.handle);
		if ((req.flags & TNL_OPEN_DURABLE) && ncookies < MAX_COOKIES) {
			cookies[ncookies] = req.cookie;
			cookie_clients[ncookies++] = req.client.hi;
		}
	}
	printf("open p%d.%d f%d a%x s%x c%llu l%llu w%x fl%x k%llu -> %s", peer,
	       ctx, file + 1, req.access, req.share, (unsigned long long)req.client.hi,
	       (unsigned long long)req.lease.lo, req.want, req.flags,
	       (unsigned long long)req.cookie, status_name(status));
	if (status == TNL_OK)
		printf(" g%x e%u h%d", res.granted, res.epoch, id);
	printf("\n");
}

static void do_close(void)
{
	int peer = pick(NPEERS), ctx = pick(NCTX), status;
	struct hrec *handle = any_handle(peer);
	tnl_close_res close_res = { 0 };

	if (handle == NULL)
		return;
	/* S1.4: any context of the owning process may use a handle. */
	status = p_close(&peers[peer], ctx, handle->h, &close_res);
	if (status == TNL_OK)
		handle->live = 0;
	printf("close p%d.%d h%d -> %s fl%x dc%llu\n", peer, ctx, handle->id, status_name(status),
	       close_res.flags, (unsigned long long)close_res.delete_cookie);
}

static void do_set_delete(void)
{
	int peer = pick(NPEERS), on = pick(2);
	struct hrec *handle = any_handle(peer);

	if (handle == NULL)
		return;
	printf("set_delete p%d h%d %d -> %s\n", peer, handle->id, on,
	       status_name(p_set_delete(&peers[peer], handle->h, on)));
}

static void do_ack(void)
{
	static const uint32_t states[] = { 0, TNL_CACHE_READ,
					   TNL_CACHE_READ | TNL_CACHE_HANDLE,
					   TNL_CACHE_READ | TNL_CACHE_WRITE, CACHE_ALL };
	int peer = pick(NPEERS), which;
	struct ack owed;
	uint32_t state;

	if (nacks[peer] == 0)
		return;
	which = pick(nacks[peer]);
	owed = acks[peer][which];
	acks[peer][which] = acks[peer][--nacks[peer]];
	state = pick(5) == 0 ? states[pick(5)] : owed.to;
	printf("ack p%d f%llu c%llu l%llu %x -> %s\n", peer,
	       (unsigned long long)owed.file.ino,
	       (unsigned long long)owed.client.hi,
	       (unsigned long long)owed.lease.lo, state,
	       status_name(p_break_ack(&peers[peer], &owed.file, &owed.client, &owed.lease,
				       state)));
}

static void do_break_read(void)
{
	int peer = pick(NPEERS);
	struct hrec *handle = any_handle(peer);
	uint64_t token;

	if (handle == NULL)
		return;
	printf("break_read p%d h%d -> %s\n", peer, handle->id,
	       status_name(p_break_read(&peers[peer], handle->h, &token)));
}

/* A lock's owner is a shared one, or one per open made from its trace
 * number, because handle values differ between variants and a reconnect
 * keeps owners (S6.4). */
#define OWNER77 0x7e57000000000077ull
#define OWNER_OF(id) (0x0e00000000000000ull | (uint64_t)(id))

static tnl_lock_req rand_lock(const struct hrec *handle)
{
	static const uint64_t lens[] = { 10, 20, 5, UINT64_MAX };

	return (tnl_lock_req){
		.handle = handle->h, .owner = pick(3) == 0 ? OWNER77
						      : OWNER_OF(handle->id),
		.off = 10 * (uint64_t)pick(4), .len = lens[pick(4)],
		.flags = (uint32_t)pick(8),	/* EXCL, POSIX and WAIT */
	};
}

static void do_lock(int what)
{
	static const char *names[] = { "lock", "unlock", "lock_test", "io" };
	int peer = pick(NPEERS), status;
	struct hrec *handle = any_handle(peer);
	tnl_lock_req lock;
	uint64_t token;

	if (handle == NULL)
		return;
	lock = rand_lock(handle);
	switch (what) {
	case 0:
		status = p_lock(&peers[peer], &lock, &token);
		break;
	case 1:
		status = p_unlock(&peers[peer], &lock);
		break;
	case 2:
		status = p_lock_test(&peers[peer], &lock, NULL);
		break;
	default:
		status = p_io_check(&peers[peer], lock.handle, lock.owner, lock.off, lock.len,
				    (int)(lock.flags & 1));
		lock.flags &= 1;
		break;
	}
	printf("%s p%d h%d o%s %llu+%llu fl%x -> %s\n", names[what], peer, handle->id,
	       lock.owner == OWNER77 ? "77" : "h", (unsigned long long)lock.off,
	       (unsigned long long)lock.len, lock.flags, status_name(status));
}

static void do_info(void)
{
	int peer = pick(NPEERS), file = pick(NFILES), status;
	tnl_fileid file_id = { .fsid = 200, .ino = (uint64_t)file + 1 };
	tnl_file_info info = { 0 };

	/* Waiters differ with spurious retries (S9.3), and a file with only
	 * waiters exists only while they wait (S2.2). Such a file prints as
	 * not found. */
	status = p_file_info(&peers[peer], &file_id, &info);
	if (status == TNL_OK && info.opens == 0 && info.grants == 0 && info.locks == 0)
		status = TNL_NOT_FOUND;
	printf("info f%d -> %s", file + 1, status_name(status));
	if (status == TNL_OK)
		printf(" o%u or%u g%u l%u fl%x", info.opens, info.orphans,
		       info.grants, info.locks, info.flags);
	printf("\n");
}

static void do_rec(void)
{
	static const uint32_t rec_flags[] = { 0, TNL_REC_CREATE, TNL_REC_OWNED,
					      TNL_REC_CREATE | TNL_REC_OWNED };
	int peer = pick(NPEERS), what = pick(3), status;
	tnl_key key = { (uint64_t)pick(4), 0 };
	uint8_t value[128];
	uint32_t len = (uint32_t)pick(100) + 1, flags, sum = 0;

	switch (what) {
	case 0:
		flags = rec_flags[pick(4)];
		memset(value, (int)len, len);
		status = p_rec_put(&peers[peer], 1, &key, value, len, flags);
		printf("rec_put p%d k%llu n%u fl%x -> %s\n", peer,
		       (unsigned long long)key.hi, len, flags, status_name(status));
		break;
	case 1:
		len = sizeof(value);
		status = p_rec_get(&peers[peer], 1, &key, value, &len);
		if (status == TNL_OK)
			for (uint32_t i = 0; i < len; i++)
				sum = sum * 31 + value[i];
		printf("rec_get p%d k%llu -> %s", peer, (unsigned long long)key.hi,
		       status_name(status));
		if (status == TNL_OK)
			printf(" n%u sum%x", len, sum);
		printf("\n");
		break;
	default:
		status = p_rec_del(&peers[peer], 1, &key);
		printf("rec_del p%d k%llu -> %s\n", peer,
		       (unsigned long long)key.hi, status_name(status));
		break;
	}
}

static void do_reconnect(void)
{
	int peer = pick(NPEERS), which, status, id = 0;
	tnl_reconnect_res reconnect_res = { 0 };
	uint8_t blob[TNL_BLOB_MAX];
	tnl_key client;
	uint64_t cookie;

	if (ncookies == 0)
		return;
	which = pick(ncookies);
	cookie = cookies[which];
	client = (tnl_key){ cookie_clients[which], 0 };
	if (pick(8) == 0)
		client.hi = (uint64_t)pick(NPEERS) + 1;
	status = p_reconnect(&peers[peer], &client, cookie, NULL, &reconnect_res, blob);
	if (status == TNL_OK)
		id = add_handle(peer, reconnect_res.handle);
	printf("reconnect p%d c%llu k%llu -> %s", peer,
	       (unsigned long long)client.hi, (unsigned long long)cookie, status_name(status));
	if (status == TNL_OK)
		printf(" f%llu g%x e%u n%u h%d", (unsigned long long)reconnect_res.file.ino,
		       reconnect_res.granted, reconnect_res.epoch, reconnect_res.blob_len, id);
	printf("\n");
}

/* The last detach ends the owner (S1.5) and leaves orphans (S6.2). */
static void do_restart(void)
{
	int peer = pick(NPEERS);

	p_detach(&peers[peer]);
	peer_kill(&peers[peer]);
	for (int i = 0; i < nhandles[peer]; i++)
		handles[peer][i].live = 0;
	nacks[peer] = 0;
	if (start_peer(peer) != 0) {
		fprintf(stderr, "peer restart failed\n");
		exit(1);
	}
	printf("restart p%d\n", peer);
}

int main(int argc, char **argv)
{
	tnl_config cfg = { .size = sizeof(cfg), .max_files = 1 << 12,
			   .max_procs = 64, .break_timeout_ms = 3600000 };
	long calls;
	pid_t daemon_pid = 0;

	if (argc < 4) {
		fprintf(stderr, "usage: tnl_trace <lib.so> <seed> <calls>\n");
		return 2;
	}
	api_load(argv[1]);
	show_retry = getenv("TNL_TRACE_RETRY") != NULL;
	seed = (uint32_t)strtoul(argv[2], NULL, 0) * 2654435761u | 1;
	calls = atol(argv[3]);
	snprintf(path, sizeof(path), "%s/region",
		 shmdir_make("/dev/shm/tnl-trace"));
	if (api.info() & TNL_INFO_DAEMON) {
		tnl_ctx *ctx = NULL;

		daemon_pid = fork();
		if (daemon_pid == 0)
			_exit(api.serve(path, &cfg) == 0 ? 0 : 1);
		for (int i = 0; i < 5000 && api.attach(path, &ctx) != 0; i++)
			usleep(1000);
		if (ctx == NULL)
			return 2;
		api.detach(ctx);
	} else if (api.serve(path, &cfg) != 0) {
		return 2;
	}
	for (int peer = 0; peer < NPEERS; peer++)
		if (start_peer(peer) != 0)
			return 2;
	for (long i = 0; i < calls; i++) {
		int roll = pick(100);

		if (roll < 30)
			do_open();
		else if (roll < 45)
			do_close();
		else if (roll < 50)
			do_set_delete();
		else if (roll < 60)
			do_ack();
		else if (roll < 65)
			do_break_read();
		else if (roll < 75)
			do_lock(0);
		else if (roll < 80)
			do_lock(1);
		else if (roll < 83)
			do_lock(2);
		else if (roll < 86)
			do_lock(3);
		else if (roll < 89)
			do_info();
		else if (roll < 95)
			do_rec();
		else if (roll < 99)
			do_reconnect();
		else
			do_restart();
		drain();
	}
	for (int peer = 0; peer < NPEERS; peer++)
		peer_kill(&peers[peer]);
	api.shutdown(path);
	if (daemon_pid != 0)
		waitpid(daemon_pid, NULL, 0);
	return 0;
}
