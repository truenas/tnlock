/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* S10.1 and S11: tests of names and tags, listings, stats and
 * housekeeping. The test process lists through a context of its own, and
 * peers make the state. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "conform.h"

/* A context of the test process on the current region, or NULL. */
static tnl_ctx *local_ctx(void)
{
	return own_ctx(api.forall != NULL && api.stats_get != NULL, "the calls of S11");
}

/* An open as a listing gave it, with copies of its bytes. */
struct oent {
	tnl_open_info oi;
	char path[TNL_PATH_MAX + 1];
	uint8_t tag[TNL_TAG_MAX];
	uint8_t otag[TNL_OWNER_TAG_MAX];
};

struct opens {
	int n;
	int stop_at;	/* the entry, from 1, where the callback gives 7 */
	struct oent e[8];
};

static int open_cb(const tnl_open_info *open_info, void *arg)
{
	struct opens *open_list = arg;

	if (open_list->n < 8) {
		struct oent *entry = &open_list->e[open_list->n];

		entry->oi = *open_info;
		memcpy(entry->path, open_info->path.data, open_info->path.len + 1);
		memcpy(entry->tag, open_info->tag.data, open_info->tag.len);
		memcpy(entry->otag, open_info->owner_tag.data, open_info->owner_tag.len);
	}
	open_list->n++;
	return open_list->n == open_list->stop_at ? 7 : 0;
}

static int opens_of(tnl_ctx *ctx, uint64_t ino, struct opens *open_list)
{
	tnl_fileid file = fid(ino);

	memset(open_list, 0, sizeof(*open_list));
	return api.file_opens(ctx, &file, open_cb, open_list);
}

struct locks {
	int n;
	tnl_lock_info l[8];
};

static int lock_cb(const tnl_lock_info *lock_info, void *arg)
{
	struct locks *lock_list = arg;

	if (lock_list->n < 8)
		lock_list->l[lock_list->n] = *lock_info;
	lock_list->n++;
	return 0;
}

static int locks_of(tnl_ctx *ctx, uint64_t ino, struct locks *lock_list)
{
	tnl_fileid file = fid(ino);

	memset(lock_list, 0, sizeof(*lock_list));
	return api.file_locks(ctx, &file, lock_cb, lock_list);
}

#define SAME(bytes, len, text) ((len) == strlen(text) && memcmp((bytes), (text), (len)) == 0)

/* Lists ino until an open of it shows as an orphan, and returns 1 if one
 * did. A death is seen within a second (S1.6). */
static int wait_orphan(tnl_ctx *ctx, uint64_t ino, struct opens *open_list)
{
	return WAIT_UNTIL(2000, opens_of(ctx, ino, open_list) == TNL_OK && open_list->n >= 1 &&
				(open_list->e[0].oi.info & TNL_OI_ORPHAN));
}

/* S11.1: a listing shows the paths and tags of opens and the owner tags,
 * within their limits. A longer path is cut, and a longer tag invalid. */
void t_names(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	static char big[TNL_PATH_MAX + 2];
	treq req = lreq(70, TNL_READ | TNL_WRITE, TNL_READ, 1, CACHE_ALL), req2;
	tnl_open_res res, res2;
	tnl_reconnect_res reconnect_res;
	struct opens open_list;
	tnl_ctx *ctx;
	uint64_t start_time = (uint64_t)time(NULL), count = 9;

	if (peer_a == NULL || peer_b == NULL || (ctx = local_ctx()) == NULL)
		return;
	req.flags = T_NAMED;
	req.path = "/share/dir/report.docx";
	req.path_len = 22;
	req.tag = "sess-1";
	req.tag_len = 6;
	EQ(p_open(peer_a, 0, &req, &res), TNL_OK);
	EQ(p_owner_tag(peer_a, "smb 10.0.0.5", 12), TNL_OK);
	EQ(opens_of(ctx, 70, &open_list), TNL_OK);
	EQ(open_list.n, 1);
	EXPECT(SAME(open_list.e[0].path, open_list.e[0].oi.path.len, "/share/dir/report.docx"),
	       "path %s", open_list.e[0].path);
	EXPECT(SAME(open_list.e[0].tag, open_list.e[0].oi.tag.len, "sess-1"), "tag");
	EXPECT(SAME(open_list.e[0].otag, open_list.e[0].oi.owner_tag.len, "smb 10.0.0.5"),
	       "owner tag");
	EQ(open_list.e[0].oi.pid, peer_a->pid);
	EQ(open_list.e[0].oi.id, res.handle);
	EQ(open_list.e[0].oi.access, nt(TNL_READ | TNL_WRITE));
	EQ(open_list.e[0].oi.share, TNL_READ);
	EQ(open_list.e[0].oi.flags, 0);
	EQ(open_list.e[0].oi.info, 0);
	EQ(open_list.e[0].oi.granted, res.granted);
	/* The listing shows the flags as opened, TNL_OPEN_ALLOC included. */
	req2 = oreq(71, TNL_READ, SHARE_ALL);
	req2.flags = TNL_OPEN_ALLOC;
	req2.alloc_size = 4096;
	EQ(p_open(peer_b, 0, &req2, &res2), TNL_OK);
	EQ(opens_of(ctx, 71, &open_list), TNL_OK);
	EQ(open_list.e[0].oi.flags, TNL_OPEN_ALLOC);
	EQ(p_close(peer_b, 0, res2.handle, NULL), TNL_OK);
	EQ(opens_of(ctx, 70, &open_list), TNL_OK);
	EQ(open_list.e[0].oi.epoch, res.epoch);
	EQ(open_list.e[0].oi.client.hi, 1);
	EXPECT(open_list.e[0].oi.opened + 2 >= start_time &&
	       open_list.e[0].oi.opened <= (uint64_t)time(NULL) + 2,
	       "open time %llu, now %llu", (unsigned long long)open_list.e[0].oi.opened,
	       (unsigned long long)start_time);

	/* S11.1: a set path and tag replace the old ones, and a length of 0
	 * removes one. A Windows open keeps a path, since a rename's count
	 * sees only opens with one (S3.9). */
	EQ(p_set_path(peer_a, res.handle, "/share/dir/renamed.docx", 23), TNL_OK);
	EQ(p_set_tag(peer_a, res.handle, NULL, 0), TNL_OK);
	EQ(opens_of(ctx, 70, &open_list), TNL_OK);
	EXPECT(SAME(open_list.e[0].path, open_list.e[0].oi.path.len, "/share/dir/renamed.docx"),
	       "path %s", open_list.e[0].path);
	EQ(open_list.e[0].oi.tag.len, 0);
	EQ(p_set_tag(peer_a, res.handle, "t2", 2), TNL_OK);
	EQ(p_set_path(peer_a, res.handle, NULL, 0), TNL_INVALID);
	EQ(opens_of(ctx, 70, &open_list), TNL_OK);
	EXPECT(SAME(open_list.e[0].path, open_list.e[0].oi.path.len, "/share/dir/renamed.docx"),
	       "path %s", open_list.e[0].path);
	EXPECT(SAME(open_list.e[0].tag, open_list.e[0].oi.tag.len, "t2"), "tag");
	req2 = oreq(74, TNL_READ, SHARE_ALL);
	req2.flags = T_NAMED | TNL_OPEN_POSIX;
	req2.path = "/share/p";
	req2.path_len = 8;
	EQ(p_open(peer_a, 0, &req2, &res2), TNL_OK);
	EQ(p_set_path(peer_a, res2.handle, NULL, 0), TNL_OK);
	EQ(opens_of(ctx, 74, &open_list), TNL_OK);
	EQ(open_list.e[0].oi.path.len, 0);
	EQ(open_list.e[0].path[0], 0);
	EQ(p_close(peer_a, 0, res2.handle, NULL), TNL_OK);

	/* A path at its limit is kept whole. One past it keeps its longest
	 * part that ends at a '/', which a listing does not show and
	 * tnl_open_below() still counts (S3.9). A count below a directory past
	 * the limit is invalid, and so is a tag past its limit. */
	memset(big, 'p', sizeof(big));
	big[0] = big[100] = '/';
	EQ(p_set_path(peer_a, res.handle, big, TNL_PATH_MAX), TNL_OK);
	EQ(opens_of(ctx, 70, &open_list), TNL_OK);
	EQ(open_list.e[0].oi.path.len, TNL_PATH_MAX);
	EXPECT(memcmp(open_list.e[0].path, big, TNL_PATH_MAX) == 0 &&
	       open_list.e[0].path[TNL_PATH_MAX] == 0, "long path");
	EXPECT(SAME(open_list.e[0].tag, open_list.e[0].oi.tag.len, "t2"), "tag");
	EQ(p_set_path(peer_a, res.handle, big, TNL_PATH_MAX + 1), TNL_OK);
	EQ(opens_of(ctx, 70, &open_list), TNL_OK);
	EQ(open_list.e[0].oi.path.len, 0);
	EQ(api.open_below(ctx, DATUM(big, 100), 0, &count, NULL), TNL_OK);
	EQ(count, 1);
	EQ(api.open_below(ctx, DATUM(big, TNL_PATH_MAX + 1), 0, &count, NULL), TNL_INVALID);
	EQ(p_set_tag(peer_a, res.handle, big, TNL_TAG_MAX + 1), TNL_INVALID);
	EQ(p_set_tag(peer_a, res.handle, big, TNL_TAG_MAX), TNL_OK);
	EQ(p_owner_tag(peer_a, big, TNL_OWNER_TAG_MAX + 1), TNL_INVALID);
	req2 = oreq(71, TNL_READ, SHARE_ALL);
	req2.flags = T_NAMED;
	req2.path = big;
	req2.path_len = TNL_PATH_MAX + 1;
	EQ(p_open(peer_a, 0, &req2, &res2), TNL_OK);
	EQ(opens_of(ctx, 71, &open_list), TNL_OK);
	EQ(open_list.e[0].oi.path.len, 0);
	EQ(p_close(peer_a, 0, res2.handle, NULL), TNL_OK);
	req2.path_len = 1;
	req2.tag = big;
	req2.tag_len = TNL_TAG_MAX + 1;
	EQ(p_open(peer_a, 0, &req2, NULL), TNL_INVALID);
	req2.path = NULL;
	req2.path_len = 5;
	req2.tag_len = 0;
	EQ(api_open(ctx, &req2, &res2), TNL_INVALID);
	/* A handle of another process is not found. */
	EQ(api.open_set_path(ctx, res.handle, DATUM("x", 1), 0, NULL), TNL_NOT_FOUND);
	EQ(api.open_set_tag(ctx, res.handle, DATUM("x", 1)), TNL_NOT_FOUND);
	/* Without T_NAMED the fields are not read. */
	req2 = oreq(72, TNL_READ, SHARE_ALL);
	req2.path = (const char *)8;
	req2.path_len = 99999;
	req2.tag = (const void *)8;
	req2.tag_len = 99999;
	EQ(p_open(peer_a, 0, &req2, &res2), TNL_OK);
	EQ(opens_of(ctx, 72, &open_list), TNL_OK);
	EQ(open_list.e[0].oi.path.len, 0);
	EQ(open_list.e[0].oi.tag.len, 0);

	/* An orphan keeps its names, and its reconnect takes them on. */
	req2 = lreq(73, TNL_READ, SHARE_ALL, 2, CACHE_READ_HANDLE);
	req2.flags = T_NAMED | TNL_OPEN_DURABLE;
	req2.cookie = 9;
	req2.durable_ms = 30000;
	req2.path = "/share/durable";
	req2.path_len = 14;
	req2.tag = "d";
	req2.tag_len = 1;
	EQ(p_open(peer_a, 0, &req2, &res2), TNL_OK);
	peer_kill(peer_a);
	EXPECT(wait_orphan(ctx, 73, &open_list), "no orphan");
	EQ(open_list.n, 1);
	EQ(open_list.e[0].oi.info, TNL_OI_ORPHAN);
	EQ(open_list.e[0].oi.pid, 0);
	EQ(open_list.e[0].oi.owner_tag.len, 0);
	EXPECT(open_list.e[0].oi.expires_ms > 25000 && open_list.e[0].oi.expires_ms <= 30000,
	       "expires in %llu ms", (unsigned long long)open_list.e[0].oi.expires_ms);
	EQ(open_list.e[0].oi.durable_ms, 30000);
	EXPECT(SAME(open_list.e[0].path, open_list.e[0].oi.path.len, "/share/durable"), "path");
	EXPECT(SAME(open_list.e[0].tag, open_list.e[0].oi.tag.len, "d"), "tag");
	EQ(reconnect(peer_b, 2, 9, &reconnect_res), TNL_OK);
	EQ(opens_of(ctx, 73, &open_list), TNL_OK);
	EQ(open_list.e[0].oi.info, 0);
	EQ(open_list.e[0].oi.pid, peer_b->pid);
	EQ(open_list.e[0].oi.id, reconnect_res.handle);
	EXPECT(SAME(open_list.e[0].path, open_list.e[0].oi.path.len, "/share/durable"), "path");
	EQ(p_close(peer_b, 0, reconnect_res.handle, NULL), TNL_OK);
	/* The dead owner's other opens went with it. */
	EQ(opens_of(ctx, 70, &open_list), TNL_NOT_FOUND);
	EQ(opens_of(ctx, 73, &open_list), TNL_NOT_FOUND);
	api.detach(ctx);
}

struct walk {
	int stop_every;	/* 0 for never */
	int calls;
	uint32_t flags;
	unsigned char seen[400];
	int dup, other;
	tnl_file_list last;
	tnl_grant_info g;
	tnl_lock_info l;
	int ngrants, nlocks, nopens;
};

static int walk_cb(const tnl_file_list *file_list, void *arg)
{
	struct walk *walked = arg;

	walked->calls++;
	if (file_list->file.fsid != 100 || file_list->file.ino < 1000 ||
	    file_list->file.ino >= 1400) {
		walked->other++;
	} else if (walked->seen[file_list->file.ino - 1000]++) {
		walked->dup++;
	}
	walked->nopens += file_list->opens ? (int)file_list->info.opens : 0;
	if (file_list->grants != NULL && file_list->info.grants > 0 &&
	    file_list->file.ino == 1000) {
		walked->g = file_list->grants[0];
		walked->ngrants = (int)file_list->info.grants;
	}
	if (file_list->locks != NULL && file_list->info.locks > 0 && file_list->file.ino == 1001) {
		walked->l = file_list->locks[0];
		walked->nlocks = (int)file_list->info.locks;
	}
	if ((walked->flags & TNL_LIST_OPENS) == 0 && file_list->opens != NULL)
		walked->other++;
	return walked->stop_every && walked->calls % walked->stop_every == 0 ? 5 : 0;
}

static int walk_all(tnl_ctx *ctx, uint32_t flags, int stop_every, struct walk *walked)
{
	tnl_cursor cursor;
	int status, rounds = 0;

	memset(walked, 0, sizeof(*walked));
	memset(&cursor, 0, sizeof(cursor));
	walked->flags = flags;
	walked->stop_every = stop_every;
	do {
		status = api.forall(ctx, flags, &cursor, walk_cb, walked);
	} while (status == 5 && ++rounds < 1000);
	return status;
}

static int seen_once(const struct walk *walked, int count)
{
	for (int i = 0; i < count; i++)
		if (walked->seen[i] != 1)
			return 0;
	return walked->dup == 0;
}

/* S11.2: tnl_forall() sees each file once, also in pages, with what the
 * flags ask for. */
void t_list_walk(void)
{
	struct peer *peer_a = start();
	treq req;
	tnl_open_res res;
	tnl_lock_req lock;
	struct walk walked;
	tnl_ctx *ctx;
	uint64_t handles[300];
	int i;

	if (peer_a == NULL || (ctx = local_ctx()) == NULL)
		return;
	for (i = 0; i < 300; i++) {
		req = i == 0 ? lreq(1000, TNL_READ, SHARE_ALL, 5, CACHE_READ_HANDLE)
			   : oreq(1000 + i, TNL_READ, SHARE_ALL);
		EQ(p_open(peer_a, 0, &req, &res), TNL_OK);
		handles[i] = res.handle;
	}
	lock = lk(handles[1], 100, 10, TNL_LK_EXCL);
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	EQ(walk_all(ctx, TNL_LIST_OPENS | TNL_LIST_GRANTS | TNL_LIST_LOCKS, 0, &walked),
	   TNL_OK);
	EQ(walked.calls, 300);
	EXPECT(seen_once(&walked, 300), "not each file once: %d repeats", walked.dup);
	EQ(walked.other, 0);
	EQ(walked.nopens, 300);
	EQ(walked.ngrants, 1);
	EQ(walked.g.state, CACHE_READ_HANDLE);
	EQ(walked.g.client.hi, 5);
	EQ(walked.g.lease.lo, 5);
	EQ(walked.g.opens, 1);
	EQ(walked.g.pid, peer_a->pid);
	EQ(walked.nlocks, 1);
	EQ(walked.l.off, 100);
	EQ(walked.l.len, 10);
	EQ(walked.l.owner, handles[1]);
	EQ(walked.l.open, handles[1]);
	EQ(walked.l.flags, TNL_LK_EXCL);
	EQ(walked.l.pid, peer_a->pid);
	/* The walk also sees each file once in pages of 7 and of 1. */
	EQ(walk_all(ctx, TNL_LIST_OPENS, 7, &walked), TNL_OK);
	EQ(walked.calls, 300);
	EXPECT(seen_once(&walked, 300), "pages of 7: not each file once");
	EQ(walk_all(ctx, 0, 1, &walked), TNL_OK);
	EQ(walked.calls, 300);
	EXPECT(seen_once(&walked, 300), "pages of 1: not each file once");
	EQ(walked.other, 0);
	/* A walk with a NULL cursor that the callback stops returns the
	 * callback's value. */
	memset(&walked, 0, sizeof(walked));
	walked.stop_every = 3;
	EQ(api.forall(ctx, 0, NULL, walk_cb, &walked), 5);
	EQ(walked.calls, 3);
	EQ(api.forall(ctx, 0x8, NULL, walk_cb, &walked), TNL_INVALID);
	/* Files that lost their state are not listed. */
	for (i = 0; i < 150; i++)
		EQ(p_close(peer_a, 0, handles[i], NULL), TNL_OK);
	EQ(walk_all(ctx, 0, 0, &walked), TNL_OK);
	EQ(walked.calls, 150);
	for (i = 0; i < 150; i++)
		EXPECT(walked.seen[i] == 0, "closed file %d listed", 1000 + i);
	api.detach(ctx);
}

/* S11.2: tnl_file_opens() and tnl_file_locks() list one file's opens and
 * locks as they are at one instant. */
void t_file_lists(void)
{
	struct peer *peer_a = start();
	treq req = oreq(80, TNL_READ | TNL_WRITE, SHARE_ALL);
	tnl_open_res res1, res2;
	tnl_lock_req lock;
	struct opens open_list;
	struct locks lock_list;
	tnl_ctx *ctx;
	int i;

	if (peer_a == NULL || (ctx = local_ctx()) == NULL)
		return;
	EQ(p_open(peer_a, 0, &req, &res1), TNL_OK);
	EQ(p_open(peer_a, 0, &req, &res2), TNL_OK);
	lock = lk(res1.handle, 0, 10, TNL_LK_EXCL);
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	lock = lk(res1.handle, 100, 50, T_LK_POSIX);
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	lock = lk(res2.handle, 1000, 1, 0);
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	EQ(opens_of(ctx, 80, &open_list), TNL_OK);
	EQ(open_list.n, 2);
	EXPECT((open_list.e[0].oi.id == res1.handle && open_list.e[1].oi.id == res2.handle) ||
	       (open_list.e[0].oi.id == res2.handle && open_list.e[1].oi.id == res1.handle),
	       "open ids");
	EQ(locks_of(ctx, 80, &lock_list), TNL_OK);
	EQ(lock_list.n, 3);
	for (i = 0; i < lock_list.n && i < 8; i++) {
		tnl_lock_info *entry = &lock_list.l[i];

		EQ(entry->file.ino, 80);
		EQ(entry->pid, peer_a->pid);
		EQ(entry->owner, entry->open);
		if (entry->off == 0)
			EXPECT(entry->len == 10 && entry->flags == TNL_LK_EXCL &&
			       entry->kind == TNL_LOCK_WINDOWS &&
			       entry->open == res1.handle, "lock at 0");
		else if (entry->off == 100)
			EXPECT(entry->len == 50 && entry->flags == 0 &&
			       entry->kind == TNL_LOCK_POSIX &&
			       entry->open == res1.handle, "lock at 100");
		else
			EXPECT(entry->off == 1000 && entry->len == 1 && entry->flags == 0 &&
			       entry->kind == TNL_LOCK_WINDOWS &&
			       entry->open == res2.handle, "lock at %llu",
			       (unsigned long long)entry->off);
	}
	/* The callback stops the listing after the first entry. */
	memset(&open_list, 0, sizeof(open_list));
	open_list.stop_at = 1;
	{
		tnl_fileid file = fid(80);

		EQ(api.file_opens(ctx, &file, open_cb, &open_list), 7);
	}
	EQ(open_list.n, 1);
	EQ(opens_of(ctx, 81, &open_list), TNL_NOT_FOUND);
	EQ(locks_of(ctx, 81, &lock_list), TNL_NOT_FOUND);
	EQ(p_close(peer_a, 0, res1.handle, NULL), TNL_OK);
	EQ(locks_of(ctx, 80, &lock_list), TNL_OK);
	EQ(lock_list.n, 1);
	EQ(p_close(peer_a, 0, res2.handle, NULL), TNL_OK);
	EQ(opens_of(ctx, 80, &open_list), TNL_NOT_FOUND);
	api.detach(ctx);
}

struct recs {
	int n, owned, dup, stop_every;
	pid_t pid;
	int bad;
	unsigned char seen[64];
};

static int rec_cb(const tnl_rec_info *rec_info, void *arg)
{
	struct recs *rec_list = arg;
	char want[64];
	int number = (int)rec_info->key.lo;

	rec_list->n++;
	if (number < 1 || number >= 64) {
		rec_list->bad++;
		return 0;
	}
	if (rec_list->seen[number]++)
		rec_list->dup++;
	snprintf(want, sizeof(want), "{\"user\":\"u%d\"}", number);
	if (rec_info->val.len != strlen(want) || memcmp(rec_info->val.data, want,
							rec_info->val.len) != 0)
		rec_list->bad++;
	if (rec_info->flags & TNL_REC_OWNED) {
		rec_list->owned++;
		if (rec_info->pid != rec_list->pid || rec_info->owner_tag.len != 3 ||
		    memcmp(rec_info->owner_tag.data, "A:1", 3) != 0)
			rec_list->bad++;
	} else if (rec_info->pid != 0 || rec_info->owner_tag.len != 0) {
		rec_list->bad++;
	}
	return rec_list->stop_every && rec_list->n % rec_list->stop_every == 0 ? 3 : 0;
}

static int recs_of(tnl_ctx *ctx, uint32_t ns, int stop_every, pid_t pid,
		   struct recs *rec_list)
{
	tnl_cursor cursor;
	int status, rounds = 0;

	memset(rec_list, 0, sizeof(*rec_list));
	memset(&cursor, 0, sizeof(cursor));
	rec_list->stop_every = stop_every;
	rec_list->pid = pid;
	do {
		status = api.rec_forall(ctx, ns, &cursor, rec_cb, rec_list);
	} while (status == 3 && ++rounds < 1000);
	return status;
}

/* S11.3: a namespace's records are listed with their owners. An owner's
 * death takes its owned records out of the listing within 1 second. */
void t_rec_list(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	struct recs rec_list;
	tnl_ctx *ctx;
	uint64_t start_ms, gone = 0;
	char value[64];
	int i;

	if (peer_a == NULL || peer_b == NULL || (ctx = local_ctx()) == NULL)
		return;
	EQ(p_owner_tag(peer_a, "A:1", 3), TNL_OK);
	for (i = 1; i <= 20; i++) {
		tnl_key key = { 7, (uint64_t)i };

		snprintf(value, sizeof(value), "{\"user\":\"u%d\"}", i);
		EQ(p_rec_put(i & 1 ? peer_a : peer_b, TNL_NS_SESSION, &key, value,
			     (uint32_t)strlen(value), i & 1 ? TNL_REC_OWNED : 0),
		   TNL_OK);
	}
	for (i = 1; i <= 5; i++) {
		tnl_key key = { 8, (uint64_t)i };

		snprintf(value, sizeof(value), "{\"user\":\"u%d\"}", i);
		EQ(p_rec_put(peer_b, TNL_NS_SHARE, &key, value, (uint32_t)strlen(value), 0),
		   TNL_OK);
	}
	EQ(recs_of(ctx, TNL_NS_SESSION, 0, peer_a->pid, &rec_list), TNL_OK);
	EQ(rec_list.n, 20);
	EQ(rec_list.owned, 10);
	EQ(rec_list.dup, 0);
	EQ(rec_list.bad, 0);
	EQ(recs_of(ctx, TNL_NS_SESSION, 3, peer_a->pid, &rec_list), TNL_OK);
	EQ(rec_list.n, 20);
	EQ(rec_list.dup, 0);
	EQ(recs_of(ctx, TNL_NS_SHARE, 0, peer_a->pid, &rec_list), TNL_OK);
	EQ(rec_list.n, 5);
	EQ(recs_of(ctx, 12345, 0, peer_a->pid, &rec_list), TNL_OK);
	EQ(rec_list.n, 0);
	peer_kill(peer_a);
	start_ms = now_ms();
	while (now_ms() < start_ms + 3000) {
		EQ(recs_of(ctx, TNL_NS_SESSION, 0, 0, &rec_list), TNL_OK);
		if (rec_list.owned == 0) {
			gone = now_ms();
			break;
		}
		sleep_ms(10);
	}
	EXPECT(gone != 0 && gone - start_ms <= 1000, "owned records listed %llu ms after the death",
	       (unsigned long long)(gone ? gone - start_ms : 3000));
	EQ(rec_list.n, 10);
	api.detach(ctx);
}

/* S11.2, S1.6: within 1 second, a dead owner's opens and locks leave the
 * listings, or its opens show as orphans. */
void t_list_dead_owner(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req = oreq(90, TNL_READ, SHARE_ALL);
	treq req_durable = lreq(91, TNL_READ, SHARE_ALL, 3, CACHE_READ_HANDLE);
	tnl_open_res res;
	tnl_lock_req lock;
	struct opens open_list;
	struct locks lock_list;
	tnl_ctx *ctx;
	uint64_t start_ms, done = 0;

	if (peer_a == NULL || peer_b == NULL || (ctx = local_ctx()) == NULL)
		return;
	EQ(p_open(peer_a, 0, &req, &res), TNL_OK);
	lock = lk(res.handle, 0, 1, TNL_LK_EXCL);
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	EQ(p_open(peer_b, 0, &req, NULL), TNL_OK);
	req_durable.flags = TNL_OPEN_DURABLE;
	req_durable.cookie = 31;
	req_durable.durable_ms = 5000;
	EQ(p_open(peer_a, 0, &req_durable, NULL), TNL_OK);
	EQ(opens_of(ctx, 90, &open_list), TNL_OK);
	EQ(open_list.n, 2);
	peer_kill(peer_a);
	start_ms = now_ms();
	while (now_ms() < start_ms + 3000) {
		int ok = opens_of(ctx, 90, &open_list) == TNL_OK && open_list.n == 1 &&
			 open_list.e[0].oi.pid == peer_b->pid;

		ok = ok && locks_of(ctx, 90, &lock_list) == TNL_OK && lock_list.n == 0;
		ok = ok && opens_of(ctx, 91, &open_list) == TNL_OK && open_list.n == 1 &&
		     open_list.e[0].oi.info == TNL_OI_ORPHAN && open_list.e[0].oi.pid == 0;
		if (ok) {
			done = now_ms();
			break;
		}
		sleep_ms(10);
	}
	EXPECT(done != 0 && done - start_ms <= 1000,
	       "the dead owner's state listed %llu ms after its death",
	       (unsigned long long)(done ? done - start_ms : 3000));
	EXPECT(open_list.e[0].oi.expires_ms > 0 && open_list.e[0].oi.expires_ms <= 5000,
	       "expires in %llu ms", (unsigned long long)open_list.e[0].oi.expires_ms);
	api.detach(ctx);
}

/* S11.4: tnl_stats_get() gives the tables, the current counts and the
 * counters since the region was made. */
void t_stats(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req = lreq(100, TNL_READ, SHARE_ALL, 1, CACHE_ALL);
	treq req_write = lreq(100, TNL_READ | TNL_WRITE, SHARE_ALL, 2, 0);
	treq req_durable = lreq(101, TNL_READ, SHARE_ALL, 4, CACHE_READ_HANDLE);
	tnl_open_res res, res_write;
	tnl_reconnect_res reconnect_res;
	tnl_stats stats_before, stats;
	tnl_lock_req lock;
	struct opens open_list;
	tnl_ctx *ctx;
	uint64_t handles[5];
	int i, named = 0;

	if (peer_a == NULL || peer_b == NULL || (ctx = local_ctx()) == NULL)
		return;
	memset(&stats_before, 0, sizeof(stats_before));
	stats_before.size = sizeof(stats_before);
	EQ(api.stats_get(ctx, &stats_before), TNL_OK);
	EQ(stats_before.size, sizeof(stats_before));
	EXPECT(stats_before.ntables > 0 && stats_before.ntables <= TNL_STATS_TABLES, "%u tables",
	       stats_before.ntables);
	EXPECT(stats_before.created > 1700000000 && stats_before.bytes > 0, "region");
	for (i = 0; i < (int)stats_before.ntables && i < TNL_STATS_TABLES; i++) {
		tnl_table_stats *table = &stats_before.tables[i];

		named += table->name[0] != 0 && memchr(table->name, 0, 16) != NULL;
		EXPECT(table->used <= table->capacity && table->high <= table->capacity &&
		       table->slot_size > 0, "table %.16s", table->name);
	}
	EQ(named, (int)stats_before.ntables);
	EXPECT(stats_before.procs >= 3 && stats_before.contexts >= 3, "%llu procs, %llu contexts",
	       (unsigned long long)stats_before.procs, (unsigned long long)stats_before.contexts);
	for (i = 0; i < 5; i++) {
		treq req_read = oreq(110 + i, TNL_READ, SHARE_ALL);

		EQ(p_open(peer_a, 0, &req_read, &res), TNL_OK);
		handles[i] = res.handle;
	}
	lock = lk(handles[0], 0, 1, TNL_LK_EXCL);
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	{
		tnl_key key = { 1, 1 };

		EQ(p_rec_put(peer_a, 1, &key, "v", 1, 0), TNL_OK);
	}
	memset(&stats, 0, sizeof(stats));
	stats.size = sizeof(stats);
	EQ(api.stats_get(ctx, &stats), TNL_OK);
	EQ(stats.n_opens - stats_before.n_opens, 5);
	EQ(stats.files - stats_before.files, 5);
	EQ(stats.opens - stats_before.opens, 5);
	EQ(stats.locks - stats_before.locks, 1);
	EQ(stats.records - stats_before.records, 1);
	for (i = 0; i < 5; i++)
		EQ(p_close(peer_a, 0, handles[i], NULL), TNL_OK);
	/* A break of write caching that needs an ack counts, and so does the
	 * ack. */
	EQ(p_open(peer_a, 0, &req, &res), TNL_OK);
	EQ(res.granted, CACHE_ALL);
	EQ(p_open(peer_b, 0, &req_write, &res_write), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_a, 100, NULL, 2000), "no break");
	EQ(api.stats_get(ctx, &stats), TNL_OK);
	EQ(stats.breaks, 1);
	EQ(stats.grants[CACHE_ALL], 1);
	EQ(ack(peer_a, 100, 1, CACHE_READ_HANDLE), TNL_OK);
	/* An orphan that is reconnected counts. */
	req_durable.flags = TNL_OPEN_DURABLE;
	req_durable.cookie = 44;
	EQ(p_open(peer_a, 0, &req_durable, NULL), TNL_OK);
	peer_kill(peer_a);
	/* A death is seen within a second (S1.6). */
	EXPECT(wait_orphan(ctx, 101, &open_list), "no orphan");
	EQ(open_until(peer_b, &req_write, &res_write, TNL_OK, 2000), TNL_OK);
	EQ(reconnect(peer_b, 4, 44, &reconnect_res), TNL_OK);
	EQ(api.stats_get(ctx, &stats), TNL_OK);
	EXPECT(stats.n_closes - stats_before.n_closes >= 6, "%llu closes",
	       (unsigned long long)(stats.n_closes - stats_before.n_closes));
	EQ(stats.n_breaks - stats_before.n_breaks, 1);
	EQ(stats.n_acks - stats_before.n_acks, 1);
	EQ(stats.n_orphaned - stats_before.n_orphaned, 1);
	EQ(stats.n_reclaimed - stats_before.n_reclaimed, 1);
	EQ(stats.n_reaped - stats_before.n_reaped, 1);
	EQ(stats.orphans, 0);
	EQ(stats.breaks, 0);
	/* A short struct gets only its own part. */
	memset(&stats, 0xee, sizeof(stats));
	stats.size = 16;
	EQ(api.stats_get(ctx, &stats), TNL_OK);
	EQ(stats.size, 16);
	EXPECT(stats.bytes == 0xeeeeeeeeeeeeeeeeull, "wrote past the caller's size");
	stats.size = 0;
	EXPECT(api.stats_get(ctx, &stats) < 0, "a size of 0");
	api.detach(ctx);
}

/* S11.5: tnl_maintain() applies expiries and timeouts with no other
 * call. */
void t_maintain(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req_durable = lreq(120, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE);
	treq req_grant = lreq(121, TNL_READ, SHARE_ALL, 2, CACHE_ALL);
	treq req_write = lreq(121, TNL_READ | TNL_WRITE, SHARE_ALL, 3, 0);
	tnl_stats stats;
	tnl_ctx *ctx;
	int status, i;

	if (peer_a == NULL || peer_b == NULL || (ctx = local_ctx()) == NULL)
		return;
	status = api.maintain(ctx);
	EXPECT(status >= 0 && status <= 1000, "maintain: %d", status);
	/* The orphan lives 400 ms. */
	req_durable.flags = TNL_OPEN_DURABLE;
	req_durable.cookie = 5;
	req_durable.durable_ms = 400;
	EQ(p_open(peer_a, 0, &req_durable, NULL), TNL_OK);
	peer_kill(peer_a);
	status = api.maintain(ctx);
	EXPECT(status >= 0 && status <= 400, "maintain with an orphan: %d", status);
	memset(&stats, 0, sizeof(stats));
	stats.size = sizeof(stats);
	EQ(api.stats_get(ctx, &stats), TNL_OK);
	EQ(stats.orphans, 1);
	sleep_ms(500);
	status = api.maintain(ctx);
	EXPECT(status >= 0 && status <= 1000, "maintain: %d", status);
	EQ(api.stats_get(ctx, &stats), TNL_OK);
	EQ(stats.orphans, 0);
	EQ(stats.files, 0);
	/* A break with no ack times out, after 300 ms in this test. */
	EQ(p_open(peer_b, 0, &req_grant, NULL), TNL_OK);
	peer_a = start();
	if (peer_a == NULL)
		return;
	EQ(p_open(peer_a, 0, &req_write, NULL), TNL_BREAK_PENDING);
	EQ(api.stats_get(ctx, &stats), TNL_OK);
	EQ(stats.breaks, 1);
	for (i = 0; i < 20 && stats.breaks != 0; i++) {
		sleep_ms(50);
		status = api.maintain(ctx);
		EXPECT(status >= 0 && status <= 1000, "maintain: %d", status);
		EQ(api.stats_get(ctx, &stats), TNL_OK);
	}
	EQ(stats.breaks, 0);
	EXPECT(stats.n_timeouts >= 1, "no timeout counted");
	api.detach(ctx);
}

/* S11.5: tnl_purge_orphan() purges orphans, persistent ones too. */
void t_purge_orphan(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req_durable = lreq(130, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE);
	treq req_persist = lreq(131, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE);
	treq req_live = lreq(132, TNL_READ, SHARE_ALL, 2, CACHE_READ_HANDLE);
	tnl_reconnect_res reconnect_res;
	struct opens open_list;
	tnl_ctx *ctx;
	tnl_key client1 = ckey(1), client2 = ckey(2);

	if (peer_a == NULL || peer_b == NULL || (ctx = local_ctx()) == NULL)
		return;
	if (api.purge_orphan == NULL) {
		fails++;
		return;
	}
	req_durable.flags = TNL_OPEN_DURABLE;
	req_durable.cookie = 5;
	req_persist.flags = TNL_OPEN_DURABLE | TNL_OPEN_PERSIST;
	req_persist.cookie = 6;
	req_live.flags = TNL_OPEN_DURABLE;
	req_live.cookie = 7;
	EQ(p_open(peer_a, 0, &req_durable, NULL), TNL_OK);
	EQ(p_open(peer_a, 0, &req_persist, NULL), TNL_OK);
	EQ(p_open(peer_b, 0, &req_live, NULL), TNL_OK);
	peer_kill(peer_a);
	EXPECT(wait_orphan(ctx, 130, &open_list), "no orphan");
	EQ(any_purge_orphan(ctx, &client1, 99), TNL_NOT_FOUND);
	EQ(any_purge_orphan(ctx, &client2, 7), TNL_EXISTS);
	EQ(any_purge_orphan(ctx, &client1, 5), TNL_OK);
	EQ(any_purge_orphan(ctx, &client1, 5), TNL_NOT_FOUND);
	EQ(opens_of(ctx, 130, &open_list), TNL_NOT_FOUND);
	EQ(any_purge_orphan(ctx, &client1, 6), TNL_OK);
	EQ(opens_of(ctx, 131, &open_list), TNL_NOT_FOUND);
	EQ(reconnect(peer_b, 1, 5, &reconnect_res), TNL_NOT_FOUND);
	EQ(reconnect(peer_b, 1, 6, &reconnect_res), TNL_NOT_FOUND);
	EQ(opens_of(ctx, 132, &open_list), TNL_OK);
	EQ(open_list.n, 1);
	api.detach(ctx);
}

struct procs {
	int n, self, a_ok, b_ok, bad;
	pid_t pa, pb;
	uint32_t a_ctx;
};

static int proc_cb(const tnl_proc_info *proc_info, void *arg)
{
	struct procs *proc_list = arg;
	uint64_t now = (uint64_t)time(NULL);

	proc_list->n++;
	if (proc_info->attached > now + 2 || proc_info->attached + 600 < now ||
	    proc_info->contexts == 0)
		proc_list->bad++;
	if (proc_info->flags & TNL_PI_SELF)
		proc_list->self += proc_info->pid == getpid();
	if (proc_info->pid == proc_list->pa) {
		proc_list->a_ok = proc_info->owner_tag.len == 2 && memcmp(proc_info->owner_tag.data,
									  "pa", 2) == 0;
		proc_list->a_ctx = proc_info->contexts;
	}
	if (proc_info->pid == proc_list->pb)
		proc_list->b_ok = proc_info->owner_tag.len == 0;
	return 0;
}

/* S11.2: tnl_proc_forall() lists the attached owners with their tags and
 * contexts. */
void t_proc_list(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	struct procs proc_list;
	tnl_ctx *ctx;

	if (peer_a == NULL || peer_b == NULL || (ctx = local_ctx()) == NULL)
		return;
	EQ(p_owner_tag(peer_a, "pa", 2), TNL_OK);
	EQ(p_attach2(peer_a), 0);
	memset(&proc_list, 0, sizeof(proc_list));
	proc_list.pa = peer_a->pid;
	proc_list.pb = peer_b->pid;
	EQ(api.proc_forall(ctx, proc_cb, &proc_list), TNL_OK);
	EQ(proc_list.n, 3);
	EQ(proc_list.self, 1);
	EQ(proc_list.a_ok, 1);
	EQ(proc_list.a_ctx, 2);
	EQ(proc_list.b_ok, 1);
	EQ(proc_list.bad, 0);
	peer_kill(peer_b);
	sleep_ms(300);
	memset(&proc_list, 0, sizeof(proc_list));
	proc_list.pb = -1;
	EQ(api.proc_forall(ctx, proc_cb, &proc_list), TNL_OK);
	EQ(proc_list.n, 2);
	api.detach(ctx);
}

static int mode_of(const char *path)
{
	struct stat stat_buf;

	return stat(path, &stat_buf) == 0 && S_ISDIR(stat_buf.st_mode) ?
		(int)(stat_buf.st_mode & 07777) : -1;
}

/* S10.1: tnl_serve() makes what is missing and keeps a region of the same
 * layout. It makes only the region's own directory, with mode 0700. */
void t_serve(void)
{
	tnl_config cfg = {
		.size = sizeof(cfg), .max_files = 1 << 16, .max_procs = 512,
		.break_timeout_ms = 300,
	};
	tnl_config other = cfg;
	struct peer *peer_a = start();
	treq req = oreq(140, TNL_READ, SHARE_ALL);
	tnl_file_info file_info;
	tnl_fileid file = fid(140);
	char path[320], dir[300];
	mode_t old_umask;
	int fd;

	if (peer_a == NULL)
		return;
	EQ(p_open(peer_a, 0, &req, NULL), TNL_OK);
	EQ(api.serve(cur_region(), &cfg), 0);
	EQ(p_file_info(peer_a, &file, &file_info), TNL_OK);
	EQ(file_info.opens, 1);
	other.max_files = 1 << 17;
	EQ(api.serve(cur_region(), &other), -EEXIST);
	EQ(api.serve(cur_region(), NULL), -EEXIST);
	EQ(p_file_info(peer_a, &file, &file_info), TNL_OK);
	/* Size 0 is the first 24 bytes. A flag, or a set byte past the fields the
	 * library knows, is refused rather than dropped. */
	other = cfg;
	other.size = 0;
	EQ(api.serve(cur_region(), &other), 0);
	other = cfg;
	other.flags = 1;
	EQ(api.serve(cur_region(), &other), -EINVAL);
	{
		struct {
			tnl_config c;
			uint32_t more;
		} big = { .c = cfg, .more = 1 };

		big.c.size = sizeof(big);
		EQ(api.serve(cur_region(), &big.c), -E2BIG);
		big.more = 0;
		EQ(api.serve(cur_region(), &big.c), 0);
		big.c.size = 4097;
		EQ(api.serve(cur_region(), &big.c), -E2BIG);
	}
	/* tnl_serve() refuses a file that is not a region. */
	snprintf(path, sizeof(path), "%s/junk", region_dir);
	fd = open(path, O_CREAT | O_WRONLY, 0600);
	EXPECT(fd >= 0 && write(fd, "junk", 4) == 4, "junk file");
	if (fd >= 0)
		close(fd);
	EQ(api.serve(path, &cfg), -EEXIST);
	unlink(path);
	/* The directory gets mode 0700 whatever the umask. */
	snprintf(dir, sizeof(dir), "%s/sub", region_dir);
	snprintf(path, sizeof(path), "%s/r", dir);
	old_umask = umask(0277);
	EQ(api.serve(path, &cfg), 0);
	umask(old_umask);
	EQ(mode_of(dir), 0700);
	EQ(api.serve(path, &cfg), 0);
	api.shutdown(path);
	rmdir(dir);
	old_umask = umask(0);
	EQ(api.serve(path, &cfg), 0);
	umask(old_umask);
	EQ(mode_of(dir), 0700);
	api.shutdown(path);
	/* A directory that is there is kept, if S10.5 allows it. */
	EQ(api.serve(path, &cfg), 0);
	EQ(mode_of(dir), 0700);
	chmod(dir, 0770);
	EQ(api.serve(path, &cfg), -EPERM);
	EQ(mode_of(dir), 0770);
	chmod(dir, 0700);
	api.shutdown(path);
	rmdir(dir);
	/* tnl_serve() makes only the last component. */
	snprintf(path, sizeof(path), "%s/x/y/r", region_dir);
	EQ(api.serve(path, &cfg), -ENOENT);
	snprintf(dir, sizeof(dir), "%s/x", region_dir);
	EQ(mode_of(dir), -1);
	/* tnl_serve() refuses a parent that others may write, and another
	 * user's directory. */
	snprintf(dir, sizeof(dir), "%s/open", region_dir);
	mkdir(dir, 0700);
	chmod(dir, 0777);
	snprintf(path, sizeof(path), "%s/open/new/r", region_dir);
	EQ(api.serve(path, &cfg), -EPERM);
	snprintf(path, sizeof(path), "%s/open/new", region_dir);
	EQ(mode_of(path), -1);
	rmdir(dir);
	if (geteuid() == 0) {
		snprintf(dir, sizeof(dir), "%s/theirs", region_dir);
		mkdir(dir, 0700);
		EXPECT(chown(dir, 65534, 65534) == 0, "chown");
		snprintf(path, sizeof(path), "%s/theirs/r", region_dir);
		EQ(api.serve(path, &cfg), -EPERM);
		rmdir(dir);
	} else {
		skip("another user's directory needs root");
	}
	/* tnl_attach() makes nothing. */
	{
		tnl_ctx *ctx = NULL;

		snprintf(path, sizeof(path), "%s/none/r", region_dir);
		EQ(api.attach(path, &ctx), -ENOENT);
		snprintf(dir, sizeof(dir), "%s/none", region_dir);
		EQ(mode_of(dir), -1);
	}
}
