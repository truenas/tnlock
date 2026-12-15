/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* tnl_conform's tests of durable opens, orphans and reconnects (S6). */
#define _GNU_SOURCE
#include <errno.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "conform.h"

/* S6.2, S6.3 (MS-SMB2 3.3.4.7), S1.6: an open purges orphans in its way. */
void t_orphan_purge(void)
{
	struct peer *peer_a = start(), *peer_a2 = start(), *peer_b = start();
	treq req_a = lreq(30, TNL_READ | TNL_WRITE, TNL_READ, 1, CACHE_ALL);
	treq req2 = lreq(31, TNL_READ, TNL_READ, 2, CACHE_READ_HANDLE);
	treq req3 = lreq(32, TNL_READ, SHARE_ALL, 3, CACHE_READ_HANDLE);
	treq req_b = oreq(30, TNL_READ, SHARE_ALL), req_b2 = oreq(31, TNL_WRITE, SHARE_ALL);
	treq req_b3 = lreq(32, TNL_READ, SHARE_ALL, 5, TNL_CACHE_READ);
	tnl_open_res res;
	tnl_reconnect_res reconnect_res;
	int status;

	if (peer_a == NULL || peer_a2 == NULL || peer_b == NULL)
		return;
	req_a.flags = TNL_OPEN_DURABLE;
	req_a.cookie = 9;
	EQ(p_open(peer_a, 0, &req_a, &res), TNL_OK);
	req3.flags = TNL_OPEN_DURABLE;
	req3.cookie = 11;
	EQ(p_open(peer_a, 0, &req3, &res), TNL_OK);
	req2.flags = TNL_OPEN_DURABLE;
	req2.cookie = 10;
	EQ(p_open(peer_a2, 0, &req2, &res), TNL_OK);
	peer_kill(peer_a);
	peer_kill(peer_a2);
	EQ(open_until(peer_b, &req_b, &res, TNL_OK, 2000), TNL_OK);
	EQ(reconnect(peer_b, 1, 9, &reconnect_res), TNL_NOT_FOUND);
	EQ(open_until(peer_b, &req_b2, &res, TNL_OK, 2000), TNL_OK);
	EQ(reconnect(peer_b, 2, 10, &reconnect_res), TNL_NOT_FOUND);
	EQ(p_open(peer_b, 0, &req_b3, &res), TNL_OK);
	EQ(res.granted, TNL_CACHE_READ);
	WAIT_UNTIL(2000, (status = reconnect(peer_b, 3, 11, &reconnect_res)) == TNL_OK);
	EQ(status, TNL_OK);
	EQ(reconnect_res.granted, CACHE_READ_HANDLE);
}

/* S6.3, S4.7, S5.1, S7.6 (MS-SMB2 3.3.4.7): the breaks of tnl_break(), a
 * lock and a delete purge orphans too. */
void t_orphan_purge_ops(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req;
	tnl_open_res res_a, res_b;
	tnl_reconnect_res reconnect_res;
	tnl_lock_req lock;
	tnl_fileid file = fid(36);
	tnl_file_info file_info;
	uint64_t token;

	if (peer_a == NULL || peer_b == NULL)
		return;
	for (uint64_t i = 0; i < 4; i++) {
		req = lreq(33 + i, TNL_READ, SHARE_ALL, 4 + i, CACHE_READ_HANDLE);
		req.flags = TNL_OPEN_DURABLE;
		req.cookie = 12 + i;
		EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
		EQ(res_a.granted, CACHE_READ_HANDLE);
		lock = lk(res_a.handle, 0, 10, TNL_LK_EXCL);
		if (i == 2)
			EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	}
	p_detach(peer_a);
	req = oreq(33, TNL_READ | TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	EQ(orphans(peer_b, 33), 1);
	EQ(p_break(peer_b, res_b.handle, TNL_BREAK_DATA, &token), TNL_OK);
	EQ(orphans(peer_b, 33), 0);
	req = oreq(34, TNL_READ | TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	EQ(p_break(peer_b, res_b.handle, TNL_BREAK_ATTR, &token), TNL_OK);
	EQ(orphans(peer_b, 34), 1);
	EQ(p_break(peer_b, res_b.handle, TNL_BREAK_NAME, &token), TNL_OK);
	EQ(orphans(peer_b, 34), 0);
	req = oreq(35, TNL_READ | TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	EQ(p_io_check(peer_b, res_b.handle, res_b.handle, 0, 10, 1), TNL_LOCK_CONFLICT);
	lock = lk(res_b.handle, 5, 1, TNL_LK_EXCL);
	EQ(p_lock(peer_b, &lock, &token), TNL_OK);
	EQ(orphans(peer_b, 35), 0);
	req = oreq(36, TNL_READ | TNL_DELETE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	EQ(p_set_delete_tok(peer_b, res_b.handle, 1, &token), TNL_OK);
	EQ(p_file_info(peer_b, &file, &file_info), TNL_OK);
	EQ(file_info.orphans, 0);
	EQ(file_info.flags, TNL_FILE_DELETE_PENDING);
	for (uint64_t i = 0; i < 4; i++)
		EQ(reconnect(peer_b, 4 + i, 12 + i, &reconnect_res), TNL_NOT_FOUND);
}

/* S3.4 step 4, S6.3 (MS-FSA 2.1.5.1.2, MS-SMB2 3.3.4.7): an open that
 * fails with a sharing violation still purges the orphans whose grant
 * holds handle caching, but not a persistent one. The persistent one's
 * lease breaks, and the open waits for the break's timeout before it gets
 * the violation. */
void t_orphan_violation(void)
{
	struct peer *peer_a = start(), *peer_c = start(), *peer_d = start();
	tnl_open_req local = { .kind = TNL_KIND_LOCAL, .file = fid(38) };
	treq req;
	tnl_open_res res;
	tnl_reconnect_res reconnect_res;

	if (peer_a == NULL || peer_c == NULL || peer_d == NULL)
		return;
	req = lreq(37, TNL_READ, SHARE_ALL, 9, CACHE_READ_HANDLE);
	req.flags = TNL_OPEN_DURABLE;
	req.cookie = 16;
	EQ(p_open(peer_a, 0, &req, &res), TNL_OK);
	req = lreq(38, TNL_READ, SHARE_ALL, 10, CACHE_READ_HANDLE);
	req.flags = TNL_OPEN_DURABLE | TNL_OPEN_PERSIST;
	req.cookie = 17;
	req.break_ms = 300;
	EQ(p_open(peer_a, 0, &req, &res), TNL_OK);
	req = oreq(37, TNL_READ, TNL_READ);
	EQ(p_open(peer_c, 0, &req, &res), TNL_OK);
	req = oreq(38, TNL_READ, TNL_READ);
	EQ(p_open(peer_c, 0, &req, &res), TNL_OK);
	p_detach(peer_a);
	EQ(orphans(peer_d, 37), 1);
	req = oreq(37, TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_d, 0, &req, &res), TNL_SHARING_VIOLATION);
	EQ(orphans(peer_d, 37), 0);
	EQ(reconnect(peer_d, 9, 16, &reconnect_res), TNL_NOT_FOUND);
	/* An SMB2 open of file 38 is unavailable while its persistent orphan
	 * waits (S3.4 step 3). A LOCAL open meets the violation there, once
	 * the break of the orphan's handle caching times out. */
	req = oreq(38, TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_d, 0, &req, &res), TNL_UNAVAILABLE);
	local.args.local.access = TNL_WRITE;
	EQ(p_open_t(peer_d, 0, &local, &res), TNL_BREAK_PENDING);
	WAIT_UNTIL(3000, p_open_t(peer_d, 0, &local, &res) != TNL_BREAK_PENDING);
	EQ(p_open_t(peer_d, 0, &local, &res), TNL_SHARING_VIOLATION);
	EQ(orphans(peer_d, 38), 1);
}

/* S6.2 (MS-SMB2 3.3.7.1): at the owner's end, a durable open becomes an
 * orphan when it is persistent, or when its grant holds handle caching and
 * is not in a break. */
void t_orphan_which(void)
{
	struct peer *peer_a = start(), *peer_b = start(), *peer_c = start(), *peer_d = start();
	treq req;
	tnl_open_res res_a, res_b, res_c, res_d;
	tnl_reconnect_res reconnect_res;
	tnl_lock_req lock;

	if (peer_a == NULL || peer_b == NULL || peer_c == NULL || peer_d == NULL)
		return;
	/* File 75 has no grant, 76 has read caching, 77 has read and handle
	 * caching, and 78 has read, write and handle caching. */
	req = oreq(75, TNL_READ, SHARE_ALL);
	req.client = ckey(11);
	req.flags = TNL_OPEN_DURABLE;
	req.cookie = 101;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req = lreq(76, TNL_READ, SHARE_ALL, 12, TNL_CACHE_READ);
	req.flags = TNL_OPEN_DURABLE;
	req.cookie = 102;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req = lreq(77, TNL_READ, SHARE_ALL, 13, CACHE_READ_HANDLE);
	req.flags = TNL_OPEN_DURABLE;
	req.cookie = 103;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req = lreq(78, TNL_READ | TNL_WRITE, SHARE_ALL, 14, CACHE_ALL);
	req.flags = TNL_OPEN_DURABLE;
	req.cookie = 104;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	/* File 79 has a break from read, write and handle caching to read and
	 * handle caching, and 80 has one from read and handle caching to read
	 * caching. Both close because a lease in a break is not Held
	 * (MS-SMB2 3.3.7.1). */
	req = lreq(79, TNL_READ | TNL_WRITE, SHARE_ALL, 15, CACHE_ALL);
	req.flags = TNL_OPEN_DURABLE;
	req.cookie = 105;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req = lreq(79, TNL_READ, SHARE_ALL, 2, TNL_CACHE_READ);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_BREAK_PENDING);
	req = lreq(80, TNL_READ, SHARE_ALL, 16, CACHE_READ_HANDLE);
	req.flags = TNL_OPEN_DURABLE;
	req.cookie = 106;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req = oreq(80, TNL_READ, SHARE_ALL);
	req.flags = T_BREAK_HANDLE;
	EQ(p_open(peer_c, 0, &req, &res_c), TNL_BREAK_PENDING);
	/* File 81 has a persistent open without a grant, 82 has read and
	 * handle caching without a durable open, and 83 has a lock. */
	req = oreq(81, TNL_READ, SHARE_ALL);
	req.client = ckey(17);
	req.flags = TNL_OPEN_DURABLE | TNL_OPEN_PERSIST;
	req.cookie = 107;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req = lreq(82, TNL_READ, SHARE_ALL, 18, CACHE_READ_HANDLE);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req = oreq(83, TNL_READ | TNL_WRITE, SHARE_ALL);
	req.client = ckey(19);
	req.flags = TNL_OPEN_DURABLE;
	req.cookie = 109;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	lock = lk(res_a.handle, 0, 10, TNL_LK_EXCL);
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	p_detach(peer_a);
	EQ(orphans(peer_d, 75), 0);
	EQ(orphans(peer_d, 76), 0);
	EQ(orphans(peer_d, 77), 1);
	EQ(orphans(peer_d, 78), 1);
	EQ(orphans(peer_d, 79), 0);
	EQ(orphans(peer_d, 80), 0);
	EQ(orphans(peer_d, 81), 1);
	EQ(orphans(peer_d, 82), 0);
	EQ(orphans(peer_d, 83), 0);
	req = oreq(83, TNL_READ | TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_d, 0, &req, &res_d), TNL_OK);
	lock = lk(res_d.handle, 0, 10, TNL_LK_EXCL);
	EQ(p_lock(peer_d, &lock, NULL), TNL_OK);
	EQ(reconnect(peer_d, 11, 101, &reconnect_res), TNL_NOT_FOUND);
	EQ(reconnect(peer_d, 12, 102, &reconnect_res), TNL_NOT_FOUND);
	EQ(reconnect(peer_d, 15, 105, &reconnect_res), TNL_NOT_FOUND);
	EQ(reconnect(peer_d, 16, 106, &reconnect_res), TNL_NOT_FOUND);
	EQ(reconnect(peer_d, 19, 109, &reconnect_res), TNL_NOT_FOUND);
	EQ(reconnect(peer_d, 13, 103, &reconnect_res), TNL_OK);
	EQ(reconnect_res.granted, CACHE_READ_HANDLE);
	EQ(reconnect(peer_d, 14, 104, &reconnect_res), TNL_OK);
	EQ(reconnect_res.granted, CACHE_ALL);
	EQ(reconnect(peer_d, 17, 107, &reconnect_res), TNL_OK);
	EQ(reconnect_res.granted, 0);
	/* The grant of 80 went with its open, so its waiter goes on. */
	EXPECT(wait_retry(peer_c, res_c.token, 2000), "no retry");
	req = oreq(80, TNL_READ, SHARE_ALL);
	req.flags = T_BREAK_HANDLE;
	EQ(p_open(peer_c, 0, &req, &res_c), TNL_OK);
}

/* S6.2 (MS-SMB2 3.3.7.1): a durable open whose lease is in a break when
 * its owner ends does not become an orphan. It closes, and its waiter goes
 * on. */
void t_durable_open_in_a_break_closes(void)
{
	struct peer *peer_a = start(), *peer_b = start(), *peer_d = start();
	treq req, req_b = lreq(84, TNL_READ, SHARE_ALL, 2, TNL_CACHE_READ);
	tnl_open_res res_a, res_b;
	tnl_reconnect_res reconnect_res;

	if (peer_a == NULL || peer_b == NULL || peer_d == NULL)
		return;
	req = lreq(84, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
	req.flags = TNL_OPEN_DURABLE;
	req.cookie = 42;
	req.break_ms = 500;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_BREAK_PENDING);
	p_detach(peer_a);
	EQ(orphans_used(peer_d, 84), 0);
	EQ(reconnect(peer_d, 1, 42, &reconnect_res), TNL_NOT_FOUND);
	EXPECT(wait_retry(peer_b, res_b.token, 2000), "no retry");
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_OK);
	EQ(res_b.granted, TNL_CACHE_READ);
}

/* S6.1, S6.4 (MS-SMB2 3.3.5.9.7), S6.5: a cookie is unique per client,
 * and a reconnect needs the orphan's client and cookie. It gives back the
 * orphan's grant, epoch and blob. */
void t_reconnect(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req_a = lreq(32, TNL_READ | TNL_WRITE, TNL_READ, 1, CACHE_ALL);
	treq req_duplicate = oreq(33, TNL_READ, SHARE_ALL);
	tnl_open_res res;
	tnl_reconnect_res reconnect_res, reconnect_res2;
	tnl_key client1 = ckey(1), client2 = ckey(2);
	char blob[TNL_BLOB_MAX] = { 0 };
	int status;

	if (peer_a == NULL || peer_b == NULL)
		return;
	req_a.flags = TNL_OPEN_DURABLE;
	req_a.cookie = 11;
	req_a.blob = "hello-durable";
	req_a.blob_len = 13;
	EQ(p_open(peer_a, 0, &req_a, &res), TNL_OK);
	req_duplicate.client = client1;
	req_duplicate.flags = TNL_OPEN_DURABLE;
	req_duplicate.cookie = 11;
	EQ(p_open(peer_a, 0, &req_duplicate, &res), TNL_EXISTS);
	EQ(p_reconnect(peer_b, &client1, 11, NULL, &reconnect_res, blob), TNL_EXISTS);
	peer_kill(peer_a);
	WAIT_UNTIL(2000, orphans(peer_b, 32) == 1);
	EQ(p_reconnect(peer_b, &client2, 11, NULL, &reconnect_res2, blob), TNL_NOT_FOUND);
	WAIT_UNTIL(2000, (status = p_reconnect(peer_b, &client1, 11, NULL, &reconnect_res,
						 blob)) == TNL_OK);
	EQ(status, TNL_OK);
	if (status != TNL_OK)
		return;
	EQ(reconnect_res.file.ino, 32);
	EQ(reconnect_res.granted, CACHE_ALL);
	EQ(reconnect_res.epoch, 1);
	EQ(reconnect_res.flags, 0);
	EQ(reconnect_res.blob_len, 13);
	EXPECT(memcmp(blob, "hello-durable", 13) == 0, "blob differs");
	EXPECT(reconnect_res.handle != 0, "no handle");
	EQ(p_close(peer_b, 0, reconnect_res.handle, NULL), TNL_OK);
	EQ(p_reconnect(peer_b, &client1, 11, NULL, &reconnect_res, blob), TNL_NOT_FOUND);
	EQ(p_reconnect(peer_b, &client1, 12345, NULL, &reconnect_res, blob), TNL_NOT_FOUND);
}

/* Fills res as a caller's result might be after an earlier call, by a
 * caller that keeps no owner data. */
static void stale(tnl_reconnect_res *res, void *blob, uint32_t len)
{
	memset(res, 0xa5, sizeof(*res));
	res->blob = blob;
	res->blob_len = len;
	res->owner_data = NULL;
}

static int no_result(const tnl_reconnect_res *res)
{
	return res->handle == 0 && res->file.fsid == 0 && res->file.ino == 0 &&
	       res->file.gen == 0 && res->file.stream == 0 && res->granted == 0 &&
	       res->epoch == 0 && res->break_to == 0 && res->flags == 0;
}

/* S1.4, S6.4: a tnl_open() or tnl_reconnect() that fails gives handle 0,
 * and a tnl_close() that fails gives no flags, whatever the caller's
 * result held from an earlier call. This holds in a forked child too
 * (S1.3). A reconnect whose blob does not fit gives TNL_TOO_BIG and the
 * blob's size. */
void t_no_handle(void)
{
	struct peer *peer_a = start();
	treq req = lreq(36, TNL_READ | TNL_WRITE, SHARE_ALL, 7, CACHE_ALL);
	treq invalid = oreq(37, TNL_READ, SHARE_ALL);
	tnl_fileid file = fid(36);
	tnl_key client7 = ckey(7);
	tnl_reconnect_res reconnect_res;
	tnl_open_res res;
	tnl_close_res close_res = { 0 };
	tnl_ctx *ctx = NULL;
	char small[4], big[TNL_BLOB_MAX];
	pid_t child;
	int status, wait_status = -1;

	if (peer_a == NULL)
		return;
	req.flags = TNL_OPEN_DURABLE;
	req.cookie = 70;
	req.blob = "hello-durable";
	req.blob_len = 13;
	EQ(p_open(peer_a, 0, &req, &res), TNL_OK);
	status = api.attach(cur_region(), &ctx);
	EQ(status, 0);
	if (status != 0)
		return;
	/* This open is refused before it starts. */
	invalid.blob_len = 4;
	memset(&res, 0xa5, sizeof(res));
	EQ(api_open(ctx, &invalid, &res), TNL_INVALID);
	EQ(res.handle, 0);
	/* The first reconnect finds the open live, and the second finds no
	 * such cookie. */
	stale(&reconnect_res, big, sizeof(big));
	EQ(any_reconnect(ctx, &client7, 70, &reconnect_res), TNL_EXISTS);
	EXPECT(no_result(&reconnect_res), "TNL_EXISTS left handle %#llx",
	       (unsigned long long)reconnect_res.handle);
	stale(&reconnect_res, big, sizeof(big));
	EQ(any_reconnect(ctx, &client7, 71, &reconnect_res), TNL_NOT_FOUND);
	EXPECT(no_result(&reconnect_res), "TNL_NOT_FOUND left handle %#llx",
	       (unsigned long long)reconnect_res.handle);
	/* A forked child calls on its parent's context. */
	child = fork();
	if (child == 0) {
		int bad = 0;

		memset(&res, 0xa5, sizeof(res));
		bad |= api_open(ctx, &req, &res) != -ESTALE || res.handle != 0;
		memset(&close_res, 0xa5, sizeof(close_res));
		bad |= api.close(ctx, 1, &close_res) != -ESTALE || close_res.flags != 0;
		stale(&reconnect_res, big, sizeof(big));
		bad |= any_reconnect(ctx, &client7, 70, &reconnect_res) != -ESTALE ||
		       !no_result(&reconnect_res);
		_exit(bad);
	}
	waitpid(child, &wait_status, 0);
	EXPECT(wait_status == 0, "a forked child's failed call left a result (status %#x)",
	       wait_status);
	/* The orphan's blob does not fit the small buffer. */
	peer_kill(peer_a);
	ctx_orphans_until(ctx, &file, 1, 2000, 0);
	stale(&reconnect_res, small, sizeof(small));
	EQ(any_reconnect(ctx, &client7, 70, &reconnect_res), TNL_TOO_BIG);
	EQ(reconnect_res.blob_len, 13);
	EXPECT(no_result(&reconnect_res), "TNL_TOO_BIG left handle %#llx",
	       (unsigned long long)reconnect_res.handle);
	/* That reconnect left the orphan as it was. */
	stale(&reconnect_res, big, sizeof(big));
	EQ(any_reconnect(ctx, &client7, 70, &reconnect_res), TNL_OK);
	EXPECT(reconnect_res.handle != 0 && reconnect_res.file.ino == 36 &&
	       reconnect_res.blob_len == 13,
	       "handle %#llx, file %llu, blob %u",
	       (unsigned long long)reconnect_res.handle,
	       (unsigned long long)reconnect_res.file.ino, reconnect_res.blob_len);
	if (reconnect_res.handle != 0)
		EQ(api.close(ctx, reconnect_res.handle, NULL), TNL_OK);
	api.detach(ctx);
}

struct owner_seen {
	int mine;	/* opens with "own" */
	int orphans;	/* orphans with "slot 3 seq 9" */
	int other;
};

static int owner_cb(const tnl_open_info *open_info, void *arg)
{
	struct owner_seen *seen = arg;
	const tnl_datum *data = &open_info->owner_data;

	if (data->len == 3 && memcmp(data->data, "own", 3) == 0 &&
	    !(open_info->info & TNL_OI_ORPHAN))
		seen->mine++;
	else if (data->len == 12 && memcmp(data->data, "slot 3 seq 9", 12) == 0 &&
		 (open_info->info & TNL_OI_ORPHAN))
		seen->orphans++;
	else
		seen->other++;
	return 0;
}

/* S6.5: an open keeps owner data apart from its blob. An orphan keeps it,
 * tnl_orphan_get() and tnl_reconnect() give it back as they give the blob
 * (S6.4), and listings show it (S11.2). */
void t_owner_data(void)
{
	struct peer *peer_a = start();
	treq req = oreq(38, TNL_READ, SHARE_ALL);
	tnl_open_req io = {
		.kind = TNL_KIND_LOCAL, .flags = TNL_OPEN_IO, .file = fid(38),
		.args.local = { .access = TNL_READ, .len = 10 },
		.owner_data = { .data = "own", .len = 3 },
	};
	tnl_fileid file = fid(38);
	tnl_key client9 = ckey(9);
	tnl_reconnect_res reconnect_res;
	tnl_open_res res, own_res;
	struct owner_seen seen = { 0 };
	tnl_ctx *ctx = NULL;
	char blob[16], owner[TNL_OWNER_DATA_MAX + 1], small[4];
	uint32_t len, owner_len;

	if (peer_a == NULL)
		return;
	if ((ctx = own_ctx(api.orphan_get != NULL && api.file_opens != NULL,
			   "tnl_orphan_get and tnl_file_opens")) == NULL)
		return;
	/* Owner data past its maximum, or a NULL pointer with a length, is
	 * refused, and so is owner data with an I/O open (S3.7). */
	memset(owner, 'o', sizeof(owner));
	req.owner_data = owner;
	req.owner_data_len = TNL_OWNER_DATA_MAX + 1;
	memset(&res, 0xa5, sizeof(res));
	EQ(api_open(ctx, &req, &res), TNL_INVALID);
	EQ(res.handle, 0);
	req.owner_data = NULL;
	req.owner_data_len = 4;
	EQ(api_open(ctx, &req, &res), TNL_INVALID);
	EQ(api.open(ctx, &io, &res), TNL_INVALID);
	/* Owner data of the largest size is taken. */
	req.owner_data = owner;
	req.owner_data_len = TNL_OWNER_DATA_MAX;
	EQ(api_open(ctx, &req, &res), TNL_OK);
	EQ(api.close(ctx, res.handle, NULL), TNL_OK);
	/* A durable open with a blob and owner data leaves an orphan with
	 * both, and an open with owner data alone keeps it too. */
	req.client = client9;
	req.flags = TNL_OPEN_DURABLE | TNL_OPEN_PERSIST;
	req.cookie = 80;
	req.blob = "record";
	req.blob_len = 6;
	req.owner_data = "slot 3 seq 9";
	req.owner_data_len = 12;
	EQ(p_open(peer_a, 0, &req, &res), TNL_OK);
	req = oreq(38, TNL_READ, SHARE_ALL);
	req.owner_data = "own";
	req.owner_data_len = 3;
	EQ(api_open(ctx, &req, &own_res), TNL_OK);
	peer_kill(peer_a);
	EQ(ctx_orphans_until(ctx, &file, 1, 2000, 0), 1);
	EQ(api.file_opens(ctx, &file, owner_cb, &seen), TNL_OK);
	EXPECT(seen.mine == 1 && seen.orphans == 1 && seen.other == 0,
	       "listing: %d own, %d orphans, %d others", seen.mine, seen.orphans, seen.other);
	EQ(api.close(ctx, own_res.handle, NULL), TNL_OK);
	/* A buffer too small for either gives both sizes and copies nothing. */
	len = sizeof(blob);
	owner_len = sizeof(small);
	EQ(api.orphan_get(ctx, TNL_KIND_SMB2, &client9, 80, blob, &len, small, &owner_len),
	   TNL_TOO_BIG);
	EXPECT(len == 6 && owner_len == 12, "sizes %u and %u, want 6 and 12", len, owner_len);
	len = sizeof(blob);
	owner_len = sizeof(owner);
	EQ(api.orphan_get(ctx, TNL_KIND_SMB2, &client9, 80, blob, &len, owner, &owner_len),
	   TNL_OK);
	EXPECT(len == 6 && memcmp(blob, "record", 6) == 0 && owner_len == 12 &&
	       memcmp(owner, "slot 3 seq 9", 12) == 0, "the orphan's blob and owner data");
	/* A NULL owner_len asks for no owner data. */
	len = sizeof(blob);
	EQ(api.orphan_get(ctx, TNL_KIND_SMB2, &client9, 80, NULL, &len, NULL, NULL), TNL_OK);
	EQ(len, 6);
	/* A reconnect whose owner data buffer is too small leaves the orphan,
	 * and one with room takes back the blob and the owner data. */
	memset(&reconnect_res, 0, sizeof(reconnect_res));
	reconnect_res.blob = blob;
	reconnect_res.blob_len = sizeof(blob);
	reconnect_res.owner_data = small;
	reconnect_res.owner_len = sizeof(small);
	EQ(api.reconnect(ctx, TNL_KIND_SMB2, &client9, 80, NULL, &reconnect_res), TNL_TOO_BIG);
	EXPECT(reconnect_res.handle == 0 && reconnect_res.blob_len == 6 &&
	       reconnect_res.owner_len == 12, "TNL_TOO_BIG gave handle %#llx, sizes %u and %u",
	       (unsigned long long)reconnect_res.handle, reconnect_res.blob_len,
	       reconnect_res.owner_len);
	memset(owner, 0, sizeof(owner));
	reconnect_res.blob_len = sizeof(blob);
	reconnect_res.owner_data = owner;
	reconnect_res.owner_len = sizeof(owner);
	EQ(api.reconnect(ctx, TNL_KIND_SMB2, &client9, 80, NULL, &reconnect_res), TNL_OK);
	EXPECT(reconnect_res.blob_len == 6 && reconnect_res.owner_len == 12 &&
	       memcmp(owner, "slot 3 seq 9", 12) == 0, "the reconnect's owner data");
	if (reconnect_res.handle != 0)
		EQ(api.close(ctx, reconnect_res.handle, NULL), TNL_OK);
	api.detach(ctx);
}

struct owner_lens {
	int opens;
	uint64_t bytes;
};

static int owner_lens_cb(const tnl_open_info *open_info, void *arg)
{
	struct owner_lens *lens = arg;

	lens->opens++;
	lens->bytes += open_info->owner_data.len;
	return 0;
}

/* S6.4, S6.5: a reconnect may give the open new owner data, and its result
 * still gives the orphan's. The orphan that the reconnecting process leaves
 * keeps the new owner data, and a reconnect without any keeps it. Empty
 * owner data clears it. Owner data past its maximum, or a NULL pointer with
 * a length, is refused and leaves the orphan. */
void t_reconnect_owner_data(void)
{
	struct peer *peer_a = start(), *peer_b = start(), *peer_c = start();
	treq req = oreq(39, TNL_READ, SHARE_ALL);
	tnl_fileid file = fid(39);
	tnl_key client10 = ckey(10);
	tnl_datum new_owner = { .data = "reconnect 2", .len = 11 };
	tnl_reconnect_res reconnect_res;
	tnl_open_res res;
	struct owner_lens lens = { 0 };
	tnl_ctx *ctx = NULL;
	char blob[16], owner[TNL_OWNER_DATA_MAX + 1];
	uint32_t len, owner_len;

	if (peer_a == NULL || peer_b == NULL || peer_c == NULL)
		return;
	if ((ctx = own_ctx(api.orphan_get != NULL && api.file_opens != NULL,
			   "tnl_orphan_get and tnl_file_opens")) == NULL)
		return;
	req.client = client10;
	req.flags = TNL_OPEN_DURABLE | TNL_OPEN_PERSIST;
	req.cookie = 82;
	req.blob = "record";
	req.blob_len = 6;
	req.owner_data = "open 1";
	req.owner_data_len = 6;
	EQ(p_open(peer_a, 0, &req, &res), TNL_OK);
	peer_kill(peer_a);
	EQ(ctx_orphans_until(ctx, &file, 1, 2000, 0), 1);
	/* Owner data past its maximum, or a NULL pointer with a length, is
	 * refused, and the orphan stays. */
	memset(owner, 'o', sizeof(owner));
	memset(&reconnect_res, 0, sizeof(reconnect_res));
	EQ(api.reconnect(ctx, TNL_KIND_SMB2, &client10, 82,
			 &(tnl_datum){ .data = owner, .len = TNL_OWNER_DATA_MAX + 1 },
			 &reconnect_res), TNL_INVALID);
	EQ(reconnect_res.handle, 0);
	EQ(api.reconnect(ctx, TNL_KIND_SMB2, &client10, 82, &(tnl_datum){ .data = NULL, .len = 4 },
			 &reconnect_res), TNL_INVALID);
	/* peer_b takes the orphan back with new owner data. The result gives
	 * the orphan's blob and the size of its owner data. */
	EQ(p_reconnect(peer_b, &client10, 82, &new_owner, &reconnect_res, blob), TNL_OK);
	EXPECT(reconnect_res.blob_len == 6 && memcmp(blob, "record", 6) == 0 &&
	       reconnect_res.owner_len == 6, "the reconnect gave a blob of %u and owner data of %u",
	       reconnect_res.blob_len, reconnect_res.owner_len);
	peer_kill(peer_b);
	EQ(ctx_orphans_until(ctx, &file, 1, 2000, 0), 1);
	len = sizeof(blob);
	owner_len = sizeof(owner);
	EQ(api.orphan_get(ctx, TNL_KIND_SMB2, &client10, 82, blob, &len, owner, &owner_len),
	   TNL_OK);
	EXPECT(len == 6 && memcmp(blob, "record", 6) == 0 && owner_len == 11 &&
	       memcmp(owner, "reconnect 2", 11) == 0, "the orphan's blob and new owner data");
	/* A reconnect without new owner data keeps it. */
	EQ(p_reconnect(peer_c, &client10, 82, NULL, &reconnect_res, NULL), TNL_OK);
	peer_kill(peer_c);
	EQ(ctx_orphans_until(ctx, &file, 1, 2000, 0), 1);
	len = sizeof(blob);
	owner_len = sizeof(owner);
	EQ(api.orphan_get(ctx, TNL_KIND_SMB2, &client10, 82, blob, &len, owner, &owner_len),
	   TNL_OK);
	EXPECT(owner_len == 11 && memcmp(owner, "reconnect 2", 11) == 0,
	       "a reconnect without new owner data kept %u bytes", owner_len);
	/* Empty owner data clears it, and the result still gives the old. */
	memset(owner, 0, sizeof(owner));
	memset(&reconnect_res, 0, sizeof(reconnect_res));
	reconnect_res.owner_data = owner;
	reconnect_res.owner_len = sizeof(owner);
	EQ(api.reconnect(ctx, TNL_KIND_SMB2, &client10, 82, &(tnl_datum){ .data = NULL, .len = 0 },
			 &reconnect_res), TNL_OK);
	EXPECT(reconnect_res.owner_len == 11 && memcmp(owner, "reconnect 2", 11) == 0,
	       "the reconnect gave %u bytes of owner data", reconnect_res.owner_len);
	EQ(api.file_opens(ctx, &file, owner_lens_cb, &lens), TNL_OK);
	EXPECT(lens.opens == 1 && lens.bytes == 0,
	       "listing: %d opens with %llu bytes of owner data", lens.opens,
	       (unsigned long long)lens.bytes);
	if (reconnect_res.handle != 0)
		EQ(api.close(ctx, reconnect_res.handle, NULL), TNL_OK);
	api.detach(ctx);
}

/* S6.2, S6.4 (MS-SMB2 3.3.5.9.12): a context that reconnects an open whose
 * lease is in a break and has lost its home becomes the new home and gets
 * the break again. */
void t_reconnect_breaking(void)
{
	struct peer *peer_a = start(), *peer_b = start(), *peer_d = start();
	treq req_a = lreq(85, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
	treq req_b = lreq(85, TNL_READ, SHARE_ALL, 2, TNL_CACHE_READ);
	tnl_open_res res_a, res_b;
	tnl_reconnect_res reconnect_res;
	tnl_event event;

	if (peer_a == NULL || peer_b == NULL || peer_d == NULL)
		return;
	/* The open is persistent because a durable open alone would close in a
	 * break (S6.2). */
	req_a.flags = TNL_OPEN_DURABLE | TNL_OPEN_PERSIST;
	req_a.cookie = 41;
	EQ(p_open(peer_a, 0, &req_a, &res_a), TNL_OK);
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_a, 85, &event, 2000), "no break");
	EQ(event.epoch, 2);
	p_detach(peer_a);
	EQ(orphans(peer_d, 85), 1);
	EQ(reconnect(peer_d, 1, 41, &reconnect_res), TNL_OK);
	EXPECT(reconnect_res.handle != 0, "no handle");
	EQ(reconnect_res.granted, CACHE_ALL);
	EQ(reconnect_res.epoch, 2);
	EQ(reconnect_res.flags & TNL_RECONNECT_BREAKING, TNL_RECONNECT_BREAKING);
	EQ(reconnect_res.break_to, CACHE_READ_HANDLE);
	EXPECT(wait_break(peer_d, 85, &event, 2000), "no break sent again");
	EQ(event.from, CACHE_ALL);
	EQ(event.to, CACHE_READ_HANDLE);
	EQ(event.epoch, 2);
	EQ(event.flags & TNL_EVF_ACK, TNL_EVF_ACK);
	EQ(ack(peer_d, 85, 1, CACHE_READ_HANDLE), TNL_OK);
	EXPECT(wait_retry(peer_b, res_b.token, 2000), "no retry");
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_OK);
	EQ(res_b.granted, TNL_CACHE_READ);
}

/* S6.3 (MS-SMB2 3.3.6.2), S1.6: an orphan expires after durable_ms. */
void t_orphan_expiry(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req_a = lreq(34, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE);
	tnl_open_res res;
	tnl_reconnect_res reconnect_res;
	uint64_t end, seen = 0, gone = 0;

	if (peer_a == NULL || peer_b == NULL)
		return;
	req_a.flags = TNL_OPEN_DURABLE;
	req_a.cookie = 12;
	req_a.durable_ms = 600;
	EQ(p_open(peer_a, 0, &req_a, &res), TNL_OK);
	peer_kill(peer_a);
	end = now_ms() + 4000;
	while (gone == 0 && now_ms() < end) {
		int count = orphans_used(peer_b, 34);

		if (count == 1 && seen == 0)
			seen = now_ms();
		if (count == 0 && seen != 0)
			gone = now_ms();
		sleep_ms(20);
	}
	EXPECT(seen != 0, "never an orphan");
	EXPECT(gone != 0, "did not expire");
	/* durable_ms is 600, and `seen` is within one poll of the orphan's
	 * start. */
	EXPECT(seen != 0 && gone >= seen + 500, "expired after %lld ms",
	       (long long)(gone - seen));
	EQ(reconnect(peer_b, 1, 12, &reconnect_res), TNL_NOT_FOUND);
}

/* S6.2-S6.4: an orphan keeps its locks until a purge, and a reconnect
 * takes them over with their owners. */
void t_orphan_locks(void)
{
	struct peer *peer_a = start(), *peer_a2 = start(), *peer_b = start(), *peer_c = start();
	treq req = lreq(90, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_READ_HANDLE);
	treq req_excl = oreq(91, TNL_READ | TNL_WRITE, 0);
	tnl_open_res res_a, res_b;
	tnl_reconnect_res reconnect_res;
	tnl_lock_req lock;
	tnl_file_info file_info;
	tnl_fileid file = fid(90), file2 = fid(91);
	tnl_key client1 = ckey(1);
	uint64_t owner;

	if (peer_a == NULL || peer_a2 == NULL || peer_b == NULL || peer_c == NULL)
		return;
	req.flags = TNL_OPEN_DURABLE;
	req.cookie = 9;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_READ_HANDLE);
	owner = res_a.handle;
	lock = lk(res_a.handle, 0, 10, TNL_LK_EXCL);
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	p_detach(peer_a);
	EQ(p_file_info(peer_b, &file, &file_info), TNL_OK);
	EQ(file_info.orphans, 1);
	EQ(file_info.locks, 1);
	req = oreq(90, TNL_READ | TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	EQ(p_io_check(peer_b, res_b.handle, res_b.handle, 0, 10, 1), TNL_LOCK_CONFLICT);
	EQ(p_io_check(peer_b, res_b.handle, res_b.handle, 5, 1, 0), TNL_LOCK_CONFLICT);
	EQ(p_reconnect(peer_c, &client1, 9, NULL, &reconnect_res, NULL), TNL_OK);
	EQ(p_io_check(peer_b, res_b.handle, res_b.handle, 0, 10, 1), TNL_LOCK_CONFLICT);
	lock = (tnl_lock_req){ .handle = reconnect_res.handle, .owner = owner, .off = 0,
			       .len = 10 };
	EQ(p_unlock(peer_c, &lock), TNL_OK);
	lock = lk(res_b.handle, 5, 1, TNL_LK_EXCL);
	EQ(p_lock(peer_b, &lock, NULL), TNL_OK);
	req = lreq(91, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_READ_HANDLE);
	req.flags = TNL_OPEN_DURABLE;
	req.cookie = 10;
	EQ(p_open(peer_a2, 0, &req, &res_a), TNL_OK);
	lock = lk(res_a.handle, 0, 10, TNL_LK_EXCL);
	EQ(p_lock(peer_a2, &lock, NULL), TNL_OK);
	p_detach(peer_a2);
	EQ(p_open(peer_b, 0, &req_excl, &res_b), TNL_OK);
	lock = lk(res_b.handle, 0, 10, TNL_LK_EXCL);
	EQ(p_lock(peer_b, &lock, NULL), TNL_OK);
	EQ(p_file_info(peer_b, &file2, &file_info), TNL_OK);
	EQ(file_info.orphans, 0);
}

/* S6.2 (MS-SMB2 3.3.7.1): a durable open whose lease is in a break makes
 * no orphan when its owner ends, so the open that waited goes on. */
void t_durable_open_in_a_break_makes_no_orphan(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req_a = lreq(92, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
	treq req_b = oreq(92, TNL_READ, SHARE_ALL);
	tnl_open_res res_a, res_b;
	tnl_file_info file_info;
	tnl_fileid file = fid(92);

	if (peer_a == NULL || peer_b == NULL)
		return;
	req_a.flags = TNL_OPEN_DURABLE;
	req_a.cookie = 11;
	EQ(p_open(peer_a, 0, &req_a, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_ALL);
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_BREAK_PENDING);
	p_detach(peer_a);
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_OK);
	EQ(p_file_info(peer_b, &file, &file_info), TNL_OK);
	EQ(file_info.orphans, 0);
}

/* S6.2 (MS-SMB2 3.3.7.1), S4.8: the owner's end closes a durable open
 * whose lease is losing handle caching. */
void t_orphan_break_close(void)
{
	struct peer *peer_a = start(), *peer_b = start(), *peer_d = start();
	treq req_a = lreq(93, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE);
	treq req_b = oreq(93, TNL_READ, SHARE_ALL);
	tnl_open_res res_a, res_b;
	tnl_reconnect_res reconnect_res;

	if (peer_a == NULL || peer_b == NULL || peer_d == NULL)
		return;
	req_a.flags = TNL_OPEN_DURABLE;
	req_a.cookie = 12;
	EQ(p_open(peer_a, 0, &req_a, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_READ_HANDLE);
	req_b.flags = T_BREAK_HANDLE;
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_BREAK_PENDING);
	p_detach(peer_a);
	EQ(orphans(peer_d, 93), 0);
	EXPECT(wait_retry(peer_b, res_b.token, 2000), "no retry");
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_OK);
	EQ(reconnect(peer_d, 1, 12, &reconnect_res), TNL_NOT_FOUND);
}

/* S6.3, S3.4 step 3 (MS-SMB2 3.3.5.9, <302>; RFC 8881 8.4.2.1): a
 * persistent orphan goes only at expiry. An SMB2 open of its file gets
 * TNL_UNAVAILABLE, and so does any open that conflicts with it. */
void t_persist(void)
{
	struct peer *peer_a = start(), *peer_b = start(), *peer_c = start(), *peer_d = start();
	const uint32_t PERSISTENT = TNL_OPEN_DURABLE | TNL_OPEN_PERSIST;
	treq req;
	tnl_open_req local = { .kind = TNL_KIND_LOCAL, .file = fid(91) };
	tnl_open_res res_a, res_b, res_c, res_86, res_92;
	tnl_close_res close_res = { 0 };
	tnl_reconnect_res reconnect_res;
	tnl_lock_req lock;

	if (peer_a == NULL || peer_b == NULL || peer_c == NULL || peer_d == NULL)
		return;
	req = oreq(86, TNL_READ | TNL_WRITE, TNL_READ);
	req.client = ckey(21);
	req.flags = PERSISTENT;
	req.cookie = 201;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	lock = lk(res_a.handle, 0, 10, TNL_LK_EXCL);
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	req = lreq(87, TNL_READ, TNL_READ, 22, CACHE_READ_HANDLE);
	req.flags = PERSISTENT;
	req.cookie = 202;
	req.break_ms = 300;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_READ_HANDLE);
	req = lreq(88, TNL_READ, SHARE_ALL, 23, CACHE_READ_HANDLE);
	req.flags = PERSISTENT;
	req.cookie = 203;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req = lreq(89, TNL_READ | TNL_WRITE, SHARE_ALL, 24, CACHE_ALL);
	req.flags = PERSISTENT;
	req.cookie = 204;
	req.break_ms = 300;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_ALL);
	req = oreq(90, TNL_READ, SHARE_ALL);
	req.client = ckey(25);
	req.flags = PERSISTENT;
	req.cookie = 205;
	req.durable_ms = 300;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req = lreq(91, TNL_READ, SHARE_ALL, 26, CACHE_READ_HANDLE);
	req.flags = PERSISTENT;
	req.cookie = 206;
	req.break_ms = 300;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req = oreq(91, TNL_READ, TNL_READ);
	EQ(p_open(peer_c, 0, &req, &res_c), TNL_OK);
	req = oreq(92, TNL_READ, SHARE_ALL);
	req.client = ckey(27);
	req.flags = PERSISTENT;
	req.cookie = 207;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	/* These opens come before the orphans, which make SMB2 opens of their
	 * files unavailable. */
	req = oreq(86, TNL_READ, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_86), TNL_OK);
	req = oreq(92, TNL_READ | TNL_DELETE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_92), TNL_OK);
	p_detach(peer_a);
	/* Without a grant, an open is unavailable at once, whether it conflicts
	 * or not, and the orphan's lock holds (S6.2). */
	req = oreq(86, TNL_READ | TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_UNAVAILABLE);
	req = oreq(86, TNL_READ, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_UNAVAILABLE);
	lock = lk(res_86.handle, 5, 1, TNL_LK_EXCL);
	EQ(p_lock(peer_b, &lock, NULL), TNL_LOCK_CONFLICT);
	EQ(orphans(peer_b, 86), 1);
	/* With read and handle caching, a conflict is unavailable at once
	 * and nothing breaks. Only a lease with read, write and handle
	 * caching waits (S3.4 step 3, MS-SMB2 <302>). */
	req = oreq(87, TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_UNAVAILABLE);
	EQ(orphans(peer_b, 87), 1);
	EQ(reconnect(peer_d, 22, 202, &reconnect_res), TNL_OK);
	EQ(reconnect_res.granted, CACHE_READ_HANDLE);
	EQ(reconnect_res.flags, 0);
	/* Without a share conflict, an open that breaks nothing is unavailable
	 * too (MS-SMB2 3.3.5.9), and so is a truncation, which would break read
	 * and handle caching. */
	req = lreq(88, TNL_READ, SHARE_ALL, 28, TNL_CACHE_READ);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_UNAVAILABLE);
	req = oreq(88, TNL_READ | TNL_WRITE, SHARE_ALL);
	req.flags = TNL_OPEN_TRUNCATE;
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_UNAVAILABLE);
	EQ(orphans(peer_b, 88), 1);
	/* With read, write and handle caching, a compatible open waits for the
	 * break (MS-SMB2 <302>). The break times out to none, and then the open
	 * is unavailable. */
	req = oreq(89, TNL_READ, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_BREAK_PENDING);
	wait_retry(peer_b, res_b.token, 1000);
	EQ(open_until(peer_b, &req, &res_b, TNL_UNAVAILABLE, 2000), TNL_UNAVAILABLE);
	EQ(orphans(peer_b, 89), 1);
	/* The orphan of file 90 expires. */
	WAIT_UNTIL(3000, orphans_used(peer_b, 90) == 0);
	EQ(orphans_used(peer_b, 90), 0);
	EQ(reconnect(peer_d, 25, 205, &reconnect_res), TNL_NOT_FOUND);
	/* A sharing violation of a LOCAL open, which the orphan does not make
	 * unavailable, breaks the orphan's handle caching first and waits for
	 * the break's timeout. It leaves the persistent orphan. */
	local.args.local.access = TNL_WRITE;
	EQ(p_open_t(peer_d, 0, &local, &res_b), TNL_BREAK_PENDING);
	WAIT_UNTIL(3000, p_open_t(peer_d, 0, &local, &res_b) != TNL_BREAK_PENDING);
	EQ(p_open_t(peer_d, 0, &local, &res_b), TNL_SHARING_VIOLATION);
	EQ(orphans(peer_d, 91), 1);
	/* A reconnect works while the file is delete pending (S5.3). */
	EQ(p_set_delete(peer_b, res_92.handle, 1), TNL_OK);
	EQ(reconnect(peer_d, 27, 207, &reconnect_res), TNL_OK);
	EQ(p_close(peer_d, 0, reconnect_res.handle, &close_res), TNL_OK);
	EQ(close_res.flags & TNL_CLOSE_DELETE, 0);
	EQ(p_close(peer_b, 0, res_92.handle, &close_res), TNL_OK);
	EQ(close_res.flags & TNL_CLOSE_DELETE, TNL_CLOSE_DELETE);
}
