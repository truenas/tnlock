/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* tnl_conform's tests of opens, deletes, creates, renames, directory changes,
 * records, events and access (S1-S5, S8-S11). */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "conform.h"

/* Reads one event of context ctx, waiting up to ms, and gives the number
 * read. With `maintain`, a tnl_maintain() before each read ends a dead
 * owner that no call has ended yet. */
static int ctx_event(tnl_ctx *ctx, tnl_event *event, int ms, int maintain)
{
	uint64_t end = now_ms() + (uint64_t)ms;
	int count = 0;

	while (count <= 0 && now_ms() < end) {
		if (maintain)
			api.maintain(ctx);
		count = api.events(ctx, event, 1, 20);
	}
	return count;
}

/* Waits up to `ms` for the TNL_EV_RETRY of `token` on context `ctx`. */
static int ctx_retry(tnl_ctx *ctx, uint64_t token, int ms)
{
	uint64_t end = now_ms() + (uint64_t)ms;
	tnl_event event;

	while (now_ms() < end)
		if (api.events(ctx, &event, 1, 20) == 1 && event.type == TNL_EV_RETRY &&
		    event.token == token)
			return 1;
	return 0;
}

/* S1.1, S1.4, S1.5, S10.3: the contexts of a process share its opens. */
void t_attach(void)
{
	struct peer *peer_a = start(), *peer_b;
	treq req, req2;
	tnl_open_res res, res2;
	tnl_ctx *bad = NULL;
	char missing[160];
	int status;

	if (peer_a == NULL)
		return;
	snprintf(missing, sizeof(missing), "%s/missing", region_dir);
	status = api.attach(missing, &bad);
	EXPECT(status < 0, "attach to a missing path gave %d", status);
	if (status == 0)
		api.detach(bad);
	status = p_attach2(peer_a);
	EQ(status, 0);
	if (status != 0)
		return;
	req = oreq(1, TNL_READ, SHARE_ALL);
	EQ(p_open(peer_a, 0, &req, &res), TNL_OK);
	EQ(p_close(peer_a, 1, res.handle, NULL), TNL_OK);
	req = oreq(2, TNL_WRITE, 0);
	EQ(p_open(peer_a, 1, &req, &res), TNL_OK);
	p_detach2(peer_a);
	peer_b = start();
	if (peer_b == NULL)
		return;
	req2 = oreq(2, TNL_READ, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req2, NULL), TNL_SHARING_VIOLATION);
	EQ(p_close(peer_a, 0, res.handle, NULL), TNL_OK);
	EQ(p_open(peer_b, 0, &req2, &res2), TNL_OK);
}

/* S1.4, S7.9: a handle is not found in another process. */
void t_foreign_handle(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req = oreq(3, TNL_READ | TNL_WRITE | TNL_DELETE, SHARE_ALL);
	tnl_open_res res;
	tnl_lock_req lock;

	if (peer_a == NULL || peer_b == NULL)
		return;
	EQ(p_open(peer_a, 0, &req, &res), TNL_OK);
	lock = lk(res.handle, 0, 1, TNL_LK_EXCL);
	EQ(p_close(peer_b, 0, res.handle, NULL), TNL_NOT_FOUND);
	EQ(p_set_delete(peer_b, res.handle, 1), TNL_NOT_FOUND);
	EQ(p_lock(peer_b, &lock, NULL), TNL_NOT_FOUND);
	EQ(p_io_check(peer_b, res.handle, res.handle, 0, 1, 0), TNL_NOT_FOUND);
	EQ(p_close(peer_a, 0, res.handle, NULL), TNL_OK);
}

static int share_expect(uint32_t access_a, uint32_t share_a, uint32_t access_b, uint32_t share_b)
{
	if (access_a == 0 || access_b == 0)
		return TNL_OK;
	return ((access_a & ~share_b) | (access_b & ~share_a)) ? TNL_SHARING_VIOLATION : TNL_OK;
}

/* S3.2, S3.3 (MS-FSA 2.1.5.1.2.2, RFC 8881 9.7): every pair of access and
 * share modes conflicts as the rules say, in one process and across two. */
void t_share_matrix(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	int bad = 0;

	if (peer_a == NULL || peer_b == NULL)
		return;
	for (int same = 0; same < 2; same++) {
		struct peer *second = same ? peer_a : peer_b;

		for (uint32_t i = 0; i < 64 && bad < 5; i++) {
			for (uint32_t j = 0; j < 64 && bad < 5; j++) {
				uint32_t access_a = i & 7, share_a = i >> 3;
				uint32_t access_b = j & 7, share_b = j >> 3;
				treq req_a = oreq(4, access_a, share_a);
				treq req_b = oreq(4, access_b, share_b);
				tnl_open_res res_a, res_b;
				int want = share_expect(access_a, share_a, access_b,
							share_b), status;

				status = p_open(peer_a, 0, &req_a, &res_a);
				if (status != TNL_OK) {
					fprintf(stderr, "  first open %u/%u: "
						"%d\n", access_a, share_a, status);
					bad++;
					continue;
				}
				status = p_open(second, 0, &req_b, &res_b);
				if (status != want) {
					fprintf(stderr, "  %s: A %u/%u then "
						"%u/%u gave %d, want %d\n",
						same ? "same process" :
						       "two processes",
						access_a, share_a, access_b, share_b, status, want);
					bad++;
				}
				if (status == TNL_OK)
					p_close(second, 0, res_b.handle, NULL);
				p_close(peer_a, 0, res_a.handle, NULL);
			}
		}
	}
	fails += bad;
}

/* S3.3 (MS-FSA 2.1.1.3, 2.1.4.12; RFC 8881 18.7.4), S5.3: an attribute
 * open counts as an open, conflicts with no share mode and breaks no
 * lease. It still holds back a delete and recalls a write delegation. */
void t_attr_open(void)
{
	struct peer *peer_a = start(), *peer_b = start(), *peer_c = start();
	treq req, req_attr;
	tnl_open_res res_a, res_b, res_c;
	tnl_close_res close_res = { 0 };
	tnl_event event;
	tnl_fileid file5 = fid(5), file6 = fid(6);
	tnl_file_info file_info;

	if (peer_a == NULL || peer_b == NULL || peer_c == NULL)
		return;
	req = oreq(5, TNL_WRITE, 0);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req_attr = oreq(5, 0, 0);
	EQ(p_open(peer_b, 0, &req_attr, &res_b), TNL_OK);
	EXPECT(res_b.handle != 0, "an attribute open has no handle");
	EQ(p_file_info(peer_b, &file5, &file_info), TNL_OK);
	EQ(file_info.opens, 2);
	EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
	EQ(p_file_info(peer_b, &file5, &file_info), TNL_OK);
	EQ(file_info.opens, 1);
	req_attr = oreq(6, 0, 0);
	EQ(p_open(peer_b, 0, &req_attr, &res_b), TNL_OK);
	EQ(p_file_info(peer_b, &file6, &file_info), TNL_OK);
	EQ(file_info.opens, 1);
	EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
	EQ(p_file_info(peer_b, &file6, &file_info), TNL_NOT_FOUND);
	/* S3.5: the delete waits for the attribute open to close. */
	req = oreq(7, TNL_READ | TNL_DELETE, SHARE_ALL);
	req.flags = TNL_OPEN_DELETE_ON_CLOSE;
	req.cookie = 3;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req_attr = oreq(7, 0, 0);
	EQ(p_open(peer_b, 0, &req_attr, &res_b), TNL_OK);
	EQ(p_close(peer_a, 0, res_a.handle, &close_res), TNL_OK);
	EQ(close_res.flags & TNL_CLOSE_DELETE, 0);
	EQ(p_open(peer_c, 0, &req_attr, NULL), TNL_DELETE_PENDING);
	EQ(p_close(peer_b, 0, res_b.handle, &close_res), TNL_OK);
	EQ(close_res.flags & TNL_CLOSE_DELETE, TNL_CLOSE_DELETE);
	EQ(close_res.delete_cookie, 3);
	/* S4.4: an attribute open of another key keeps no write caching away
	 * (MS-FSA 2.1.4.12). A READ_EA open does. */
	req_attr = oreq(8, 0, 0);
	EQ(p_open(peer_b, 0, &req_attr, &res_b), TNL_OK);
	req = lreq(8, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_ALL);
	req_attr = oreq(170, TNL_ACC_READ_EA, 0);
	EQ(p_open(peer_b, 0, &req_attr, &res_b), TNL_OK);
	req = lreq(170, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_READ_HANDLE);
	/* No lease breaks, and the attribute open gets no caching beside the
	 * write caching (S4.4). With TNL_OPEN_TRUNCATE it would break, which
	 * t_stat_overwrite checks. No kind of request makes an attribute open
	 * that renames, so the engine's tests in crates/core/tests/rules.rs
	 * check that rule. */
	req = lreq(9, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_ALL);
	req_attr = lreq(9, 0, 0, 2, TNL_CACHE_READ);
	EQ(p_open(peer_b, 0, &req_attr, &res_b), TNL_OK);
	EQ(res_b.granted, 0);
	EXPECT(no_break(peer_a, 9, 200), "an attribute open broke a lease");
	/* A recall grant that holds write caching breaks to none, and the
	 * open waits. */
	req = lreq(10, TNL_READ | TNL_WRITE, SHARE_ALL, 3, CACHE_READ_WRITE);
	req.flags = T_RECALL;
	EQ(p_open(peer_c, 0, &req, &res_c), TNL_OK);
	EQ(res_c.granted, CACHE_READ_WRITE);
	req_attr = oreq(10, 0, 0);
	EQ(p_open(peer_b, 0, &req_attr, &res_b), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_c, 10, &event, 2000), "no recall");
	EQ(event.from, CACHE_READ_WRITE);
	EQ(event.to, 0);
	EQ(event.flags & TNL_EVF_ACK, TNL_EVF_ACK);
	EQ(ack(peer_c, 10, 3, 0), TNL_OK);
	EXPECT(wait_retry(peer_b, res_b.token, 2000), "no retry");
	EQ(p_open(peer_b, 0, &req_attr, &res_b), TNL_OK);
	req = lreq(11, TNL_READ, SHARE_ALL, 3, TNL_CACHE_READ);
	req.flags = T_RECALL;
	EQ(p_open(peer_c, 0, &req, &res_c), TNL_OK);
	EQ(res_c.granted, TNL_CACHE_READ);
	req_attr = oreq(11, 0, 0);
	EQ(p_open(peer_b, 0, &req_attr, &res_b), TNL_OK);
	EXPECT(no_break(peer_c, 11, 200), "an attribute open recalled the read delegation");
}

/* S3.1, S3.5, S4.2, S6.1, S6.5, S7.1, S8.1: requests that are not valid
 * fail. */
void t_invalid(void)
{
	struct peer *peer_a = start();
	uint8_t big[TNL_REC_MAX + 1];
	treq req;
	tnl_open_res res;
	tnl_lock_req lock;
	tnl_key key = { 1, 1 };

	if (peer_a == NULL)
		return;
	memset(big, 1, sizeof(big));
	req = oreq(7, 0x200, SHARE_ALL);
	EQ(p_open(peer_a, 0, &req, NULL), TNL_INVALID);
	req = oreq(7, TNL_READ, 0x10);
	EQ(p_open(peer_a, 0, &req, NULL), TNL_INVALID);
	req = lreq(7, TNL_READ, SHARE_ALL, 1, TNL_CACHE_WRITE);
	EQ(p_open(peer_a, 0, &req, NULL), TNL_INVALID);
	req = lreq(7, TNL_READ, SHARE_ALL, 1, TNL_CACHE_HANDLE);
	EQ(p_open(peer_a, 0, &req, NULL), TNL_INVALID);
	req = oreq(7, TNL_READ, SHARE_ALL);
	req.flags = TNL_OPEN_DURABLE;
	EQ(p_open(peer_a, 0, &req, NULL), TNL_INVALID);
	/* S6.1: PERSIST needs DURABLE, which needs a cookie. */
	req.flags = TNL_OPEN_PERSIST;
	req.cookie = 4;
	EQ(p_open(peer_a, 0, &req, NULL), TNL_INVALID);
	req.flags = TNL_OPEN_PERSIST | TNL_OPEN_DURABLE;
	req.cookie = 0;
	EQ(p_open(peer_a, 0, &req, NULL), TNL_INVALID);
	req = oreq(7, TNL_READ, SHARE_ALL);
	req.blob = big;
	req.blob_len = TNL_BLOB_MAX + 1;
	EQ(p_open(peer_a, 0, &req, NULL), TNL_INVALID);
	req = oreq(7, TNL_READ, SHARE_ALL);
	req.flags = TNL_OPEN_DELETE_ON_CLOSE;
	EQ(p_open(peer_a, 0, &req, NULL), TNL_ACCESS_DENIED);
	EQ(p_rec_put(peer_a, 1, &key, big, TNL_REC_MAX + 1, 0), TNL_INVALID);
	/* S3.1, S7.1, S8.2: unknown flag bits give TNL_INVALID. 0x400 names no
	 * open flag. */
	req = oreq(7, TNL_READ, SHARE_ALL);
	req.flags = 0x400;
	EQ(p_open(peer_a, 0, &req, NULL), TNL_INVALID);
	EQ(p_rec_put(peer_a, 1, &key, big, 1, 0x8), TNL_INVALID);
	req = oreq(7, TNL_READ, SHARE_ALL);
	EQ(p_open(peer_a, 0, &req, &res), TNL_OK);
	/* TNL_LK_MINE is an output bit. */
	lock = lk(res.handle, 0, 1, TNL_LK_MINE);
	EQ(p_lock(peer_a, &lock, NULL), TNL_INVALID);
	lock = lk(res.handle, 0, 1, 0x20);
	EQ(p_lock(peer_a, &lock, NULL), TNL_INVALID);
	EQ(p_close(peer_a, 0, res.handle, NULL), TNL_OK);
	/* S4.1: a zero lease ignores want, even a value S4.2 refuses. */
	req = oreq(7, TNL_READ, SHARE_ALL);
	req.want = 0x8;
	EQ(p_open(peer_a, 0, &req, &res), TNL_OK);
	EQ(res.granted, 0);
	EQ(p_close(peer_a, 0, res.handle, NULL), TNL_OK);
	/* S3.4: step 1, which validates, comes before step 2, which checks
	 * delete pending. */
	req = oreq(9, TNL_READ | TNL_DELETE, SHARE_ALL);
	EQ(p_open(peer_a, 0, &req, &res), TNL_OK);
	EQ(p_set_delete(peer_a, res.handle, 1), TNL_OK);
	req = oreq(9, 0x200, SHARE_ALL);
	EQ(p_open(peer_a, 0, &req, NULL), TNL_INVALID);
	req = oreq(9, TNL_READ, SHARE_ALL);
	req.flags = 0x400;
	EQ(p_open(peer_a, 0, &req, NULL), TNL_INVALID);
}

/* S3.5, S5.1-S5.3 (MS-FSA 2.1.5.15.3): delete pending refuses new opens
 * until it is cleared, and the last close hands the delete over with the
 * setter's cookie. */
void t_delete_pending(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req_a = oreq(8, TNL_READ | TNL_DELETE, SHARE_ALL), req_b = oreq(8, TNL_READ,
									     SHARE_ALL);
	treq req_attr = oreq(8, 0, 0);
	tnl_open_res res_a, res_b;
	tnl_close_res close_res = { 0 };
	tnl_fileid file_id = fid(8);
	tnl_file_info file_info;

	if (peer_a == NULL || peer_b == NULL)
		return;
	req_a.cookie = 77;
	EQ(p_open(peer_a, 0, &req_a, &res_a), TNL_OK);
	EQ(p_set_delete(peer_a, res_a.handle, 1), TNL_OK);
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_DELETE_PENDING);
	EQ(p_open(peer_b, 0, &req_attr, &res_b), TNL_DELETE_PENDING);
	EQ(p_file_info(peer_b, &file_id, &file_info), TNL_OK);
	EQ(file_info.flags & TNL_FILE_DELETE_PENDING, TNL_FILE_DELETE_PENDING);
	EQ(p_set_delete(peer_a, res_a.handle, 0), TNL_OK);
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_OK);
	EQ(p_set_delete(peer_a, res_a.handle, 1), TNL_OK);
	EQ(p_close(peer_a, 0, res_a.handle, &close_res), TNL_OK);
	EQ(close_res.flags & TNL_CLOSE_DELETE, 0);
	EQ(p_close(peer_b, 0, res_b.handle, &close_res), TNL_OK);
	EQ(close_res.flags & TNL_CLOSE_DELETE, TNL_CLOSE_DELETE);
	EQ(close_res.delete_cookie, 77);
	/* The file stays deleting until the closer finishes after its unlink
	 * (S3.5). */
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_DELETE_PENDING);
	EQ(p_close_finish(peer_a, &file_id, 77), TNL_NOT_FOUND);
	EQ(p_close_finish(peer_b, &file_id, 77), TNL_OK);
	EQ(p_file_info(peer_b, &file_id, &file_info), TNL_NOT_FOUND);
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_OK);
	EQ(p_set_delete(peer_b, res_b.handle, 1), TNL_ACCESS_DENIED);
	EQ(p_close(peer_b, 0, res_b.handle, &close_res), TNL_OK);
	EQ(close_res.flags, 0);
}

/* S3.5 (MS-FSA 2.1.5.5): delete on close acts at that open's close. */
void t_delete_on_close(void)
{
	struct peer *peer_a = start(), *peer_b = start(), *peer_c = start();
	treq req_a = oreq(9, TNL_READ | TNL_DELETE, SHARE_ALL), req_b = oreq(9, TNL_READ,
									     SHARE_ALL);
	tnl_open_res res_a, res_b;
	tnl_close_res close_res = { 0 };

	if (peer_a == NULL || peer_b == NULL || peer_c == NULL)
		return;
	req_a.flags = TNL_OPEN_DELETE_ON_CLOSE;
	req_a.cookie = 5;
	EQ(p_open(peer_a, 0, &req_a, &res_a), TNL_OK);
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_OK);
	EQ(p_close(peer_a, 0, res_a.handle, &close_res), TNL_OK);
	EQ(close_res.flags & TNL_CLOSE_DELETE, 0);
	EQ(p_open(peer_c, 0, &req_b, NULL), TNL_DELETE_PENDING);
	EQ(p_close(peer_b, 0, res_b.handle, &close_res), TNL_OK);
	EQ(close_res.flags & TNL_CLOSE_DELETE, TNL_CLOSE_DELETE);
	EQ(close_res.delete_cookie, 5);
}

/*
 * S3.5, S5.1: a last closer in another process gets the setter's cookie
 * and path, so whichever server closes last can delete the file.
 */
void t_delete_path(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req_a = oreq(91, TNL_READ | TNL_DELETE, SHARE_ALL), req_b = oreq(91, TNL_READ,
									      SHARE_ALL);
	tnl_open_res res_a, res_b;
	tnl_close_res close_res = { 0 };
	tnl_fileid file_id = fid(91);
	char room[TNL_PATH_MAX];
	uint64_t token;

	if (peer_a == NULL || peer_b == NULL)
		return;
	req_a.cookie = 61;
	EQ(p_open(peer_a, 0, &req_a, &res_a), TNL_OK);
	EQ(p_set_path(peer_a, res_a.handle, "/mnt/tank/x", 11), TNL_OK);
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_OK);
	EQ(p_set_delete_tok(peer_a, res_a.handle, 1, &token), TNL_OK);
	EQ(p_close(peer_a, 0, res_a.handle, &close_res), TNL_OK);
	EQ(close_res.flags & TNL_CLOSE_DELETE, 0);
	EQ(p_close_path(peer_b, 0, res_b.handle, &close_res, room, sizeof(room)), TNL_OK);
	EQ(close_res.flags & TNL_CLOSE_DELETE, TNL_CLOSE_DELETE);
	EQ(close_res.delete_cookie, 61);
	EQ(close_res.path.len, 11);
	EXPECT(memcmp(room, "/mnt/tank/x", 11) == 0, "the last closer got another path");
	EQ(p_close_finish(peer_b, &file_id, 61), TNL_OK);
	/* The next delete brings its own path. */
	EQ(p_open(peer_a, 0, &req_a, &res_a), TNL_OK);
	EQ(p_set_path(peer_a, res_a.handle, "/mnt/tank/yy", 12), TNL_OK);
	EQ(p_set_delete_tok(peer_a, res_a.handle, 1, &token), TNL_OK);
	EQ(p_close_path(peer_a, 0, res_a.handle, &close_res, room, sizeof(room)), TNL_OK);
	EQ(close_res.flags & TNL_CLOSE_DELETE, TNL_CLOSE_DELETE);
	EQ(close_res.path.len, 12);
	EXPECT(memcmp(room, "/mnt/tank/yy", 12) == 0, "the second closer got another path");
	EQ(p_close_finish(peer_a, &file_id, 61), TNL_OK);
}

/*
 * S3.5 (MS-FSA 2.1.5.5 phase 3): a delete-pending file waits for the
 * opens of its streams in any process. The close of the last of them
 * hands over the file's delete with the setter's cookie and path.
 */
void t_file_waits_for_its_streams(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req_a = oreq(92, TNL_READ | TNL_DELETE, SHARE_ALL);
	treq req_stream = oreq(92, TNL_READ, SHARE_ALL);
	tnl_open_res res_a, res_stream;
	tnl_close_res close_res = { 0 };
	tnl_file_info file_info;
	tnl_fileid file_id = fid(92);
	char room[TNL_PATH_MAX];
	uint64_t token;

	if (peer_a == NULL || peer_b == NULL)
		return;
	req_a.cookie = 62;
	EQ(p_open(peer_a, 0, &req_a, &res_a), TNL_OK);
	EQ(p_set_path(peer_a, res_a.handle, "/mnt/tank/z", 11), TNL_OK);
	req_stream.file.stream = 7;
	EQ(p_open(peer_b, 0, &req_stream, &res_stream), TNL_OK);
	EQ(p_set_delete_tok(peer_a, res_a.handle, 1, &token), TNL_OK);
	EQ(p_close(peer_a, 0, res_a.handle, &close_res), TNL_OK);
	EQ(close_res.flags, 0);
	EQ(p_file_info(peer_a, &file_id, &file_info), TNL_OK);
	EQ(file_info.flags, TNL_FILE_DELETE_PENDING);
	EQ(file_info.stream_opens, 1);
	EQ(p_open(peer_a, 0, &req_a, &res_a), TNL_DELETE_PENDING);
	EQ(p_close_path(peer_b, 0, res_stream.handle, &close_res, room, sizeof(room)), TNL_OK);
	EQ(close_res.flags, TNL_CLOSE_DELETE_FILE);
	EQ(close_res.delete_cookie, 62);
	EQ(close_res.path.len, 11);
	EXPECT(memcmp(room, "/mnt/tank/z", 11) == 0, "the stream's closer got another path");
	/* The file, which is stream 0, stays deleting until the stream's closer
	 * finishes. */
	EQ(p_file_info(peer_a, &file_id, &file_info), TNL_OK);
	EQ(p_close_finish(peer_b, &file_id, 62), TNL_OK);
	EQ(p_file_info(peer_a, &file_id, &file_info), TNL_NOT_FOUND);
}

/*
 * S4.11 (MS-FSA 2.1.4.12; RFC 8881 18.9.4): a break holds until
 * tnl_break_end() or the close of the handle it went through. A lease from
 * another process that comes before the change ends gets none of the
 * handle caching that the break took.
 */
void t_break_hold(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req;
	tnl_open_res res_a, res_b;
	uint64_t token = 0;

	if (peer_a == NULL || peer_b == NULL)
		return;
	req = oreq(14, TNL_READ, SHARE_ALL);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(p_break(peer_a, res_a.handle, TNL_BREAK_NAME, &token), TNL_OK);
	req = lreq(14, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	EQ(res_b.granted, TNL_CACHE_READ);
	EQ(p_break_end(peer_a, res_a.handle), TNL_OK);
	req = lreq(14, TNL_READ, SHARE_ALL, 2, CACHE_READ_HANDLE);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	EQ(res_b.granted, CACHE_READ_HANDLE);
	EQ(p_close(peer_a, 0, res_a.handle, NULL), TNL_OK);
}

/*
 * S3.5: a closer whose process dies before its finish passes the delete
 * to the context that tnl_delete_ctx() registered. That context gets
 * TNL_EV_DELETE with the file and the cookie. tnl_delete_take() gives it
 * the path, and its tnl_close_finish() ends the delete.
 */
void t_delete_passes(void)
{
	struct peer *peer_a = start();
	treq req = oreq(93, TNL_READ | TNL_DELETE, SHARE_ALL);
	tnl_fileid file_id = fid(93);
	tnl_open_res res;
	tnl_close_res close_res = { 0 };
	tnl_event event;
	tnl_file_info file_info;
	tnl_ctx *ctx = NULL;

	if (peer_a == NULL)
		return;
	ctx = own_ctx(api.delete_ctx != NULL && api.delete_take != NULL &&
		      api.close_finish != NULL, "the two-step close");
	if (ctx == NULL)
		return;
	EQ(api.delete_ctx(ctx, TNL_TRUE), TNL_OK);
	req.flags = TNL_OPEN_DELETE_ON_CLOSE;
	req.cookie = 63;
	EQ(p_open(peer_a, 0, &req, &res), TNL_OK);
	EQ(p_set_path(peer_a, res.handle, "/mnt/tank/w", 11), TNL_OK);
	EQ(p_close(peer_a, 0, res.handle, &close_res), TNL_OK);
	EQ(close_res.flags, TNL_CLOSE_DELETE);
	peer_kill(peer_a);
	EQ(ctx_event(ctx, &event, 3000, 1), 1);
	EQ(event.type, TNL_EV_DELETE);
	EQ(event.file.ino, 93);
	EQ(event.token, 63);
	EQ(api.delete_take(ctx, &file_id, 63, &close_res), TNL_OK);
	EQ(close_res.path.len, 11);
	EXPECT(close_res.path.len == 11 && memcmp(close_res.path.data, "/mnt/tank/w", 11) == 0,
	       "the taker got another path");
	EQ(api.close_finish(ctx, &file_id, 63), TNL_OK);
	EQ(api.file_info(ctx, &file_id, &file_info), TNL_NOT_FOUND);
	api.delete_ctx(ctx, TNL_FALSE);
	api.detach(ctx);
}

/*
 * S3.5, S6.3: MS-SMB2 3.3.6.2 closes an orphan that expires as 3.3.4.17
 * closes an open, and MS-FSA 2.1.5.5 phase 1 applies its delete on close.
 * As the file's last Windows open, it passes the delete to the context
 * that tnl_delete_ctx() registered in another process.
 */
void t_orphan_delete_passes(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req = lreq(96, TNL_READ | TNL_DELETE, SHARE_ALL, 9, CACHE_READ_HANDLE);
	tnl_fileid file_id = fid(96);
	tnl_open_res res;
	tnl_close_res close_res = { 0 };
	tnl_event event = { 0 };
	tnl_file_info file_info;
	tnl_ctx *ctx = NULL;

	if (peer_a == NULL || peer_b == NULL)
		return;
	ctx = own_ctx(api.delete_ctx != NULL && api.delete_take != NULL &&
		      api.close_finish != NULL, "the two-step close");
	if (ctx == NULL)
		return;
	EQ(api.delete_ctx(ctx, TNL_TRUE), TNL_OK);
	req.flags = TNL_OPEN_DURABLE | TNL_OPEN_DELETE_ON_CLOSE | T_NAMED;
	req.cookie = 64;
	req.durable_ms = 300;
	req.path = "/mnt/tank/o";
	req.path_len = 11;
	EQ(p_open(peer_a, 0, &req, &res), TNL_OK);
	EQ(res.granted, CACHE_READ_HANDLE);
	peer_kill(peer_a);
	EQ(ctx_event(ctx, &event, 3000, 1), 1);
	EQ(event.type, TNL_EV_DELETE);
	EQ(event.file.ino, 96);
	EQ(event.token, 64);
	EQ(api.delete_take(ctx, &file_id, 64, &close_res), TNL_OK);
	EXPECT(close_res.path.len == 11 && memcmp(close_res.path.data, "/mnt/tank/o", 11) == 0,
	       "the taker got another path");
	req = oreq(96, TNL_READ, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res), TNL_DELETE_PENDING);
	EQ(api.close_finish(ctx, &file_id, 64), TNL_OK);
	EQ(api.file_info(ctx, &file_id, &file_info), TNL_NOT_FOUND);
	api.delete_ctx(ctx, TNL_FALSE);
	api.detach(ctx);
}

/*
 * S3.8 (RFC 8881 9, MS-FSA 2.1.5.1.1): a create reserves its name before
 * it makes it. An open of the name from another process, or from another
 * context of the creator's process, waits until the creator's open is
 * made. Then it meets the creator's share modes.
 */
void t_create_reserves_the_name(void)
{
	struct peer *peer_b = start();
	tnl_fileid dir = fid(94);
	treq treq_a = oreq(95, TNL_READ | TNL_WRITE, TNL_READ);
	treq treq_b = oreq(95, TNL_READ | TNL_WRITE, SHARE_ALL);
	tnl_open_req req_a = to_req(&treq_a), req_b = to_req(&treq_b);
	tnl_open_res res_a, res_b;
	tnl_close_res close_res;
	tnl_ctx *ctx = NULL, *ctx2 = NULL;
	uint64_t key, token = 0;

	if (peer_b == NULL)
		return;
	ctx = own_ctx(api.name_key != NULL && api.create_begin != NULL &&
		      api.create_end != NULL, "name reservations");
	if (ctx != NULL)
		ctx2 = own_ctx(1, NULL);
	if (ctx2 == NULL)
		goto out;
	key = api.name_key(&dir, DATUM("report.docx", 11), 0);
	EXPECT(key != 0, "no key");
	EQ(api.name_key(&dir, DATUM("REPORT.docx", 11), TNL_NAME_CASELESS),
	   api.name_key(&dir, DATUM("report.DOCX", 11), TNL_NAME_CASELESS));
	EQ(api.create_begin(ctx, key, &token), TNL_OK);
	/* peer_b found the new name before ctx opened the file it made. */
	req_b.name_key = key;
	EQ(p_open_t(peer_b, 0, &req_b, &res_b), TNL_BREAK_PENDING);
	EXPECT(res_b.token != 0, "no token");
	/* Another thread of the creator's server waits too. */
	EQ(api.create_begin(ctx2, key, &token), TNL_BREAK_PENDING);
	req_a.name_key = key;
	req_a.flags |= TNL_OPEN_CREATED;
	EQ(api.open(ctx, &req_a, &res_a), TNL_OK);
	EXPECT(wait_retry(peer_b, res_b.token, 2000), "no retry");
	EQ(p_open_t(peer_b, 0, &req_b, &res_b), TNL_SHARING_VIOLATION);
	/* The creator's open ended its reservation. */
	EQ(api.create_end(ctx, key), TNL_NOT_FOUND);
	EQ(api.create_begin(ctx2, key, &token), TNL_OK);
	EQ(api.create_end(ctx2, key), TNL_OK);
	EQ(api.close(ctx, res_a.handle, &close_res), TNL_OK);
out:
	if (ctx2 != NULL)
		api.detach(ctx2);
	if (ctx != NULL)
		api.detach(ctx);
}

/*
 * S3.8: a creator that dies frees its name. An open that waited for it
 * finds the creator dead on its retry and goes on.
 */
void t_dead_creator_frees_the_name(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	tnl_fileid dir = fid(96);
	treq treq_b = oreq(97, TNL_READ, SHARE_ALL);
	tnl_open_req req_b = to_req(&treq_b);
	tnl_open_res res_b;
	uint64_t key, token = 0;
	int status;

	if (peer_a == NULL || peer_b == NULL)
		return;
	if (api.name_key == NULL) {
		EXPECT(0, "the library lacks name reservations");
		return;
	}
	key = api.name_key(&dir, DATUM("new", 3), 0);
	EQ(p_create_begin(peer_a, key, &token), TNL_OK);
	req_b.name_key = key;
	EQ(p_open_t(peer_b, 0, &req_b, &res_b), TNL_BREAK_PENDING);
	peer_kill(peer_a);
	WAIT_UNTIL(3000, (status = p_open_t(peer_b, 0, &req_b, &res_b)) != TNL_BREAK_PENDING);
	EQ(status, TNL_OK);
}

/*
 * S3.5 (POSIX-FSA 2.1.4.2): a delete-pending name goes once no Windows
 * open of it remains. A POSIX open in another process holds no delete
 * back and stays open on the unlinked file.
 */
void t_posix_open_holds_back_no_delete(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req_posix = oreq(98, TNL_READ, SHARE_ALL);
	treq req_windows = oreq(98, TNL_READ | TNL_DELETE, SHARE_ALL);
	tnl_open_res res_posix, res_windows;
	tnl_close_res close_res = { 0 };
	tnl_fileid file_id = fid(98);
	tnl_file_info file_info;

	if (peer_a == NULL || peer_b == NULL)
		return;
	req_posix.flags = TNL_OPEN_POSIX;
	EQ(p_open(peer_a, 0, &req_posix, &res_posix), TNL_OK);
	req_windows.flags = TNL_OPEN_DELETE_ON_CLOSE;
	req_windows.cookie = 64;
	EQ(p_open(peer_b, 0, &req_windows, &res_windows), TNL_OK);
	EQ(p_close(peer_b, 0, res_windows.handle, &close_res), TNL_OK);
	EQ(close_res.flags, TNL_CLOSE_DELETE);
	EQ(close_res.delete_cookie, 64);
	EQ(p_close_finish(peer_b, &file_id, 64), TNL_OK);
	/* The POSIX open keeps the file, which is not delete pending after the
	 * finish. */
	EQ(p_file_info(peer_a, &file_id, &file_info), TNL_OK);
	EQ(file_info.flags & TNL_FILE_DELETE_PENDING, 0);
	EQ(p_close(peer_a, 0, res_posix.handle, &close_res), TNL_OK);
	EQ(close_res.flags, 0);
	EQ(p_file_info(peer_a, &file_id, &file_info), TNL_NOT_FOUND);
}

/*
 * S7.8 (POSIX-FSA 2.1.3.2): a POSIX lock taken through a POSIX open in
 * another process binds no Windows read or write. It still conflicts
 * with a Windows lock request.
 */
void t_posix_lock_binds_no_io(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req_posix = oreq(99, TNL_READ | TNL_WRITE, SHARE_ALL);
	treq req_windows = oreq(99, TNL_READ | TNL_WRITE, SHARE_ALL);
	tnl_open_res res_posix, res_windows;
	tnl_lock_req lock;

	if (peer_a == NULL || peer_b == NULL)
		return;
	req_posix.flags = TNL_OPEN_POSIX;
	EQ(p_open(peer_a, 0, &req_posix, &res_posix), TNL_OK);
	EQ(p_open(peer_b, 0, &req_windows, &res_windows), TNL_OK);
	lock = lk(res_posix.handle, 0, 100, TNL_LK_EXCL);
	lock.kind = TNL_LOCK_POSIX;
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	EQ(p_io_check(peer_b, res_windows.handle, res_windows.handle, 0, 10, 1), TNL_OK);
	lock = lk(res_windows.handle, 0, 10, 0);
	EQ(p_lock(peer_b, &lock, NULL), TNL_LOCK_CONFLICT);
}

/*
 * S4.12 (MS-SMB2 3.3.1.4): a change in a directory by another process
 * breaks the directory's leases to none without waiting, except the lease
 * whose key the change names.
 */
void t_dir_change_breaks_leases(void)
{
	struct peer *peer_a = start(), *peer_b = start(), *peer_c = start();
	treq req_a = lreq(101, TNL_READ, SHARE_ALL, 11, TNL_CACHE_READ);
	treq req_b = lreq(101, TNL_READ, SHARE_ALL, 12, TNL_CACHE_READ);
	tnl_open_res res_a, res_b;
	tnl_fileid dir = fid(101);
	tnl_key own = lkey(12);
	tnl_event event;

	if (peer_a == NULL || peer_b == NULL || peer_c == NULL)
		return;
	req_a.flags = TNL_OPEN_DIR;
	req_b.flags = TNL_OPEN_DIR;
	EQ(p_open(peer_a, 0, &req_a, &res_a), TNL_OK);
	EQ(res_a.granted, TNL_CACHE_READ);
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_OK);
	EQ(res_b.granted, TNL_CACHE_READ);
	EQ(p_dir_change(peer_c, &dir, &own, TNL_DIR_NAMES, NULL), TNL_OK);
	EQ(p_dir_change_end(peer_c, &dir, &own), TNL_OK);
	EXPECT(wait_break(peer_a, 101, &event, 2000), "no break of the other lease");
	EQ(event.to, 0);
	EXPECT(no_break(peer_b, 101, 200), "the changer's own lease broke");
}

/*
 * S4.13 (RFC 8881 10.9.2): a change of a directory's names by another
 * process recalls the directory's NFS4 delegation and waits until it is
 * returned.
 */
void t_dir_change_recalls_delegation(void)
{
	struct peer *peer_c = start();
	tnl_fileid dir = fid(102);
	tnl_key client = ckey(13), none = { 0, 0 };
	tnl_ctx *ctx = NULL;
	tnl_event event;
	uint64_t token = 0;
	uint32_t granted = 0;

	if (peer_c == NULL)
		return;
	if ((ctx = own_ctx(api.dir_deleg != NULL, "tnl_dir_deleg")) == NULL)
		return;
	EQ(api.dir_deleg(ctx, &dir, &client, 0, &granted), TNL_OK);
	EQ(granted, TNL_CACHE_READ);
	EQ(p_dir_change(peer_c, &dir, &none, TNL_DIR_NAMES, &token), TNL_BREAK_PENDING);
	EQ(ctx_event(ctx, &event, 2000, 0), 1);
	EQ(event.type, TNL_EV_BREAK);
	EQ(event.to, 0);
	EQ(api.grant_release(ctx, &dir, &client, &client, 0), TNL_OK);
	EXPECT(wait_retry(peer_c, token, 2000), "no retry");
	EQ(p_dir_change(peer_c, &dir, &none, TNL_DIR_NAMES, NULL), TNL_OK);
	EQ(p_dir_change_end(peer_c, &dir, &none), TNL_OK);
	api.detach(ctx);
}

/*
 * S3.9 (MS-FSA 2.1.4.2, 2.1.5.15.12): before a directory's rename, the
 * handle caching of another process's lease below the directory breaks
 * and the check waits for the ack. The open that stays counts. A moved
 * path counts at its new place.
 */
void t_open_below_breaks_and_counts(void)
{
	struct peer *peer_a = start();
	treq req = lreq(103, TNL_READ, SHARE_ALL, 14,
			TNL_CACHE_READ | TNL_CACHE_HANDLE);
	tnl_open_res res;
	tnl_fileid file_id = fid(103);
	tnl_key client = ckey(14), lease = lkey(14);
	tnl_datum old_dir = { .data = "/s/d", .len = 4 };
	tnl_datum new_dir = { .data = "/s/e", .len = 4 };
	tnl_ctx *ctx = NULL;
	tnl_event event;
	uint64_t count = 9, token = 0;

	if (peer_a == NULL)
		return;
	ctx = own_ctx(api.open_below != NULL && api.path_moved != NULL,
		      "tnl_open_below or tnl_path_moved");
	if (ctx == NULL)
		return;
	req.flags = T_NAMED;
	req.path = "/s/d/a";
	req.path_len = 6;
	EQ(p_open(peer_a, 0, &req, &res), TNL_OK);
	EQ(res.granted, TNL_CACHE_READ | TNL_CACHE_HANDLE);
	EQ(api.open_below(ctx, old_dir, TNL_BELOW_BREAK, &count, &token), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_a, 103, &event, 2000), "no break below");
	EQ(event.to, TNL_CACHE_READ);
	EQ(p_break_ack(peer_a, &file_id, &client, &lease, TNL_CACHE_READ), TNL_OK);
	EXPECT(ctx_retry(ctx, token, 2000), "no retry");
	EQ(api.open_below(ctx, old_dir, TNL_BELOW_BREAK, &count, &token), TNL_OK);
	EQ(count, 1);
	EQ(api.path_moved(ctx, NULL, old_dir, new_dir, 0), TNL_OK);
	EQ(api.open_below(ctx, old_dir, 0, &count, NULL), TNL_OK);
	EQ(count, 0);
	EQ(api.open_below(ctx, new_dir, 0, &count, NULL), TNL_OK);
	EQ(count, 1);
	EQ(p_close(peer_a, 0, res.handle, NULL), TNL_OK);
	EQ(api.open_below(ctx, new_dir, 0, &count, NULL), TNL_OK);
	EQ(count, 0);
	api.detach(ctx);
}

/*
 * S3.9 (MS-FSA 2.1.5.15.12): while a context holds a directory for its
 * rename, another process's new Windows open below it waits, and a POSIX
 * open goes on. The move after the rename ends the hold, and the waiting
 * open gets its retry.
 */
void t_open_below_holds_windows_opens(void)
{
	struct peer *peer_a = start();
	treq req_windows = oreq(104, TNL_READ, SHARE_ALL);
	treq req_posix = oreq(105, TNL_READ, SHARE_ALL);
	tnl_open_res res;
	tnl_datum old_dir = { .data = "/s/h", .len = 4 };
	tnl_datum new_dir = { .data = "/s/i", .len = 4 };
	tnl_ctx *ctx = NULL;
	uint64_t count = 9, token;

	if (peer_a == NULL)
		return;
	ctx = own_ctx(api.open_below != NULL && api.open_below_end != NULL,
		      "tnl_open_below_end");
	if (ctx == NULL)
		return;
	EQ(api.open_below(ctx, old_dir, TNL_BELOW_HOLD, &count, NULL), TNL_OK);
	EQ(count, 0);
	req_windows.flags = T_NAMED;
	req_windows.path = "/s/h/f";
	req_windows.path_len = 6;
	EQ(p_open(peer_a, 0, &req_windows, &res), TNL_BREAK_PENDING);
	token = res.token;
	EXPECT(token != 0, "no token for the wait");
	req_posix.flags = T_NAMED | TNL_OPEN_POSIX;
	req_posix.path = "/s/h/p";
	req_posix.path_len = 6;
	EQ(p_open(peer_a, 0, &req_posix, &res), TNL_OK);
	EQ(api.path_moved(ctx, NULL, old_dir, new_dir, 0), TNL_OK);
	EXPECT(wait_retry(peer_a, token, 2000), "no retry after the move");
	req_windows.path = "/s/i/f";
	EQ(p_open(peer_a, 0, &req_windows, &res), TNL_OK);
	EQ(api.open_below_end(ctx), TNL_NOT_FOUND);
	api.detach(ctx);
}

/*
 * S11.1: an open from another process whose path was looked up before a
 * directory's move gets TNL_MOVED and records nothing. Looked up again
 * after the move, it opens. A path set after the move is checked the same
 * way, and a `moves` of 0 checks nothing.
 */
void t_open_after_a_move_gets_moved(void)
{
	struct peer *peer_a = start();
	treq req = oreq(107, TNL_READ, SHARE_ALL);
	tnl_open_res res;
	tnl_open_req own;
	tnl_fileid file_id = fid(107);
	tnl_file_info info;
	tnl_datum old_dir = { .data = "/s/m", .len = 4 };
	tnl_datum new_dir = { .data = "/s/n", .len = 4 };
	tnl_ctx *ctx = NULL;
	uint64_t seen;

	if (peer_a == NULL)
		return;
	ctx = own_ctx(api.moves != NULL && api.path_moved != NULL && api.open_set_path != NULL,
		      "tnl_moves, tnl_path_moved or tnl_open_set_path");
	if (ctx == NULL)
		return;
	seen = api.moves(ctx);
	EXPECT(seen != 0, "tnl_moves gave 0");
	EQ(api.path_moved(ctx, NULL, old_dir, new_dir, 0), TNL_OK);
	EXPECT(api.moves(ctx) > seen, "the move left the count at %llu",
	       (unsigned long long)seen);
	req.flags = T_NAMED;
	req.path = "/s/m/a";
	req.path_len = 6;
	req.moves = seen;
	EQ(p_open(peer_a, 0, &req, &res), TNL_MOVED);
	EQ(res.handle, 0);
	EQ(api.file_info(ctx, &file_id, &info), TNL_NOT_FOUND);
	req.path = "/s/n/a";
	req.moves = api.moves(ctx);
	EQ(p_open(peer_a, 0, &req, &res), TNL_OK);
	EQ(p_close(peer_a, 0, res.handle, NULL), TNL_OK);
	req.path = "/s/m/b";
	req.moves = 0;
	own = to_req(&req);
	EQ(api.open(ctx, &own, &res), TNL_OK);
	EQ(api.open_set_path(ctx, res.handle, DATUM("/s/m/c", 6), seen, NULL), TNL_MOVED);
	EQ(api.open_set_path(ctx, res.handle, DATUM("/s/n/c", 6), api.moves(ctx), NULL), TNL_OK);
	EQ(api.close(ctx, res.handle, NULL), TNL_OK);
	api.detach(ctx);
}

/*
 * S3.9 (MS-FSA 2.1.5.15.12): a move into a directory that another context
 * holds waits for the hold's end. A hold waits for a move announced into
 * its directory, and retries when the rename fails, or when the announcer
 * closes its open of the moved file.
 */
void t_path_moving_meets_holds(void)
{
	treq req = oreq(108, TNL_READ | TNL_DELETE, SHARE_ALL);
	tnl_open_req own;
	tnl_open_res res;
	tnl_fileid file_id = fid(108);
	tnl_datum dir = { .data = "/s/q", .len = 4 };
	tnl_datum into = { .data = "/s/q/f", .len = 6 };
	tnl_datum failed = { .data = NULL, .len = 0 };
	tnl_ctx *holder, *mover;
	uint64_t count = 9, token = 0;

	holder = own_ctx(api.path_moving != NULL && api.open_below != NULL &&
			 api.open_below_end != NULL, "tnl_path_moving or tnl_open_below");
	if (holder == NULL)
		return;
	if ((mover = own_ctx(1, NULL)) == NULL) {
		api.detach(holder);
		return;
	}
	EQ(api.open_below(holder, dir, TNL_BELOW_HOLD, &count, NULL), TNL_OK);
	EQ(count, 0);
	EQ(api.path_moving(mover, &file_id, into, &token), TNL_BREAK_PENDING);
	EXPECT(token != 0, "no token for the wait");
	EQ(api.open_below_end(holder), TNL_OK);
	EXPECT(ctx_retry(mover, token, 2000), "no retry after the hold");
	EQ(api.path_moving(mover, &file_id, into, NULL), TNL_OK);
	EQ(api.open_below(holder, dir, TNL_BELOW_HOLD, &count, &token), TNL_BREAK_PENDING);
	EQ(api.path_moving(mover, &file_id, failed, NULL), TNL_OK);
	EXPECT(ctx_retry(holder, token, 2000), "no retry after the failed rename");
	EQ(api.open_below(holder, dir, TNL_BELOW_HOLD, &count, NULL), TNL_OK);
	EQ(api.open_below_end(holder), TNL_OK);
	own = to_req(&req);
	EQ(api.open(mover, &own, &res), TNL_OK);
	EQ(api.path_moving(mover, &file_id, into, NULL), TNL_OK);
	EQ(api.open_below(holder, dir, TNL_BELOW_HOLD, &count, &token), TNL_BREAK_PENDING);
	EQ(api.close(mover, res.handle, NULL), TNL_OK);
	EXPECT(ctx_retry(holder, token, 2000), "no retry after the announcer's close");
	EQ(api.open_below(holder, dir, TNL_BELOW_HOLD, &count, NULL), TNL_OK);
	EQ(api.path_moving(mover, &file_id, failed, NULL), TNL_NOT_FOUND);
	EQ(api.open_below_end(holder), TNL_OK);
	api.detach(mover);
	api.detach(holder);
}

/*
 * S3.9 (MS-FSA 2.1.5.15.12): a path set on a Windows open below a
 * directory that another context holds waits for the rename, as an open
 * does, and its retry comes when the hold ends. The old lookup's path then
 * gets TNL_MOVED. A Windows open keeps a path, so an empty one is invalid.
 */
void t_path_set_waits_for_a_hold(void)
{
	treq req = oreq(109, TNL_READ, SHARE_ALL);
	tnl_open_req own;
	tnl_open_res res;
	tnl_datum dir = { .data = "/s/w", .len = 4 };
	tnl_datum renamed = { .data = "/s/v", .len = 4 };
	tnl_ctx *holder, *opener;
	uint64_t count = 9, token = 0, seen;

	holder = own_ctx(api.open_set_path != NULL && api.open_below != NULL && api.moves != NULL,
			 "tnl_open_set_path, tnl_open_below or tnl_moves");
	if (holder == NULL)
		return;
	if ((opener = own_ctx(1, NULL)) == NULL) {
		api.detach(holder);
		return;
	}
	own = to_req(&req);
	EQ(api.open(opener, &own, &res), TNL_OK);
	EQ(api.open_below(holder, dir, TNL_BELOW_HOLD, &count, NULL), TNL_OK);
	EQ(count, 0);
	seen = api.moves(opener);
	EQ(api.open_set_path(opener, res.handle, DATUM("/s/w/f", 6), seen, &token),
	   TNL_BREAK_PENDING);
	EXPECT(token != 0, "no token for the wait");
	EQ(api.open_below(holder, dir, 0, &count, NULL), TNL_OK);
	EQ(count, 0);
	EQ(api.path_moved(holder, NULL, dir, renamed, 0), TNL_OK);
	EXPECT(ctx_retry(opener, token, 2000), "no retry after the rename");
	EQ(api.open_set_path(opener, res.handle, DATUM("/s/w/f", 6), seen, &token), TNL_MOVED);
	EQ(token, 0);
	EQ(api.open_set_path(opener, res.handle, DATUM("/s/v/f", 6), api.moves(opener), NULL),
	   TNL_OK);
	EQ(api.open_set_path(opener, res.handle, DATUM(NULL, 0), 0, NULL), TNL_INVALID);
	EQ(api.close(opener, res.handle, NULL), TNL_OK);
	api.detach(opener);
	api.detach(holder);
}

/* S5.1, S4.3, S4.9 (MS-FSA 2.1.4.12): setting delete pending first breaks
 * the handle caching of other keys and waits for the ack. Read caching and
 * the setter's own grant do not break. */
void t_set_delete_break(void)
{
	struct peer *peer_a = start(), *peer_b = start(), *peer_c = start();
	treq req;
	tnl_open_res res_a, res_b, res_c;
	tnl_event event;
	tnl_fileid file_id = fid(12);
	tnl_file_info file_info;
	uint64_t token = 0;

	if (peer_a == NULL || peer_b == NULL || peer_c == NULL)
		return;
	req = lreq(12, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_READ_HANDLE);
	req = oreq(12, TNL_READ | TNL_DELETE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	EQ(p_set_delete_tok(peer_b, res_b.handle, 1, &token), TNL_BREAK_PENDING);
	EXPECT(token != 0, "no token");
	EQ(p_file_info(peer_b, &file_id, &file_info), TNL_OK);
	EQ(file_info.flags & TNL_FILE_DELETE_PENDING, 0);
	EXPECT(wait_break(peer_a, 12, &event, 2000), "no break");
	EQ(event.from, CACHE_READ_HANDLE);
	EQ(event.to, TNL_CACHE_READ);
	EQ(event.flags & TNL_EVF_ACK, TNL_EVF_ACK);
	EQ(ack(peer_a, 12, 1, TNL_CACHE_READ), TNL_OK);
	EXPECT(wait_retry(peer_b, token, 2000), "no retry");
	EQ(p_set_delete_tok(peer_b, res_b.handle, 1, &token), TNL_OK);
	EQ(p_file_info(peer_b, &file_id, &file_info), TNL_OK);
	EQ(file_info.flags & TNL_FILE_DELETE_PENDING, TNL_FILE_DELETE_PENDING);
	req = oreq(12, TNL_READ, SHARE_ALL);
	EQ(p_open(peer_c, 0, &req, NULL), TNL_DELETE_PENDING);
	req = lreq(13, TNL_READ, SHARE_ALL, 2, TNL_CACHE_READ);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req = oreq(13, TNL_READ | TNL_DELETE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	EQ(p_set_delete_tok(peer_b, res_b.handle, 1, &token), TNL_OK);
	EXPECT(no_break(peer_a, 13, 200), "read caching was broken");
	/* The open with delete access already recalls a recall grant (S4.3,
	 * RFC 8881 10.4), so the set breaks nothing after it. */
	req = lreq(14, TNL_READ, SHARE_ALL, 3, TNL_CACHE_READ);
	req.flags = T_RECALL;
	EQ(p_open(peer_c, 0, &req, &res_c), TNL_OK);
	req = oreq(14, TNL_READ | TNL_DELETE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_BREAK_PENDING);
	token = res_b.token;
	EXPECT(wait_break(peer_c, 14, &event, 2000), "no recall");
	EQ(event.to, 0);
	EQ(ack(peer_c, 14, 3, 0), TNL_OK);
	EXPECT(wait_retry(peer_b, token, 2000), "no retry");
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	EQ(p_set_delete_tok(peer_b, res_b.handle, 1, &token), TNL_OK);
	req = lreq(15, TNL_READ | TNL_DELETE, SHARE_ALL, 4, CACHE_READ_HANDLE);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	EQ(res_b.granted, CACHE_READ_HANDLE);
	EQ(p_set_delete_tok(peer_b, res_b.handle, 1, &token), TNL_OK);
	EXPECT(no_break(peer_b, 15, 200), "the own grant was broken");
}

/* S9.3, S5.1: a call that must wait but has no place for its token still
 * waits. Its context gets the TNL_EV_RETRY, which names the file. */
void t_wait_no_token(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req;
	tnl_open_res res_a, res_b;
	tnl_event event;
	tnl_fileid file_id = fid(16);

	if (peer_a == NULL || peer_b == NULL)
		return;
	req = lreq(16, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req = oreq(16, TNL_READ | TNL_DELETE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	EQ(p_set_delete(peer_b, res_b.handle, 1), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_a, 16, &event, 2000), "no break");
	EQ(ack(peer_a, 16, 1, TNL_CACHE_READ), TNL_OK);
	EXPECT(wait_event(peer_b, TNL_EV_RETRY, &event, 2000),
	       "no retry for a wait without a token");
	EXPECT(memcmp(&event.file, &file_id, sizeof(file_id)) == 0,
	       "the retry names another file");
	EQ(p_set_delete(peer_b, res_b.handle, 1), TNL_OK);
}

/* S1.5: an owner's end closes its opens as tnl_close() would, since
 * MS-SMB2 3.3.7.1 closes a lost connection's opens as 3.3.4.17 does. Its
 * delete on close applies. With no context registered, the delete of its
 * last Windows open goes. */
void t_owner_end_delete(void)
{
	struct peer *peer_a = start(), *peer_a2 = start(), *peer_b = start(), *peer_c = start();
	treq req;
	tnl_open_res res_a, res_b, res_c;
	tnl_close_res close_res = { 0 };
	tnl_fileid file_id = fid(16);
	tnl_file_info file_info;

	if (peer_a == NULL || peer_a2 == NULL || peer_b == NULL || peer_c == NULL)
		return;
	req = oreq(16, TNL_READ | TNL_DELETE, SHARE_ALL);
	req.flags = TNL_OPEN_DELETE_ON_CLOSE;
	req.cookie = 8;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req = oreq(16, TNL_READ, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	EQ(p_file_info(peer_c, &file_id, &file_info), TNL_OK);
	EQ(file_info.opens, 2);
	p_detach(peer_a);
	EQ(p_open(peer_c, 0, &req, &res_c), TNL_DELETE_PENDING);
	EQ(p_close(peer_b, 0, res_b.handle, &close_res), TNL_OK);
	EQ(close_res.flags, TNL_CLOSE_DELETE);
	EQ(close_res.delete_cookie, 8);
	EQ(p_close_finish(peer_b, &file_id, 8), TNL_OK);
	EQ(p_open(peer_c, 0, &req, &res_c), TNL_OK);
	EQ(p_close(peer_c, 0, res_c.handle, &close_res), TNL_OK);
	EQ(close_res.flags, 0);
	req = oreq(17, TNL_READ | TNL_DELETE, SHARE_ALL);
	EQ(p_open(peer_a2, 0, &req, &res_a), TNL_OK);
	EQ(p_set_delete(peer_a2, res_a.handle, 1), TNL_OK);
	req = oreq(17, TNL_READ, SHARE_ALL);
	EQ(p_open(peer_c, 0, &req, &res_c), TNL_DELETE_PENDING);
	p_detach(peer_a2);
	EQ(p_open(peer_c, 0, &req, &res_c), TNL_OK);
}

/* S1.5, S1.6, S7.10, S8.2: a dead owner's opens, locks and owned records go. */
void t_death_cleanup(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req_a = oreq(40, TNL_READ | TNL_WRITE, 0), req_b = oreq(40, TNL_READ, SHARE_ALL);
	tnl_open_res res_a, res_b;
	tnl_lock_req lock;
	tnl_key key7 = { 7, 7 }, key8 = { 8, 8 };
	char buf[64];
	uint32_t len;
	int status;

	if (peer_a == NULL || peer_b == NULL)
		return;
	EQ(p_open(peer_a, 0, &req_a, &res_a), TNL_OK);
	lock = lk(res_a.handle, 0, 100, TNL_LK_EXCL);
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	EQ(p_rec_put(peer_a, 2, &key7, "owned", 5, TNL_REC_OWNED), TNL_OK);
	EQ(p_rec_put(peer_a, 2, &key8, "free", 4, 0), TNL_OK);
	peer_kill(peer_a);
	EQ(open_until(peer_b, &req_b, &res_b, TNL_OK, 2000), TNL_OK);
	lock = lk(res_b.handle, 0, 100, TNL_LK_EXCL);
	EQ(p_lock_test(peer_b, &lock, NULL), TNL_OK);
	WAIT_UNTIL(2000, (len = sizeof(buf),
			  status = p_rec_get(peer_b, 2, &key7, buf, &len)) == TNL_NOT_FOUND);
	EQ(status, TNL_NOT_FOUND);
	len = sizeof(buf);
	EQ(p_rec_get(peer_b, 2, &key8, buf, &len), TNL_OK);
	EQ(len, 4);
}

/* S1.5, S6.2 (MS-SMB2 3.3.7.1), S8.2: a clean detach ends the owner at once. */
void t_detach_cleanup(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req1 = oreq(41, TNL_WRITE, 0), req2 = lreq(42, TNL_READ | TNL_WRITE, TNL_READ, 1,
							CACHE_ALL);
	treq req_b = oreq(41, TNL_READ, SHARE_ALL);
	tnl_open_res res;
	tnl_reconnect_res reconnect_res;
	tnl_key key9 = { 9, 9 }, client1 = ckey(1);
	char buf[16];
	uint32_t len = sizeof(buf);

	if (peer_a == NULL || peer_b == NULL)
		return;
	EQ(p_open(peer_a, 0, &req1, &res), TNL_OK);
	req2.flags = TNL_OPEN_DURABLE;
	req2.cookie = 20;
	EQ(p_open(peer_a, 0, &req2, &res), TNL_OK);
	EQ(p_rec_put(peer_a, 3, &key9, "x", 1, TNL_REC_OWNED), TNL_OK);
	p_detach(peer_a);
	EQ(p_open(peer_b, 0, &req_b, &res), TNL_OK);
	EQ(p_rec_get(peer_b, 3, &key9, buf, &len), TNL_NOT_FOUND);
	EQ(p_reconnect(peer_b, &client1, 20, NULL, &reconnect_res, NULL), TNL_OK);
	EQ(reconnect_res.granted, CACHE_ALL);
	peer_stop(peer_a);
}

/* S8.1-S8.4: a record that one process puts can be read, replaced and
 * deleted by another, up to TNL_REC_MAX bytes. */
void t_records(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	tnl_key key = { 5, 5 };
	static uint8_t big[TNL_REC_MAX], back[TNL_REC_MAX];
	char buf[16];
	uint32_t len;

	if (peer_a == NULL || peer_b == NULL)
		return;
	EQ(p_rec_put(peer_a, 1, &key, "abc", 3, 0), TNL_OK);
	len = sizeof(buf);
	EQ(p_rec_get(peer_b, 1, &key, buf, &len), TNL_OK);
	EQ(len, 3);
	EXPECT(memcmp(buf, "abc", 3) == 0, "value differs");
	EQ(p_rec_put(peer_a, 1, &key, "xy", 2, TNL_REC_CREATE), TNL_EXISTS);
	EQ(p_rec_put(peer_a, 1, &key, "xyz12", 5, 0), TNL_OK);
	len = 2;
	EQ(p_rec_get(peer_b, 1, &key, buf, &len), TNL_TOO_BIG);
	EQ(len, 5);
	len = sizeof(buf);
	EQ(p_rec_get(peer_b, 2, &key, buf, &len), TNL_NOT_FOUND);
	EQ(p_rec_del(peer_b, 1, &key), TNL_OK);
	EQ(p_rec_del(peer_b, 1, &key), TNL_NOT_FOUND);
	for (unsigned i = 0; i < sizeof(big); i++)
		big[i] = (uint8_t)(i * 7);
	EQ(p_rec_put(peer_a, 4, &key, big, TNL_REC_MAX, TNL_REC_CREATE), TNL_OK);
	len = TNL_REC_MAX;
	EQ(p_rec_get(peer_b, 4, &key, back, &len), TNL_OK);
	EQ(len, TNL_REC_MAX);
	EXPECT(memcmp(big, back, sizeof(big)) == 0, "big value differs");
}

/* S9.1, S9.2: the event fd is readable while events wait. */
void t_events_fd(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req_a = lreq(60, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
	treq req_b = lreq(60, TNL_READ, SHARE_ALL, 2, TNL_CACHE_READ);
	tnl_open_res res;
	tnl_event events[16];
	tnl_fileid file_id = fid(60);
	tnl_key client1 = ckey(1), lease1 = lkey(1);
	int count;

	/* As in break_many_ctx, the polls wait for rings from one peer into
	 * another, which need CAP_SYS_PTRACE (bell.rs). */
	if (geteuid() != 0) {
		skip("a doorbell ring into another process needs root "
		     "(CAP_SYS_PTRACE)");
		return;
	}

	if (peer_a == NULL || peer_b == NULL)
		return;
	EQ(p_open(peer_a, 0, &req_a, &res), TNL_OK);
	EQ(p_open(peer_b, 0, &req_b, &res), TNL_BREAK_PENDING);
	EQ(p_poll_fd(peer_a, 2000), 1);
	count = p_events(peer_a, 0, events, 16, 0);
	EXPECT(count >= 1 && events[0].type == TNL_EV_BREAK, "got %d events", count);
	EQ(p_poll_fd(peer_a, 100), 0);
	EQ(p_break_ack(peer_a, &file_id, &client1, &lease1, CACHE_READ_HANDLE), TNL_OK);
	EQ(p_poll_fd(peer_b, 2000), 1);
	count = p_events(peer_b, 0, events, 16, 0);
	EXPECT(count >= 1 && events[0].type == TNL_EV_RETRY, "got %d events", count);
}

/* S1.3: a forked child gets -ESTALE, and its detach frees only memory. */
void t_fork_stale(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req = oreq(61, TNL_READ, SHARE_ALL);
	tnl_open_res res;
	tnl_fileid file_id = fid(61);
	tnl_file_info file_info;

	if (peer_a == NULL || peer_b == NULL)
		return;
	EQ(p_open(peer_a, 0, &req, &res), TNL_OK);
	EQ(p_fork_stale(peer_a), 0);
	EQ(p_file_info(peer_b, &file_id, &file_info), TNL_OK);
	EQ(file_info.opens, 1);
	EQ(p_close(peer_a, 0, res.handle, NULL), TNL_OK);
}

/* S1.3, S1.6: a forked child is seen alive, and its dead parent is seen
 * dead. */
void t_fork_liveness(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req_a = oreq(63, TNL_READ | TNL_WRITE, 0);
	treq req62 = oreq(62, TNL_READ, SHARE_ALL), req63 = oreq(63, TNL_READ, SHARE_ALL);
	tnl_open_res res;

	if (peer_a == NULL || peer_b == NULL)
		return;
	EQ(p_fork_hold(peer_a, 1, 2000), 0);
	sleep_ms(1200);
	EQ(p_open(peer_b, 0, &req62, &res), TNL_SHARING_VIOLATION);
	EQ(open_until(peer_b, &req62, &res, TNL_OK, 3000), TNL_OK);
	EQ(p_close(peer_b, 0, res.handle, NULL), TNL_OK);
	EQ(p_open(peer_a, 0, &req_a, &res), TNL_OK);
	EQ(p_fork_hold(peer_a, 0, 5000), 0);
	peer_kill(peer_a);
	EQ(open_until(peer_b, &req63, &res, TNL_OK, 2500), TNL_OK);
}

/* Attacks as nobody, and sets one exit status bit for each attack that got
 * through. */
static int attacker(const char *region_path, pid_t peer)
{
	tnl_ctx *ctx = NULL;
	char path[200];
	int bad = 0, fd, pidfd;

	if (setgroups(0, NULL) != 0 || setresgid(65534, 65534, 65534) != 0 ||
	    setresuid(65534, 65534, 65534) != 0)
		return 64;
	fd = open(region_path, O_RDONLY);
	if (fd >= 0 || errno != EACCES)
		bad |= 1;
	if (api.attach(region_path, &ctx) == 0)
		bad |= 2;
	snprintf(path, sizeof(path), "%s/planted", region_dir);
	fd = open(path, O_CREAT | O_WRONLY, 0600);
	if (fd >= 0 || errno != EACCES)
		bad |= 4;
	/* The attacker must get neither a peer's doorbell nor any other
	 * descriptor of the peer. */
	pidfd = syscall(SYS_pidfd_open, peer, 0);
	for (int peer_fd = 0; pidfd >= 0 && peer_fd < 64; peer_fd++) {
		fd = syscall(SYS_pidfd_getfd, pidfd, peer_fd, 0);
		if (fd >= 0 || errno != EPERM)
			bad |= 8;
	}
	return bad;
}

/* S10.5: others cannot reach a region, and an exposed region is refused. */
void t_unprivileged(void)
{
	const char *region_path = cur_region();
	char path[200];
	struct peer *peer_a = start();
	tnl_ctx *ctx = NULL;
	pid_t pid;
	int wait_status;

	if (peer_a == NULL)
		return;
	snprintf(path, sizeof(path), "%s/open", region_dir);
	mkdir(path, 0700);
	chmod(path, 0777);
	snprintf(path, sizeof(path), "%s/open/r", region_dir);
	EXPECT(api.serve(path, NULL) < 0, "a region in a directory others may write");
	snprintf(path, sizeof(path), "%s/open", region_dir);
	rmdir(path);

	snprintf(path, sizeof(path), "%s/link", region_dir);
	EXPECT(symlink(region_path, path) == 0, "symlink: %s", strerror(errno));
	EXPECT(api.attach(path, &ctx) < 0, "attach through a symlink");
	unlink(path);

	snprintf(path, sizeof(path), "%s/wide", region_dir);
	EQ(api.serve(path, NULL), 0);
	chmod(path, 0644);
	EXPECT(api.attach(path, &ctx) < 0, "attach to a region others may read");
	chmod(path, 0640);
	EXPECT(api.attach(path, &ctx) < 0, "attach to a region its group may read");
	EQ(api.shutdown(path), 0);

	if (geteuid() != 0) {
		skip("an attack as another user, and another user's directory, need root");
		return;
	}
	snprintf(path, sizeof(path), "%s/other", region_dir);
	mkdir(path, 0700);
	EXPECT(chown(path, 65534, 65534) == 0, "chown: %s", strerror(errno));
	snprintf(path, sizeof(path), "%s/other/r", region_dir);
	EXPECT(api.serve(path, NULL) < 0, "a region in another user's directory");
	snprintf(path, sizeof(path), "%s/other", region_dir);
	rmdir(path);

	pid = fork();
	if (pid == 0)
		_exit(attacker(region_path, peer_a->pid));
	waitpid(pid, &wait_status, 0);
	EXPECT(WIFEXITED(wait_status) && WEXITSTATUS(wait_status) == 0,
	       "an unprivileged process got through (status %d)",
	       WIFEXITED(wait_status) ? WEXITSTATUS(wait_status) : -1);
}

/* S10.5: the region's directory lets no one in but its owner. tnl_serve(),
 * tnl_attach() and tnl_shutdown() refuse a directory with any mode bit for
 * its group or others, as tnl_attach() refuses such a region file. */
void t_dir_modes(void)
{
	static const struct {
		mode_t mode;
		int ok;
	} cases[] = {
		{ 0700, 1 }, { 02700, 1 }, { 0710, 0 }, { 0750, 0 }, { 0770, 0 },
		{ 02770, 0 }, { 0701, 0 }, { 0702, 0 }, { 0704, 0 }, { 0705, 0 },
		{ 0711, 0 }, { 0755, 0 }, { 0777, 0 },
	};
	tnl_config cfg = {
		.size = sizeof(cfg), .max_files = 1024, .max_procs = 8,
	};
	char dir[200], path[220];

	snprintf(dir, sizeof(dir), "%s/modes", region_dir);
	snprintf(path, sizeof(path), "%s/r", dir);
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		int want = cases[i].ok ? 0 : -EPERM, status;
		tnl_ctx *ctx;

		/* The region is made in a private directory before the mode
		 * changes. */
		if (mkdir(dir, 0700) != 0 || api.serve(path, &cfg) != 0 ||
		    chmod(dir, cases[i].mode) != 0) {
			EXPECT(0, "mode %04o: setup: %s", cases[i].mode,
			       strerror(errno));
			break;
		}
		status = api.serve(path, &cfg);
		EXPECT(status == want, "mode %04o: serve gave %d", cases[i].mode, status);
		status = api.attach(path, &ctx);
		if (status == 0)
			api.detach(ctx);
		EXPECT(status == want, "mode %04o: attach gave %d", cases[i].mode, status);
		if (!cases[i].ok) {
			status = api.shutdown(path);
			EXPECT(status == -EPERM, "mode %04o: shutdown gave %d",
			       cases[i].mode, status);
		}
		chmod(dir, 0700);
		EQ(api.shutdown(path), 0);
		EQ(rmdir(dir), 0);
	}
}

/* S2.2: tnl_file_info_get() reports the file's counts and flags. */
void t_file_info(void)
{
	struct peer *peer_a = start();
	treq req = lreq(62, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
	treq req_delete = lreq(62, TNL_READ | TNL_DELETE, SHARE_ALL, 1, CACHE_ALL);
	tnl_open_res res1, res2;
	tnl_lock_req lock;
	tnl_fileid file_id = fid(62);
	tnl_file_info file_info;

	if (peer_a == NULL)
		return;
	EQ(p_open(peer_a, 0, &req, &res1), TNL_OK);
	lock = lk(res1.handle, 0, 10, TNL_LK_EXCL);
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	EQ(p_file_info(peer_a, &file_id, &file_info), TNL_OK);
	EQ(file_info.opens, 1);
	EQ(file_info.orphans, 0);
	EQ(file_info.grants, 1);
	EQ(file_info.locks, 1);
	EQ(file_info.flags, 0);
	EQ(p_open(peer_a, 0, &req_delete, &res2), TNL_OK);
	EQ(p_set_delete(peer_a, res2.handle, 1), TNL_OK);
	EQ(p_file_info(peer_a, &file_id, &file_info), TNL_OK);
	EQ(file_info.opens, 2);
	EQ(file_info.grants, 1);
	EQ(file_info.flags, TNL_FILE_DELETE_PENDING);
}
