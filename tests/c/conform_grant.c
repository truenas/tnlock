/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* tnl_conform's tests of caching grants, breaks, acks and timeouts (S4). */
#define _GNU_SOURCE
#include "conform.h"

/* S4.1 (MS-FSA 2.1.4.12.2), S4.4: the opens of one key share its grant,
 * and a later open of the key may upgrade it. An open outside the key
 * keeps write caching away. */
void t_grant_basic(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req;
	tnl_open_res res1, res2, res3;
	tnl_fileid file = fid(10), file11 = fid(11);
	tnl_file_info file_info;

	if (peer_a == NULL || peer_b == NULL)
		return;
	req = lreq(10, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
	EQ(p_open(peer_a, 0, &req, &res1), TNL_OK);
	EQ(res1.granted, CACHE_ALL);
	EQ(res1.epoch, 1);
	/* A truncating open of the same key breaks nothing of its own grant
	 * (S4.1). */
	req = lreq(10, TNL_READ, SHARE_ALL, 1, TNL_CACHE_READ);
	req.flags = TNL_OPEN_TRUNCATE;
	EQ(p_open(peer_a, 0, &req, &res2), TNL_OK);
	EQ(res2.granted, CACHE_ALL);
	EQ(res2.epoch, 1);
	EXPECT(no_break(peer_a, 10, 100), "an open broke its own key's grant");
	EQ(p_file_info(peer_a, &file, &file_info), TNL_OK);
	EQ(file_info.opens, 2);
	EQ(file_info.grants, 1);
	EQ(p_close(peer_a, 0, res1.handle, NULL), TNL_OK);
	EQ(p_close(peer_a, 0, res2.handle, NULL), TNL_OK);
	EQ(p_file_info(peer_a, &file, &file_info), TNL_NOT_FOUND);
	req = lreq(11, TNL_READ, SHARE_ALL, 1, TNL_CACHE_READ);
	EQ(p_open(peer_a, 0, &req, &res1), TNL_OK);
	EQ(res1.granted, TNL_CACHE_READ);
	EQ(res1.epoch, 1);
	req = lreq(11, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE);
	EQ(p_open(peer_a, 0, &req, &res2), TNL_OK);
	EQ(res2.granted, CACHE_READ_HANDLE);
	EQ(res2.epoch, 2);
	EQ(p_file_info(peer_a, &file11, &file_info), TNL_OK);
	EQ(file_info.grants, 1);
	req = oreq(12, TNL_READ, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res3), TNL_OK);
	req = lreq(12, TNL_READ, SHARE_ALL, 1, CACHE_ALL);
	EQ(p_open(peer_a, 0, &req, &res3), TNL_OK);
	EQ(res3.granted, CACHE_READ_HANDLE);
	req = oreq(13, TNL_READ, SHARE_ALL);
	req.want = CACHE_ALL;
	EQ(p_open(peer_a, 0, &req, &res3), TNL_OK);
	EQ(res3.granted, 0);
}

/* S4.4 (MS-FSA 2.1.5.18, 2.1.5.18.2; RFC 8881 10.4): a grant gets only the
 * caching that the file's other opens, locks and grants allow. */
void t_grant_limits(void)
{
	struct peer *peer_a = start(), *peer_b = start(), *peer_c = start(), *peer_d = start();
	struct peer *peer_e = start();
	treq req;
	tnl_open_res res_a, res_b, res_c, res_d, res_e;
	tnl_lock_req lock;

	if (peer_a == NULL || peer_b == NULL || peer_c == NULL || peer_d == NULL || peer_e == NULL)
		return;
	req = oreq(34, TNL_READ | TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	lock = lk(res_b.handle, 0, 10, TNL_LK_EXCL);
	EQ(p_lock(peer_b, &lock, NULL), TNL_OK);
	req = lreq(34, TNL_READ, SHARE_ALL, 1, TNL_CACHE_READ);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, 0);
	/* A grant of nothing keeps the request's epoch (MS-SMB2 3.3.5.9.11). */
	EQ(res_a.epoch, 0);
	req = lreq(34, TNL_READ, SHARE_ALL, 2, CACHE_ALL);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, 0);
	EQ(p_unlock(peer_b, &lock), TNL_OK);
	req = lreq(34, TNL_READ, SHARE_ALL, 1, TNL_CACHE_READ);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, TNL_CACHE_READ);
	EQ(res_a.epoch, 1);
	/* A key's own lock does not keep write caching from it. */
	req = lreq(35, TNL_READ | TNL_WRITE, SHARE_ALL, 3, 0);
	EQ(p_open(peer_c, 0, &req, &res_c), TNL_OK);
	lock = lk(res_c.handle, 0, 10, TNL_LK_EXCL);
	EQ(p_lock(peer_c, &lock, NULL), TNL_OK);
	req = lreq(35, TNL_READ | TNL_WRITE, SHARE_ALL, 3, CACHE_ALL);
	EQ(p_open(peer_c, 0, &req, &res_c), TNL_OK);
	EQ(res_c.granted, CACHE_ALL);
	/* Another key holds write caching, and then its grant is in a break. */
	req = lreq(36, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_ALL);
	req = lreq(36, 0, SHARE_ALL, 2, TNL_CACHE_READ);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	EQ(res_b.granted, 0);
	req = lreq(36, TNL_READ, SHARE_ALL, 4, TNL_CACHE_READ);
	EQ(p_open(peer_d, 0, &req, &res_d), TNL_BREAK_PENDING);
	req = lreq(36, 0, SHARE_ALL, 5, TNL_CACHE_READ);
	EQ(p_open(peer_e, 0, &req, &res_e), TNL_OK);
	EQ(res_e.granted, 0);
	EQ(ack(peer_a, 36, 1, CACHE_READ_HANDLE), TNL_OK);
	req = lreq(36, TNL_READ, SHARE_ALL, 4, TNL_CACHE_READ);
	EQ(p_open(peer_d, 0, &req, &res_d), TNL_OK);
	EQ(res_d.granted, TNL_CACHE_READ);
	req = lreq(36, 0, SHARE_ALL, 5, TNL_CACHE_READ);
	EQ(p_open(peer_e, 0, &req, &res_e), TNL_OK);
	EQ(res_e.granted, TNL_CACHE_READ);
	req = lreq(37, TNL_READ, SHARE_ALL, 1, CACHE_ALL);
	req.flags = TNL_OPEN_DIR;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_READ_HANDLE);
	req = lreq(38, TNL_READ, SHARE_ALL, 1, CACHE_READ_WRITE);
	req.flags = TNL_OPEN_DIR;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, TNL_CACHE_READ);
	/* A grant of another key without opens keeps write caching away. */
	req = lreq(39, TNL_READ, SHARE_ALL, 3, TNL_CACHE_READ);
	req.flags = T_RECALL;
	EQ(p_open(peer_c, 0, &req, &res_c), TNL_OK);
	EQ(p_close(peer_c, 0, res_c.handle, NULL), TNL_OK);
	req = lreq(39, TNL_READ, SHARE_ALL, 1, CACHE_ALL);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_READ_HANDLE);
	/* A recall grant gets no read caching beside another key's writer or
	 * read denier. */
	req = lreq(40, TNL_READ | TNL_WRITE, SHARE_ALL, 2, 0);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	req = lreq(40, TNL_READ, SHARE_ALL, 3, TNL_CACHE_READ);
	req.flags = T_RECALL;
	EQ(p_open(peer_c, 0, &req, &res_c), TNL_OK);
	EQ(res_c.granted, 0);
	req = lreq(41, TNL_READ, TNL_WRITE | TNL_DELETE, 2, 0);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	req = lreq(41, TNL_WRITE, SHARE_ALL, 3, TNL_CACHE_READ);
	req.flags = T_RECALL;
	EQ(p_open(peer_c, 0, &req, &res_c), TNL_OK);
	EQ(res_c.granted, 0);
	req = lreq(42, TNL_READ, SHARE_ALL, 2, 0);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	req = lreq(42, TNL_READ, SHARE_ALL, 3, CACHE_READ_WRITE);
	req.flags = T_RECALL;
	EQ(p_open(peer_c, 0, &req, &res_c), TNL_OK);
	EQ(res_c.granted, TNL_CACHE_READ);
}

/* S4.4 (MS-SMB2 3.3.5.9.8, 3.3.5.9.11): a later open of a key changes its
 * grant only when it asks for a superset of the grant's state, and never to
 * the union of the two. A grant in a break does not change. */
void t_grant_promote(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req, req_b = oreq(45, TNL_READ, SHARE_ALL);
	tnl_open_res res_a, res_b;
	tnl_event event;

	if (peer_a == NULL || peer_b == NULL)
		return;
	req = lreq(43, TNL_READ, SHARE_ALL, 1, TNL_CACHE_READ);
	req.epoch = 7;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, TNL_CACHE_READ);
	/* A new lease starts one above the request's epoch (MS-SMB2
	 * 3.3.5.9.11). */
	EQ(res_a.epoch, 8);
	req = lreq(43, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE);
	req.epoch = 100;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_READ_HANDLE);
	EQ(res_a.epoch, 9);
	req = lreq(44, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_READ_WRITE);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_READ_WRITE);
	EQ(res_a.epoch, 1);
	req = lreq(44, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_READ_WRITE);
	EQ(res_a.epoch, 1);
	EQ(res_a.flags, 0);
	req = lreq(44, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_ALL);
	EQ(res_a.epoch, 2);
	req = lreq(45, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req_b.flags = T_BREAK_HANDLE;
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_a, 45, &event, 2000), "no break");
	EQ(event.to, TNL_CACHE_READ);
	EQ(event.epoch, 2);
	req = lreq(45, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_READ_HANDLE);
	EQ(res_a.epoch, 2);
	EQ(res_a.flags & TNL_OPEN_RES_BREAKING, TNL_OPEN_RES_BREAKING);
	EQ(ack(peer_a, 45, 1, TNL_CACHE_READ), TNL_OK);
	req = lreq(45, TNL_READ, SHARE_ALL, 1, TNL_CACHE_READ);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, TNL_CACHE_READ);
	EQ(res_a.epoch, 2);
	EQ(res_a.flags, 0);
	EXPECT(wait_retry(peer_b, res_b.token, 2000), "no retry");
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_OK);
}

/* S3.4 steps 5-6, S4.3, S4.5, S9.3 (MS-FSA 2.1.4.12): an open breaks
 * another key's write caching and goes on after the ack. */
void t_write_caching_break_and_ack(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req_a = lreq(20, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
	treq req_b = lreq(20, TNL_READ, SHARE_ALL, 2, TNL_CACHE_READ);
	tnl_open_res res_a, res_b;
	tnl_event event;
	tnl_fileid file = fid(20);
	tnl_key client1 = ckey(1), lease1 = lkey(1), client9 = ckey(9), lease9 = lkey(9);
	tnl_file_info file_info;
	uint64_t token1, token2;

	if (peer_a == NULL || peer_b == NULL)
		return;
	EQ(p_open(peer_a, 0, &req_a, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_ALL);
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_BREAK_PENDING);
	token1 = res_b.token;
	EXPECT(wait_event(peer_a, TNL_EV_BREAK, &event, 2000), "no break event");
	EQ(event.file.ino, 20);
	EQ(event.client.hi, 1);
	EQ(event.lease.lo, 1);
	EQ(event.from, CACHE_ALL);
	EQ(event.to, CACHE_READ_HANDLE);
	EQ(event.epoch, 2);
	EQ(event.flags & TNL_EVF_ACK, TNL_EVF_ACK);
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_BREAK_PENDING);
	token2 = res_b.token;
	EQ(p_break_ack(peer_a, &file, &client1, &lease1, CACHE_ALL), TNL_INVALID);
	EQ(p_break_ack(peer_a, &file, &client9, &lease9, 0), TNL_NOT_FOUND);
	EQ(p_break_ack(peer_a, &file, &client1, &lease1, CACHE_READ_HANDLE), TNL_OK);
	EXPECT(WAIT_UNTIL(2000, wait_retry(peer_b, token1, 50) || wait_retry(peer_b, token2, 50)),
	       "no retry event with token %llu or %llu", (unsigned long long)token1,
	       (unsigned long long)token2);
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_OK);
	EQ(res_b.granted, TNL_CACHE_READ);
	EQ(p_file_info(peer_a, &file, &file_info), TNL_OK);
	EQ(file_info.opens, 2);
	EQ(file_info.grants, 2);
}

/* S4.5 (MS-SMB2 3.3.5.22.2): an ack fails outside a break or above its
 * target. */
void t_ack_rules(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req = lreq(17, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE), req_b = oreq(17, TNL_READ,
										     SHARE_ALL);
	tnl_open_res res_a, res_b;
	tnl_event event;

	if (peer_a == NULL || peer_b == NULL)
		return;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(ack(peer_a, 17, 1, TNL_CACHE_READ), TNL_NOT_BREAKING);
	EQ(ack(peer_a, 17, 9, 0), TNL_NOT_FOUND);
	req_b.flags = T_BREAK_HANDLE;
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_a, 17, &event, 2000), "no break");
	EQ(event.to, TNL_CACHE_READ);
	EQ(ack(peer_a, 17, 1, CACHE_READ_HANDLE), TNL_INVALID);
	EQ(ack(peer_a, 17, 1, TNL_CACHE_READ), TNL_OK);
	EQ(ack(peer_a, 17, 1, TNL_CACHE_READ), TNL_NOT_BREAKING);
	EQ(ack(peer_a, 17, 1, 0), TNL_NOT_BREAKING);
	EXPECT(wait_retry(peer_b, res_b.token, 2000), "no retry");
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_OK);
}

/* S4.5 (MS-FSA 2.1.5.19): on a delete-pending stream the ack's target
 * loses handle caching, since 2.1.5.19 tests Stream.IsDeleted. The break
 * that the ack starts keeps the epoch (MS-SMB2 3.3.4.7 <249>). The delete
 * of a file itself marks its link (2.1.5.15.3), and the ack there keeps
 * handle caching. */
void t_ack_delete_pending(void)
{
	static const uint64_t streams[] = { 7, 0 };
	struct peer *peer_a = start(), *peer_b = start();
	tnl_key client = ckey(1), lease = lkey(1);
	tnl_open_res res1, res2, res_b;
	tnl_close_res close_res = { 0 };
	tnl_event event;

	if (peer_a == NULL || peer_b == NULL)
		return;
	for (int i = 0; i < 2; i++) {
		treq req, req_b = lreq(18, TNL_READ, SHARE_ALL, 2, TNL_CACHE_READ);
		tnl_fileid file = fid(18);

		file.stream = streams[i];
		req_b.file = file;
		req = lreq(18, TNL_READ | TNL_DELETE, SHARE_ALL, 1, CACHE_ALL);
		req.file = file;
		req.flags = TNL_OPEN_DELETE_ON_CLOSE;
		req.cookie = 6;
		EQ(p_open(peer_a, 0, &req, &res1), TNL_OK);
		EQ(res1.granted, CACHE_ALL);
		req = lreq(18, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
		req.file = file;
		EQ(p_open(peer_a, 0, &req, &res2), TNL_OK);
		EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_BREAK_PENDING);
		EXPECT(wait_break(peer_a, 18, &event, 2000), "no break");
		EQ(event.to, CACHE_READ_HANDLE);
		EQ(event.epoch, 2);
		EQ(p_close(peer_a, 0, res1.handle, &close_res), TNL_OK);
		EQ(close_res.flags & TNL_CLOSE_DELETE, 0);
		EQ(p_break_ack(peer_a, &file, &client, &lease, CACHE_READ_HANDLE), TNL_OK);
		if (file.stream != 0) {
			EXPECT(wait_break(peer_a, 18, &event, 2000), "no second break");
			EQ(event.from, CACHE_READ_HANDLE);
			EQ(event.to, TNL_CACHE_READ);
			EQ(event.epoch, 2);
			EQ(event.flags & TNL_EVF_ACK, TNL_EVF_ACK);
			EQ(p_break_ack(peer_a, &file, &client, &lease, TNL_CACHE_READ), TNL_OK);
		} else {
			EXPECT(no_break(peer_a, 18, 200), "a second break");
		}
		EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_DELETE_PENDING);
		EQ(p_close(peer_a, 0, res2.handle, &close_res), TNL_OK);
		EQ(close_res.flags & TNL_CLOSE_DELETE, TNL_CLOSE_DELETE);
		EQ(close_res.delete_cookie, 6);
		EQ(p_close_finish(peer_a, &file, 6), TNL_OK);
	}
}

/* S3.4 step 4, S4.8 (MS-FSA 2.1.5.1.2): a close ends a break of handle
 * caching. */
void t_handle_caching_break_ended_by_close(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req_a = lreq(21, TNL_READ, TNL_READ, 1, CACHE_READ_HANDLE);
	treq req_b = oreq(21, TNL_WRITE, SHARE_ALL);
	tnl_open_res res_a, res_b;
	tnl_event event;

	if (peer_a == NULL || peer_b == NULL)
		return;
	EQ(p_open(peer_a, 0, &req_a, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_READ_HANDLE);
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_BREAK_PENDING);
	EXPECT(wait_event(peer_a, TNL_EV_BREAK, &event, 2000), "no break event");
	EQ(event.from, CACHE_READ_HANDLE);
	EQ(event.to, TNL_CACHE_READ);
	EQ(event.flags & TNL_EVF_ACK, TNL_EVF_ACK);
	EQ(p_close(peer_a, 0, res_a.handle, NULL), TNL_OK);
	EXPECT(wait_event(peer_b, TNL_EV_RETRY, &event, 2000), "no retry event");
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_OK);
}

/* S3.4 steps 4-5 (MS-FSA 2.1.5.1.2): the conflict takes handle caching, and
 * the retry takes write caching. */
void t_share_conflict_takes_handle_then_write_caching(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req, req_b = oreq(19, TNL_WRITE, SHARE_ALL);
	tnl_open_res res1, res2, res_b;
	tnl_event event;

	if (peer_a == NULL || peer_b == NULL)
		return;
	req = lreq(19, TNL_READ | TNL_WRITE, TNL_READ, 1, CACHE_ALL);
	EQ(p_open(peer_a, 0, &req, &res1), TNL_OK);
	EQ(res1.granted, CACHE_ALL);
	req = lreq(19, TNL_READ, SHARE_ALL, 1, CACHE_ALL);
	EQ(p_open(peer_a, 0, &req, &res2), TNL_OK);
	EQ(res2.granted, CACHE_ALL);
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_a, 19, &event, 2000), "no break");
	EQ(event.from, CACHE_ALL);
	EQ(event.to, CACHE_READ_WRITE);
	EQ(event.epoch, 2);
	EQ(event.flags & TNL_EVF_ACK, TNL_EVF_ACK);
	EQ(p_close(peer_a, 0, res1.handle, NULL), TNL_OK);
	EQ(ack(peer_a, 19, 1, CACHE_READ_WRITE), TNL_OK);
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_a, 19, &event, 2000), "no break of write caching");
	EQ(event.from, CACHE_READ_WRITE);
	EQ(event.to, TNL_CACHE_READ);
	EQ(event.epoch, 3);
	EQ(ack(peer_a, 19, 1, TNL_CACHE_READ), TNL_OK);
	EXPECT(wait_retry(peer_b, res_b.token, 2000), "no retry");
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_OK);
}

/* S3.2 (MS-FSA 2.1.5.1.2.2), S3.4 step 4 (MS-FSA 2.1.5.1.2): a sharing
 * violation breaks only the handle caching of other keys, whether their
 * grants cover the conflict or not, and checks again after the ack. */
void t_violation_breaks_handle_caching(void)
{
	struct peer *peer_a = start(), *peer_b = start(), *peer_c = start();
	treq req_a = oreq(22, TNL_READ, TNL_READ), req_b = oreq(22, TNL_WRITE, SHARE_ALL);
	treq req_c = lreq(22, TNL_READ, TNL_READ, 3, CACHE_READ_HANDLE);
	treq req_key4 = lreq(23, TNL_READ | TNL_WRITE, TNL_READ, 4, CACHE_READ_HANDLE);
	tnl_open_res res;
	tnl_event event;

	if (peer_a == NULL || peer_b == NULL || peer_c == NULL)
		return;
	EQ(p_open(peer_a, 0, &req_a, &res), TNL_OK);
	EQ(p_open(peer_b, 0, &req_b, &res), TNL_SHARING_VIOLATION);
	EQ(p_open(peer_c, 0, &req_c, &res), TNL_OK);
	EQ(res.granted, CACHE_READ_HANDLE);
	EQ(p_open(peer_b, 0, &req_b, &res), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_c, 22, &event, 2000), "no break");
	EQ(event.to, TNL_CACHE_READ);
	EQ(ack(peer_c, 22, 3, TNL_CACHE_READ), TNL_OK);
	EXPECT(wait_retry(peer_b, res.token, 2000), "no retry");
	EQ(p_open(peer_b, 0, &req_b, &res), TNL_SHARING_VIOLATION);
	EQ(count_events(peer_c, 200), 0);
	EQ(p_open(peer_c, 0, &req_key4, &res), TNL_OK);
	req_key4.access = TNL_WRITE;
	EQ(p_open(peer_c, 0, &req_key4, &res), TNL_SHARING_VIOLATION);
	EQ(p_open(peer_a, 0, &req_key4, &res), TNL_SHARING_VIOLATION);
}

/* S4.4, S4.6, S9.3 (MS-SMB2 3.3.6.5): a break without an ack times out to
 * no caching. */
void t_break_timeout(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req_a = lreq(23, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
	treq req_b = lreq(23, TNL_READ, SHARE_ALL, 2, TNL_CACHE_READ);
	tnl_open_res res_a, res_b;
	tnl_event event;
	uint64_t start_ms;
	int status;

	if (peer_a == NULL || peer_b == NULL)
		return;
	req_a.break_ms = 200;
	EQ(p_open(peer_a, 0, &req_a, &res_a), TNL_OK);
	start_ms = now_ms();
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_a, 23, &event, 2000), "no break");
	EQ(event.to, CACHE_READ_HANDLE);
	EQ(event.epoch, 2);
	EQ(event.flags & TNL_EVF_TIMEOUT, 0);
	status = p_open(peer_b, 0, &req_b, &res_b);
	if (now_ms() < start_ms + 180)
		EQ(status, TNL_BREAK_PENDING);
	/* A waiter that gets no TNL_EV_RETRY retries after the timeout. */
	wait_retry(peer_b, res_b.token, 1000);
	EQ(open_until(peer_b, &req_b, &res_b, TNL_OK, 1000), TNL_OK);
	EQ(res_b.granted, TNL_CACHE_READ);
	EXPECT(wait_break(peer_a, 23, &event, 2000), "no timeout event");
	EQ(event.flags & TNL_EVF_TIMEOUT, TNL_EVF_TIMEOUT);
	EQ(event.flags & TNL_EVF_ACK, 0);
	EQ(event.from, CACHE_ALL);
	EQ(event.to, 0);
	EQ(event.epoch, 2);
	EQ(ack(peer_a, 23, 1, CACHE_READ_HANDLE), TNL_NOT_BREAKING);
	req_a = lreq(23, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE);
	EQ(p_open(peer_a, 0, &req_a, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_READ_HANDLE);
	EQ(res_a.epoch, 3);
}

/* S4.4, S4.6 (MS-SMB2 3.3.6.5): a grant keeps the break_ms of its open. */
void t_break_ms(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req, req_b1 = lreq(24, TNL_READ, SHARE_ALL, 2, TNL_CACHE_READ);
	treq req_b2 = lreq(25, TNL_READ, SHARE_ALL, 4, TNL_CACHE_READ);
	tnl_open_res res_a, res_b1, res_b2;
	tnl_event event;
	uint64_t start_ms;

	if (peer_a == NULL || peer_b == NULL)
		return;
	req = lreq(24, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
	req.break_ms = 3000;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req = lreq(25, TNL_READ | TNL_WRITE, SHARE_ALL, 3, CACHE_ALL);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	start_ms = now_ms();
	EQ(p_open(peer_b, 0, &req_b1, &res_b1), TNL_BREAK_PENDING);
	EQ(p_open(peer_b, 0, &req_b2, &res_b2), TNL_BREAK_PENDING);
	while (now_ms() < start_ms + 900)
		sleep_ms(20);
	EQ(ack(peer_a, 24, 1, CACHE_READ_HANDLE), TNL_OK);
	EQ(ack(peer_a, 25, 3, CACHE_READ_HANDLE), TNL_NOT_BREAKING);
	/* The timeout replaced the break that peer_a had not read (S9.4). */
	EXPECT(wait_break(peer_a, 25, &event, 2000), "no timeout event");
	EQ(event.flags, TNL_EVF_TIMEOUT);
	EQ(event.from, CACHE_ALL);
	EQ(event.to, 0);
	EXPECT(no_break(peer_a, 25, 200), "two events for one grant");
	EQ(open_until(peer_b, &req_b1, &res_b1, TNL_OK, 1000), TNL_OK);
	EQ(open_until(peer_b, &req_b2, &res_b2, TNL_OK, 1000), TNL_OK);
}

/* S4.3, S4.9 (MS-SMB2 3.3.4.7): a break from read caching to none needs no
 * ack. The open goes on. */
void t_break_noack(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req_a = lreq(24, TNL_READ, SHARE_ALL, 1, TNL_CACHE_READ);
	treq req_b = oreq(24, TNL_READ | TNL_WRITE, SHARE_ALL);
	tnl_open_res res_a, res_b;
	tnl_event event;

	if (peer_a == NULL || peer_b == NULL)
		return;
	EQ(p_open(peer_a, 0, &req_a, &res_a), TNL_OK);
	req_b.flags = TNL_OPEN_TRUNCATE;
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_OK);
	EXPECT(wait_event(peer_a, TNL_EV_BREAK, &event, 2000), "no break event");
	EQ(event.from, TNL_CACHE_READ);
	EQ(event.to, 0);
	EQ(event.flags & TNL_EVF_ACK, 0);
	EQ(event.epoch, 2);
	EQ(p_open(peer_a, 0, &req_a, &res_a), TNL_OK);
	EQ(res_a.granted, TNL_CACHE_READ);
	EQ(res_a.epoch, 3);
}

/* S4.7, S4.9 (MS-SMB2 3.3.1.4, RFC 8881 18.32.4): tnl_break_read() breaks
 * a read lease without waiting for an ack, and waits for the ack of a
 * recall grant. */
void t_break_read(void)
{
	struct peer *peer_a = start(), *peer_b = start(), *peer_c = start(), *peer_d = start();
	treq req_a = lreq(25, TNL_READ, SHARE_ALL, 1, TNL_CACHE_READ);
	treq req_b = oreq(25, TNL_READ | TNL_WRITE, SHARE_ALL);
	treq req_c = lreq(26, TNL_READ, SHARE_ALL, 3, TNL_CACHE_READ);
	treq req_d = oreq(26, TNL_READ, SHARE_ALL);
	tnl_open_res res_a, res_b, res_c, res_d;
	tnl_event event;
	tnl_fileid file26 = fid(26);
	tnl_key client3 = ckey(3), lease3 = lkey(3);
	uint64_t token;

	if (peer_a == NULL || peer_b == NULL || peer_c == NULL || peer_d == NULL)
		return;
	EQ(p_open(peer_a, 0, &req_a, &res_a), TNL_OK);
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_OK);
	EQ(p_break_read(peer_b, res_b.handle, &token), TNL_OK);
	EXPECT(wait_event(peer_a, TNL_EV_BREAK, &event, 2000), "no break event");
	EQ(event.from, TNL_CACHE_READ);
	EQ(event.to, 0);
	EQ(event.flags & TNL_EVF_ACK, 0);
	req_c.flags = T_RECALL;
	EQ(p_open(peer_c, 0, &req_c, &res_c), TNL_OK);
	EQ(p_open(peer_d, 0, &req_d, &res_d), TNL_OK);
	EQ(p_break_read(peer_d, res_d.handle, &token), TNL_BREAK_PENDING);
	EXPECT(wait_event(peer_c, TNL_EV_BREAK, &event, 2000), "no recall event");
	EQ(event.to, 0);
	EQ(event.flags & TNL_EVF_ACK, TNL_EVF_ACK);
	EQ(p_break_ack(peer_c, &file26, &client3, &lease3, 0), TNL_OK);
	EXPECT(wait_event(peer_d, TNL_EV_RETRY, &event, 2000), "no retry event");
	EQ(p_break_read(peer_d, res_d.handle, &token), TNL_OK);
}

/* S4.7, S4.9 (MS-FSA 2.1.4.12, MS-SMB2 3.3.1.4): each bit of tnl_break()
 * breaks what its kind of change requires, and no bit or an unknown bit is
 * invalid. */
void t_break_call(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req;
	tnl_open_res res_a, res_b;
	tnl_event event;
	uint64_t token = 0;

	if (peer_a == NULL || peer_b == NULL)
		return;
	req = lreq(46, TNL_READ, SHARE_ALL, 1, TNL_CACHE_READ);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req = oreq(46, TNL_READ | TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	EQ(p_break(peer_b, res_b.handle, 0, &token), TNL_INVALID);
	EQ(p_break(peer_b, res_b.handle, 0x10, &token), TNL_INVALID);
	EQ(p_break(peer_b, res_a.handle, TNL_BREAK_DATA, &token), TNL_NOT_FOUND);
	EQ(p_break(peer_b, res_b.handle, TNL_BREAK_ATTR | TNL_BREAK_NAME, &token),
	   TNL_OK);
	EXPECT(no_break(peer_a, 46, 200), "an attribute or name change broke read caching");
	EQ(p_break(peer_b, res_b.handle, TNL_BREAK_DATA, &token), TNL_OK);
	EXPECT(wait_break(peer_a, 46, &event, 2000), "no break");
	EQ(event.from, TNL_CACHE_READ);
	EQ(event.to, 0);
	EQ(event.flags & TNL_EVF_ACK, 0);
	/* For read and handle caching, a write does not wait, but the break
	 * needs an ack (MS-SMB2 3.3.4.7). */
	req = lreq(47, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req = oreq(47, TNL_READ | TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	EQ(p_break_read(peer_b, res_b.handle, &token), TNL_OK);
	EXPECT(wait_break(peer_a, 47, &event, 2000), "no break");
	EQ(event.from, CACHE_READ_HANDLE);
	EQ(event.to, 0);
	EQ(event.flags & TNL_EVF_ACK, TNL_EVF_ACK);
	EQ(ack(peer_a, 47, 1, 0), TNL_OK);
	req = lreq(48, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req = oreq(48, TNL_READ | TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	EQ(p_break(peer_b, res_b.handle, TNL_BREAK_DATA | TNL_BREAK_NAME, &token),
	   TNL_BREAK_PENDING);
	EXPECT(token != 0, "no token");
	EXPECT(wait_break(peer_a, 48, &event, 2000), "no break");
	EQ(event.from, CACHE_READ_HANDLE);
	EQ(event.to, 0);
	EQ(event.flags & TNL_EVF_ACK, TNL_EVF_ACK);
	EQ(ack(peer_a, 48, 1, 0), TNL_OK);
	EXPECT(wait_retry(peer_b, token, 2000), "no retry");
	EQ(p_break(peer_b, res_b.handle, TNL_BREAK_DATA | TNL_BREAK_NAME, &token),
	   TNL_OK);
	req = lreq(49, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(p_break(peer_a, res_a.handle,
		   TNL_BREAK_DATA | TNL_BREAK_NAME | TNL_BREAK_ATTR, &token),
	   TNL_OK);
	EXPECT(no_break(peer_a, 49, 200), "the own grant was broken");
}

/* S4.7, S4.11 (MS-SMB2 3.3.1.4): tnl_break() with TNL_BREAK_NO_HOLD breaks
 * as it does without the flag, and holds nothing. It leaves the hold of an
 * earlier break through the handle. On a file where nothing caches it skips
 * the lock, so the leases below come after many such calls. Each must still
 * break, whether its grant is new or got its caching back. */
void t_break_no_hold(void)
{
	const uint32_t what = TNL_BREAK_DATA | TNL_BREAK_NO_HOLD;
	struct peer *peer_a = start(), *peer_b = start(), *peer_c = start();
	tnl_open_req io_req = {
		.kind = TNL_KIND_LOCAL, .flags = TNL_OPEN_IO, .file = fid(60),
		.args.local = { .access = TNL_READ, .off = 0, .len = 10 },
	};
	treq req, read;
	tnl_open_res res_a, res_b, res_c, res_io;
	tnl_event event;
	uint64_t token = 0;

	if (peer_a == NULL || peer_b == NULL || peer_c == NULL)
		return;
	req = oreq(60, TNL_READ | TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	EQ(p_break(peer_b, res_b.handle, TNL_BREAK_NO_HOLD, &token), TNL_INVALID);
	EQ(p_break(peer_b, res_b.handle, what | 0x10, &token), TNL_INVALID);
	EQ(p_open_t(peer_b, 0, &io_req, &res_io), TNL_OK);
	for (int i = 0; i < 3000; i++)
		EQ(p_break(peer_b, res_b.handle, what, &token), TNL_OK);
	EQ(p_break(peer_b, res_io.handle, what, &token), TNL_INVALID);
	EQ(p_close(peer_b, 0, res_io.handle, NULL), TNL_OK);
	for (uint64_t key = 1; key <= 3; key++) {
		read = lreq(60, TNL_READ, SHARE_ALL, key, TNL_CACHE_READ);
		EQ(p_open(peer_a, 0, &read, &res_a), TNL_OK);
		EQ(res_a.granted, TNL_CACHE_READ);
		EQ(p_break(peer_b, res_b.handle, what, &token), TNL_OK);
		EXPECT(wait_break(peer_a, 60, &event, 2000), "a new lease did not break");
		EQ(event.from, TNL_CACHE_READ);
		EQ(event.to, 0);
		/* The break holds nothing, so another key gets read caching. */
		req = lreq(60, TNL_READ, SHARE_ALL, 100 + key, TNL_CACHE_READ);
		EQ(p_open(peer_c, 0, &req, &res_c), TNL_OK);
		EQ(res_c.granted, TNL_CACHE_READ);
		EQ(p_close(peer_c, 0, res_c.handle, NULL), TNL_OK);
		/* The lease keeps its open at 0, and gets read caching back. */
		for (int i = 0; i < 100; i++)
			EQ(p_break(peer_b, res_b.handle, what, &token), TNL_OK);
		EQ(p_open(peer_a, 0, &read, &res_c), TNL_OK);
		EQ(res_c.granted, TNL_CACHE_READ);
		EQ(p_break(peer_b, res_b.handle, what, &token), TNL_OK);
		EXPECT(wait_break(peer_a, 60, &event, 2000),
		       "a lease that got caching back did not break");
		EQ(event.to, 0);
		EQ(p_close(peer_a, 0, res_c.handle, NULL), TNL_OK);
		EQ(p_close(peer_a, 0, res_a.handle, NULL), TNL_OK);
	}
	EQ(p_break(peer_b, res_b.handle, TNL_BREAK_DATA, &token), TNL_OK);
	EQ(p_break(peer_b, res_b.handle, what, &token), TNL_OK);
	req = lreq(60, TNL_READ, SHARE_ALL, 200, TNL_CACHE_READ);
	EQ(p_open(peer_c, 0, &req, &res_c), TNL_OK);
	EQ(res_c.granted, 0);
	EQ(p_break_end(peer_b, res_b.handle), TNL_OK);
	req = lreq(60, TNL_READ, SHARE_ALL, 201, TNL_CACHE_READ);
	EQ(p_open(peer_c, 0, &req, &res_c), TNL_OK);
	EQ(res_c.granted, TNL_CACHE_READ);
}

/* S3.4 step 6, S4.9 (MS-FSA 2.1.4.12): a break from read and handle caching
 * to none needs an ack, not a wait. */
void t_wait_rules(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req;
	tnl_open_res res_a, res_b;
	tnl_event event;
	uint64_t token = 0;

	if (peer_a == NULL || peer_b == NULL)
		return;
	req = lreq(50, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req = oreq(50, TNL_READ | TNL_WRITE, SHARE_ALL);
	req.flags = TNL_OPEN_TRUNCATE;
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	EXPECT(wait_break(peer_a, 50, &event, 2000), "no break");
	EQ(event.from, CACHE_READ_HANDLE);
	EQ(event.to, 0);
	EQ(event.flags & TNL_EVF_ACK, TNL_EVF_ACK);
	EQ(probe(peer_a, 50, 1, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_READ_HANDLE);
	EQ(res_a.flags & TNL_OPEN_RES_BREAKING, TNL_OPEN_RES_BREAKING);
	EQ(ack(peer_a, 50, 1, 0), TNL_OK);
	EQ(probe(peer_a, 50, 1, &res_a), TNL_OK);
	EQ(res_a.granted, 0);
	EQ(res_a.flags, 0);
	req = lreq(51, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req = oreq(51, TNL_READ, SHARE_ALL);
	req.flags = T_BREAK_HANDLE;
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_a, 51, &event, 2000), "no break");
	EQ(event.to, TNL_CACHE_READ);
	EQ(ack(peer_a, 51, 1, TNL_CACHE_READ), TNL_OK);
	EXPECT(wait_retry(peer_b, res_b.token, 2000), "no retry");
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	req = lreq(52, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req = oreq(52, TNL_READ | TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	EQ(p_break(peer_b, res_b.handle, TNL_BREAK_NAME, &token), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_a, 52, &event, 2000), "no break");
	EQ(event.to, TNL_CACHE_READ);
	EQ(ack(peer_a, 52, 1, TNL_CACHE_READ), TNL_OK);
	EXPECT(wait_retry(peer_b, token, 2000), "no retry");
	EQ(p_break(peer_b, res_b.handle, TNL_BREAK_NAME, &token), TNL_OK);
	/* Any open of another key breaks write caching. */
	req = lreq(53, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req = oreq(53, TNL_READ, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_a, 53, &event, 2000), "no break");
	EQ(event.to, CACHE_READ_HANDLE);
	EQ(ack(peer_a, 53, 1, CACHE_READ_HANDLE), TNL_OK);
	EXPECT(wait_retry(peer_b, res_b.token, 2000), "no retry");
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	/* A write through an attribute open that broke nothing breaks write
	 * caching. */
	req = lreq(54, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req = oreq(54, 0, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	EQ(p_break(peer_b, res_b.handle, TNL_BREAK_DATA, &token), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_a, 54, &event, 2000), "no break");
	EQ(event.from, CACHE_ALL);
	EQ(event.to, 0);
	EQ(ack(peer_a, 54, 1, 0), TNL_OK);
	EXPECT(wait_retry(peer_b, token, 2000), "no retry");
	EQ(p_break(peer_b, res_b.handle, TNL_BREAK_DATA, &token), TNL_OK);
}

/* S4.3, S4.5, S4.9 (MS-FSA 2.1.4.12, 2.1.5.19): a write lowers a break of
 * handle caching. The break that the ack starts keeps the epoch (MS-SMB2
 * 3.3.4.7 <249>). */
void t_break_lower(void)
{
	struct peer *peer_a = start(), *peer_b = start(), *peer_c = start();
	treq req_a = lreq(55, TNL_READ, TNL_READ | TNL_WRITE, 1, CACHE_READ_HANDLE);
	treq req_b = oreq(55, TNL_READ | TNL_WRITE, SHARE_ALL);
	treq req_c = oreq(55, TNL_DELETE, SHARE_ALL);
	tnl_open_res res_a, res_b, res_c;
	tnl_event event;
	uint64_t handle_a, token = 0;

	if (peer_a == NULL || peer_b == NULL || peer_c == NULL)
		return;
	EQ(p_open(peer_a, 0, &req_a, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_READ_HANDLE);
	handle_a = res_a.handle;
	EQ(p_open(peer_c, 0, &req_c, &res_c), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_a, 55, &event, 2000), "no break");
	EQ(event.from, CACHE_READ_HANDLE);
	EQ(event.to, TNL_CACHE_READ);
	EQ(event.epoch, 2);
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_OK);
	EQ(p_break(peer_b, res_b.handle, TNL_BREAK_DATA, &token), TNL_OK);
	EXPECT(no_break(peer_a, 55, 200), "an event for the lowered target");
	EQ(ack(peer_a, 55, 1, TNL_CACHE_READ), TNL_OK);
	EXPECT(wait_break(peer_a, 55, &event, 2000), "no second break");
	EQ(event.from, TNL_CACHE_READ);
	EQ(event.to, 0);
	EQ(event.epoch, 2);
	EQ(event.flags & TNL_EVF_ACK, 0);
	EQ(probe(peer_a, 55, 1, &res_a), TNL_OK);
	EQ(res_a.granted, 0);
	EQ(res_a.epoch, 2);
	EQ(res_a.flags, 0);
	EQ(p_open(peer_c, 0, &req_c, &res_c), TNL_SHARING_VIOLATION);
	EQ(p_close(peer_a, 0, handle_a, NULL), TNL_OK);
	EQ(p_open(peer_c, 0, &req_c, &res_c), TNL_OK);
}

/* S4.3, S4.5, S4.9 (MS-FSA 2.1.4.12, 2.1.5.19): opens wait out a break of
 * write caching. The break that the ack starts keeps the epoch (MS-SMB2
 * 3.3.4.7 <249>). */
void t_opens_wait_out_a_write_caching_break(void)
{
	struct peer *peer_a = start(), *peer_b = start(), *peer_d = start(), *peer_e = start();
	treq req_a = lreq(56, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
	treq req_b = lreq(56, TNL_READ, SHARE_ALL, 2, TNL_CACHE_READ);
	treq req_d = lreq(56, TNL_READ, SHARE_ALL, 4, TNL_CACHE_READ);
	treq req_e = oreq(56, TNL_READ, SHARE_ALL);
	tnl_open_res res_a, res_b, res_d, res_e;
	tnl_event event;

	if (peer_a == NULL || peer_b == NULL || peer_d == NULL || peer_e == NULL)
		return;
	req_e.flags = T_BREAK_HANDLE;
	EQ(p_open(peer_a, 0, &req_a, &res_a), TNL_OK);
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_a, 56, &event, 2000), "no break");
	EQ(event.to, CACHE_READ_HANDLE);
	EQ(event.epoch, 2);
	EQ(p_open(peer_d, 0, &req_d, &res_d), TNL_BREAK_PENDING);
	EQ(p_open(peer_e, 0, &req_e, &res_e), TNL_BREAK_PENDING);
	EXPECT(no_break(peer_a, 56, 200), "an event for the lowered target");
	EQ(ack(peer_a, 56, 1, CACHE_READ_HANDLE), TNL_OK);
	EXPECT(wait_break(peer_a, 56, &event, 2000), "no second break");
	EQ(event.from, CACHE_READ_HANDLE);
	EQ(event.to, TNL_CACHE_READ);
	EQ(event.epoch, 2);
	EQ(event.flags & TNL_EVF_ACK, TNL_EVF_ACK);
	EQ(probe(peer_a, 56, 1, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_READ_HANDLE);
	EQ(res_a.flags & TNL_OPEN_RES_BREAKING, TNL_OPEN_RES_BREAKING);
	EQ(ack(peer_a, 56, 1, TNL_CACHE_READ), TNL_OK);
	EXPECT(wait_retry(peer_b, res_b.token, 2000), "no retry at b");
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_OK);
	EQ(res_b.granted, TNL_CACHE_READ);
	EXPECT(wait_retry(peer_d, res_d.token, 2000), "no retry at d");
	EQ(p_open(peer_d, 0, &req_d, &res_d), TNL_OK);
	EQ(res_d.granted, TNL_CACHE_READ);
	EXPECT(wait_retry(peer_e, res_e.token, 2000), "no retry at e");
	EQ(p_open(peer_e, 0, &req_e, &res_e), TNL_OK);
}

/* S4.4: when a grant's home context ends, a break reaches another open of
 * its key. */
void t_home_moves(void)
{
	struct peer *peer_a = start(), *peer_a2 = start(), *peer_b = start(), *peer_c = start();
	treq req_a = lreq(94, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE);
	treq req_c = oreq(94, TNL_READ, SHARE_ALL);
	tnl_open_res res;
	tnl_event event;
	tnl_fileid file = fid(94), file2 = fid(95);
	tnl_key client1 = ckey(1), lease1 = lkey(1);

	if (peer_a == NULL || peer_a2 == NULL || peer_b == NULL || peer_c == NULL)
		return;
	EQ(p_poll_fd(peer_b, 0), 0);
	/* The home detaches while another open of the key stays. */
	EQ(p_open(peer_a, 0, &req_a, &res), TNL_OK);
	EQ(p_open(peer_b, 0, &req_a, &res), TNL_OK);
	p_detach(peer_a);
	req_c.flags = T_BREAK_HANDLE;
	EQ(p_open(peer_c, 0, &req_c, &res), TNL_BREAK_PENDING);
	EXPECT(wait_event(peer_b, TNL_EV_BREAK, &event, 2000), "no break at b");
	EQ(p_break_ack(peer_b, &file, &client1, &lease1, TNL_CACHE_READ), TNL_OK);
	EQ(open_until(peer_c, &req_c, &res, TNL_OK, 2000), TNL_OK);
	/* An open of the key after the home ended becomes the home. */
	req_a = lreq(95, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE);
	req_a.flags = TNL_OPEN_DURABLE;
	req_a.cookie = 13;
	EQ(p_open(peer_a2, 0, &req_a, &res), TNL_OK);
	p_detach(peer_a2);
	req_a.flags = 0;
	req_a.cookie = 0;
	EQ(p_open(peer_b, 0, &req_a, &res), TNL_OK);
	req_c = oreq(95, TNL_READ, SHARE_ALL);
	req_c.flags = T_BREAK_HANDLE;
	EQ(p_open(peer_c, 0, &req_c, &res), TNL_BREAK_PENDING);
	EXPECT(wait_event(peer_b, TNL_EV_BREAK, &event, 2000), "no break at b");
	EQ(p_break_ack(peer_b, &file2, &client1, &lease1, TNL_CACHE_READ), TNL_OK);
	EQ(open_until(peer_c, &req_c, &res, TNL_OK, 2000), TNL_OK);
}
