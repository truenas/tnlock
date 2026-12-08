/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* tnl_conform's tests of recall grants, which are NFS delegations (S4.3,
 * S4.6, S4.8, S4.10). */
#define _GNU_SOURCE
#include "conform.h"

/* S4.3, S4.9 (RFC 8881 18.16.4, 10.2): writes recall read caching, and any
 * open recalls read and write caching. */
void t_recall(void)
{
	struct peer *peer_a = start(), *peer_b = start(), *peer_c = start(), *peer_d = start();
	treq req_a = lreq(27, TNL_READ, SHARE_ALL, 1, TNL_CACHE_READ);
	treq req_read = oreq(27, TNL_READ, SHARE_ALL), req_write = oreq(27, TNL_READ | TNL_WRITE,
									SHARE_ALL);
	treq req_c = lreq(28, TNL_READ | TNL_WRITE, SHARE_ALL, 3, CACHE_READ_WRITE);
	treq req_d = oreq(28, TNL_READ, SHARE_ALL);
	tnl_open_res res;
	tnl_event event;
	tnl_fileid file27 = fid(27);
	tnl_key client1 = ckey(1), lease1 = lkey(1);

	if (peer_a == NULL || peer_b == NULL || peer_c == NULL || peer_d == NULL)
		return;
	req_a.flags = T_RECALL;
	EQ(p_open(peer_a, 0, &req_a, &res), TNL_OK);
	EQ(p_open(peer_b, 0, &req_read, &res), TNL_OK);
	EQ(p_open(peer_b, 0, &req_write, &res), TNL_BREAK_PENDING);
	EXPECT(wait_event(peer_a, TNL_EV_BREAK, &event, 2000), "no recall event");
	EQ(event.from, TNL_CACHE_READ);
	EQ(event.to, 0);
	EQ(event.flags & TNL_EVF_ACK, TNL_EVF_ACK);
	EQ(p_break_ack(peer_a, &file27, &client1, &lease1, 0), TNL_OK);
	EXPECT(wait_event(peer_b, TNL_EV_RETRY, &event, 2000), "no retry event");
	EQ(p_open(peer_b, 0, &req_write, &res), TNL_OK);
	req_c.flags = T_RECALL;
	EQ(p_open(peer_c, 0, &req_c, &res), TNL_OK);
	EQ(res.granted, CACHE_READ_WRITE);
	EQ(p_open(peer_d, 0, &req_d, &res), TNL_BREAK_PENDING);
	EXPECT(wait_event(peer_c, TNL_EV_BREAK, &event, 2000), "no recall event");
	EQ(event.from, CACHE_READ_WRITE);
	EQ(event.to, 0);
	EQ(event.flags & TNL_EVF_ACK, TNL_EVF_ACK);
}

/* S1.5, S2.2, S4.6, S4.8 (RFC 8881 10.4, 10.4.5): a recall grant outlives
 * its opens until an ack, a timeout or the end of its home's owner. A
 * grant at no caching goes with its last open. */
void t_recall_outlive(void)
{
	struct peer *peer_b = start(), *peer_c = start(), *peer_d = start();
	treq req, req_write = oreq(57, TNL_READ | TNL_WRITE, SHARE_ALL);
	tnl_open_res res_b, res_c, res_d;
	tnl_event event;
	tnl_fileid file56 = fid(56), file57 = fid(57), file58 = fid(58), file59 = fid(59);
	tnl_file_info file_info;

	if (peer_b == NULL || peer_c == NULL || peer_d == NULL)
		return;
	req = lreq(57, TNL_READ, SHARE_ALL, 3, TNL_CACHE_READ);
	req.flags = T_RECALL;
	EQ(p_open(peer_c, 0, &req, &res_c), TNL_OK);
	EQ(res_c.granted, TNL_CACHE_READ);
	EQ(p_close(peer_c, 0, res_c.handle, NULL), TNL_OK);
	EQ(p_file_info(peer_b, &file57, &file_info), TNL_OK);
	EQ(file_info.opens, 0);
	EQ(file_info.grants, 1);
	EQ(p_open(peer_b, 0, &req_write, &res_b), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_c, 57, &event, 2000), "no recall");
	EQ(event.from, TNL_CACHE_READ);
	EQ(event.to, 0);
	EQ(event.flags & TNL_EVF_ACK, TNL_EVF_ACK);
	EQ(ack(peer_c, 57, 3, 0), TNL_OK);
	EXPECT(wait_retry(peer_b, res_b.token, 2000), "no retry");
	EQ(p_open(peer_b, 0, &req_write, &res_b), TNL_OK);
	EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
	EQ(p_file_info(peer_b, &file57, &file_info), TNL_NOT_FOUND);
	/* The grant goes when the owner of its home ends. */
	req = lreq(58, TNL_READ, SHARE_ALL, 4, TNL_CACHE_READ);
	req.flags = T_RECALL;
	EQ(p_open(peer_d, 0, &req, &res_d), TNL_OK);
	EQ(p_close(peer_d, 0, res_d.handle, NULL), TNL_OK);
	EQ(p_file_info(peer_b, &file58, &file_info), TNL_OK);
	EQ(file_info.grants, 1);
	p_detach(peer_d);
	EQ(p_file_info(peer_b, &file58, &file_info), TNL_NOT_FOUND);
	/* A grant at no caching goes with its last open. */
	req = oreq(59, TNL_READ | TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	req = lreq(59, TNL_READ, SHARE_ALL, 3, TNL_CACHE_READ);
	req.flags = T_RECALL;
	EQ(p_open(peer_c, 0, &req, &res_c), TNL_OK);
	EQ(res_c.granted, 0);
	EQ(p_close(peer_c, 0, res_c.handle, NULL), TNL_OK);
	EQ(p_file_info(peer_b, &file59, &file_info), TNL_OK);
	EQ(file_info.grants, 0);
	/* A recall without an answer ends at no caching after the grant's
	 * timeout. */
	req = lreq(56, TNL_READ, SHARE_ALL, 3, TNL_CACHE_READ);
	req.flags = T_RECALL;
	req.break_ms = 200;
	EQ(p_open(peer_c, 0, &req, &res_c), TNL_OK);
	EQ(p_close(peer_c, 0, res_c.handle, NULL), TNL_OK);
	req = oreq(56, TNL_READ | TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_BREAK_PENDING);
	wait_retry(peer_b, res_b.token, 1000);
	EQ(open_until(peer_b, &req, &res_b, TNL_OK, 1000), TNL_OK);
	/* The timeout replaced the recall that peer_c had not read (S9.4). */
	EXPECT(wait_break(peer_c, 56, &event, 2000), "no timeout event");
	EQ(event.flags, TNL_EVF_TIMEOUT);
	EQ(event.to, 0);
	EXPECT(no_break(peer_c, 56, 200), "two events for one grant");
	EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
	EQ(p_file_info(peer_b, &file56, &file_info), TNL_NOT_FOUND);
}

/* Has peer_c take a recall grant of read caching for key 3 on ino, and returns
 * the handle. */
static uint64_t recall_grant(struct peer *peer_c, uint64_t ino, uint32_t share,
			     int closed)
{
	treq req = lreq(ino, TNL_READ, share, 3, TNL_CACHE_READ);
	tnl_open_res res;

	req.flags = T_RECALL;
	EQ(p_open(peer_c, 0, &req, &res), TNL_OK);
	EQ(res.granted, TNL_CACHE_READ);
	if (closed)
		EQ(p_close(peer_c, 0, res.handle, NULL), TNL_OK);
	return res.handle;
}

/* Checks that peer_c's grant on ino is recalled from read caching to none and
 * that the recall needs an ack. */
static void recalled(struct peer *peer_c, uint64_t ino, int acked)
{
	tnl_event event;

	EXPECT(wait_break(peer_c, ino, &event, 2000), "no recall on %llu",
	       (unsigned long long)ino);
	EQ(event.from, TNL_CACHE_READ);
	EQ(event.to, 0);
	EQ(event.flags & TNL_EVF_ACK, TNL_EVF_ACK);
	if (acked)
		EQ(ack(peer_c, ino, 3, 0), TNL_OK);
}

/* An open by peer_b recalls the grant, waits and goes on after the ack. */
static void recall_open(struct peer *peer_b, struct peer *peer_c, uint64_t ino,
			uint32_t access, uint32_t share, uint32_t flags)
{
	treq req = oreq(ino, access, share);
	tnl_open_res res;

	req.flags = flags;
	recall_grant(peer_c, ino, SHARE_ALL, 1);
	EQ(p_open(peer_b, 0, &req, &res), TNL_BREAK_PENDING);
	recalled(peer_c, ino, 1);
	EXPECT(wait_retry(peer_b, res.token, 2000), "no retry on %llu",
	       (unsigned long long)ino);
	EQ(p_open(peer_b, 0, &req, &res), TNL_OK);
}

/* tnl_break(what) through an open of peer_b recalls the grant in the same
 * way. */
static void recall_break(struct peer *peer_b, struct peer *peer_c, uint64_t ino,
			 uint32_t what)
{
	treq req = oreq(ino, TNL_READ, SHARE_ALL);
	tnl_open_res res;
	uint64_t token = 0;

	recall_grant(peer_c, ino, SHARE_ALL, 1);
	EQ(p_open(peer_b, 0, &req, &res), TNL_OK);
	EQ(p_break(peer_b, res.handle, what, &token), TNL_BREAK_PENDING);
	recalled(peer_c, ino, 1);
	EXPECT(wait_retry(peer_b, token, 2000), "no retry on %llu",
	       (unsigned long long)ino);
	EQ(p_break(peer_b, res.handle, what, &token), TNL_OK);
}

/* S4.3, S4.7, S4.9 (RFC 8881 10.4.4, 18.16.4, 18.30.4): writes, deletes,
 * opens that deny reads, share conflicts and tnl_break() recall read
 * caching, while reads and attribute opens do not. */
void t_recall_triggers(void)
{
	struct peer *peer_b = start(), *peer_c = start(), *peer_d = start();
	treq req;
	tnl_open_res res_b, res_c, res_d;
	uint64_t handle;

	if (peer_b == NULL || peer_c == NULL || peer_d == NULL)
		return;
	recall_open(peer_b, peer_c, 60, TNL_READ | TNL_WRITE, SHARE_ALL, 0);
	recall_open(peer_b, peer_c, 61, TNL_READ, TNL_WRITE | TNL_DELETE, 0);
	recall_open(peer_b, peer_c, 62, TNL_READ, SHARE_ALL, TNL_OPEN_TRUNCATE);
	recall_open(peer_b, peer_c, 63, TNL_READ, SHARE_ALL, T_BREAK_HANDLE);
	recall_break(peer_b, peer_c, 64, TNL_BREAK_DATA);
	recall_break(peer_b, peer_c, 65, TNL_BREAK_NAME);
	recall_break(peer_b, peer_c, 66, TNL_BREAK_ATTR);
	/* A share conflict with the key's open recalls the grant (S3.4 step 4,
	 * RFC 8881 10.4). */
	handle = recall_grant(peer_c, 67, TNL_READ, 0);
	req = oreq(67, TNL_DELETE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_BREAK_PENDING);
	recalled(peer_c, 67, 0);
	EQ(p_close(peer_c, 0, handle, NULL), TNL_OK);
	EQ(ack(peer_c, 67, 3, 0), TNL_OK);
	EXPECT(wait_retry(peer_b, res_b.token, 2000), "no retry");
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	/* Reads, an open that does not share delete, and attribute opens
	 * recall nothing. */
	recall_grant(peer_c, 68, SHARE_ALL, 0);
	req = oreq(68, TNL_READ, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	req = oreq(68, TNL_READ, TNL_READ | TNL_WRITE);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	req = oreq(68, 0, 0);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	EXPECT(no_break(peer_c, 68, 200), "recalled by a read");
	/* A reader does not wait for a writer's recall (RFC 8881 10.2). */
	recall_grant(peer_c, 59, SHARE_ALL, 1);
	req = oreq(59, TNL_READ | TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_BREAK_PENDING);
	req = oreq(59, TNL_READ, SHARE_ALL);
	EQ(p_open(peer_d, 0, &req, &res_d), TNL_OK);
	recalled(peer_c, 59, 1);
	EXPECT(wait_retry(peer_b, res_b.token, 2000), "no retry");
	req = oreq(59, TNL_READ | TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	/* The grant's own key is not blocked by its recall. */
	recall_grant(peer_c, 69, SHARE_ALL, 0);
	req = oreq(69, TNL_READ | TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_BREAK_PENDING);
	req = lreq(69, TNL_READ, SHARE_ALL, 3, TNL_CACHE_READ);
	req.flags = T_RECALL;
	EQ(p_open(peer_c, 0, &req, &res_c), TNL_OK);
	EQ(res_c.granted, TNL_CACHE_READ);
	EQ(res_c.flags & TNL_OPEN_RES_BREAKING, TNL_OPEN_RES_BREAKING);
	recalled(peer_c, 69, 1);
	EXPECT(wait_retry(peer_b, res_b.token, 2000), "no retry");
	req = oreq(69, TNL_READ | TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
}

/* S4.10, S4.8 (RFC 8881 10.4.4, MS-SMB2 3.3.1.4): tnl_grant_release()
 * gives back all or part of a recall grant, but never a lease. */
void t_grant_release(void)
{
	struct peer *peer_a = start(), *peer_b = start(), *peer_c = start();
	treq req;
	tnl_open_res res_a, res_b, res_c;
	tnl_event event;
	tnl_fileid file71 = fid(71), file72 = fid(72);
	tnl_file_info file_info;

	if (peer_a == NULL || peer_b == NULL || peer_c == NULL)
		return;
	EQ(release(peer_c, 70, 9, 0), TNL_NOT_FOUND);
	req = lreq(70, TNL_READ, SHARE_ALL, 1, TNL_CACHE_READ);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	/* A release names an NFS4 key, never a lease's (S4.1). */
	EQ(release(peer_a, 70, 1, 0), TNL_NOT_FOUND);
	/* With an open left, the grant stays at no caching. */
	req = lreq(71, TNL_READ, SHARE_ALL, 3, TNL_CACHE_READ);
	req.flags = T_RECALL;
	EQ(p_open(peer_c, 0, &req, &res_c), TNL_OK);
	EQ(release(peer_c, 71, 3, CACHE_READ_HANDLE), TNL_INVALID);
	EQ(release(peer_c, 71, 3, 0), TNL_OK);
	EQ(probe_recall(peer_c, 71, 3, &res_b), TNL_OK);
	EQ(res_b.granted, 0);
	EQ(p_close(peer_c, 0, res_c.handle, NULL), TNL_OK);
	EQ(p_file_info(peer_c, &file71, &file_info), TNL_NOT_FOUND);
	/* Without opens the grant goes. */
	req = lreq(72, TNL_READ, SHARE_ALL, 3, TNL_CACHE_READ);
	req.flags = T_RECALL;
	EQ(p_open(peer_c, 0, &req, &res_c), TNL_OK);
	EQ(p_close(peer_c, 0, res_c.handle, NULL), TNL_OK);
	EQ(p_file_info(peer_c, &file72, &file_info), TNL_OK);
	EQ(release(peer_c, 72, 3, 0), TNL_OK);
	EQ(p_file_info(peer_c, &file72, &file_info), TNL_NOT_FOUND);
	/* After a write delegation is given back down to read, reads do not
	 * recall it. */
	req = lreq(73, TNL_READ | TNL_WRITE, SHARE_ALL, 3, CACHE_READ_WRITE);
	req.flags = T_RECALL;
	EQ(p_open(peer_c, 0, &req, &res_c), TNL_OK);
	EQ(res_c.granted, CACHE_READ_WRITE);
	EQ(release(peer_c, 73, 3, TNL_CACHE_READ), TNL_OK);
	EQ(probe_recall(peer_c, 73, 3, &res_b), TNL_OK);
	EQ(res_b.granted, TNL_CACHE_READ);
	req = oreq(73, TNL_READ, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	EXPECT(no_break(peer_c, 73, 200), "recalled after write caching was returned");
	/* During a recall, a release is an ack of its state limited to the
	 * target that was sent. */
	req = lreq(74, TNL_READ, SHARE_ALL, 3, TNL_CACHE_READ);
	req.flags = T_RECALL;
	EQ(p_open(peer_c, 0, &req, &res_c), TNL_OK);
	req = oreq(74, TNL_READ | TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_c, 74, &event, 2000), "no recall");
	EQ(release(peer_c, 74, 3, TNL_CACHE_READ), TNL_OK);
	EQ(ack(peer_c, 74, 3, 0), TNL_NOT_BREAKING);
	EXPECT(wait_retry(peer_b, res_b.token, 2000), "no retry");
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
}

/* S4.6: a recall whose client is flushing runs past its timeout until the
 * time that tnl_break_extend() gave it (RFC 8881 10.2). */
void t_break_extend(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req_a = lreq(931, TNL_READ, SHARE_ALL, 1, TNL_CACHE_READ);
	treq req_write = oreq(931, TNL_READ | TNL_WRITE, SHARE_ALL);
	tnl_open_res res;
	tnl_event event;
	uint64_t extended_ms, ended_ms;

	if (peer_a == NULL || peer_b == NULL)
		return;
	req_a.flags = T_RECALL;
	EQ(p_open(peer_a, 0, &req_a, &res), TNL_OK);
	EQ(extend(peer_a, 931, 1, 5000), TNL_NOT_BREAKING);
	EQ(p_open(peer_b, 0, &req_write, &res), TNL_BREAK_PENDING);
	EXPECT(wait_event(peer_a, TNL_EV_BREAK, &event, 2000), "no recall event");
	EQ(extend(peer_a, 931, 1, 0), TNL_INVALID);
	EQ(extend(peer_a, 931, 9, 5000), TNL_NOT_FOUND);
	/* The region's timeout is 300 ms, and the extended recall may run
	 * 3000 ms. */
	EQ(extend(peer_a, 931, 1, 3000), TNL_OK);
	sleep_ms(900);
	EQ(p_open(peer_b, 0, &req_write, &res), TNL_BREAK_PENDING);
	EQ(release(peer_a, 931, 1, 0), TNL_OK);
	EXPECT(wait_event(peer_b, TNL_EV_RETRY, &event, 2000), "no retry event");
	EQ(p_open(peer_b, 0, &req_write, &res), TNL_OK);
	/* A recall that its client never answers ends at no caching when its
	 * extension runs out, 600 ms after the call. The margin allows for a
	 * coarse clock. */
	req_a = lreq(932, TNL_READ, SHARE_ALL, 1, TNL_CACHE_READ);
	req_a.flags = T_RECALL;
	EQ(p_open(peer_a, 0, &req_a, &res), TNL_OK);
	req_write = oreq(932, TNL_READ | TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req_write, &res), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_a, 932, &event, 2000), "no recall event");
	extended_ms = now_ms();
	EQ(extend(peer_a, 932, 1, 600), TNL_OK);
	EQ(open_until(peer_b, &req_write, &res, TNL_OK, 2000), TNL_OK);
	ended_ms = now_ms();
	EXPECT(ended_ms - extended_ms >= 550, "the recall ended %llu ms after its extension",
	       (unsigned long long)(ended_ms - extended_ms));
	EXPECT(wait_break(peer_a, 932, &event, 2000), "no timeout event");
	EQ(event.flags, TNL_EVF_TIMEOUT);
	EQ(event.to, 0);
}
