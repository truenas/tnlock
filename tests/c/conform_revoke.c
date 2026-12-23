/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* S11.6: tnl_fsid_revoke() breaks the grants of one filesystem's files and
 * streams to none and purges its orphans. Another filesystem's state stays,
 * and so do live opens, share modes, delete pending, locks and records. */
#include <string.h>

#include "conform.h"

#define FSID_A 0x00a1a1a1a1a1a1ull
#define FSID_B 0x00b2b2b2b2b2b2ull
#define NS 0x7a12u

static tnl_ctx *ctx;

static int local(void)
{
	ctx = own_ctx(api.fsid_revoke != NULL, "tnl_fsid_revoke");
	return ctx != NULL;
}

static tnl_fileid file(uint64_t fsid, uint64_t ino, uint32_t stream)
{
	return (tnl_fileid){ .fsid = fsid, .ino = ino, .gen = 7,
			     .stream = stream };
}

/* An open of file_id by key that asks for want. */
static treq keyed_req(tnl_fileid file_id, uint32_t access, uint32_t share,
			 uint64_t key, uint32_t want)
{
	return (treq){
		.file = file_id, .access = nt(access), .share = share,
		.client = ckey(key), .lease = lkey(key), .want = want,
	};
}

/* The state of key's grant on file_id, read by an attribute open (S3.3, S4.4). */
static int state(struct peer *prober, tnl_fileid file_id, uint64_t key)
{
	treq req = keyed_req(file_id, 0, SHARE_ALL, key, 0);
	tnl_open_res res;

	if (p_open(prober, 0, &req, &res) != TNL_OK)
		return -1;
	EQ(p_close(prober, 0, res.handle, NULL), TNL_OK);
	return (int)res.granted;
}

/* Reads the breaks of holder's grants, records each target under the file the
 * break names, and returns how many came. */
static int breaks(struct peer *holder, const tnl_fileid *want, int count,
		  uint32_t *targets, int timeout_ms)
{
	tnl_event event;
	int got = 0;

	while (wait_event(holder, TNL_EV_BREAK, &event, timeout_ms)) {
		int hit = 0;

		for (int i = 0; i < count; i++)
			if (same_file(&event.file, &want[i])) {
				targets[i] = event.to;
				hit = 1;
			}
		EXPECT(hit, "a break for another file (ino %llu)",
		       (unsigned long long)event.file.ino);
		got++;
		timeout_ms = 300;
	}
	return got;
}

void t_revoke_grants(void)
{
	struct peer *peer1 = start(), *peer2 = start(), *peer3 = start();
	tnl_fileid file_a1 = file(FSID_A, 1, 0), file_a2 = file(FSID_A, 2, 0);
	tnl_fileid file_b1 = file(FSID_B, 1, 0);
	tnl_fileid stream_a1 = file_a1, want[3];
	treq req_a1 = keyed_req(file_a1, TNL_READ, SHARE_ALL, 1,
				CACHE_ALL), req_stream, req_a2, req_b1;
	treq req_write = keyed_req(file_a1, TNL_READ | TNL_WRITE, SHARE_ALL, 9, 0);
	tnl_open_res res;
	tnl_revoke_res revoke_res;
	uint32_t targets[3] = { 99, 99, 99 };

	if (peer1 == NULL || peer2 == NULL || peer3 == NULL || !local())
		return;
	stream_a1.stream = 0x8bf75b56;
	req_stream = keyed_req(stream_a1, TNL_READ, SHARE_ALL, 2, CACHE_ALL);
	req_a2 = keyed_req(file_a2, TNL_READ, SHARE_ALL, 3, TNL_CACHE_READ);
	req_b1 = keyed_req(file_b1, TNL_READ, SHARE_ALL, 4, CACHE_ALL);
	EQ(p_open(peer1, 0, &req_a1, &res), TNL_OK);
	EQ(p_open(peer1, 0, &req_stream, &res), TNL_OK);
	EQ(p_open(peer1, 0, &req_a2, &res), TNL_OK);
	EQ(p_open(peer2, 0, &req_b1, &res), TNL_OK);
	EQ(api.fsid_revoke(ctx, FSID_A, 0, &revoke_res), TNL_INVALID);
	EQ(api.fsid_revoke(ctx, FSID_A, 0x4, &revoke_res), TNL_INVALID);
	memset(&revoke_res, 0xa5, sizeof(revoke_res));
	EQ(api.fsid_revoke(ctx, FSID_A, TNL_REVOKE_GRANTS, &revoke_res), TNL_OK);
	EQ(revoke_res.grants, 3);
	EQ(revoke_res.orphans, 0);
	/* Every grant of filesystem A breaks to none, the stream's too, and
	 * each break names its exact id. */
	want[0] = file_a1;
	want[1] = stream_a1;
	want[2] = file_a2;
	EQ(breaks(peer1, want, 3, targets, 2000), 3);
	EXPECT(targets[0] == 0 && targets[1] == 0 && targets[2] == 0,
	       "break targets %u, %u, %u", targets[0], targets[1], targets[2]);
	EXPECT(count_events(peer2, 300) == 0, "fsid B's holder got a break");
	EQ(state(peer2, file_b1, 4), CACHE_ALL);
	/* The grant of read caching needed no ack, so it is already at none.
	 * The grants with write and handle caching wait for theirs. */
	EQ(state(peer3, file_a2, 3), 0);
	EQ(p_open(peer3, 0, &req_write, &res), TNL_BREAK_PENDING);
	EQ(p_break_ack(peer1, &file_a1, &req_a1.client, &req_a1.lease, 0), TNL_OK);
	EQ(open_until(peer3, &req_write, &res, TNL_OK, 2000), TNL_OK);
	EQ(state(peer3, file_a1, 1), 0);
	EQ(p_break_ack(peer1, &stream_a1, &req_stream.client, &req_stream.lease, 0), TNL_OK);
	EQ(state(peer3, stream_a1, 2), 0);
	/* A second revoke finds nothing left to break. */
	EQ(api.fsid_revoke(ctx, FSID_A, TNL_REVOKE_GRANTS, &revoke_res), TNL_OK);
	EQ(revoke_res.grants, 0);
	api.detach(ctx);
}

/* A break under way gets none as its target (S4.5), so the ack of the old
 * target brings a further break to read caching, and the ack of that a
 * break to none. */
void t_revoke_lower(void)
{
	struct peer *peer1 = start(), *peer2 = start();
	tnl_fileid file_a1 = file(FSID_A, 1, 0);
	treq req_a1 = keyed_req(file_a1, TNL_READ, SHARE_ALL, 1, CACHE_ALL);
	treq req_write = keyed_req(file_a1, TNL_READ | TNL_WRITE, SHARE_ALL, 9, 0);
	tnl_open_res res;
	tnl_revoke_res revoke_res;
	tnl_event event;

	if (peer1 == NULL || peer2 == NULL || !local())
		return;
	/* A write open breaks only write caching. The grant goes from read,
	 * write and handle caching to read and handle caching. */
	EQ(p_open(peer1, 0, &req_a1, &res), TNL_OK);
	EQ(p_open(peer2, 0, &req_write, &res), TNL_BREAK_PENDING);
	EXPECT(wait_event(peer1, TNL_EV_BREAK, &event, 2000) && event.to != 0,
	       "no break to a state above none (%u)", event.to);
	EQ(api.fsid_revoke(ctx, FSID_A, TNL_REVOKE_GRANTS, &revoke_res), TNL_OK);
	EQ(revoke_res.grants, 1);
	EQ(p_break_ack(peer1, &file_a1, &req_a1.client, &req_a1.lease, event.to), TNL_OK);
	EXPECT(wait_event(peer1, TNL_EV_BREAK, &event, 2000) && event.to == TNL_CACHE_READ &&
	       same_file(&event.file, &file_a1), "no break on to read caching");
	EQ(event.flags & TNL_EVF_ACK, TNL_EVF_ACK);
	EQ(p_break_ack(peer1, &file_a1, &req_a1.client, &req_a1.lease, TNL_CACHE_READ), TNL_OK);
	EXPECT(wait_event(peer1, TNL_EV_BREAK, &event, 2000) && event.to == 0 &&
	       same_file(&event.file, &file_a1), "no break on to none");
	EQ(event.flags & TNL_EVF_ACK, 0);
	EQ(state(peer2, file_a1, 1), 0);
	api.detach(ctx);
}

/* The orphans of filesystem A are purged, persistent ones too, while B's
 * stay. */
void t_revoke_orphans(void)
{
	struct peer *peer1 = start(), *peer2 = start();
	tnl_fileid file_a1 = file(FSID_A, 1, 0), file_a2 = file(FSID_A, 2, 0);
	tnl_fileid file_b1 = file(FSID_B, 1, 0);
	treq req_a1 = keyed_req(file_a1, TNL_READ, SHARE_ALL, 7, CACHE_READ_HANDLE);
	treq req_a2 = keyed_req(file_a2, TNL_READ, SHARE_ALL, 7, CACHE_READ_HANDLE);
	treq req_b1 = keyed_req(file_b1, TNL_READ, SHARE_ALL, 8, CACHE_READ_HANDLE);
	tnl_open_res res;
	tnl_revoke_res revoke_res;
	tnl_reconnect_res reconnect_res;
	tnl_file_info file_info;

	if (peer1 == NULL || peer2 == NULL || !local())
		return;
	req_a1.flags = req_a2.flags = req_b1.flags = TNL_OPEN_DURABLE;
	req_a2.flags |= TNL_OPEN_PERSIST;
	req_a1.cookie = 71;
	req_a2.cookie = 72;
	req_b1.cookie = 81;
	EQ(p_open(peer1, 0, &req_a1, &res), TNL_OK);
	EQ(p_open(peer1, 0, &req_a2, &res), TNL_OK);
	EQ(p_open(peer1, 0, &req_b1, &res), TNL_OK);
	peer_kill(peer1);
	WAIT_UNTIL(3000, (api.maintain(ctx), ctx_orphans(ctx, &file_a1) == 1 &&
			  ctx_orphans(ctx, &file_a2) == 1 && ctx_orphans(ctx, &file_b1) == 1));
	EQ(ctx_orphans(ctx, &file_a1), 1);
	EQ(ctx_orphans(ctx, &file_a2), 1);
	EQ(ctx_orphans(ctx, &file_b1), 1);
	EQ(api.fsid_revoke(ctx, FSID_A, TNL_REVOKE_ORPHANS, &revoke_res), TNL_OK);
	EQ(revoke_res.orphans, 2);
	EQ(revoke_res.grants, 0);
	EQ(api.file_info(ctx, &file_a1, &file_info), TNL_NOT_FOUND);
	EQ(api.file_info(ctx, &file_a2, &file_info), TNL_NOT_FOUND);
	memset(&reconnect_res, 0, sizeof(reconnect_res));
	EQ(any_reconnect(ctx, &req_a1.client, 71, &reconnect_res), TNL_NOT_FOUND);
	EQ(any_reconnect(ctx, &req_a2.client, 72, &reconnect_res), TNL_NOT_FOUND);
	EQ(any_reconnect(ctx, &req_b1.client, 81, &reconnect_res), TNL_OK);
	EXPECT(same_file(&reconnect_res.file, &file_b1), "the reconnect gave another file");
	EQ(api.close(ctx, reconnect_res.handle, NULL), TNL_OK);
	/* A second revoke finds none left to purge. */
	EQ(api.fsid_revoke(ctx, FSID_A, TNL_REVOKE_ORPHANS, &revoke_res), TNL_OK);
	EQ(revoke_res.orphans, 0);
	api.detach(ctx);
}

/* Live opens and their handles, share modes, locks, delete pending and
 * records stay. */
void t_revoke_keeps(void)
{
	struct peer *peer1 = start(), *peer2 = start();
	tnl_fileid file_a1 = file(FSID_A, 1, 0), file_a2 = file(FSID_A, 2, 0);
	treq req_a1 = keyed_req(file_a1, ACCESS_ALL, TNL_READ, 1, CACHE_ALL);
	treq req_delete = keyed_req(file_a2, ACCESS_ALL, SHARE_ALL, 0, 0);
	treq req_write = keyed_req(file_a1, TNL_READ | TNL_WRITE, SHARE_ALL, 2, 0);
	treq req_read = keyed_req(file_a2, TNL_READ, SHARE_ALL, 3, 0);
	tnl_open_res res_a1, res_delete, res;
	tnl_lock_req lock, test_lock = lk(0, 0, 100, TNL_LK_EXCL), conflict;
	tnl_revoke_res revoke_res;
	char buf[4];
	uint32_t len = sizeof(buf);

	if (peer1 == NULL || peer2 == NULL || !local())
		return;
	if (api.rec_put_file == NULL || api.rec_get_file == NULL) {
		fails++;
		return;
	}
	EQ(p_open(peer1, 0, &req_a1, &res_a1), TNL_OK);
	lock = lk(res_a1.handle, 0, 100, TNL_LK_EXCL);
	EQ(p_lock(peer1, &lock, NULL), TNL_OK);
	EQ(p_open(peer1, 0, &req_delete, &res_delete), TNL_OK);
	EQ(p_set_delete(peer1, res_delete.handle, 1), TNL_OK);
	EQ(api.rec_put_file(ctx, NS, &file_a1, DATUM("r", 1), 0), TNL_OK);
	EQ(api.fsid_revoke(ctx, FSID_A, TNL_REVOKE_GRANTS | TNL_REVOKE_ORPHANS,
			   &revoke_res), TNL_OK);
	EQ(revoke_res.grants, 1);
	EQ(revoke_res.orphans, 0);
	EQ(p_break_ack(peer1, &file_a1, &req_a1.client, &req_a1.lease, 0), TNL_OK);
	/* The handle works, and its share mode and lock hold. */
	EQ(p_io_check(peer1, res_a1.handle, res_a1.handle, 0, 100, 1), TNL_OK);
	EQ(p_open(peer2, 0, &req_write, &res), TNL_SHARING_VIOLATION);
	test_lock.owner = 12345;
	EQ(api_lock_test_file(ctx, &file_a1, &test_lock, &conflict), TNL_LOCK_CONFLICT);
	EQ(p_open(peer2, 0, &req_read, &res), TNL_DELETE_PENDING);
	EXPECT(api.rec_get_file(ctx, NS, &file_a1, buf, &len) == TNL_OK && len == 1 &&
	       buf[0] == 'r', "the record went");
	EQ(p_unlock(peer1, &lock), TNL_OK);
	EQ(p_close(peer1, 0, res_a1.handle, NULL), TNL_OK);
	EQ(p_close(peer1, 0, res_delete.handle, NULL), TNL_OK);
	api.rec_del_file(ctx, NS, &file_a1);
	api.detach(ctx);
}
