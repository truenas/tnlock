/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * tnl_conform's tests of the calls that end one open or one wait while
 * their process goes on (S6.2, S4.9), and of the break of a lease whose
 * opens are all orphans (S6.3).
 */
#define _GNU_SOURCE
#include <string.h>

#include "conform.h"

/* The protocol's own values (MS-SMB2 2.2.13). */
#define OPLOCK_NONE 0x00u
#define OPLOCK_LEASE 0xffu
/* FILE_ALL_ACCESS (MS-SMB2 2.2.13.1.1). */
#define ACC_ALL 0x001f01ffu
#define ACC_READ_WRITE (TNL_ACC_READ_DATA | TNL_ACC_WRITE_DATA)

static tnl_open_req smb2(uint64_t ino, uint32_t access, uint32_t oplock, uint64_t key,
			 uint32_t state)
{
	return (tnl_open_req){
		.kind = TNL_KIND_SMB2, .file = fid(ino), .client = ckey(key),
		.args.smb2 = { .access = access, .share = SHARE_ALL,
			    .oplock = oplock, .lease_state = state,
			    .key = oplock ? lkey(key) : (tnl_key){ 0, 0 } },
	};
}

static tnl_open_req durable(tnl_open_req req, uint64_t cookie)
{
	req.flags |= TNL_OPEN_DURABLE;
	req.cookie = cookie;
	return req;
}

/* Reads ctx's events for ms milliseconds, and gives whether a TNL_EV_RETRY
 * came. */
static int ctx_retried(tnl_ctx *ctx, int ms)
{
	uint64_t end = now_ms() + (uint64_t)ms;
	tnl_event event;

	while (now_ms() < end)
		if (api.events(ctx, &event, 1, 20) == 1 && event.type == TNL_EV_RETRY)
			return 1;
	return 0;
}

/* S6.2 (MS-SMB2 3.3.7.1, 3.3.5.6), S6.4 (MS-SMB2 3.3.5.9.7): at the loss
 * of its connection a durable open with handle caching becomes an orphan,
 * with its lock, while its process goes on. A durable open with only read
 * caching closes then, but becomes an orphan at a LOGOFF, and its
 * reconnect fails. A close with both flags is refused, and the handle stays
 * open. */
void t_close_makes_a_durable_open_an_orphan(void)
{
	struct peer *other = start();
	tnl_open_req req;
	tnl_open_res res_rh, res_r, res_logoff, res_plain;
	tnl_close_res close_res;
	tnl_reconnect_res reconnect_res;
	tnl_lock_req lock;
	tnl_file_info file_info;
	tnl_fileid file = fid(3120);
	tnl_ctx *ctx = NULL;

	if (other == NULL)
		return;
	if ((ctx = own_ctx(api.close_flags != NULL, "tnl_close_flags")) == NULL)
		return;
	req = durable(smb2(3120, ACC_READ_WRITE, OPLOCK_LEASE, 1, CACHE_READ_HANDLE), 5);
	EQ(api.open(ctx, &req, &res_rh), TNL_OK);
	EQ(res_rh.granted, CACHE_READ_HANDLE);
	lock = lk(res_rh.handle, 0, 10, TNL_LK_EXCL);
	EQ(api_lock(ctx, &lock, NULL, NULL), TNL_OK);
	req = durable(smb2(3121, TNL_ACC_READ_DATA, OPLOCK_LEASE, 1, TNL_CACHE_READ), 6);
	EQ(api.open(ctx, &req, &res_r), TNL_OK);
	req = durable(smb2(3122, TNL_ACC_READ_DATA, OPLOCK_LEASE, 1, TNL_CACHE_READ), 7);
	EQ(api.open(ctx, &req, &res_logoff), TNL_OK);
	req = smb2(3123, TNL_ACC_READ_DATA, OPLOCK_LEASE, 1, CACHE_READ_HANDLE);
	EQ(api.open(ctx, &req, &res_plain), TNL_OK);
	memset(&close_res, 0, sizeof(close_res));
	EQ(api.close_flags(ctx, res_rh.handle, TNL_CLOSE_ORPHAN | TNL_CLOSE_ORPHAN_ANY,
			   &close_res), TNL_INVALID);
	EQ(api.close_flags(ctx, res_rh.handle, TNL_CLOSE_ORPHAN, &close_res), TNL_OK);
	EQ(close_res.flags, TNL_CLOSE_ORPHANED);
	EQ(api.close_flags(ctx, res_r.handle, TNL_CLOSE_ORPHAN, &close_res), TNL_OK);
	EQ(close_res.flags, 0);
	EQ(api.close_flags(ctx, res_logoff.handle, TNL_CLOSE_ORPHAN_ANY, &close_res), TNL_OK);
	EQ(close_res.flags, TNL_CLOSE_ORPHANED);
	EQ(api.close_flags(ctx, res_plain.handle, TNL_CLOSE_ORPHAN_ANY, &close_res), TNL_OK);
	EQ(close_res.flags, 0);
	EQ(api.close(ctx, res_rh.handle, NULL), TNL_NOT_FOUND);
	EQ(orphans(other, 3120), 1);
	EQ(orphans(other, 3121), 0);
	EQ(orphans(other, 3122), 1);
	EQ(orphans(other, 3123), 0);
	EQ(p_file_info(other, &file, &file_info), TNL_OK);
	EQ(file_info.locks, 1);
	memset(&reconnect_res, 0, sizeof(reconnect_res));
	EQ(reconnect(other, 1, 7, &reconnect_res), TNL_NOT_FOUND);
	EQ(orphans(other, 3122), 1);
	memset(&reconnect_res, 0, sizeof(reconnect_res));
	EQ(reconnect(other, 1, 5, &reconnect_res), TNL_OK);
	EQ(reconnect_res.granted, CACHE_READ_HANDLE);
	api.detach(ctx);
}

/* S4.9, S4.11 (MS-SMB2 3.3.5.16; MS-FSA 2.1.5.20): a cancelled open gets
 * no retry, and its hold ends. The break goes on. When the lease's client
 * goes before its ack, the open in the break closes (S6.2), and a new open
 * of the lease gets read, write and handle caching with no break. */
void t_cancelled_wait_ends_its_hold(void)
{
	struct peer *client_1 = start(), *client_1b = start();
	tnl_open_req req, lease;
	tnl_open_res res;
	tnl_reconnect_res reconnect_res;
	tnl_event event;
	tnl_fileid file = fid(3130);
	tnl_ctx *ctx = NULL;

	if (client_1 == NULL || client_1b == NULL)
		return;
	if ((ctx = own_ctx(api.wait_cancel != NULL, "tnl_wait_cancel")) == NULL)
		return;
	lease = durable(smb2(3130, ACC_READ_WRITE, OPLOCK_LEASE, 1, CACHE_ALL), 7);
	EQ(p_open_t(client_1, 0, &lease, &res), TNL_OK);
	EQ(res.granted, CACHE_ALL);
	req = smb2(3130, ACC_ALL, OPLOCK_NONE, 2, 0);
	EQ(api.open(ctx, &req, &res), TNL_BREAK_PENDING);
	EXPECT(wait_break(client_1, 3130, &event, 2000), "no break");
	EQ(api.wait_cancel(ctx, &file), TNL_OK);
	EQ(api.wait_cancel(ctx, &file), TNL_NOT_FOUND);
	peer_kill(client_1);
	memset(&reconnect_res, 0, sizeof(reconnect_res));
	EXPECT(WAIT_UNTIL(3000, (api.maintain(ctx),
				 reconnect(client_1b, 1, 7, &reconnect_res)) == TNL_NOT_FOUND),
	       "the open in a break outlived its owner");
	EXPECT(!ctx_retried(ctx, 200), "a retry of a cancelled open");
	EQ(p_open_t(client_1b, 0, &lease, &res), TNL_OK);
	EQ(res.granted, CACHE_ALL);
	EQ(res.flags, 0);
	api.detach(ctx);
}

/* S4.4, S6.3 (MS-SMB2 3.3.4.7; MS-FSA 2.1.4.12): the client of an orphan's
 * lease opens the file again with another lease, and no reconnect. Its
 * context gets the break, and the open waits for the ack. Without one,
 * the break times out and the orphan goes. */
void t_lease_break_goes_to_a_context_of_its_client(void)
{
	struct peer *owner = start(), *client = start();
	tnl_open_req req;
	tnl_open_res res;
	tnl_event event;
	tnl_fileid file = fid(3140);
	tnl_ctx *ctx = NULL;

	if (owner == NULL || client == NULL)
		return;
	if ((ctx = own_ctx(1, NULL)) == NULL)
		return;
	req = durable(smb2(3140, ACC_READ_WRITE, OPLOCK_LEASE, 1, CACHE_ALL), 3);
	EQ(p_open_t(owner, 0, &req, &res), TNL_OK);
	peer_kill(owner);
	EQ(ctx_orphans_until(ctx, &file, 1, 3000, 1), 1);
	req = smb2(3140, ACC_READ_WRITE, OPLOCK_LEASE, 1, CACHE_ALL);
	req.args.smb2.key = lkey(2);
	EQ(p_open_t(client, 0, &req, &res), TNL_BREAK_PENDING);
	EXPECT(wait_break(client, 3140, &event, 2000), "no break for the client");
	EQ(event.lease.lo, lkey(1).lo);
	EQ(event.from, CACHE_ALL);
	EQ(event.to, CACHE_READ_HANDLE);
	EQ(open_until_t(client, &req, &res, TNL_OK, 3000), TNL_OK);
	EQ(res.granted, CACHE_ALL);
	EQ(ctx_orphans(ctx, &file), 0);
	api.detach(ctx);
}

/* S3.4 step 3, S6.3, S6.4 (MS-SMB2 3.3.4.7): a lease break that no context
 * of its client can take cannot be sent, and Windows servers then close
 * the durable open. So the orphan goes at once, and another client's
 * durable open gets read, write and handle caching with no break. No
 * reconnect finds the orphan. A persistent orphan's lease stays in its
 * break. */
void t_unsent_lease_break_purges_the_orphan(void)
{
	struct peer *owner = start(), *owner_2 = start(), *other = start();
	tnl_open_req req;
	tnl_open_res res;
	tnl_reconnect_res reconnect_res;
	tnl_fileid file = fid(3150), file_2 = fid(3151);
	tnl_ctx *ctx = NULL;

	if (owner == NULL || owner_2 == NULL || other == NULL)
		return;
	if ((ctx = own_ctx(1, NULL)) == NULL)
		return;
	req = durable(smb2(3150, ACC_READ_WRITE, OPLOCK_LEASE, 1, CACHE_ALL), 4);
	EQ(p_open_t(owner, 0, &req, &res), TNL_OK);
	req = durable(smb2(3151, ACC_READ_WRITE, OPLOCK_LEASE, 1, CACHE_ALL), 6);
	req.flags |= TNL_OPEN_PERSIST;
	EQ(p_open_t(owner_2, 0, &req, &res), TNL_OK);
	peer_kill(owner);
	peer_kill(owner_2);
	EQ(ctx_orphans_until(ctx, &file, 1, 3000, 1), 1);
	EQ(ctx_orphans_until(ctx, &file_2, 1, 3000, 1), 1);
	req = durable(smb2(3150, ACC_READ_WRITE, OPLOCK_LEASE, 5, CACHE_ALL), 7);
	EQ(p_open_t(other, 0, &req, &res), TNL_OK);
	EQ(res.granted, CACHE_ALL);
	EQ(ctx_orphans(ctx, &file), 0);
	EXPECT(no_break(other, 3150, 100), "a break for the open");
	memset(&reconnect_res, 0, sizeof(reconnect_res));
	EQ(reconnect(other, 1, 4, &reconnect_res), TNL_NOT_FOUND);
	req = smb2(3151, ACC_READ_WRITE, OPLOCK_NONE, 5, 0);
	EQ(p_open_t(other, 0, &req, &res), TNL_BREAK_PENDING);
	EQ(ctx_orphans(ctx, &file_2), 1);
	api.detach(ctx);
}
