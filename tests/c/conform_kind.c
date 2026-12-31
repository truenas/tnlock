/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * tnl_conform's tests of the kinds of open (S3.0), each in its protocol's
 * own terms, and of where their rules meet. They meet as share
 * reservations against share modes, as delegations against leases and
 * oplocks (S4.3 for oplocks), and as the two kinds of byte-range lock and
 * the I/O they bind (S7.1, S7.8).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <string.h>

#include "conform.h"

/* The protocols' own values (MS-SMB2 2.2.13; RFC 8881 18.16). */
#define OPLOCK_NONE 0x00u
#define OPLOCK_II 0x01u
#define OPLOCK_EXCL 0x08u
#define OPLOCK_BATCH 0x09u
#define OPLOCK_LEASE 0xffu
#define NFS_READ 0x1u
#define NFS_WRITE 0x2u
#define NFS_BOTH 0x3u
#define WANT_READ 0x0100u
#define WANT_WRITE 0x0200u
#define WANT_ANY 0x0300u
#define WANT_NONE 0x0400u
#define DENY_NONE 0x0u
#define DENY_READ 0x1u
#define DENY_WRITE 0x2u
#define DENY_BOTH 0x3u

#define ACC_READ_WRITE (TNL_ACC_READ_DATA | TNL_ACC_WRITE_DATA)

static tnl_open_req smb2(uint64_t ino, uint32_t access, uint32_t share,
			 uint32_t oplock, uint64_t key, uint32_t state)
{
	return (tnl_open_req){
		.kind = TNL_KIND_SMB2, .file = fid(ino), .client = ckey(key),
		.args.smb2 = { .access = access, .share = share,
			    .oplock = oplock, .lease_state = state,
			    .key = oplock ? lkey(key) : (tnl_key){ 0, 0 } },
	};
}

static tnl_open_req nfs4(uint64_t ino, uint32_t share_access,
			 uint32_t share_deny, uint64_t client)
{
	return (tnl_open_req){
		.kind = TNL_KIND_NFS4, .file = fid(ino),
		.client = ckey(client),
		.args.nfs4 = { .share_access = share_access,
			    .share_deny = share_deny },
	};
}

static tnl_open_req local(uint64_t ino, uint32_t access)
{
	return (tnl_open_req){
		.kind = TNL_KIND_LOCAL, .file = fid(ino), .client = ckey(99),
		.args.local = { .access = access },
	};
}

/* S4.9: TNL_BREAK_PENDING gives in wait_ms the milliseconds until the
 * file's next deadline, and tnl_token_wait() gives them again for the
 * token. */
void t_wait_ms(void)
{
	struct peer *peer_a = start();
	tnl_open_req req;
	tnl_open_res res;
	tnl_ctx *ctx = NULL;
	uint32_t wait_ms = 0;

	if (peer_a == NULL)
		return;
	if ((ctx = own_ctx(api.token_wait != NULL, "tnl_token_wait")) == NULL)
		return;
	req = smb2(2030, TNL_ACC_READ_DATA | TNL_ACC_WRITE_DATA, SHARE_ALL,
		   OPLOCK_LEASE, 1, TNL_CACHE_READ | TNL_CACHE_WRITE | TNL_CACHE_HANDLE);
	req.break_ms = 5000;
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_OK);
	req = smb2(2030, TNL_ACC_READ_DATA, SHARE_ALL, OPLOCK_NONE, 2, 0);
	EQ(api.open(ctx, &req, &res), TNL_BREAK_PENDING);
	EXPECT(res.wait_ms > 4000 && res.wait_ms <= 5000, "wait_ms %u",
	       res.wait_ms);
	EQ(api.token_wait(ctx, res.token, &wait_ms), TNL_OK);
	EXPECT(wait_ms > 4000 && wait_ms <= 5000, "token_wait %u", wait_ms);
	EQ(api.token_wait(ctx, res.token + 1, &wait_ms), TNL_NOT_FOUND);
	api.detach(ctx);
}

/* S4.1, S6.1, S6.4: keys and cookies are per protocol. An SMB2 lease that
 * sends an NFS4 client's key gets a grant of its own and recalls the
 * delegation. An NFS4 orphan is found only as NFS4's, and tnl_orphan_get()
 * reads its blob without taking it. */
void t_kind_keys(void)
{
	struct peer *nfs = start(), *smb = start(), *old = start();
	tnl_open_req req;
	tnl_open_res res;
	tnl_reconnect_res reconnect_res;
	tnl_fileid file = fid(2021);
	tnl_file_info file_info;
	tnl_key client = ckey(8);
	tnl_ctx *ctx = NULL;
	char buf[16];
	uint32_t len = sizeof(buf);

	if (nfs == NULL || smb == NULL || old == NULL)
		return;
	if ((ctx = own_ctx(api.orphan_get != NULL, "tnl_orphan_get")) == NULL)
		return;
	req = nfs4(2020, NFS_BOTH | WANT_WRITE, DENY_NONE, 7);
	EQ(p_open_t(nfs, 0, &req, &res), TNL_OK);
	EQ(res.granted, TNL_CACHE_READ | TNL_CACHE_WRITE);
	req = smb2(2020, TNL_ACC_READ_DATA | TNL_ACC_WRITE_DATA, SHARE_ALL,
		   OPLOCK_LEASE, 7, TNL_CACHE_READ | TNL_CACHE_WRITE | TNL_CACHE_HANDLE);
	req.args.smb2.key = ckey(7);
	EQ(p_open_t(smb, 0, &req, &res), TNL_BREAK_PENDING);
	/* Cookies are per protocol too. */
	req = nfs4(2021, NFS_READ | WANT_NONE, DENY_NONE, 8);
	req.flags |= TNL_OPEN_DURABLE | TNL_OPEN_PERSIST;
	req.cookie = 5;
	req.blob = DATUM("owner", 5);
	EQ(p_open_t(old, 0, &req, &res), TNL_OK);
	peer_kill(old);
	EQ(ctx_orphans_until(ctx, &file, 1, 3000, 1), 1);
	memset(&reconnect_res, 0, sizeof(reconnect_res));
	EQ(api.reconnect(ctx, TNL_KIND_SMB2, &client, 5, NULL, &reconnect_res), TNL_NOT_FOUND);
	EQ(api.purge_orphan(ctx, TNL_KIND_SMB2, &client, 5), TNL_NOT_FOUND);
	EQ(api.orphan_get(ctx, TNL_KIND_NFS4, &client, 5, buf, &len, NULL, NULL), TNL_OK);
	EXPECT(len == 5 && memcmp(buf, "owner", 5) == 0, "the orphan's blob");
	EQ(api.file_info(ctx, &file, &file_info), TNL_OK);
	EQ(file_info.orphans, 1);
	memset(&reconnect_res, 0, sizeof(reconnect_res));
	EQ(api.reconnect(ctx, TNL_KIND_NFS4, &client, 5, NULL, &reconnect_res), TNL_OK);
	EQ(api.close(ctx, reconnect_res.handle, NULL), TNL_OK);
	api.detach(ctx);
}

/* S4.1: an oplock's key belongs to one open, so a second open with it is
 * refused and records nothing, while an open with another key breaks the
 * oplock. S1.4: an open with no result struct is refused before it
 * records. */
void t_open_once(void)
{
	struct peer *peer_a = start();
	tnl_open_req req;
	tnl_open_res res;
	tnl_fileid file = fid(2010);
	tnl_file_info file_info;
	tnl_ctx *ctx = NULL;

	if (peer_a == NULL)
		return;
	req = smb2(2010, TNL_ACC_READ_DATA, SHARE_ALL, OPLOCK_BATCH, 7, 0);
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_OK);
	EQ(res.granted, TNL_CACHE_READ | TNL_CACHE_WRITE | TNL_CACHE_HANDLE);
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_INVALID);
	EQ(res.handle, 0);
	EQ(p_file_info(peer_a, &file, &file_info), TNL_OK);
	EQ(file_info.opens, 1);
	req.args.smb2.key = lkey(8);
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_BREAK_PENDING);
	if ((ctx = own_ctx(1, NULL)) == NULL)
		return;
	req = smb2(2011, TNL_ACC_READ_DATA, SHARE_ALL, OPLOCK_NONE, 1, 0);
	EQ(api.open(ctx, &req, NULL), -EINVAL);
	file = fid(2011);
	EQ(api.file_info(ctx, &file, &file_info), TNL_NOT_FOUND);
	api.detach(ctx);
}

/* S4.1: a lease with the key of an oplock on the file would share the
 * oplock and never break it, so it is refused and records nothing. So is
 * an oplock with the key of a lease. */
void t_lease_oplock_key(void)
{
	struct peer *peer_a = start();
	tnl_open_req req;
	tnl_open_res res;
	tnl_fileid file = fid(2013);
	tnl_file_info file_info;

	if (peer_a == NULL)
		return;
	req = smb2(2013, TNL_ACC_READ_DATA, SHARE_ALL, OPLOCK_BATCH, 7, 0);
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_OK);
	req = smb2(2013, TNL_ACC_READ_DATA, SHARE_ALL, OPLOCK_LEASE, 7,
		   TNL_CACHE_READ | TNL_CACHE_WRITE | TNL_CACHE_HANDLE);
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_INVALID);
	EQ(res.handle, 0);
	EQ(p_file_info(peer_a, &file, &file_info), TNL_OK);
	EQ(file_info.opens, 1);
	req = smb2(2014, TNL_ACC_READ_DATA, SHARE_ALL, OPLOCK_LEASE, 7,
		   TNL_CACHE_READ);
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_OK);
	req = smb2(2014, TNL_ACC_READ_DATA, SHARE_ALL, OPLOCK_II, 7, 0);
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_INVALID);
	file = fid(2014);
	EQ(p_file_info(peer_a, &file, &file_info), TNL_OK);
	EQ(file_info.opens, 1);
}

/* S3.0: each kind refuses what it does not allow, and a refused open
 * records nothing. */
void t_kind_invalid(void)
{
	struct peer *peer_a = start();
	tnl_open_req req;
	tnl_open_res res;
	tnl_lock_req lock;
	tnl_fileid file = fid(2000);
	tnl_file_info file_info;

	if (peer_a == NULL)
		return;
	req = smb2(2000, TNL_ACC_READ_DATA, SHARE_ALL, OPLOCK_NONE, 1, 0);
	req.kind = 0;
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_INVALID);
	req.kind = 4;
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_INVALID);
	req = smb2(2000, TNL_ACC_READ_DATA, SHARE_ALL, OPLOCK_NONE, 1, 0);
	req.flags = 0x8; /* not a public flag */
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_INVALID);
	/* A datum's length past 32 bits is refused rather than cut to its low
	 * bits, which would make these 0 and 1 bytes long and let them pass. */
	req = smb2(2000, TNL_ACC_READ_DATA, SHARE_ALL, OPLOCK_NONE, 1, 0);
	req.blob = (tnl_datum){ .data = "x", .len = 1ull << 32 };
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_INVALID);
	req = smb2(2000, TNL_ACC_READ_DATA, SHARE_ALL, OPLOCK_NONE, 1, 0);
	req.path = (tnl_datum){ .data = "x", .len = (1ull << 32) + 1 };
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_INVALID);
	req = smb2(2000, TNL_ACC_READ_DATA, SHARE_ALL, OPLOCK_NONE, 1, 0);
	req.tag = (tnl_datum){ .data = "x", .len = (1ull << 32) + 1 };
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_INVALID);
	req = smb2(2000, TNL_ACC_READ_DATA, SHARE_ALL, 0x02, 1, 0);
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_INVALID);
	/* A lease or an oplock needs a key, and a lease needs a valid state. */
	req = smb2(2000, TNL_ACC_READ_DATA, SHARE_ALL, OPLOCK_LEASE, 0, TNL_CACHE_READ);
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_INVALID);
	req = smb2(2000, TNL_ACC_READ_DATA, SHARE_ALL, OPLOCK_BATCH, 0, 0);
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_INVALID);
	req = smb2(2000, TNL_ACC_READ_DATA, SHARE_ALL, OPLOCK_LEASE, 1, TNL_CACHE_WRITE);
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_INVALID);
	/* RFC 8881 9.7: an access of 0 is NFS4ERR_INVAL. */
	req = nfs4(2000, 0, DENY_NONE, 1);
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_INVALID);
	req = nfs4(2000, NFS_READ | 0x0600, DENY_NONE, 1);
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_INVALID);
	req = nfs4(2000, NFS_READ | 0x4, DENY_NONE, 1);
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_INVALID);
	req = nfs4(2000, NFS_READ, 0x4, 1);
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_INVALID);
	req = nfs4(2000, NFS_READ, DENY_NONE, 0);
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_INVALID);
	req = nfs4(2000, NFS_READ, DENY_NONE, 1);
	req.flags = TNL_OPEN_ALLOC;
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_INVALID);
	req = local(2000, 0x8);
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_INVALID);
	req = local(2000, TNL_READ);
	req.args.local.pad = 1;
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_INVALID);
	/* Delete on close needs delete access, whatever the kind. */
	req = smb2(2000, TNL_ACC_READ_DATA, SHARE_ALL, OPLOCK_NONE, 1, 0);
	req.flags = TNL_OPEN_DELETE_ON_CLOSE;
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_ACCESS_DENIED);
	req = nfs4(2000, NFS_BOTH, DENY_NONE, 1);
	req.flags = TNL_OPEN_DELETE_ON_CLOSE;
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_ACCESS_DENIED);
	EQ(p_file_info(peer_a, &file, &file_info), TNL_NOT_FOUND);
	/* S7.1: a lock's kind is one of two, and its flags are the public
	 * ones. */
	req = smb2(2001, ACC_READ_WRITE, SHARE_ALL, OPLOCK_NONE, 1, 0);
	EQ(p_open_t(peer_a, 0, &req, &res), TNL_OK);
	lock = (tnl_lock_req){ .handle = res.handle, .owner = 1, .len = 10,
			       .kind = 3 };
	EQ(p_lock(peer_a, &lock, NULL), TNL_INVALID);
	lock.kind = TNL_LOCK_WINDOWS;
	lock.flags = 0x2;
	EQ(p_lock(peer_a, &lock, NULL), TNL_INVALID);
	lock.flags = TNL_LK_MINE;
	EQ(p_lock(peer_a, &lock, NULL), TNL_INVALID);
	lock.flags = 0;
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	EQ(p_unlock(peer_a, &lock), TNL_OK);
	EQ(p_close(peer_a, 0, res.handle, NULL), TNL_OK);
}

/* S3.0, S3.2: NFS4 share reservations meet SMB2 share modes (RFC 8881
 * 9.7). A deny of WRITE also holds back a removal (RFC 8881 18.25.4). */
void t_kind_deny(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	tnl_open_req req;
	tnl_open_res res_a, res_b, res_b2;

	if (peer_a == NULL || peer_b == NULL)
		return;
	req = nfs4(2010, NFS_READ | WANT_NONE, DENY_WRITE, 1);
	EQ(p_open_t(peer_a, 0, &req, &res_a), TNL_OK);
	req = smb2(2010, TNL_ACC_WRITE_DATA, SHARE_ALL, OPLOCK_NONE, 2, 0);
	EQ(p_open_t(peer_b, 0, &req, &res_b), TNL_SHARING_VIOLATION);
	req = smb2(2010, TNL_ACC_DELETE, SHARE_ALL, OPLOCK_NONE, 2, 0);
	EQ(p_open_t(peer_b, 0, &req, &res_b), TNL_SHARING_VIOLATION);
	req = local(2010, TNL_DELETE);
	EQ(p_open_t(peer_b, 0, &req, &res_b), TNL_SHARING_VIOLATION);
	req = smb2(2010, TNL_ACC_READ_DATA, SHARE_ALL, OPLOCK_NONE, 2, 0);
	EQ(p_open_t(peer_b, 0, &req, &res_b), TNL_OK);
	EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
	/* An SMB2 open that does not share read meets the NFS4 open's read. */
	req = smb2(2010, TNL_ACC_READ_DATA, TNL_WRITE | TNL_DELETE, OPLOCK_NONE, 2, 0);
	EQ(p_open_t(peer_b, 0, &req, &res_b), TNL_SHARING_VIOLATION);
	EQ(p_close(peer_a, 0, res_a.handle, NULL), TNL_OK);

	/* A deny of READ alone lets the name go. */
	req = nfs4(2011, NFS_WRITE | WANT_NONE, DENY_READ, 1);
	EQ(p_open_t(peer_a, 0, &req, &res_a), TNL_OK);
	req = smb2(2011, TNL_ACC_DELETE, SHARE_ALL, OPLOCK_NONE, 2, 0);
	EQ(p_open_t(peer_b, 0, &req, &res_b), TNL_OK);
	req = smb2(2011, TNL_ACC_READ_DATA, SHARE_ALL, OPLOCK_NONE, 3, 0);
	EQ(p_open_t(peer_b, 0, &req, &res_b2), TNL_SHARING_VIOLATION);
	EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
	EQ(p_close(peer_a, 0, res_a.handle, NULL), TNL_OK);

	/* The client's own opens count (RFC 8881 9.7). */
	req = nfs4(2012, NFS_BOTH | WANT_NONE, DENY_BOTH, 1);
	EQ(p_open_t(peer_a, 0, &req, &res_a), TNL_OK);
	req = nfs4(2012, NFS_READ | WANT_NONE, DENY_NONE, 1);
	EQ(p_open_t(peer_a, 0, &req, &res_b), TNL_SHARING_VIOLATION);
	EQ(p_close(peer_a, 0, res_a.handle, NULL), TNL_OK);
}

/* S3.6: an NFS4 OPEN of an open-owner that has the file open adds its
 * bits to that open, and OPEN_DOWNGRADE takes them away (RFC 8881 9.7,
 * 9.9, 18.18.3). SMB2 share modes meet the open as it is at each step. */
void t_kind_upgrade(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	tnl_open_req req;
	tnl_open_res res_a, res_b, res_upgrade;
	tnl_event event;
	tnl_fileid file = fid(2015);
	tnl_key client2 = ckey(2);

	if (peer_a == NULL || peer_b == NULL)
		return;
	req = nfs4(2015, NFS_READ | WANT_NONE, DENY_NONE, 1);
	EQ(p_open_t(peer_a, 0, &req, &res_a), TNL_OK);
	/* The new OPEN's write meets an SMB2 open that denies writes. */
	req = smb2(2015, TNL_ACC_READ_DATA, TNL_READ, OPLOCK_NONE, 2, 0);
	EQ(p_open_t(peer_b, 0, &req, &res_b), TNL_OK);
	EQ(p_open_upgrade(peer_a, res_a.handle, 0, NFS_WRITE | WANT_NONE, DENY_NONE,
			  &res_upgrade), TNL_SHARING_VIOLATION);
	EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
	EQ(p_open_upgrade(peer_a, res_a.handle, 0, NFS_WRITE | WANT_NONE, DENY_WRITE,
			  &res_upgrade), TNL_OK);
	EQ(res_upgrade.handle, res_a.handle);
	/* There is one open, which reads, writes and denies writes. */
	req = smb2(2015, TNL_ACC_READ_DATA, TNL_READ, OPLOCK_NONE, 2, 0);
	EQ(p_open_t(peer_b, 0, &req, &res_b), TNL_SHARING_VIOLATION);
	req = smb2(2015, TNL_ACC_WRITE_DATA, SHARE_ALL, OPLOCK_NONE, 2, 0);
	EQ(p_open_t(peer_b, 0, &req, &res_b), TNL_SHARING_VIOLATION);
	/* An OPEN that denies reads meets the open's own read. */
	EQ(p_open_upgrade(peer_a, res_a.handle, 0, NFS_READ | WANT_NONE, DENY_READ,
			  NULL), TNL_SHARING_VIOLATION);
	EQ(p_open_downgrade(peer_a, res_a.handle, NFS_READ, DENY_BOTH), TNL_INVALID);
	EQ(p_open_downgrade(peer_a, res_a.handle, NFS_READ, DENY_NONE), TNL_OK);
	req = smb2(2015, TNL_ACC_READ_DATA, TNL_READ, OPLOCK_NONE, 2, 0);
	EQ(p_open_t(peer_b, 0, &req, &res_b), TNL_OK);
	EQ(p_open_upgrade(peer_b, res_b.handle, 0, NFS_READ, DENY_NONE, NULL),
	   TNL_INVALID);
	EQ(p_open_downgrade(peer_b, res_b.handle, NFS_READ, DENY_NONE), TNL_INVALID);
	EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
	/* RFC 8881 10.4: a write of another client recalls a read
	 * delegation, and the upgrade waits for it. */
	req = nfs4(2015, NFS_READ | WANT_READ, DENY_NONE, 2);
	EQ(p_open_t(peer_b, 0, &req, &res_b), TNL_OK);
	EQ(res_b.granted, TNL_CACHE_READ);
	EQ(p_open_upgrade(peer_a, res_a.handle, 0, NFS_WRITE | WANT_NONE, DENY_NONE,
			  &res_upgrade), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_b, 2015, &event, 2000), "no recall");
	EQ(p_grant_release(peer_b, &file, &client2, &client2, 0), TNL_OK);
	EXPECT(wait_retry(peer_a, res_upgrade.token, 2000), "no retry");
	EQ(p_open_upgrade(peer_a, res_a.handle, 0, NFS_WRITE | WANT_NONE, DENY_NONE,
			  &res_upgrade), TNL_OK);
	EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
	EQ(p_close(peer_a, 0, res_a.handle, NULL), TNL_OK);
}

static tnl_open_req io(uint64_t ino, uint32_t access, uint64_t off,
		       uint64_t len, uint64_t client)
{
	return (tnl_open_req){
		.kind = TNL_KIND_LOCAL, .flags = TNL_OPEN_IO, .file = fid(ino),
		.client = client ? ckey(client) : (tnl_key){ 0, 0 },
		.args.local = { .access = access, .off = off, .len = len },
	};
}

/* S3.7: an NFS4 READ or WRITE with a special stateid is an I/O open.
 * Windows locks over its bytes refuse it, and while it lasts a Windows
 * lock that would conflict with it waits. It recalls another client's
 * delegation, but not its own client's (RFC 8881 9.1.2, 10.4.1). */
void t_kind_io(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	tnl_open_req req;
	tnl_open_res res_a, res_b, res_io;
	tnl_lock_req lock;
	tnl_event event;
	uint64_t token = 0;

	if (peer_a == NULL || peer_b == NULL)
		return;
	req = smb2(2016, ACC_READ_WRITE, SHARE_ALL, OPLOCK_NONE, 1, 0);
	EQ(p_open_t(peer_a, 0, &req, &res_a), TNL_OK);
	lock = (tnl_lock_req){ .handle = res_a.handle, .owner = 1, .len = 10,
			       .flags = TNL_LK_EXCL, .kind = TNL_LOCK_WINDOWS };
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	req = io(2016, TNL_READ, 5, 10, 0);
	EQ(p_open_t(peer_b, 0, &req, &res_io), TNL_LOCK_CONFLICT);
	req = io(2016, TNL_WRITE, 100, 50, 0);
	EQ(p_open_t(peer_b, 0, &req, &res_io), TNL_OK);
	/* A shared Windows lock meets the write and waits for its close. */
	lock = (tnl_lock_req){ .handle = res_a.handle, .owner = 1, .off = 120,
			       .len = 10, .kind = TNL_LOCK_WINDOWS };
	EQ(p_lock(peer_a, &lock, &token), TNL_BREAK_PENDING);
	EXPECT(token != 0, "no token");
	EQ(p_close(peer_b, 0, res_io.handle, NULL), TNL_OK);
	EXPECT(wait_retry(peer_a, token, 2000), "no retry at the close");
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	EQ(p_close(peer_a, 0, res_a.handle, NULL), TNL_OK);

	/* Client 3 holds a write delegation, which its own read does not
	 * recall but client 4's read does. */
	req = nfs4(2017, NFS_BOTH, DENY_NONE, 3);
	EQ(p_open_t(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_READ_WRITE);
	req = io(2017, TNL_READ, 0, 10, 3);
	EQ(p_open_t(peer_b, 0, &req, &res_io), TNL_OK);
	EXPECT(no_break(peer_a, 2017, 100), "the client's own read recalled");
	EQ(p_close(peer_b, 0, res_io.handle, NULL), TNL_OK);
	req = io(2017, TNL_READ, 0, 10, 4);
	EQ(p_open_t(peer_b, 0, &req, &res_b), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_a, 2017, &event, 2000), "no recall");
	EQ(p_close(peer_a, 0, res_a.handle, NULL), TNL_OK);
}

/* S3.0, S4.4, S4.10: the WANT bits choose the delegation. A client's own
 * opens never recall its delegation, but another client's do (RFC 8881
 * 10.4). */
void t_kind_deleg(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	tnl_open_req req, req_b;
	tnl_open_res res1, res2, res_b;
	tnl_event event;
	tnl_fileid file = fid(2020);
	tnl_key client1 = ckey(1);

	if (peer_a == NULL || peer_b == NULL)
		return;
	req = nfs4(2020, NFS_READ | WANT_READ, DENY_NONE, 1);
	EQ(p_open_t(peer_a, 0, &req, &res1), TNL_OK);
	EQ(res1.granted, TNL_CACHE_READ);
	/* With no WANT bits and with WRITE, the client gets a write delegation,
	 * which here upgrades its read one. */
	req = nfs4(2020, NFS_BOTH, DENY_NONE, 1);
	EQ(p_open_t(peer_a, 0, &req, &res2), TNL_OK);
	EXPECT(no_break(peer_a, 2020, 100), "a client's open recalled its own");
	EQ(res2.granted, CACHE_READ_WRITE);
	req_b = nfs4(2020, NFS_READ, DENY_NONE, 2);
	EQ(p_open_t(peer_b, 0, &req_b, &res_b), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_a, 2020, &event, 2000), "no recall");
	EQ(event.from, CACHE_READ_WRITE);
	EQ(event.to, 0);
	EQ(event.flags & TNL_EVF_ACK, TNL_EVF_ACK);
	/* This is the client's DELEGRETURN. */
	EQ(p_grant_release(peer_a, &file, &client1, &client1, 0), TNL_OK);
	EQ(open_until_t(peer_b, &req_b, &res_b, TNL_OK, 2000), TNL_OK);
	/* No read delegation is granted beside another client's open for
	 * write. */
	EQ(res_b.granted, 0);
	EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
	EQ(p_close(peer_a, 0, res2.handle, NULL), TNL_OK);
	EQ(p_close(peer_a, 0, res1.handle, NULL), TNL_OK);

	/* NO_DELEG asks for no delegation, and nothing breaks later. */
	req = nfs4(2021, NFS_BOTH | WANT_NONE, DENY_NONE, 1);
	EQ(p_open_t(peer_a, 0, &req, &res1), TNL_OK);
	EQ(res1.granted, 0);
	req_b = nfs4(2021, NFS_READ, DENY_NONE, 2);
	EQ(p_open_t(peer_b, 0, &req_b, &res_b), TNL_OK);
	EXPECT(no_break(peer_a, 2021, 50), "a state-0 delegation broke");
	EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
	EQ(p_close(peer_a, 0, res1.handle, NULL), TNL_OK);

	/* WANT_WRITE beside another client's open gets a read delegation at
	 * most, and none here because the other open writes (S4.4). */
	req_b = nfs4(2022, NFS_BOTH | WANT_NONE, DENY_NONE, 2);
	EQ(p_open_t(peer_b, 0, &req_b, &res_b), TNL_OK);
	req = nfs4(2022, NFS_READ | WANT_WRITE, DENY_NONE, 1);
	EQ(p_open_t(peer_a, 0, &req, &res1), TNL_OK);
	EQ(res1.granted, 0);
	EQ(p_close(peer_a, 0, res1.handle, NULL), TNL_OK);
	EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);

	/* Beside another client's reader, WANT_WRITE gets no delegation and
	 * never a read one, while WANT_ANY gets a read delegation (RFC 8881
	 * 18.16.3). */
	req_b = nfs4(2023, NFS_READ | WANT_NONE, DENY_NONE, 2);
	EQ(p_open_t(peer_b, 0, &req_b, &res_b), TNL_OK);
	req = nfs4(2023, NFS_BOTH | WANT_WRITE, DENY_NONE, 1);
	EQ(p_open_t(peer_a, 0, &req, &res1), TNL_OK);
	EQ(res1.granted, 0);
	EQ(p_close(peer_a, 0, res1.handle, NULL), TNL_OK);
	req = nfs4(2023, NFS_BOTH | WANT_ANY, DENY_NONE, 1);
	EQ(p_open_t(peer_a, 0, &req, &res1), TNL_OK);
	EQ(res1.granted, TNL_CACHE_READ);
	EQ(p_close(peer_a, 0, res1.handle, NULL), TNL_OK);
	EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
}

/* S3.0, S3.3, S4.3: LOCAL opens deny nothing and break as their access
 * says. A delete breaks handle caching first, metadata alone recalls only
 * a write delegation, and a truncation breaks read caching. */
void t_kind_local(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	tnl_open_req req, req_b;
	tnl_open_res res_a, res_b;
	tnl_event event;

	if (peer_a == NULL || peer_b == NULL)
		return;
	req = smb2(2030, ACC_READ_WRITE, SHARE_ALL, OPLOCK_LEASE, 1, CACHE_ALL);
	EQ(p_open_t(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_ALL);
	req_b = local(2030, TNL_DELETE);
	EQ(p_open_t(peer_b, 0, &req_b, &res_b), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_a, 2030, &event, 2000), "a delete broke nothing");
	EQ(event.from, CACHE_ALL);
	EQ(event.to, TNL_CACHE_READ);
	EQ(ack(peer_a, 2030, 1, TNL_CACHE_READ), TNL_OK);
	EQ(open_until_t(peer_b, &req_b, &res_b, TNL_OK, 2000), TNL_OK);
	EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
	EQ(p_close(peer_a, 0, res_a.handle, NULL), TNL_OK);

	/* An open that does not share delete refuses the delete, which an NFS4
	 * server reports as NFS4ERR_FILE_OPEN. */
	req = smb2(2031, TNL_ACC_READ_DATA, TNL_READ | TNL_WRITE, OPLOCK_NONE, 1, 0);
	EQ(p_open_t(peer_a, 0, &req, &res_a), TNL_OK);
	req_b = local(2031, TNL_DELETE);
	EQ(p_open_t(peer_b, 0, &req_b, &res_b), TNL_SHARING_VIOLATION);
	EQ(p_close(peer_a, 0, res_a.handle, NULL), TNL_OK);

	/* An object store's HEAD breaks no lease ... */
	req = smb2(2032, ACC_READ_WRITE, SHARE_ALL, OPLOCK_LEASE, 1, CACHE_ALL);
	EQ(p_open_t(peer_a, 0, &req, &res_a), TNL_OK);
	req_b = local(2032, 0);
	EQ(p_open_t(peer_b, 0, &req_b, &res_b), TNL_OK);
	EXPECT(no_break(peer_a, 2032, 50), "metadata broke a lease");
	EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
	EQ(p_close(peer_a, 0, res_a.handle, NULL), TNL_OK);
	/* ... but it recalls a write delegation (RFC 8881 18.7.4). */
	req = nfs4(2033, NFS_BOTH | WANT_WRITE, DENY_NONE, 1);
	EQ(p_open_t(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_READ_WRITE);
	/* The open spares the delegation of the client it names. */
	req_b = local(2033, 0);
	req_b.client = ckey(1);
	EQ(p_open_t(peer_b, 0, &req_b, &res_b), TNL_OK);
	EXPECT(no_break(peer_a, 2033, 50), "a client recalled its own delegation");
	EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
	req_b = local(2033, 0);
	EQ(p_open_t(peer_b, 0, &req_b, &res_b), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_a, 2033, &event, 2000), "no recall");
	EQ(event.to, 0);
	EQ(release(peer_a, 2033, 1, 0), TNL_OK);
	EQ(open_until_t(peer_b, &req_b, &res_b, TNL_OK, 2000), TNL_OK);
	EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
	EQ(p_close(peer_a, 0, res_a.handle, NULL), TNL_OK);

	/* An object store's PUT over an object takes read caching away without an ack. */
	req = smb2(2034, TNL_ACC_READ_DATA, SHARE_ALL, OPLOCK_LEASE, 1, TNL_CACHE_READ);
	EQ(p_open_t(peer_a, 0, &req, &res_a), TNL_OK);
	req_b = local(2034, TNL_WRITE);
	req_b.flags = TNL_OPEN_TRUNCATE;
	EQ(p_open_t(peer_b, 0, &req_b, &res_b), TNL_OK);
	EXPECT(wait_break(peer_a, 2034, &event, 2000), "a truncation broke nothing");
	EQ(event.from, TNL_CACHE_READ);
	EQ(event.to, 0);
	EQ(event.flags & TNL_EVF_ACK, 0);
	EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
	EQ(p_close(peer_a, 0, res_a.handle, NULL), TNL_OK);
}

/* S4.3 for oplocks (MS-FSA 2.1.4.12): opens and changes break batch,
 * exclusive and Level II oplocks as the rules say. */
void t_kind_oplock(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	tnl_open_req req, req_b;
	tnl_open_res res_a, res_b, res_batch;
	tnl_event event;
	tnl_lock_req lock;
	uint64_t token = 0;

	if (peer_a == NULL || peer_b == NULL)
		return;
	/* Another open breaks batch to Level II with an ack, and waits. */
	req = smb2(2040, ACC_READ_WRITE, SHARE_ALL, OPLOCK_BATCH, 1, 0);
	EQ(p_open_t(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_ALL);
	req_b = smb2(2040, TNL_ACC_READ_DATA, SHARE_ALL, OPLOCK_NONE, 2, 0);
	EQ(p_open_t(peer_b, 0, &req_b, &res_b), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_a, 2040, &event, 2000), "an open did not break batch");
	EQ(event.from, CACHE_ALL);
	EQ(event.to, TNL_CACHE_READ);
	EQ(event.flags & TNL_EVF_ACK, TNL_EVF_ACK);
	EQ(ack(peer_a, 2040, 1, TNL_CACHE_READ), TNL_OK);
	EQ(open_until_t(peer_b, &req_b, &res_b, TNL_OK, 2000), TNL_OK);
	/* A write breaks Level II to none without an ack. */
	EQ(p_break(peer_b, res_b.handle, TNL_BREAK_DATA, NULL), TNL_OK);
	EXPECT(wait_break(peer_a, 2040, &event, 2000), "a write did not break Level II");
	EQ(event.from, TNL_CACHE_READ);
	EQ(event.to, 0);
	EQ(event.flags & TNL_EVF_ACK, 0);
	EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
	EQ(p_close(peer_a, 0, res_a.handle, NULL), TNL_OK);

	/* Batch covers a share conflict, so the open breaks it to Level II
	 * first and then fails with the violation. */
	req = smb2(2041, TNL_ACC_READ_DATA, TNL_READ, OPLOCK_BATCH, 1, 0);
	EQ(p_open_t(peer_a, 0, &req, &res_a), TNL_OK);
	req_b = smb2(2041, TNL_ACC_WRITE_DATA, SHARE_ALL, OPLOCK_NONE, 2, 0);
	EQ(p_open_t(peer_b, 0, &req_b, &res_b), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_a, 2041, &event, 2000), "a share conflict did not break batch");
	EQ(event.to, TNL_CACHE_READ);
	EQ(ack(peer_a, 2041, 1, TNL_CACHE_READ), TNL_OK);
	EQ(open_until_t(peer_b, &req_b, &res_b, TNL_SHARING_VIOLATION, 2000),
	   TNL_SHARING_VIOLATION);
	EQ(p_close(peer_a, 0, res_a.handle, NULL), TNL_OK);

	/* Exclusive covers no share conflict, so the open fails at once. */
	req = smb2(2042, TNL_ACC_READ_DATA, TNL_READ, OPLOCK_EXCL, 1, 0);
	EQ(p_open_t(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_READ_WRITE);
	req_b = smb2(2042, TNL_ACC_WRITE_DATA, SHARE_ALL, OPLOCK_NONE, 2, 0);
	EQ(p_open_t(peer_b, 0, &req_b, &res_b), TNL_SHARING_VIOLATION);
	EXPECT(no_break(peer_a, 2042, 50), "a share conflict broke exclusive");
	EQ(p_close(peer_a, 0, res_a.handle, NULL), TNL_OK);

	/* An open with READ_CONTROL alone breaks batch to Level II. */
	req = smb2(2043, ACC_READ_WRITE, SHARE_ALL, OPLOCK_BATCH, 1, 0);
	EQ(p_open_t(peer_a, 0, &req, &res_a), TNL_OK);
	req_b = smb2(2043, TNL_ACC_READ_CONTROL, SHARE_ALL, OPLOCK_NONE, 2, 0);
	EQ(p_open_t(peer_b, 0, &req_b, &res_b), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_a, 2043, &event, 2000), "READ_CONTROL did not break batch");
	EQ(event.to, TNL_CACHE_READ);
	EQ(ack(peer_a, 2043, 1, TNL_CACHE_READ), TNL_OK);
	EQ(open_until_t(peer_b, &req_b, &res_b, TNL_OK, 2000), TNL_OK);
	EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
	EQ(p_close(peer_a, 0, res_a.handle, NULL), TNL_OK);

	/* A rename breaks batch to none, and a security change breaks no
	 * oplock (MS-FSA 2.1.4.12, SET_INFORMATION and SET_SECURITY). */
	req = smb2(2044, TNL_ACC_READ_DATA, SHARE_ALL, OPLOCK_BATCH, 1, 0);
	EQ(p_open_t(peer_a, 0, &req, &res_a), TNL_OK);
	req_b = smb2(2044, TNL_ACC_READ_ATTRIBUTES, SHARE_ALL, OPLOCK_NONE, 2, 0);
	EQ(p_open_t(peer_b, 0, &req_b, &res_b), TNL_OK);
	EXPECT(no_break(peer_a, 2044, 50), "an attribute open broke batch");
	EQ(p_break(peer_b, res_b.handle, TNL_BREAK_SECURITY, NULL), TNL_OK);
	EXPECT(no_break(peer_a, 2044, 50), "a security change broke batch");
	EQ(p_break(peer_b, res_b.handle, TNL_BREAK_NAME, &token), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_a, 2044, &event, 2000), "a rename did not break batch");
	EQ(event.from, CACHE_ALL);
	EQ(event.to, 0);
	EQ(ack(peer_a, 2044, 1, 0), TNL_OK);
	EQ(p_break(peer_b, res_b.handle, TNL_BREAK_NAME, NULL), TNL_OK);
	EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
	EQ(p_close(peer_a, 0, res_a.handle, NULL), TNL_OK);
	/* ... while a security change takes handle caching from a lease and
	 * waits for the ack. */
	req = smb2(2045, TNL_ACC_READ_DATA, SHARE_ALL, OPLOCK_LEASE, 1, CACHE_READ_HANDLE);
	EQ(p_open_t(peer_a, 0, &req, &res_a), TNL_OK);
	req_b = smb2(2045, TNL_ACC_READ_ATTRIBUTES, SHARE_ALL, OPLOCK_NONE, 2, 0);
	EQ(p_open_t(peer_b, 0, &req_b, &res_b), TNL_OK);
	EQ(p_break(peer_b, res_b.handle, TNL_BREAK_SECURITY, &token), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_a, 2045, &event, 2000), "a lease kept handle caching");
	EQ(event.to, TNL_CACHE_READ);
	EQ(ack(peer_a, 2045, 1, TNL_CACHE_READ), TNL_OK);
	EQ(p_break(peer_b, res_b.handle, TNL_BREAK_SECURITY, NULL), TNL_OK);
	EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
	EQ(p_close(peer_a, 0, res_a.handle, NULL), TNL_OK);

	/* Delete pending breaks no oplock, so Level II stays. */
	req = smb2(2046, TNL_ACC_READ_DATA, SHARE_ALL, OPLOCK_II, 1, 0);
	EQ(p_open_t(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, TNL_CACHE_READ);
	req_b = smb2(2046, TNL_ACC_DELETE, SHARE_ALL, OPLOCK_NONE, 2, 0);
	EQ(p_open_t(peer_b, 0, &req_b, &res_b), TNL_OK);
	EQ(p_set_delete(peer_b, res_b.handle, 1), TNL_OK);
	EXPECT(no_break(peer_a, 2046, 50), "delete pending broke Level II");
	EQ(p_set_delete(peer_b, res_b.handle, 0), TNL_OK);
	EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
	EQ(p_close(peer_a, 0, res_a.handle, NULL), TNL_OK);

	/* No Level II is granted beside a byte-range lock (MS-FSA 2.1.5.18). */
	req_b = smb2(2047, ACC_READ_WRITE, SHARE_ALL, OPLOCK_NONE, 2, 0);
	EQ(p_open_t(peer_b, 0, &req_b, &res_b), TNL_OK);
	lock = (tnl_lock_req){ .handle = res_b.handle, .owner = 2, .len = 10,
			       .flags = TNL_LK_EXCL, .kind = TNL_LOCK_WINDOWS };
	EQ(p_lock(peer_b, &lock, NULL), TNL_OK);
	req = smb2(2047, TNL_ACC_READ_DATA, SHARE_ALL, OPLOCK_II, 1, 0);
	EQ(p_open_t(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, 0);
	EQ(p_close(peer_a, 0, res_a.handle, NULL), TNL_OK);
	/* Batch beside another open is Level II, since no oplock state has
	 * handle caching without write caching (MS-SMB2 3.3.5.9). */
	req = smb2(2047, TNL_ACC_READ_DATA, SHARE_ALL, OPLOCK_BATCH, 3, 0);
	EQ(p_unlock(peer_b, &lock), TNL_OK);
	EQ(p_open_t(peer_a, 0, &req, &res_batch), TNL_OK);
	EQ(res_batch.granted, TNL_CACHE_READ);
	EQ(p_close(peer_a, 0, res_batch.handle, NULL), TNL_OK);
	EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
}

/* S7.1, S7.8: both kinds of lock conflict with each other. Windows locks
 * bind every open's I/O, and POSIX locks bind only an SMB2 open's. */
void t_kind_locks(void)
{
	struct peer *peer_a = start(), *peer_b = start(), *peer_c = start(), *peer_d = start();
	tnl_open_req req;
	tnl_open_res res_a, res_b, res_c, res_d;
	tnl_lock_req lock, conflict;

	if (peer_a == NULL || peer_b == NULL || peer_c == NULL || peer_d == NULL)
		return;
	req = smb2(2060, ACC_READ_WRITE, SHARE_ALL, OPLOCK_NONE, 1, 0);
	EQ(p_open_t(peer_a, 0, &req, &res_a), TNL_OK);
	req = nfs4(2060, NFS_BOTH | WANT_NONE, DENY_NONE, 2);
	EQ(p_open_t(peer_b, 0, &req, &res_b), TNL_OK);
	req = local(2060, TNL_READ | TNL_WRITE);
	EQ(p_open_t(peer_c, 0, &req, &res_c), TNL_OK);
	req = nfs4(2060, NFS_BOTH | WANT_NONE, DENY_NONE, 3);
	EQ(p_open_t(peer_d, 0, &req, &res_d), TNL_OK);
	/* An NFS4 LOCK takes bytes 0 to 99. */
	lock = (tnl_lock_req){ .handle = res_b.handle, .owner = 7, .len = 100,
			       .flags = TNL_LK_EXCL, .kind = TNL_LOCK_POSIX };
	EQ(p_lock(peer_b, &lock, NULL), TNL_OK);
	EQ(p_io_check(peer_a, res_a.handle, 1, 10, 10, 0), TNL_LOCK_CONFLICT);
	EQ(p_io_check(peer_c, res_c.handle, 1, 10, 10, 1), TNL_OK);
	EQ(p_io_check(peer_d, res_d.handle, 9, 10, 10, 1), TNL_OK);
	/* A lock request of either kind meets it. */
	lock = (tnl_lock_req){ .handle = res_d.handle, .owner = 9, .off = 50,
			       .len = 10, .kind = TNL_LOCK_POSIX };
	EQ(p_lock_cf(peer_d, &lock, NULL, &conflict), TNL_LOCK_CONFLICT);
	EXPECT(conflict.flags & T_LK_POSIX, "a POSIX conflict reported as Windows");
	lock = (tnl_lock_req){ .handle = res_a.handle, .owner = 1, .off = 50,
			       .len = 10, .kind = TNL_LOCK_WINDOWS };
	EQ(p_lock_cf(peer_a, &lock, NULL, &conflict), TNL_LOCK_CONFLICT);
	/* An SMB2 LOCK over bytes 200 to 299 binds every kind's I/O. */
	lock = (tnl_lock_req){ .handle = res_a.handle, .owner = 1, .off = 200,
			       .len = 100, .flags = TNL_LK_EXCL,
			       .kind = TNL_LOCK_WINDOWS };
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	EQ(p_io_check(peer_b, res_b.handle, 7, 250, 10, 0), TNL_LOCK_CONFLICT);
	EQ(p_io_check(peer_c, res_c.handle, 1, 250, 10, 0), TNL_LOCK_CONFLICT);
	EQ(p_io_check(peer_d, res_d.handle, 9, 250, 10, 1), TNL_LOCK_CONFLICT);
	EQ(p_close(peer_d, 0, res_d.handle, NULL), TNL_OK);
	EQ(p_close(peer_c, 0, res_c.handle, NULL), TNL_OK);
	EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
	EQ(p_close(peer_a, 0, res_a.handle, NULL), TNL_OK);
}

/* S6.6 (RFC 8881 8.4.3): an expired client's open gives way to the first
 * open that its share modes refuse, though it is persistent. If the client
 * takes it back first, it holds as before. The server hears of its end, also
 * when the life it was given runs out. */
void t_courtesy(void)
{
	struct peer *nfs = start(), *smb = start();
	tnl_open_req req = nfs4(2030, NFS_READ | WANT_NONE, DENY_WRITE, 30);
	treq req_write = oreq(2030, TNL_WRITE, SHARE_ALL);
	tnl_open_res res;
	tnl_reconnect_res reconnect_res;
	tnl_event event;
	tnl_fileid file = fid(2030);
	tnl_key client = ckey(30);
	uint64_t handle;

	if (nfs == NULL || smb == NULL)
		return;
	req.flags |= TNL_OPEN_DURABLE | TNL_OPEN_PERSIST;
	req.cookie = 30;
	EQ(p_open_t(nfs, 0, &req, &res), TNL_OK);
	handle = res.handle;
	EQ(p_open(smb, 0, &req_write, &res), TNL_SHARING_VIOLATION);
	EQ(p_orphan_expired(smb, handle, 0), TNL_NOT_FOUND);
	EQ(p_orphan_expired(nfs, handle, 0), TNL_OK);
	/* The client comes back first and holds the file again. */
	EQ(p_reconnect(nfs, &client, 30, NULL, &reconnect_res, NULL), TNL_OK);
	EQ(p_open(smb, 0, &req_write, &res), TNL_SHARING_VIOLATION);
	EQ(p_orphan_expired(nfs, reconnect_res.handle, 0), TNL_OK);
	/* Then another client needs the file first. */
	EXPECT(!wait_event(nfs, TNL_EV_PURGED, &event, 50), "an end before any conflict");
	EQ(p_open(smb, 0, &req_write, &res), TNL_OK);
	EXPECT(wait_event(nfs, TNL_EV_PURGED, &event, 2000), "no event of the purge");
	EXPECT(same_file(&event.file, &file), "the event names another file");
	EQ(event.client.hi, client.hi);
	EQ(event.client.lo, client.lo);
	EQ(event.token, 30);
	EQ(p_reconnect(nfs, &client, 30, NULL, &reconnect_res, NULL), TNL_NOT_FOUND);

	/* The open's own durable_ms is a minute. */
	req.file = fid(2031);
	EQ(p_open_t(nfs, 0, &req, &res), TNL_OK);
	EQ(p_orphan_expired(nfs, res.handle, 100), TNL_OK);
	EXPECT(wait_event(nfs, TNL_EV_PURGED, &event, 5000), "no event of the expiry");
	EQ(event.file.ino, 2031);
}

/* S6.7 (RFC 8881 8.4.2.1): the end of grace purges the orphans of the
 * protocol that were there when the restarted server attached. */
void t_grace_end(void)
{
	struct peer *old = start(), *new_server;
	tnl_open_req req = nfs4(2031, NFS_READ | WANT_NONE, DENY_NONE, 31);
	tnl_open_res res;
	tnl_file_info file_info;
	tnl_fileid file = fid(2031);
	tnl_ctx *ctx = NULL;
	uint64_t purged = 0;

	if (old == NULL || (ctx = own_ctx(1, NULL)) == NULL)
		return;
	req.flags |= TNL_OPEN_DURABLE | TNL_OPEN_PERSIST;
	req.cookie = 31;
	EQ(p_open_t(old, 0, &req, &res), TNL_OK);
	peer_kill(old);
	EQ(ctx_orphans_until(ctx, &file, 1, 3000, 1), 1);
	/* new_server is the server after its restart. */
	new_server = start();
	if (new_server != NULL) {
		EQ(p_grace_end(new_server, TNL_KIND_SMB2, &purged), TNL_OK);
		EQ(purged, 0);
		EQ(p_grace_end(new_server, TNL_KIND_NFS4, &purged), TNL_OK);
		EQ(purged, 1);
		EQ(api.file_info(ctx, &file, &file_info), TNL_NOT_FOUND);
		EQ(p_grace_end(new_server, 99, &purged), TNL_INVALID);
	}
	api.detach(ctx);
}

/* S6.8 (RFC 8881 10.2.1): a delegation kept after its last CLOSE
 * outlives its server. An SMB open that would recall it gets
 * TNL_UNAVAILABLE until the client's reclaim, which is an open of its key,
 * takes it back. */
void t_orphan_deleg(void)
{
	struct peer *old = start(), *smb = start(), *new_server;
	tnl_open_req req = nfs4(2032, NFS_READ | WANT_READ, DENY_NONE, 32);
	tnl_open_req mark = nfs4(2033, NFS_READ | WANT_NONE, DENY_NONE, 32);
	treq req_write = oreq(2032, TNL_WRITE, SHARE_ALL);
	tnl_open_res res;
	tnl_close_res close_res;
	tnl_fileid file = fid(2033);
	tnl_ctx *ctx = NULL;

	if (old == NULL || smb == NULL || (ctx = own_ctx(1, NULL)) == NULL)
		return;
	req.flags |= TNL_OPEN_DURABLE | TNL_OPEN_PERSIST;
	req.cookie = 32;
	EQ(p_open_t(old, 0, &req, &res), TNL_OK);
	EQ(res.granted, TNL_CACHE_READ);
	EQ(p_close(old, 0, res.handle, &close_res), TNL_OK);
	/* An orphan on another file shows when the owner's end is done. */
	mark.flags |= TNL_OPEN_DURABLE | TNL_OPEN_PERSIST;
	mark.cookie = 33;
	EQ(p_open_t(old, 0, &mark, &res), TNL_OK);
	peer_kill(old);
	EQ(ctx_orphans_until(ctx, &file, 1, 3000, 1), 1);
	EQ(p_open(smb, 0, &req_write, &res), TNL_UNAVAILABLE);
	/* new_server is the server after its restart. It reclaims the delegation and
	 * then closes the reclaimed open. */
	new_server = start();
	if (new_server != NULL) {
		req.cookie = 34;
		EQ(p_open_t(new_server, 0, &req, &res), TNL_OK);
		EQ(res.granted, TNL_CACHE_READ);
		EQ(p_close(new_server, 0, res.handle, &close_res), TNL_OK);
		EQ(p_open(smb, 0, &req_write, &res), TNL_BREAK_PENDING);
	}
	api.detach(ctx);
}
