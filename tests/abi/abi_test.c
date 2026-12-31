/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* abi_test <lib.so> [test-prefix...] runs the ABI conformance tests of
 * SPEC.md. Each test runs in its own process on a fresh region, under a
 * 5 s alarm. */
#define _GNU_SOURCE
#include <errno.h>
#include <glob.h>
#include <stddef.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "abi_test.h"
#include "../c/shmdir.h"

/* crates/abi/src/lib.rs mirrors these layouts. */
#define LAYOUT(t, size) _Static_assert(sizeof(t) == (size), #t)
#define AT(t, f, off) _Static_assert(offsetof(t, f) == (off), #t "." #f)
LAYOUT(tnl_fileid, 32);
LAYOUT(tnl_key, 16);
LAYOUT(tnl_close_res, 32);
AT(tnl_close_res, flags, 8);
AT(tnl_close_res, path, 16);
LAYOUT(tnl_config, 36);
AT(tnl_config, file_locks, 24);
AT(tnl_config, pad, 32);
AT(tnl_fileid, gen, 16);
AT(tnl_fileid, stream, 24);
LAYOUT(tnl_datum, 16);
AT(tnl_datum, len, 8);
LAYOUT(tnl_open_req, 200);
AT(tnl_open_req, name_key, 168);
AT(tnl_open_req, moves, 176);
AT(tnl_open_req, cookie, 56);
AT(tnl_open_req, blob, 64);
AT(tnl_open_req, path, 80);
AT(tnl_open_req, tag, 96);
AT(tnl_open_req, durable_ms, 112);
AT(tnl_open_req, break_ms, 116);
AT(tnl_open_req, args, 120);
AT(tnl_open_req, owner_data, 184);
LAYOUT(struct tnl_smb2_open, 48);
AT(struct tnl_smb2_open, key, 16);
AT(struct tnl_smb2_open, alloc_size, 40);
LAYOUT(struct tnl_nfs4_open, 8);
LAYOUT(struct tnl_local_open, 24);
AT(struct tnl_local_open, off, 8);
LAYOUT(tnl_open_res, 32);
AT(tnl_open_res, flags, 24);
LAYOUT(tnl_lock_req, 48);
AT(tnl_lock_req, kind, 36);
LAYOUT(tnl_reconnect_res, 80);
AT(tnl_reconnect_res, break_to, 48);
AT(tnl_reconnect_res, owner_len, 60);
AT(tnl_reconnect_res, blob, 64);
AT(tnl_reconnect_res, owner_data, 72);
LAYOUT(tnl_event, 96);
AT(tnl_event, file, 32);
AT(tnl_event, lease, 80);
LAYOUT(tnl_open_info, 200);
AT(tnl_open_info, path, 96);
AT(tnl_open_info, owner_tag, 128);
AT(tnl_open_info, access, 144);
AT(tnl_open_info, durable_ms, 176);
AT(tnl_open_info, kind, 180);
AT(tnl_open_info, owner_data, 184);
LAYOUT(tnl_grant_info, 96);
AT(tnl_grant_info, timeout_ms, 88);
LAYOUT(tnl_lock_info, 96);
AT(tnl_lock_info, owner_tag, 64);
AT(tnl_lock_info, kind, 88);
LAYOUT(tnl_file_info, 32);
LAYOUT(tnl_file_list, 96);
AT(tnl_file_list, opens, 72);
LAYOUT(tnl_cursor, 64);
LAYOUT(tnl_rec_info, 96);
AT(tnl_rec_info, file, 16);
AT(tnl_rec_info, val, 56);
AT(tnl_rec_info, owner_tag, 72);
AT(tnl_rec_info, pid, 88);
LAYOUT(tnl_revoke_res, 16);
AT(tnl_revoke_res, orphans, 8);
LAYOUT(tnl_proc_info, 40);
AT(tnl_proc_info, owner_tag, 16);
AT(tnl_proc_info, attached, 32);
LAYOUT(tnl_table_stats, 48);
LAYOUT(tnl_stats, 1016);
AT(tnl_stats, files, 792);
AT(tnl_stats, n_opens, 928);
AT(tnl_stats, n_ring_fails, 1000);
AT(tnl_stats, n_refused, 1008);

#define SHARE_ALL (TNL_READ | TNL_WRITE | TNL_DELETE)
#define CACHE_READ_HANDLE (TNL_CACHE_READ | TNL_CACHE_HANDLE)
#define CACHE_ALL (TNL_CACHE_READ | TNL_CACHE_WRITE | TNL_CACHE_HANDLE)
/* A flag for a POSIX lock, which LOCK_REQ() turns into the request's kind. */
#define LK_POSIX 0x100u

static tnl_fileid FILE_ID(uint64_t fsid, uint64_t ino)
{
	tnl_fileid file = { .fsid = fsid, .ino = ino };

	return file;
}

static tnl_key KEY(uint64_t hi, uint64_t lo)
{
	tnl_key key = { hi, lo };

	return key;
}

static struct areq open_req(tnl_fileid file, uint32_t access, uint32_t share)
{
	struct areq req;

	memset(&req, 0, sizeof(req));
	req.file = file;
	/* TNL_DELETE in the access stands for DELETE (S3.1). */
	req.access = (access & 3) | (access & TNL_DELETE ? TNL_ACC_DELETE : 0) |
		   (access & ~7u);
	req.share = share;
	return req;
}

/* An open with client {client,0} and lease {client,lease}. */
static struct areq lease_req(tnl_fileid file, uint32_t access, uint32_t share,
		       uint64_t client, uint64_t lease, uint32_t want)
{
	struct areq req = open_req(file, access, share);

	req.client = KEY(client, 0);
	req.lease = KEY(client, lease);
	req.want = want;
	return req;
}

static int lopen(tnl_ctx *ctx, const struct areq *req, uint64_t *handle)
{
	tnl_open_res res;
	int status = a_open(ctx, req, &res);

	*handle = status == 0 ? res.handle : 0;
	return status;
}

static tnl_lock_req LOCK_REQ(uint64_t handle, uint64_t off, uint64_t len, uint32_t flags)
{
	tnl_lock_req req = {
		.handle = handle, .owner = handle, .off = off, .len = len,
		.flags = flags & ~LK_POSIX,
		.kind = (flags & LK_POSIX) ? TNL_LOCK_POSIX : TNL_LOCK_WINDOWS,
	};

	return req;
}

static int LOCK(tnl_ctx *ctx, uint64_t handle, uint64_t off, uint64_t len,
		uint32_t flags)
{
	tnl_lock_req req = LOCK_REQ(handle, off, len, flags);

	return api.lock(ctx, &req, NULL, NULL);
}

static int UNLOCK(tnl_ctx *ctx, uint64_t handle, uint64_t off, uint64_t len,
		  uint32_t flags)
{
	tnl_lock_req req = LOCK_REQ(handle, off, len, flags);

	return api.unlock(ctx, &req);
}

static int TEST(tnl_ctx *ctx, uint64_t handle, uint64_t off, uint64_t len,
		uint32_t flags, tnl_lock_req *conflict)
{
	tnl_lock_req req = LOCK_REQ(handle, off, len, flags);

	memset(conflict, 0, sizeof(*conflict));
	return api.lock_test(ctx, &req, conflict);
}

static int readable(int fd, int ms)
{
	struct pollfd poll_fd = { fd, POLLIN, 0 };

	return poll(&poll_fd, 1, ms) > 0 && (poll_fd.revents & POLLIN) != 0;
}

/* Waits for an event of the given type. For a retry event, a non-zero `token1`
 * also asks for token `token1`, or `token2` when `token2` is not 0. */
static int wait_tok(tnl_ctx *ctx, uint32_t type, uint64_t token1, uint64_t token2,
		    tnl_event *out, int ms)
{
	uint64_t end = now_ms() + (uint64_t)ms;
	tnl_event events[16];

	for (;;) {
		int64_t left = (int64_t)(end - now_ms());
		int got;

		if (left < 0)
			left = 0;
		got = api.events(ctx, events, 16, (int)left);
		if (got < 0)
			return 0;
		for (int i = 0; i < got; i++) {
			if (events[i].type != type)
				continue;
			if (token1 != 0 && events[i].token != token1 &&
			    (token2 == 0 || events[i].token != token2))
				continue;
			if (out != NULL)
				*out = events[i];
			return 1;
		}
		if (left == 0)
			return 0;
	}
}

static int wait_ev(tnl_ctx *ctx, uint32_t type, tnl_event *out, int ms)
{
	return wait_tok(ctx, type, 0, 0, out, ms);
}

static int count_ev(tnl_ctx *ctx, uint32_t type, int ms)
{
	tnl_event events[16];
	int got = api.events(ctx, events, 16, ms), matches = 0;

	while (got > 0) {
		for (int i = 0; i < got; i++)
			matches += events[i].type == type;
		got = api.events(ctx, events, 16, 0);
	}
	return got < 0 ? got : matches;
}

/* An open that breaks a rule of S3.1, S4.2 or S6.1 fails as invalid and
 * leaves no file behind. By the order of S3.4 steps 1 and 2, it fails as
 * invalid even on a file pending delete. */
static int t_validate(void)
{
	static const uint32_t bad[] = { TNL_CACHE_HANDLE, TNL_CACHE_WRITE,
					TNL_CACHE_HANDLE | TNL_CACHE_WRITE, 0x8, 0xf };
	static const uint32_t good[] = { 0, TNL_CACHE_READ, CACHE_READ_HANDLE,
					 TNL_CACHE_READ | TNL_CACHE_WRITE, CACHE_ALL };
	tnl_fileid file = FILE_ID(101, 1);
	struct areq req;
	tnl_open_res res;
	tnl_file_info info;
	tnl_ctx *ctx;
	uint64_t handle;

	OK(L_attach(&ctx));
	req = open_req(file, 0x200, SHARE_ALL);	/* a bit outside TNL_ACC_VALID (S3.1) */
	EQ(a_open(ctx, &req, &res), TNL_INVALID);
	req = open_req(file, TNL_READ, 0x10);
	EQ(a_open(ctx, &req, &res), TNL_INVALID);
	for (unsigned i = 0; i < 5; i++) {
		req = lease_req(file, TNL_READ, SHARE_ALL, 1, 1, bad[i]);
		EQ(a_open(ctx, &req, &res), TNL_INVALID);
	}
	req = open_req(file, TNL_READ, SHARE_ALL);
	req.flags = TNL_OPEN_DURABLE;
	EQ(a_open(ctx, &req, &res), TNL_INVALID);
	EQ(api.file_info(ctx, &file, &info), TNL_NOT_FOUND);
	for (unsigned i = 0; i < 5; i++) {
		req = lease_req(file, TNL_READ, SHARE_ALL, 10 + i, 1, good[i]);
		OK(a_open(ctx, &req, &res));
		EQ(res.granted, good[i]);
		OK(api.close(ctx, res.handle, NULL));
	}
	req = open_req(file, TNL_READ | TNL_DELETE, SHARE_ALL);
	OK(lopen(ctx, &req, &handle));
	OK(api.set_delete(ctx, handle, 1, NULL));
	req = open_req(file, 0x200, SHARE_ALL);
	EQ(a_open(ctx, &req, &res), TNL_INVALID);
	req = open_req(file, TNL_READ, SHARE_ALL);
	EQ(a_open(ctx, &req, &res), TNL_DELETE_PENDING);
	OK(api.set_delete(ctx, handle, 0, NULL));
	OK(api.close(ctx, handle, NULL));
	return 0;
}

/* S6.1: cookies are unique among the durable opens of one client. */
static int t_cookie(void)
{
	tnl_fileid file1 = FILE_ID(102, 1), file2 = FILE_ID(102, 2), file3 = FILE_ID(102, 3);
	struct areq req;
	tnl_open_res res;
	tnl_ctx *ctx;
	uint64_t handle1, handle2, handle3, handle4;

	OK(L_attach(&ctx));
	req = open_req(file1, TNL_READ, SHARE_ALL);
	req.client = KEY(1, 0);
	req.cookie = 5;
	req.flags = TNL_OPEN_DURABLE;
	OK(lopen(ctx, &req, &handle1));
	req.file = file2;
	EQ(a_open(ctx, &req, &res), TNL_EXISTS);
	req.file = file1;
	EQ(a_open(ctx, &req, &res), TNL_EXISTS);
	req.file = file2;
	req.client = KEY(2, 0);
	OK(lopen(ctx, &req, &handle2));
	req.client = KEY(1, 0);
	req.flags = 0;
	OK(lopen(ctx, &req, &handle3));
	OK(api.close(ctx, handle1, NULL));
	req.file = file3;
	req.flags = TNL_OPEN_DURABLE;
	OK(lopen(ctx, &req, &handle4));
	OK(api.close(ctx, handle2, NULL));
	OK(api.close(ctx, handle3, NULL));
	OK(api.close(ctx, handle4, NULL));
	return 0;
}

/* S3.3 (MS-FSA 2.1.1.3): an attribute open counts as an open and
 * conflicts with none. */
static int t_stat(void)
{
	tnl_fileid file = FILE_ID(103, 1);
	struct areq req;
	tnl_file_info info;
	tnl_ctx *ctx;
	uint64_t handle, attr_handle, lease_handle;

	OK(L_attach(&ctx));
	req = open_req(file, 0, 0);
	OK(lopen(ctx, &req, &attr_handle));
	NE(attr_handle, 0);
	OK(api.file_info(ctx, &file, &info));
	EQ(info.opens, 1);
	req = open_req(file, TNL_READ | TNL_WRITE | TNL_DELETE, 0);
	OK(lopen(ctx, &req, &handle));
	req = lease_req(file, 0, 0, 1, 1, TNL_CACHE_READ);
	OK(lopen(ctx, &req, &lease_handle));
	OK(api.file_info(ctx, &file, &info));
	EQ(info.opens, 3);
	EQ(api.close(ctx, 0, NULL), TNL_NOT_FOUND);
	OK(api.close(ctx, handle, NULL));
	OK(api.close(ctx, lease_handle, NULL));
	OK(api.file_info(ctx, &file, &info));
	EQ(info.opens, 1);
	OK(api.close(ctx, attr_handle, NULL));
	EQ(api.file_info(ctx, &file, &info), TNL_NOT_FOUND);
	return 0;
}

/* S3.2 (MS-FSA 2.1.5.1.2.2): share modes apply between the opens of one
 * process. */
static int t_share_local(void)
{
	tnl_fileid file1 = FILE_ID(104, 1), file2 = FILE_ID(104, 2), file3 = FILE_ID(104, 3);
	struct areq req;
	tnl_open_res res;
	tnl_file_info info;
	tnl_ctx *ctx;
	uint64_t handles[7];

	OK(L_attach(&ctx));
	req = open_req(file1, TNL_READ, TNL_READ);
	OK(lopen(ctx, &req, &handles[0]));
	req = open_req(file1, TNL_WRITE, SHARE_ALL);
	EQ(a_open(ctx, &req, &res), TNL_SHARING_VIOLATION);
	req = open_req(file1, TNL_READ, TNL_READ);
	OK(lopen(ctx, &req, &handles[1]));
	req = open_req(file1, TNL_READ, TNL_READ | TNL_WRITE);
	OK(lopen(ctx, &req, &handles[2]));
	req = open_req(file1, TNL_DELETE, SHARE_ALL);
	EQ(a_open(ctx, &req, &res), TNL_SHARING_VIOLATION);
	req = open_req(file1, TNL_READ, TNL_WRITE | TNL_DELETE);
	EQ(a_open(ctx, &req, &res), TNL_SHARING_VIOLATION);
	OK(api.file_info(ctx, &file1, &info));
	EQ(info.opens, 3);
	/* An open with access 0 conflicts with nothing. */
	req = lease_req(file2, 0, 0, 1, 1, TNL_CACHE_READ);
	OK(lopen(ctx, &req, &handles[3]));
	req = open_req(file2, TNL_READ | TNL_WRITE, 0);
	OK(lopen(ctx, &req, &handles[4]));
	OK(api.file_info(ctx, &file2, &info));
	EQ(info.opens, 2);
	/* Opens that share a caching key still conflict. */
	req = lease_req(file3, TNL_WRITE, 0, 2, 1, TNL_CACHE_READ);
	OK(lopen(ctx, &req, &handles[5]));
	req = lease_req(file3, TNL_READ, SHARE_ALL, 2, 1, TNL_CACHE_READ);
	EQ(a_open(ctx, &req, &res), TNL_SHARING_VIOLATION);
	for (int i = 0; i < 6; i++)
		OK(api.close(ctx, handles[i], NULL));
	return 0;
}

/* S3.2 (MS-FSA 2.1.5.1.2.2): share modes apply between processes, in both
 * directions. */
static int t_share_cross(void)
{
	tnl_fileid file = FILE_ID(105, 1);
	struct areq req;
	tnl_open_res res, remote_res;
	struct peer remote;
	tnl_ctx *ctx;
	uint64_t handle;

	OK(L_attach(&ctx));
	OK(peer_start(&remote));
	req = open_req(file, TNL_WRITE, 0);
	OK(p_open(&remote, 0, &req, &remote_res));
	req = open_req(file, TNL_READ, SHARE_ALL);
	EQ(a_open(ctx, &req, &res), TNL_SHARING_VIOLATION);
	OK(p_close(&remote, 0, remote_res.handle, NULL));
	req = open_req(file, TNL_READ, TNL_READ);
	OK(lopen(ctx, &req, &handle));
	req = open_req(file, TNL_WRITE, SHARE_ALL);
	EQ(p_open(&remote, 0, &req, &remote_res), TNL_SHARING_VIOLATION);
	req = open_req(file, TNL_READ, SHARE_ALL);
	OK(p_open(&remote, 0, &req, &remote_res));
	OK(p_close(&remote, 0, remote_res.handle, NULL));
	OK(api.close(ctx, handle, NULL));
	return 0;
}

/* S3.4 step 4 (MS-FSA 2.1.5.1.2): a share conflict with an open that
 * another key's handle caching covers breaks the handle caching and waits
 * for the ack. */
static int t_handle_caching_break_and_ack(void)
{
	tnl_fileid file = FILE_ID(106, 1);
	tnl_key client1 = KEY(1, 0), lease1 = KEY(1, 1);
	struct areq req;
	tnl_open_res res;
	tnl_event event;
	tnl_ctx *holder, *opener;
	uint64_t holder_handle, token, token2;

	OK(L_attach(&holder));
	OK(L_attach(&opener));
	req = lease_req(file, TNL_READ, TNL_READ, 1, 1, CACHE_READ_HANDLE);
	OK(a_open(holder, &req, &res));
	holder_handle = res.handle;
	EQ(res.granted, CACHE_READ_HANDLE);
	EQ(res.epoch, 1);
	req = open_req(file, TNL_WRITE, SHARE_ALL);
	EQ(a_open(opener, &req, &res), TNL_BREAK_PENDING);
	token = res.token;
	NE(token, 0);
	TRUE(wait_ev(holder, TNL_EV_BREAK, &event, 1000));
	EQ(event.from, CACHE_READ_HANDLE);
	EQ(event.to, TNL_CACHE_READ);
	EQ(event.epoch, 2);
	EQ(event.flags & TNL_EVF_ACK, TNL_EVF_ACK);
	EQ(event.file.fsid, file.fsid);
	EQ(event.file.ino, file.ino);
	EQ(event.client.hi, 1);
	EQ(event.lease.lo, 1);
	/* A retry before the ack waits again and breaks nothing more. */
	EQ(a_open(opener, &req, &res), TNL_BREAK_PENDING);
	token2 = res.token;
	EQ(count_ev(holder, TNL_EV_BREAK, 50), 0);
	OK(any_break_ack(holder, &file, &client1, &lease1, TNL_CACHE_READ));
	TRUE(wait_tok(opener, TNL_EV_RETRY, token, token2, &event, 1000));
	/* After the ack no handle caching covers the conflict, so the open
	 * fails. */
	EQ(a_open(opener, &req, &res), TNL_SHARING_VIOLATION);
	OK(api.close(holder, holder_handle, NULL));
	OK(a_open(opener, &req, &res));
	OK(api.close(opener, res.handle, NULL));
	return 0;
}

/* S3.4 step 4, S4.8 (MS-FSA 2.1.5.1.2): a close of the broken open ends
 * the break as an ack would. */
static int t_handle_caching_break_ended_by_close(void)
{
	tnl_fileid file = FILE_ID(107, 1);
	struct areq req;
	tnl_open_res res;
	tnl_file_info info;
	tnl_event event;
	tnl_ctx *holder, *opener;
	uint64_t holder_handle, token;

	OK(L_attach(&holder));
	OK(L_attach(&opener));
	req = lease_req(file, TNL_READ, TNL_READ, 1, 1, CACHE_READ_HANDLE);
	OK(lopen(holder, &req, &holder_handle));
	req = open_req(file, TNL_WRITE, SHARE_ALL);
	EQ(a_open(opener, &req, &res), TNL_BREAK_PENDING);
	token = res.token;
	TRUE(wait_ev(holder, TNL_EV_BREAK, &event, 1000));
	OK(api.close(holder, holder_handle, NULL));
	TRUE(wait_tok(opener, TNL_EV_RETRY, token, 0, &event, 1000));
	EQ(event.token, token);
	OK(a_open(opener, &req, &res));
	OK(api.file_info(opener, &file, &info));
	EQ(info.opens, 1);
	EQ(info.grants, 0);
	OK(api.close(opener, res.handle, NULL));
	return 0;
}

/* S3.4 step 5, S4.3 (MS-FSA 2.1.4.12): an open in one process breaks the
 * write caching of a lease held in another. */
static int t_write_caching_break_across_processes(void)
{
	tnl_fileid file = FILE_ID(108, 1);
	tnl_key client1 = KEY(1, 0), lease1 = KEY(1, 1);
	struct areq req;
	tnl_open_res res, remote_res;
	tnl_event events[16];
	tnl_file_info info;
	struct peer remote;
	tnl_ctx *ctx;
	uint64_t token, token2;

	OK(L_attach(&ctx));
	OK(peer_start(&remote));
	req = lease_req(file, TNL_READ | TNL_WRITE, SHARE_ALL, 1, 1, CACHE_ALL);
	OK(p_open(&remote, 0, &req, &remote_res));
	EQ(remote_res.granted, CACHE_ALL);
	EQ(remote_res.epoch, 1);
	req = lease_req(file, TNL_READ, SHARE_ALL, 2, 1, TNL_CACHE_READ);
	EQ(a_open(ctx, &req, &res), TNL_BREAK_PENDING);
	token = res.token;
	NE(token, 0);
	EQ(p_events(&remote, 0, events, 16, 1000), 1);
	EQ(events[0].type, TNL_EV_BREAK);
	EQ(events[0].from, CACHE_ALL);
	EQ(events[0].to, CACHE_READ_HANDLE);
	EQ(events[0].epoch, 2);
	EQ(events[0].flags & TNL_EVF_ACK, TNL_EVF_ACK);
	EQ(a_open(ctx, &req, &res), TNL_BREAK_PENDING);
	token2 = res.token;
	OK(p_break_ack(&remote, &file, &client1, &lease1, CACHE_READ_HANDLE));
	TRUE(wait_tok(ctx, TNL_EV_RETRY, token, token2, NULL, 1000));
	OK(a_open(ctx, &req, &res));
	EQ(res.granted, TNL_CACHE_READ);
	EQ(res.epoch, 1);
	OK(p_file_info(&remote, &file, &info));
	EQ(info.grants, 2);
	EQ(info.opens, 2);
	OK(api.close(ctx, res.handle, NULL));
	OK(p_close(&remote, 0, remote_res.handle, NULL));
	return 0;
}

/* S4.4 (MS-SMB2 3.3.5.9.8, 3.3.5.9.11): a lease gets no write caching
 * while the file has an open outside it. The epoch goes up by one when the
 * lease gains write caching. */
static int t_write_caching_limit_and_epoch(void)
{
	tnl_fileid file = FILE_ID(109, 1);
	struct areq req;
	tnl_open_res res;
	tnl_ctx *ctx;
	uint64_t plain_handle, handles[4];

	OK(L_attach(&ctx));
	req = open_req(file, TNL_READ, SHARE_ALL);
	OK(lopen(ctx, &req, &plain_handle));
	req = lease_req(file, TNL_READ, SHARE_ALL, 1, 1, CACHE_ALL);
	OK(a_open(ctx, &req, &res));
	handles[0] = res.handle;
	EQ(res.granted, CACHE_READ_HANDLE);
	EQ(res.epoch, 1);
	req.want = TNL_CACHE_READ;
	OK(a_open(ctx, &req, &res));
	handles[1] = res.handle;
	EQ(res.granted, CACHE_READ_HANDLE);
	EQ(res.epoch, 1);
	req.want = CACHE_ALL;
	OK(a_open(ctx, &req, &res));
	handles[2] = res.handle;
	EQ(res.granted, CACHE_READ_HANDLE);
	EQ(res.epoch, 1);
	OK(api.close(ctx, plain_handle, NULL));
	OK(a_open(ctx, &req, &res));
	handles[3] = res.handle;
	EQ(res.granted, CACHE_ALL);
	EQ(res.epoch, 2);
	EQ(count_ev(ctx, TNL_EV_BREAK, 30), 0);
	for (int i = 0; i < 4; i++)
		OK(api.close(ctx, handles[i], NULL));
	return 0;
}

/* S4.5 (MS-SMB2 3.3.5.22.2): tnl_break_ack() fails on an unknown file or
 * key, on a grant that is not breaking and on a state outside the break's
 * target. */
static int t_ack_errors(void)
{
	tnl_fileid file = FILE_ID(110, 1), none = FILE_ID(110, 99);
	tnl_key client1 = KEY(1, 0), lease1 = KEY(1, 1), client9 = KEY(9, 0), lease9 = KEY(9, 9);
	struct areq req;
	tnl_open_res res;
	tnl_ctx *holder, *opener;
	uint64_t holder_handle, opener_handle;

	OK(L_attach(&holder));
	OK(L_attach(&opener));
	EQ(any_break_ack(holder, &none, &client1, &lease1, 0), TNL_NOT_FOUND);
	req = lease_req(file, TNL_READ | TNL_WRITE, SHARE_ALL, 1, 1, CACHE_ALL);
	OK(lopen(holder, &req, &holder_handle));
	EQ(any_break_ack(holder, &file, &client1, &lease1, TNL_CACHE_READ), TNL_NOT_BREAKING);
	EQ(any_break_ack(holder, &file, &client9, &lease9, 0), TNL_NOT_FOUND);
	req = lease_req(file, TNL_READ, SHARE_ALL, 2, 1, TNL_CACHE_READ);
	EQ(a_open(opener, &req, &res), TNL_BREAK_PENDING);
	EQ(any_break_ack(holder, &file, &client1, &lease1, CACHE_ALL), TNL_INVALID);
	OK(any_break_ack(holder, &file, &client1, &lease1, TNL_CACHE_READ));
	EQ(any_break_ack(holder, &file, &client1, &lease1, TNL_CACHE_READ), TNL_NOT_BREAKING);
	OK(lopen(opener, &req, &opener_handle));
	OK(api.close(opener, opener_handle, NULL));
	OK(api.close(holder, holder_handle, NULL));
	return 0;
}

/* S4.6 (MS-SMB2 3.3.6.5): a break that gets no ack in 300 ms takes the
 * grant to no caching and sends an event. */
static int t_timeout(void)
{
	tnl_fileid file = FILE_ID(111, 1);
	tnl_key client1 = KEY(1, 0), lease1 = KEY(1, 1);
	struct areq req;
	tnl_open_res res;
	tnl_event event;
	tnl_ctx *holder, *opener;
	uint64_t holder_handle, opener_handle;

	OK(L_attach(&holder));
	OK(L_attach(&opener));
	req = lease_req(file, TNL_READ | TNL_WRITE, SHARE_ALL, 1, 1, CACHE_ALL);
	OK(lopen(holder, &req, &holder_handle));
	req = lease_req(file, TNL_READ, SHARE_ALL, 2, 1, TNL_CACHE_READ);
	EQ(a_open(opener, &req, &res), TNL_BREAK_PENDING);
	TRUE(wait_ev(holder, TNL_EV_BREAK, &event, 1000));
	EQ(event.flags, TNL_EVF_ACK);
	sleep_ms(400);
	OK(lopen(opener, &req, &opener_handle));
	TRUE(wait_ev(holder, TNL_EV_BREAK, &event, 1000));
	EQ(event.from, CACHE_ALL);
	EQ(event.to, 0);
	EQ(event.epoch, 2);
	EQ(event.flags, TNL_EVF_TIMEOUT);
	EQ(any_break_ack(holder, &file, &client1, &lease1, CACHE_READ_HANDLE), TNL_NOT_BREAKING);
	OK(api.close(opener, opener_handle, NULL));
	OK(api.close(holder, holder_handle, NULL));
	return 0;
}

/* S4.7, S4.9 (MS-SMB2 3.3.1.4, RFC 8881 18.32.4): tnl_break_read() breaks
 * a read lease without waiting for an ack, and waits for the ack of a
 * recall grant. */
static int t_break_read(void)
{
	tnl_fileid file = FILE_ID(112, 1), deleg_file = FILE_ID(112, 2);
	tnl_key client1 = KEY(1, 0), lease1 = KEY(1, 1), client3 = KEY(3, 0);
	struct areq req;
	tnl_open_res res;
	tnl_event event;
	tnl_ctx *holder, *writer;
	uint64_t holder_handle, writer_handle, deleg_handle, writer_handle2, token = 0;

	OK(L_attach(&holder));
	OK(L_attach(&writer));
	req = lease_req(file, TNL_READ, SHARE_ALL, 1, 1, TNL_CACHE_READ);
	OK(a_open(holder, &req, &res));
	holder_handle = res.handle;
	EQ(res.granted, TNL_CACHE_READ);
	req = open_req(file, TNL_READ | TNL_WRITE, SHARE_ALL);
	OK(lopen(writer, &req, &writer_handle));
	OK(api.break_read(writer, writer_handle, &token));
	TRUE(wait_ev(holder, TNL_EV_BREAK, &event, 1000));
	EQ(event.from, TNL_CACHE_READ);
	EQ(event.to, 0);
	EQ(event.epoch, 2);
	EQ(event.flags & TNL_EVF_ACK, 0);
	EQ(any_break_ack(holder, &file, &client1, &lease1, 0), TNL_NOT_BREAKING);
	OK(api.break_read(writer, writer_handle, NULL));
	/* A recall grant needs an ack. */
	req = lease_req(deleg_file, TNL_READ, SHARE_ALL, 3, 1, TNL_CACHE_READ);
	req.flags = A_RECALL;
	OK(a_open(holder, &req, &res));
	deleg_handle = res.handle;
	EQ(res.granted, TNL_CACHE_READ);
	req = open_req(deleg_file, TNL_READ, SHARE_ALL);
	OK(lopen(writer, &req, &writer_handle2));
	EQ(api.break_read(writer, writer_handle2, &token), TNL_BREAK_PENDING);
	NE(token, 0);
	TRUE(wait_ev(holder, TNL_EV_BREAK, &event, 1000));
	EQ(event.from, TNL_CACHE_READ);
	EQ(event.to, 0);
	EQ(event.flags & TNL_EVF_ACK, TNL_EVF_ACK);
	/* An NFS4 delegation is keyed by its client, which goes in both key
	 * arguments. */
	OK(any_break_ack(holder, &deleg_file, &client3, &client3, 0));
	TRUE(wait_tok(writer, TNL_EV_RETRY, token, 0, NULL, 1000));
	OK(api.break_read(writer, writer_handle2, &token));
	EQ(api.break_read(writer, 0x123456789ull, &token), TNL_NOT_FOUND);
	OK(api.close(writer, writer_handle2, NULL));
	OK(api.close(holder, deleg_handle, NULL));
	OK(api.close(writer, writer_handle, NULL));
	OK(api.close(holder, holder_handle, NULL));
	return 0;
}

/* S4.8: a lease grant goes with the last open of its key. */
static int t_grant_goes(void)
{
	tnl_fileid file = FILE_ID(113, 1);
	struct areq req;
	tnl_file_info info;
	tnl_ctx *ctx;
	uint64_t handles[3];

	OK(L_attach(&ctx));
	req = lease_req(file, TNL_READ, SHARE_ALL, 1, 1, TNL_CACHE_READ);
	OK(lopen(ctx, &req, &handles[0]));
	OK(lopen(ctx, &req, &handles[1]));
	req = lease_req(file, TNL_READ, SHARE_ALL, 2, 1, TNL_CACHE_READ);
	OK(lopen(ctx, &req, &handles[2]));
	OK(api.file_info(ctx, &file, &info));
	EQ(info.grants, 2);
	EQ(info.opens, 3);
	OK(api.close(ctx, handles[0], NULL));
	OK(api.file_info(ctx, &file, &info));
	EQ(info.grants, 2);
	OK(api.close(ctx, handles[1], NULL));
	OK(api.file_info(ctx, &file, &info));
	EQ(info.grants, 1);
	OK(api.close(ctx, handles[2], NULL));
	EQ(api.file_info(ctx, &file, &info), TNL_NOT_FOUND);
	return 0;
}

/* S3.5, S5.1-S5.3 (MS-FSA 2.1.5.15.3): only an open with delete access
 * sets or clears delete pending. While it is set the file takes no new
 * open, and the last close reports the delete. */
static int t_delete(void)
{
	tnl_fileid file = FILE_ID(114, 1);
	struct areq req;
	tnl_open_res res;
	tnl_close_res close_res = { 0 };
	tnl_file_info info;
	tnl_ctx *ctx;
	uint64_t handle1, handle2, handle3;

	OK(L_attach(&ctx));
	req = open_req(file, TNL_READ, SHARE_ALL);
	req.cookie = 101;
	OK(lopen(ctx, &req, &handle1));
	EQ(api.set_delete(ctx, handle1, 1, NULL), TNL_ACCESS_DENIED);
	EQ(api.set_delete(ctx, handle1, 0, NULL), TNL_ACCESS_DENIED);
	req = open_req(file, TNL_READ | TNL_DELETE, SHARE_ALL);
	req.cookie = 102;
	OK(lopen(ctx, &req, &handle2));
	OK(api.set_delete(ctx, handle2, 1, NULL));
	OK(api.file_info(ctx, &file, &info));
	EQ(info.flags & TNL_FILE_DELETE_PENDING, TNL_FILE_DELETE_PENDING);
	req = open_req(file, TNL_READ, SHARE_ALL);
	EQ(a_open(ctx, &req, &res), TNL_DELETE_PENDING);
	req = open_req(file, 0, 0);
	EQ(a_open(ctx, &req, &res), TNL_DELETE_PENDING);
	OK(api.set_delete(ctx, handle2, 0, NULL));
	OK(api.file_info(ctx, &file, &info));
	EQ(info.flags & TNL_FILE_DELETE_PENDING, 0);
	req = open_req(file, TNL_READ, SHARE_ALL);
	req.cookie = 103;
	OK(lopen(ctx, &req, &handle3));
	OK(api.close(ctx, handle3, &close_res));
	EQ(close_res.flags & TNL_CLOSE_DELETE, 0);
	OK(api.set_delete(ctx, handle2, 1, NULL));
	OK(api.close(ctx, handle1, &close_res));
	EQ(close_res.flags & TNL_CLOSE_DELETE, 0);
	OK(api.close(ctx, handle2, &close_res));
	EQ(close_res.flags & TNL_CLOSE_DELETE, TNL_CLOSE_DELETE);
	EQ(close_res.delete_cookie, 102);
	/* The file takes no open until the closer calls tnl_close_finish()
	 * (S3.5). */
	req = open_req(file, TNL_READ, SHARE_ALL);
	EQ(a_open(ctx, &req, &res), TNL_DELETE_PENDING);
	OK(api.close_finish(ctx, &file, 102));
	EQ(api.file_info(ctx, &file, &info), TNL_NOT_FOUND);
	return 0;
}

/* S3.5 (MS-FSA 2.1.5.5): closing an open made with delete on close sets
 * delete pending. The file's last close then reports the delete with that
 * open's cookie. */
static int t_delete_on_close(void)
{
	tnl_fileid file = FILE_ID(115, 1), file2 = FILE_ID(115, 2);
	struct areq req;
	tnl_open_res res;
	tnl_close_res close_res = { 0 };
	tnl_file_info info;
	tnl_ctx *ctx;
	uint64_t handle1, handle2, handle;

	OK(L_attach(&ctx));
	req = open_req(file, TNL_READ, SHARE_ALL);
	req.cookie = 11;
	OK(lopen(ctx, &req, &handle1));
	req = open_req(file, TNL_READ | TNL_DELETE, SHARE_ALL);
	req.cookie = 22;
	req.flags = TNL_OPEN_DELETE_ON_CLOSE;
	OK(lopen(ctx, &req, &handle2));
	OK(api.close(ctx, handle2, &close_res));
	EQ(close_res.flags & TNL_CLOSE_DELETE, 0);
	OK(api.file_info(ctx, &file, &info));
	EQ(info.flags & TNL_FILE_DELETE_PENDING, TNL_FILE_DELETE_PENDING);
	req = open_req(file, TNL_READ, SHARE_ALL);
	EQ(a_open(ctx, &req, &res), TNL_DELETE_PENDING);
	OK(api.close(ctx, handle1, &close_res));
	EQ(close_res.flags & TNL_CLOSE_DELETE, TNL_CLOSE_DELETE);
	EQ(close_res.delete_cookie, 22);
	OK(api.close_finish(ctx, &file, 22));
	EQ(api.file_info(ctx, &file, &info), TNL_NOT_FOUND);
	req = open_req(file2, TNL_DELETE, 0);
	req.cookie = 33;
	req.flags = TNL_OPEN_DELETE_ON_CLOSE;
	OK(lopen(ctx, &req, &handle));
	OK(api.close(ctx, handle, &close_res));
	EQ(close_res.flags & TNL_CLOSE_DELETE, TNL_CLOSE_DELETE);
	EQ(close_res.delete_cookie, 33);
	OK(api.close_finish(ctx, &file2, 33));
	EQ(api.file_info(ctx, &file2, &info), TNL_NOT_FOUND);
	return 0;
}

/* S3.5 (MS-FSA 2.1.5.5 phase 1): the close of a directory that the server
 * found not empty makes it no delete pending. Another flag, or the flag on
 * an open that is not of a directory, gives TNL_INVALID, and the handle
 * stays open. */
static int t_close_not_empty(void)
{
	tnl_fileid dir = FILE_ID(115, 3), file = FILE_ID(115, 4);
	struct areq req;
	tnl_close_res close_res = { 0 };
	tnl_file_info info;
	tnl_ctx *ctx;
	uint64_t handle;

	OK(L_attach(&ctx));
	req = open_req(dir, TNL_DELETE, SHARE_ALL);
	req.cookie = 41;
	req.flags = TNL_OPEN_DELETE_ON_CLOSE | TNL_OPEN_DIR;
	OK(lopen(ctx, &req, &handle));
	EQ(api.close_flags(ctx, handle, 0x80000000u, &close_res), TNL_INVALID);
	OK(api.close_flags(ctx, handle, TNL_CLOSE_NOT_EMPTY, &close_res));
	EQ(close_res.flags, 0);
	EQ(api.file_info(ctx, &dir, &info), TNL_NOT_FOUND);
	req = open_req(file, TNL_DELETE, SHARE_ALL);
	req.cookie = 42;
	req.flags = TNL_OPEN_DELETE_ON_CLOSE;
	OK(lopen(ctx, &req, &handle));
	EQ(api.close_flags(ctx, handle, TNL_CLOSE_NOT_EMPTY, &close_res), TNL_INVALID);
	OK(api.close_flags(ctx, handle, 0, &close_res));
	EQ(close_res.flags & TNL_CLOSE_DELETE, TNL_CLOSE_DELETE);
	EQ(close_res.delete_cookie, 42);
	OK(api.close_finish(ctx, &file, 42));
	return 0;
}

/* S6.2 (MS-SMB2 3.3.7.1), S4.9: tnl_close_flags() makes a durable open an
 * orphan while its process goes on, and its result says so. Both orphan
 * flags at once give TNL_INVALID, and the handle stays open.
 * tnl_wait_cancel() ends the caller's wait on a file, and gives
 * TNL_NOT_FOUND when there is none. */
static int t_close_orphan(void)
{
	tnl_fileid file = FILE_ID(115, 5), other = FILE_ID(115, 6);
	tnl_key client = KEY(11, 0);
	tnl_close_res close_res = { 0 };
	tnl_reconnect_res reconnect_res;
	struct areq req;
	tnl_open_res res;
	tnl_file_info info;
	struct peer remote;
	tnl_ctx *ctx;

	OK(L_attach(&ctx));
	req = lease_req(file, TNL_READ, SHARE_ALL, 11, 1, CACHE_READ_HANDLE);
	req.flags = TNL_OPEN_DURABLE;
	req.cookie = 43;
	OK(a_open(ctx, &req, &res));
	EQ(api.close_flags(ctx, res.handle, TNL_CLOSE_ORPHAN | TNL_CLOSE_ORPHAN_ANY, &close_res),
	   TNL_INVALID);
	OK(api.close_flags(ctx, res.handle, TNL_CLOSE_ORPHAN, &close_res));
	EQ(close_res.flags, TNL_CLOSE_ORPHANED);
	OK(api.file_info(ctx, &file, &info));
	EQ(info.orphans, 1);
	memset(&reconnect_res, 0, sizeof(reconnect_res));
	OK(any_reconnect(ctx, &client, 43, &reconnect_res));
	EQ(reconnect_res.granted, CACHE_READ_HANDLE);
	OK(api.close(ctx, reconnect_res.handle, NULL));
	OK(peer_start(&remote));
	req = lease_req(other, TNL_READ | TNL_WRITE, SHARE_ALL, 12, 1, CACHE_ALL);
	OK(p_open(&remote, 0, &req, &res));
	req = open_req(other, TNL_READ, SHARE_ALL);
	EQ(a_open(ctx, &req, &res), TNL_BREAK_PENDING);
	OK(api.wait_cancel(ctx, &other));
	EQ(api.wait_cancel(ctx, &other), TNL_NOT_FOUND);
	other.pad = 1;
	EQ(api.wait_cancel(ctx, &other), TNL_INVALID);
	return 0;
}

/* S6.2, S6.4 (MS-SMB2 3.3.5.9.7), S6.5: a durable open becomes an orphan
 * when its process dies. A reconnect takes it over with its grant and
 * blob, and later breaks go to the reconnecting context. */
static int t_reconnect(void)
{
	tnl_fileid file = FILE_ID(116, 1);
	tnl_key client9 = KEY(9, 0), lease9 = KEY(9, 1);
	uint8_t blob[100], back[TNL_BLOB_MAX];
	tnl_reconnect_res reconnect_res;
	struct areq req;
	tnl_open_res remote_res;
	tnl_file_info info;
	tnl_event event;
	struct peer remote, remote2;
	tnl_ctx *ctx;

	for (int i = 0; i < 100; i++)
		blob[i] = (uint8_t)(i * 3 + 1);
	OK(L_attach(&ctx));
	OK(peer_start(&remote));
	req = lease_req(file, TNL_READ | TNL_WRITE, SHARE_ALL, 9, 1, CACHE_ALL);
	req.flags = TNL_OPEN_DURABLE;
	req.cookie = 77;
	req.blob = blob;
	req.blob_len = sizeof(blob);
	OK(p_open(&remote, 0, &req, &remote_res));
	EQ(remote_res.granted, CACHE_ALL);
	EQ(remote_res.epoch, 1);
	memset(&reconnect_res, 0, sizeof(reconnect_res));
	reconnect_res.blob = back;
	reconnect_res.blob_len = sizeof(back);
	EQ(any_reconnect(ctx, &client9, 77, &reconnect_res), TNL_EXISTS);
	reconnect_res.blob_len = sizeof(back);
	EQ(any_reconnect(ctx, &client9, 78, &reconnect_res), TNL_NOT_FOUND);
	peer_kill(&remote);
	TRUE(WITHIN(1100, api.file_info(ctx, &file, &info) == 0 && info.orphans == 1));
	EQ(info.opens, 1);
	EQ(info.grants, 1);
	memset(back, 0, sizeof(back));
	memset(&reconnect_res, 0, sizeof(reconnect_res));
	reconnect_res.blob = back;
	reconnect_res.blob_len = sizeof(back);
	OK(any_reconnect(ctx, &client9, 77, &reconnect_res));
	NE(reconnect_res.handle, 0);
	EQ(reconnect_res.file.fsid, file.fsid);
	EQ(reconnect_res.file.ino, file.ino);
	EQ(reconnect_res.granted, CACHE_ALL);
	EQ(reconnect_res.epoch, 1);
	EQ(reconnect_res.blob_len, sizeof(blob));
	EQ(memcmp(back, blob, sizeof(blob)), 0);
	OK(api.file_info(ctx, &file, &info));
	EQ(info.orphans, 0);
	EQ(info.opens, 1);
	/* The reconnect made this context the grant's home context. */
	OK(peer_start(&remote2));
	req = lease_req(file, TNL_READ, SHARE_ALL, 10, 1, TNL_CACHE_READ);
	EQ(p_open(&remote2, 0, &req, &remote_res), TNL_BREAK_PENDING);
	TRUE(wait_ev(ctx, TNL_EV_BREAK, &event, 1000));
	EQ(event.from, CACHE_ALL);
	EQ(event.to, CACHE_READ_HANDLE);
	OK(any_break_ack(ctx, &file, &client9, &lease9, CACHE_READ_HANDLE));
	OK(api.close(ctx, reconnect_res.handle, NULL));
	reconnect_res.blob_len = sizeof(back);
	EQ(any_reconnect(ctx, &client9, 77, &reconnect_res), TNL_NOT_FOUND);
	return 0;
}

/* S6.2, S6.3 (MS-SMB2 3.3.4.7): durable opens whose grants hold handle
 * caching become orphans when their owner dies. An open in share conflict
 * with such an orphan purges it, and so does a write that would break its
 * grant. */
static int t_purge(void)
{
	tnl_fileid file = FILE_ID(117, 1), file2 = FILE_ID(117, 2);
	tnl_key client9 = KEY(9, 0);
	tnl_reconnect_res reconnect_res;
	struct areq req;
	tnl_open_res res, remote_res;
	tnl_file_info info;
	struct peer remote;
	tnl_ctx *ctx;

	OK(L_attach(&ctx));
	OK(peer_start(&remote));
	req = lease_req(file, TNL_READ | TNL_WRITE, 0, 9, 1, CACHE_READ_HANDLE);
	req.flags = TNL_OPEN_DURABLE;
	req.cookie = 5;
	OK(p_open(&remote, 0, &req, &remote_res));
	EQ(remote_res.granted, CACHE_READ_HANDLE);
	req = lease_req(file2, TNL_READ, SHARE_ALL, 9, 2, CACHE_READ_HANDLE);
	req.flags = TNL_OPEN_DURABLE;
	req.cookie = 6;
	OK(p_open(&remote, 0, &req, &remote_res));
	EQ(remote_res.granted, CACHE_READ_HANDLE);
	peer_kill(&remote);
	TRUE(WITHIN(1100, api.file_info(ctx, &file, &info) == 0 && info.orphans == 1));
	EQ(info.opens, 1);
	EQ(info.grants, 1);
	OK(api.file_info(ctx, &file2, &info));
	EQ(info.orphans, 1);
	EQ(info.grants, 1);
	/* `file`'s orphan shares nothing, so this open purges it (S3.4 step 3). */
	req = open_req(file, TNL_READ, SHARE_ALL);
	OK(a_open(ctx, &req, &res));
	OK(api.file_info(ctx, &file, &info));
	EQ(info.opens, 1);
	EQ(info.orphans, 0);
	EQ(info.grants, 0);
	memset(&reconnect_res, 0, sizeof(reconnect_res));
	EQ(any_reconnect(ctx, &client9, 5, &reconnect_res), TNL_NOT_FOUND);
	OK(api.close(ctx, res.handle, NULL));
	/* `file2`'s orphan stays beside an open that breaks nothing, until a write
	 * through that open would break the orphan's read and handle caching
	 * (S4.7). */
	req = open_req(file2, TNL_READ | TNL_WRITE, SHARE_ALL);
	OK(a_open(ctx, &req, &res));
	OK(api.file_info(ctx, &file2, &info));
	EQ(info.opens, 2);
	EQ(info.orphans, 1);
	OK(api.break_read(ctx, res.handle, NULL));
	OK(api.file_info(ctx, &file2, &info));
	EQ(info.opens, 1);
	EQ(info.orphans, 0);
	EQ(info.grants, 0);
	memset(&reconnect_res, 0, sizeof(reconnect_res));
	EQ(any_reconnect(ctx, &client9, 6, &reconnect_res), TNL_NOT_FOUND);
	OK(api.close(ctx, res.handle, NULL));
	return 0;
}

/* S6.3 (MS-SMB2 3.3.6.2): an orphan expires after durable_ms. */
static int t_expiry(void)
{
	tnl_fileid file = FILE_ID(118, 1);
	tnl_key client9 = KEY(9, 0);
	tnl_reconnect_res reconnect_res;
	struct areq req;
	tnl_open_res remote_res;
	tnl_file_info info;
	struct peer remote;
	tnl_ctx *ctx;

	OK(L_attach(&ctx));
	OK(peer_start(&remote));
	req = lease_req(file, TNL_READ, SHARE_ALL, 9, 1, CACHE_READ_HANDLE);
	req.cookie = 6;
	req.flags = TNL_OPEN_DURABLE;
	req.durable_ms = 200;
	OK(p_open(&remote, 0, &req, &remote_res));
	peer_kill(&remote);
	TRUE(WITHIN(1100, api.file_info(ctx, &file, &info) == 0 && info.orphans == 1));
	sleep_ms(350);
	memset(&reconnect_res, 0, sizeof(reconnect_res));
	EQ(any_reconnect(ctx, &client9, 6, &reconnect_res), TNL_NOT_FOUND);
	EQ(api.file_info(ctx, &file, &info), TNL_NOT_FOUND);
	return 0;
}

/* S1.4: another process's handle is not found and changes nothing. */
static int t_foreign(void)
{
	tnl_fileid file = FILE_ID(119, 1);
	struct areq req;
	tnl_open_res remote_res;
	tnl_lock_req lock, conflict;
	tnl_file_info info;
	struct peer remote;
	tnl_ctx *ctx;

	OK(L_attach(&ctx));
	OK(peer_start(&remote));
	req = open_req(file, TNL_READ | TNL_WRITE | TNL_DELETE, SHARE_ALL);
	OK(p_open(&remote, 0, &req, &remote_res));
	EQ(api.close(ctx, remote_res.handle, NULL), TNL_NOT_FOUND);
	lock = LOCK_REQ(remote_res.handle, 0, 10, TNL_LK_EXCL);
	EQ(api.lock(ctx, &lock, NULL, NULL), TNL_NOT_FOUND);
	EQ(api.lock_test(ctx, &lock, &conflict), TNL_NOT_FOUND);
	EQ(api.set_delete(ctx, remote_res.handle, 1, NULL), TNL_NOT_FOUND);
	EQ(api.break_read(ctx, remote_res.handle, NULL), TNL_NOT_FOUND);
	OK(api.file_info(ctx, &file, &info));
	EQ(info.opens, 1);
	EQ(info.flags & TNL_FILE_DELETE_PENDING, 0);
	EQ(info.locks, 0);
	OK(p_close(&remote, 0, remote_res.handle, NULL));
	return 0;
}

/* S1.3: a forked child gets -ESTALE, and its detach frees only memory. */
static int t_fork(void)
{
	tnl_fileid file = FILE_ID(120, 1);
	struct areq req = open_req(file, TNL_READ, SHARE_ALL);
	tnl_file_info info;
	tnl_ctx *ctx;
	uint64_t handle;
	pid_t pid;
	int wait_status = 0;

	OK(L_attach(&ctx));
	OK(lopen(ctx, &req, &handle));
	pid = fork();
	if (pid == 0) {
		tnl_open_res child_res;
		tnl_file_info child_info;
		tnl_key key = KEY(1, 1);
		uint8_t buf[8];
		uint32_t len = sizeof(buf);
		int bad = 0;

		alarm(2);
		if (a_open(ctx, &req, &child_res) != -ESTALE)
			bad |= 1;
		if (api.file_info(ctx, &file, &child_info) != -ESTALE)
			bad |= 2;
		if (api.close(ctx, handle, NULL) != -ESTALE)
			bad |= 4;
		if (api.rec_get(ctx, 1, &key, buf, &len) != -ESTALE)
			bad |= 8;
		api.detach(ctx);
		_exit(bad);
	}
	TRUE(pid > 0);
	waitpid(pid, &wait_status, 0);
	TRUE(WIFEXITED(wait_status));
	EQ(WEXITSTATUS(wait_status), 0);
	OK(api.file_info(ctx, &file, &info));
	EQ(info.opens, 1);
	OK(api.close(ctx, handle, NULL));
	return 0;
}

/* S1.6: a killed process's exclusive open stops conflicting within 1 s. */
static int t_kill_open(void)
{
	tnl_fileid file = FILE_ID(121, 1);
	struct areq req;
	tnl_open_res res, remote_res;
	tnl_file_info info;
	struct peer remote;
	tnl_ctx *ctx;

	OK(L_attach(&ctx));
	OK(peer_start(&remote));
	req = open_req(file, TNL_READ | TNL_WRITE, 0);
	OK(p_open(&remote, 0, &req, &remote_res));
	req = open_req(file, TNL_READ, SHARE_ALL);
	EQ(a_open(ctx, &req, &res), TNL_SHARING_VIOLATION);
	peer_kill(&remote);
	TRUE(WITHIN(1100, a_open(ctx, &req, &res) == TNL_OK));
	OK(api.file_info(ctx, &file, &info));
	EQ(info.opens, 1);
	OK(api.close(ctx, res.handle, NULL));
	return 0;
}

/* S1.6: a killed process's exclusive lock goes within 1 s. */
static int t_kill_lock(void)
{
	tnl_fileid file = FILE_ID(122, 1);
	struct areq req;
	tnl_open_res remote_res;
	tnl_lock_req lock;
	tnl_file_info info;
	struct peer remote;
	tnl_ctx *ctx;
	uint64_t handle;

	OK(L_attach(&ctx));
	OK(peer_start(&remote));
	req = open_req(file, TNL_READ | TNL_WRITE, SHARE_ALL);
	OK(p_open(&remote, 0, &req, &remote_res));
	lock = LOCK_REQ(remote_res.handle, 0, 100, TNL_LK_EXCL);
	OK(p_lock(&remote, 0, &lock, NULL));
	OK(lopen(ctx, &req, &handle));
	lock = LOCK_REQ(handle, 0, 100, TNL_LK_EXCL);
	EQ(api.lock(ctx, &lock, NULL, NULL), TNL_LOCK_CONFLICT);
	peer_kill(&remote);
	TRUE(WITHIN(1100, api.lock(ctx, &lock, NULL, NULL) == TNL_OK));
	OK(api.file_info(ctx, &file, &info));
	EQ(info.locks, 1);
	EQ(info.opens, 1);
	OK(api.close(ctx, handle, NULL));
	return 0;
}

/* S1.5: a killed process's non-durable opens go away with their grants. */
static int t_kill_vanish(void)
{
	tnl_fileid file1 = FILE_ID(123, 1), file2 = FILE_ID(123, 2);
	struct areq req;
	tnl_open_res remote_res;
	tnl_file_info info;
	struct peer remote;
	tnl_ctx *ctx;

	OK(L_attach(&ctx));
	OK(peer_start(&remote));
	req = open_req(file1, TNL_READ, SHARE_ALL);
	OK(p_open(&remote, 0, &req, &remote_res));
	req = lease_req(file2, TNL_READ | TNL_WRITE, SHARE_ALL, 4, 1, CACHE_ALL);
	OK(p_open(&remote, 0, &req, &remote_res));
	OK(api.file_info(ctx, &file2, &info));
	EQ(info.grants, 1);
	peer_kill(&remote);
	TRUE(WITHIN(1100, api.file_info(ctx, &file1, &info) == TNL_NOT_FOUND &&
		    api.file_info(ctx, &file2, &info) == TNL_NOT_FOUND));
	return 0;
}

/* S1.5, S8.2: owned records go when their owner dies or detaches. */
static int t_owned_recs(void)
{
	tnl_key key1 = KEY(31, 1), key2 = KEY(31, 2), key3 = KEY(31, 3);
	tnl_key key4 = KEY(31, 4), key5 = KEY(31, 5);
	uint8_t value[16] = "value", buf[64];
	uint32_t len = sizeof(buf);
	struct peer remote1, remote2;
	tnl_ctx *ctx;

	OK(L_attach(&ctx));
	OK(peer_start(&remote1));
	OK(p_rec_put(&remote1, 3, &key1, value, 16, TNL_REC_OWNED));
	OK(p_rec_put(&remote1, 3, &key2, value, 16, 0));
	OK(p_rec_put(&remote1, 3, &key5, value, 16, TNL_REC_OWNED));
	OK(p_rec_put(&remote1, 3, &key5, value, 16, 0));
	OK(api.rec_get(ctx, 3, &key1, buf, &len));
	EQ(len, 16);
	peer_kill(&remote1);
	TRUE(WITHIN(1100, (len = sizeof(buf),
			   api.rec_get(ctx, 3, &key1, buf, &len)) ==
			  TNL_NOT_FOUND));
	len = sizeof(buf);
	OK(api.rec_get(ctx, 3, &key2, buf, &len));
	len = sizeof(buf);
	OK(api.rec_get(ctx, 3, &key5, buf, &len));
	OK(peer_start(&remote2));
	OK(p_rec_put(&remote2, 3, &key3, value, 16, TNL_REC_OWNED));
	OK(p_rec_put(&remote2, 3, &key4, value, 16, 0));
	OK(p_detach(&remote2, 0));
	TRUE(WITHIN(1100, (len = sizeof(buf),
			   api.rec_get(ctx, 3, &key3, buf, &len)) ==
			  TNL_NOT_FOUND));
	len = sizeof(buf);
	OK(api.rec_get(ctx, 3, &key4, buf, &len));
	return 0;
}

/* S1.1, S1.4, S1.5: the owner ends with its last context. */
static int t_two_ctx(void)
{
	tnl_fileid file = FILE_ID(125, 1);
	struct areq req, req2;
	tnl_open_res res, remote_res;
	tnl_lock_req lock;
	struct peer remote;
	tnl_ctx *ctx;
	uint64_t remote_handle;

	OK(L_attach(&ctx));
	OK(peer_start(&remote));
	OK(p_attach2(&remote));
	req = open_req(file, TNL_READ | TNL_WRITE, 0);
	OK(p_open(&remote, 0, &req, &remote_res));
	remote_handle = remote_res.handle;
	lock = LOCK_REQ(remote_handle, 0, 10, TNL_LK_EXCL);
	OK(p_lock(&remote, 1, &lock, NULL));
	OK(p_unlock(&remote, 1, &lock));
	OK(p_detach(&remote, 0));
	sleep_ms(50);
	req2 = open_req(file, TNL_READ, SHARE_ALL);
	EQ(a_open(ctx, &req2, &res), TNL_SHARING_VIOLATION);
	OK(p_close(&remote, 1, remote_handle, NULL));
	OK(p_open(&remote, 1, &req, &remote_res));
	EQ(a_open(ctx, &req2, &res), TNL_SHARING_VIOLATION);
	OK(p_detach(&remote, 1));
	TRUE(WITHIN(1100, a_open(ctx, &req2, &res) == TNL_OK));
	OK(api.close(ctx, res.handle, NULL));
	return 0;
}

#include "abi_test2.c"
