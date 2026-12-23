/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* abi_test.c includes this file, which holds the tests of locks, records
 * and events, and main(). */

/* S7.3, S7.4 (MS-FSA 2.1.4.10, 2.1.5.9): Windows locks in one process
 * conflict, stack and unlock by handle and owner. */
static int t_windows_locks(void)
{
	tnl_fileid file = FILE_ID(126, 1);
	struct areq req = open_req(file, TNL_READ | TNL_WRITE, SHARE_ALL);
	tnl_lock_req lock, conflict;
	tnl_file_info info;
	tnl_ctx *ctx;
	uint64_t handle1, handle2;

	OK(L_attach(&ctx));
	OK(lopen(ctx, &req, &handle1));
	OK(lopen(ctx, &req, &handle2));
	OK(LOCK(ctx, handle1, 0, 10, TNL_LK_EXCL));
	EQ(LOCK(ctx, handle1, 0, 10, TNL_LK_EXCL), TNL_LOCK_CONFLICT);
	EQ(LOCK(ctx, handle1, 5, 1, TNL_LK_EXCL), TNL_LOCK_CONFLICT);
	/* A handle may stack shared locks on its own exclusive lock, but not an
	 * exclusive lock on its own shared one (S7.3). */
	OK(LOCK(ctx, handle1, 100, 10, TNL_LK_EXCL));
	OK(LOCK(ctx, handle1, 100, 10, 0));
	OK(LOCK(ctx, handle1, 100, 10, 0));
	EQ(LOCK(ctx, handle1, 105, 1, TNL_LK_EXCL), TNL_LOCK_CONFLICT);
	OK(api.file_info(ctx, &file, &info));
	EQ(info.locks, 4);
	EQ(LOCK(ctx, handle2, 5, 1, 0), TNL_LOCK_CONFLICT);
	OK(LOCK(ctx, handle2, 10, 10, TNL_LK_EXCL));
	OK(UNLOCK(ctx, handle2, 10, 10, TNL_LK_EXCL));
	/* An unlock removes the exclusive entry first, so only shared locks
	 * remain (S7.4). */
	OK(UNLOCK(ctx, handle1, 100, 10, 0));
	OK(TEST(ctx, handle2, 100, 1, 0, &conflict));
	OK(UNLOCK(ctx, handle1, 100, 10, 0));
	OK(UNLOCK(ctx, handle1, 100, 10, 0));
	EQ(UNLOCK(ctx, handle1, 100, 10, 0), TNL_NOT_LOCKED);
	EQ(UNLOCK(ctx, handle1, 0, 5, TNL_LK_EXCL), TNL_NOT_LOCKED);
	OK(UNLOCK(ctx, handle1, 0, 10, TNL_LK_EXCL));
	OK(api.file_info(ctx, &file, &info));
	EQ(info.locks, 0);
	/* Two owners on one handle conflict, and neither can unlock the other's
	 * lock. */
	lock = LOCK_REQ(handle1, 0, 10, TNL_LK_EXCL);
	lock.owner = 77;
	OK(api.lock(ctx, &lock, NULL, NULL));
	lock.owner = 78;
	lock.flags = 0;
	EQ(api.lock(ctx, &lock, NULL, NULL), TNL_LOCK_CONFLICT);
	EQ(api.unlock(ctx, &lock), TNL_NOT_LOCKED);
	lock.owner = 77;
	OK(api.unlock(ctx, &lock));
	OK(api.close(ctx, handle1, NULL));
	OK(api.close(ctx, handle2, NULL));
	return 0;
}

/* S7.5 (RFC 8881 18.10.4, 18.12.4): POSIX locks split and merge. */
static int t_posix(void)
{
	tnl_fileid file = FILE_ID(127, 1);
	struct areq req = open_req(file, TNL_READ | TNL_WRITE, SHARE_ALL);
	tnl_lock_req conflict;
	tnl_file_info info;
	tnl_ctx *ctx;
	uint64_t handle1, handle2;

	OK(L_attach(&ctx));
	OK(lopen(ctx, &req, &handle1));
	OK(lopen(ctx, &req, &handle2));
	OK(LOCK(ctx, handle1, 0, 100, TNL_LK_EXCL | LK_POSIX));
	OK(UNLOCK(ctx, handle1, 40, 20, LK_POSIX));
	OK(api.file_info(ctx, &file, &info));
	EQ(info.locks, 2);
	OK(TEST(ctx, handle2, 50, 1, TNL_LK_EXCL, &conflict));
	EQ(TEST(ctx, handle2, 10, 1, TNL_LK_EXCL, &conflict), TNL_LOCK_CONFLICT);
	EQ(conflict.off, 0);
	EQ(conflict.len, 40);
	EQ(conflict.flags & TNL_LK_EXCL, TNL_LK_EXCL);
	EQ(conflict.kind, TNL_LOCK_POSIX);
	EQ(TEST(ctx, handle2, 70, 1, 0, &conflict), TNL_LOCK_CONFLICT);
	EQ(conflict.off, 60);
	EQ(conflict.len, 40);
	OK(LOCK(ctx, handle1, 40, 20, TNL_LK_EXCL | LK_POSIX));
	OK(api.file_info(ctx, &file, &info));
	EQ(info.locks, 1);
	EQ(TEST(ctx, handle2, 0, 200, 0, &conflict), TNL_LOCK_CONFLICT);
	EQ(conflict.off, 0);
	EQ(conflict.len, 100);
	/* An owner's own POSIX locks never conflict. A new lock replaces the
	 * old ones where they overlap. */
	OK(LOCK(ctx, handle1, 50, 100, LK_POSIX));
	OK(api.file_info(ctx, &file, &info));
	EQ(info.locks, 2);
	OK(TEST(ctx, handle2, 60, 1, 0, &conflict));
	EQ(TEST(ctx, handle2, 60, 1, TNL_LK_EXCL, &conflict), TNL_LOCK_CONFLICT);
	EQ(TEST(ctx, handle2, 10, 1, 0, &conflict), TNL_LOCK_CONFLICT);
	EQ(conflict.flags & TNL_LK_EXCL, TNL_LK_EXCL);
	OK(UNLOCK(ctx, handle1, 0, 1000, LK_POSIX));
	OK(api.file_info(ctx, &file, &info));
	EQ(info.locks, 0);
	OK(UNLOCK(ctx, handle1, 0, 10, LK_POSIX));
	OK(LOCK(ctx, handle1, 0, 10, LK_POSIX));
	OK(LOCK(ctx, handle1, 10, 10, LK_POSIX));
	OK(api.file_info(ctx, &file, &info));
	EQ(info.locks, 1);
	EQ(TEST(ctx, handle2, 0, 30, TNL_LK_EXCL, &conflict), TNL_LOCK_CONFLICT);
	EQ(conflict.off, 0);
	EQ(conflict.len, 20);
	OK(api.close(ctx, handle1, NULL));
	OK(api.close(ctx, handle2, NULL));
	return 0;
}

/* S7.2 (MS-FSA 2.1.4.10, 2.1.5.8; RFC 8881 18.10.3): each kind of lock
 * keeps to its protocol's limits at the end of the offset space, and a
 * range of zero bytes is valid only for a Windows lock. */
static int t_range(void)
{
	tnl_fileid file = FILE_ID(128, 1);
	struct areq req = open_req(file, TNL_READ | TNL_WRITE, SHARE_ALL);
	tnl_lock_req conflict;
	tnl_ctx *ctx;
	uint64_t handle1, handle2;

	OK(L_attach(&ctx));
	OK(lopen(ctx, &req, &handle1));
	OK(lopen(ctx, &req, &handle2));
	OK(LOCK(ctx, handle1, 1000, UINT64_MAX - 1000, TNL_LK_EXCL));
	EQ(TEST(ctx, handle2, 1ull << 63, 1, 0, &conflict), TNL_LOCK_CONFLICT);
	EQ(conflict.off, 1000);
	EQ(conflict.len, UINT64_MAX - 1000);
	OK(TEST(ctx, handle2, 0, 1000, TNL_LK_EXCL, &conflict));
	OK(TEST(ctx, handle2, UINT64_MAX, 1, TNL_LK_EXCL, &conflict));
	EQ(LOCK(ctx, handle2, UINT64_MAX - 10, 20, TNL_LK_EXCL), TNL_RANGE);
	EQ(TEST(ctx, handle2, UINT64_MAX - 10, 20, TNL_LK_EXCL, &conflict), TNL_RANGE);
	EQ(LOCK(ctx, handle2, 2, UINT64_MAX, TNL_LK_EXCL), TNL_RANGE);
	EQ(TEST(ctx, handle2, 1, UINT64_MAX - 1, 0, &conflict), TNL_LOCK_CONFLICT);
	EQ(LOCK(ctx, handle2, 5000, 0, TNL_LK_EXCL), TNL_LOCK_CONFLICT);
	OK(LOCK(ctx, handle2, 1000, 0, TNL_LK_EXCL));
	OK(TEST(ctx, handle2, 0, 0, TNL_LK_EXCL, &conflict));
	OK(UNLOCK(ctx, handle2, 1000, 0, TNL_LK_EXCL));
	EQ(LOCK(ctx, handle2, 7, 0, LK_POSIX), TNL_INVALID);
	OK(UNLOCK(ctx, handle1, 1000, UINT64_MAX - 1000, TNL_LK_EXCL));
	OK(LOCK(ctx, handle1, 1000, UINT64_MAX, LK_POSIX | TNL_LK_EXCL));
	EQ(TEST(ctx, handle2, UINT64_MAX, 1, 0, &conflict), TNL_LOCK_CONFLICT);
	EQ(TEST(ctx, handle2, 1ull << 63, 1ull << 63, LK_POSIX, &conflict), TNL_RANGE);
	OK(UNLOCK(ctx, handle1, 1000, UINT64_MAX, LK_POSIX));
	OK(api.close(ctx, handle1, NULL));
	OK(api.close(ctx, handle2, NULL));
	return 0;
}

/* S7.8 (MS-FSA 2.1.4.10, MS-SMB2 2.2.26.1): tnl_io_check() fails a read or
 * write that a lock forbids. */
static int t_io(void)
{
	tnl_fileid file = FILE_ID(129, 1);
	struct areq req = open_req(file, TNL_READ | TNL_WRITE, SHARE_ALL);
	tnl_ctx *ctx;
	uint64_t handle1, handle2;

	OK(L_attach(&ctx));
	OK(lopen(ctx, &req, &handle1));
	OK(lopen(ctx, &req, &handle2));
	OK(api.io_check(ctx, handle1, handle1, 0, 65536, 0));
	OK(api.io_check(ctx, handle1, handle1, 0, 65536, 1));
	OK(LOCK(ctx, handle1, 0, 100, 0));
	OK(api.io_check(ctx, handle2, handle2, 0, 10, 0));
	EQ(api.io_check(ctx, handle2, handle2, 0, 10, 1), TNL_LOCK_CONFLICT);
	/* A shared Windows lock stops its owner's writes too. */
	EQ(api.io_check(ctx, handle1, handle1, 0, 10, 1), TNL_LOCK_CONFLICT);
	OK(api.io_check(ctx, handle1, handle1, 0, 10, 0));
	OK(LOCK(ctx, handle1, 200, 100, TNL_LK_EXCL));
	EQ(api.io_check(ctx, handle2, handle2, 250, 1, 0), TNL_LOCK_CONFLICT);
	OK(api.io_check(ctx, handle1, handle1, 250, 1, 1));
	EQ(api.io_check(ctx, handle1, 999, 250, 1, 0), TNL_LOCK_CONFLICT);
	OK(api.io_check(ctx, handle2, handle2, 150, 50, 1));
	OK(api.io_check(ctx, handle2, handle2, 250, 0, 1));
	OK(api.close(ctx, handle1, NULL));
	OK(api.io_check(ctx, handle2, handle2, 0, 65536, 1));
	OK(api.close(ctx, handle2, NULL));
	return 0;
}

/* S7.9: a lock or test with an unknown or closed handle fails with
 * TNL_NOT_FOUND. */
static int t_unknown(void)
{
	tnl_fileid file = FILE_ID(130, 1);
	struct areq req = open_req(file, TNL_READ | TNL_WRITE, SHARE_ALL);
	tnl_lock_req lock = LOCK_REQ(0xdead00000001ull, 0, 10, TNL_LK_EXCL), conflict;
	tnl_ctx *ctx;
	uint64_t handle;

	OK(L_attach(&ctx));
	EQ(api.lock(ctx, &lock, NULL, NULL), TNL_NOT_FOUND);
	EQ(api.lock_test(ctx, &lock, &conflict), TNL_NOT_FOUND);
	OK(lopen(ctx, &req, &handle));
	OK(api.close(ctx, handle, NULL));
	lock = LOCK_REQ(handle, 0, 10, TNL_LK_EXCL);
	EQ(api.lock(ctx, &lock, NULL, NULL), TNL_NOT_FOUND);
	EQ(api.lock_test(ctx, &lock, &conflict), TNL_NOT_FOUND);
	EQ(api.close(ctx, handle, NULL), TNL_NOT_FOUND);
	return 0;
}

/* S7.6 (RFC 8881 9.6): a waiting lock in another process gets TNL_EV_RETRY
 * when the conflicting lock goes. */
static int t_wait(void)
{
	tnl_fileid file = FILE_ID(131, 1);
	struct areq req = open_req(file, TNL_READ | TNL_WRITE, SHARE_ALL);
	tnl_open_res remote_res;
	tnl_lock_req lock;
	tnl_file_info info;
	tnl_event events[16];
	struct peer remote;
	tnl_ctx *ctx;
	uint64_t handle, token = 0;
	int count, found = 0;

	OK(L_attach(&ctx));
	OK(lopen(ctx, &req, &handle));
	OK(LOCK(ctx, handle, 0, 10, TNL_LK_EXCL));
	OK(peer_start(&remote));
	OK(p_open(&remote, 0, &req, &remote_res));
	lock = LOCK_REQ(remote_res.handle, 5, 1, TNL_LK_EXCL);
	EQ(p_lock(&remote, 0, &lock, NULL), TNL_LOCK_CONFLICT);
	lock.flags |= TNL_LK_WAIT;
	EQ(p_lock(&remote, 0, &lock, &token), TNL_BREAK_PENDING);
	NE(token, 0);
	EQ(p_poll_fd(&remote, 0, 0), 0);
	OK(api.file_info(ctx, &file, &info));
	EQ(info.waiters, 1);
	OK(UNLOCK(ctx, handle, 0, 10, TNL_LK_EXCL));
	EQ(p_poll_fd(&remote, 0, 1000), 1);
	count = p_events(&remote, 0, events, 16, 1000);
	TRUE(count >= 1);
	for (int i = 0; i < count; i++)
		found |= events[i].type == TNL_EV_RETRY && events[i].token == token;
	TRUE(found);
	OK(p_lock(&remote, 0, &lock, &token));
	OK(api.file_info(ctx, &file, &info));
	EQ(info.locks, 1);
	EQ(info.waiters, 0);
	OK(api.close(ctx, handle, NULL));
	return 0;
}

/* S7.10 (MS-FSA 2.1.5.5): a close removes all locks taken through it. */
static int t_close_locks(void)
{
	tnl_fileid file = FILE_ID(132, 1);
	struct areq req = open_req(file, TNL_READ | TNL_WRITE, SHARE_ALL);
	tnl_file_info info;
	tnl_ctx *ctx;
	uint64_t handle1, handle2;

	OK(L_attach(&ctx));
	OK(lopen(ctx, &req, &handle1));
	OK(lopen(ctx, &req, &handle2));
	OK(LOCK(ctx, handle1, 0, 10, TNL_LK_EXCL));
	OK(LOCK(ctx, handle1, 20, 10, 0));
	OK(LOCK(ctx, handle1, 40, 10, TNL_LK_EXCL | LK_POSIX));
	OK(api.file_info(ctx, &file, &info));
	EQ(info.locks, 3);
	OK(api.close(ctx, handle1, NULL));
	OK(api.file_info(ctx, &file, &info));
	EQ(info.locks, 0);
	OK(LOCK(ctx, handle2, 0, 50, TNL_LK_EXCL));
	OK(api.close(ctx, handle2, NULL));
	return 0;
}

/* S8.1-S8.4: records are put, read and deleted within their limits.
 * TNL_REC_DURABLE without a backend acts as a plain put. */
static int t_records(void)
{
	static uint8_t big[TNL_REC_MAX + 1], buf[TNL_REC_MAX + 16];
	tnl_key key1 = KEY(41, 1), key2 = KEY(41, 2), key3 = KEY(41, 3);
	tnl_key key4 = KEY(41, 4), key5 = KEY(41, 5);
	uint8_t value[300], value2[300];
	uint32_t len;
	struct peer remote;
	tnl_ctx *ctx;

	memset(value, 0x11, sizeof(value));
	memset(value2, 0x22, sizeof(value2));
	for (unsigned i = 0; i < sizeof(big); i++)
		big[i] = (uint8_t)i;
	OK(L_attach(&ctx));
	OK(api.rec_put(ctx, 1, &key1, DATUM(value, 300), 0));
	len = sizeof(buf);
	OK(api.rec_get(ctx, 1, &key1, buf, &len));
	EQ(len, 300);
	EQ(memcmp(buf, value, 300), 0);
	len = 10;
	EQ(api.rec_get(ctx, 1, &key1, buf, &len), TNL_TOO_BIG);
	EQ(len, 300);
	len = sizeof(buf);
	EQ(api.rec_get(ctx, 2, &key1, buf, &len), TNL_NOT_FOUND);
	EQ(api.rec_put(ctx, 1, &key1, DATUM(value2, 300), TNL_REC_CREATE), TNL_EXISTS);
	OK(api.rec_put(ctx, 1, &key1, DATUM(value2, 200), 0));
	len = sizeof(buf);
	OK(api.rec_get(ctx, 1, &key1, buf, &len));
	EQ(len, 200);
	EQ(memcmp(buf, value2, 200), 0);
	OK(api.rec_del(ctx, 1, &key1));
	EQ(api.rec_del(ctx, 1, &key1), TNL_NOT_FOUND);
	len = sizeof(buf);
	EQ(api.rec_get(ctx, 1, &key1, buf, &len), TNL_NOT_FOUND);
	OK(api.rec_put(ctx, 1, &key1, DATUM(value, 300), TNL_REC_CREATE));
	OK(api.rec_put(ctx, 1, &key2, DATUM(big, TNL_REC_MAX), 0));
	len = sizeof(buf);
	OK(api.rec_get(ctx, 1, &key2, buf, &len));
	EQ(len, TNL_REC_MAX);
	EQ(memcmp(buf, big, TNL_REC_MAX), 0);
	EQ(api.rec_put(ctx, 1, &key3, DATUM(big, TNL_REC_MAX + 1), 0), TNL_INVALID);
	len = sizeof(buf);
	EQ(api.rec_get(ctx, 1, &key3, buf, &len), TNL_NOT_FOUND);
	OK(api.rec_put(ctx, 1, &key4, DATUM(NULL, 0), 0));
	len = sizeof(buf);
	OK(api.rec_get(ctx, 1, &key4, buf, &len));
	EQ(len, 0);
	OK(peer_start(&remote));
	OK(p_rec_put(&remote, 1, &key5, value2, 300, TNL_REC_DURABLE));
	len = sizeof(buf);
	OK(api.rec_get(ctx, 1, &key5, buf, &len));
	EQ(len, 300);
	EQ(memcmp(buf, value2, 300), 0);
	return 0;
}

/* S9.1-S9.3: the event fd is readable exactly while events wait. */
static int t_event_fd(void)
{
	tnl_fileid file = FILE_ID(134, 1);
	tnl_key client1 = KEY(1, 0), lease1 = KEY(1, 1);
	struct areq req;
	tnl_open_res res;
	tnl_event events[16];
	tnl_ctx *holder, *opener;
	uint64_t holder_handle, token, start;
	int holder_fd, opener_fd;

	OK(L_attach(&holder));
	OK(L_attach(&opener));
	holder_fd = api.event_fd(holder);
	opener_fd = api.event_fd(opener);
	TRUE(holder_fd >= 0);
	TRUE(opener_fd >= 0);
	EQ(readable(holder_fd, 0), 0);
	req = lease_req(file, TNL_READ | TNL_WRITE, SHARE_ALL, 1, 1, CACHE_ALL);
	OK(lopen(holder, &req, &holder_handle));
	req = lease_req(file, TNL_READ, SHARE_ALL, 2, 1, TNL_CACHE_READ);
	EQ(a_open(opener, &req, &res), TNL_BREAK_PENDING);
	token = res.token;
	EQ(readable(holder_fd, 1000), 1);
	EQ(api.events(holder, events, 16, 0), 1);
	EQ(events[0].type, TNL_EV_BREAK);
	EQ(readable(holder_fd, 0), 0);
	EQ(api.events(holder, events, 16, 0), 0);
	start = now_ms();
	EQ(api.events(holder, events, 16, 100), 0);
	TRUE(now_ms() - start >= 90);
	EQ(readable(opener_fd, 0), 0);
	OK(any_break_ack(holder, &file, &client1, &lease1, CACHE_READ_HANDLE));
	EQ(readable(opener_fd, 1000), 1);
	EQ(api.events(opener, events, 16, -1), 1);
	EQ(events[0].type, TNL_EV_RETRY);
	EQ(events[0].token, token);
	EQ(readable(opener_fd, 0), 0);
	OK(api.close(holder, holder_handle, NULL));
	return 0;
}

static int stress_run(int kind)
{
	struct peer peers[4];
	struct stress_res res, total;

	memset(&total, 0, sizeof(total));
	stress_shm->inside[0] = 0;
	stress_shm->inside[1] = 0;
	for (int i = 0; i < 4; i++)
		OK(peer_start(&peers[i]));
	for (int i = 0; i < 4; i++)
		OK(p_stress_start(&peers[i], kind, 500, i));
	for (int i = 0; i < 4; i++) {
		OK(p_stress_wait(&peers[i], &res));
		if (res.errors != 0 && total.errors == 0) {
			total.first_err = res.first_err;
			total.first_step = res.first_step;
		}
		total.ops += res.ops;
		total.wins += res.wins;
		total.errors += res.errors;
		total.violations += res.violations;
	}
	if (total.errors != 0)
		printf("note %s: first error %d at step %d\n", cur_test,
		       total.first_err, total.first_step);
	EQ(total.errors, 0);
	EQ(total.violations, 0);
	TRUE(total.wins > 0);
	return 0;
}

/* S11.1, S3.9: the count of moves, an open request's `moves` and
 * TNL_MOVED, a path set after a move, and a path set and an announced move
 * that wait for another context's hold. */
static int t_moves(void)
{
	tnl_fileid file = FILE_ID(141, 1);
	struct areq req = open_req(file, TNL_READ, SHARE_ALL);
	tnl_open_req typed;
	tnl_open_res res;
	tnl_ctx *opener, *holder;
	uint64_t seen, count = 9, token = 0;

	OK(L_attach(&opener));
	OK(L_attach(&holder));
	seen = api.moves(opener);
	NE(seen, 0);
	OK(api.path_moved(holder, NULL, DATUM("/s/d", 4), DATUM("/s/e", 4), 0));
	TRUE(api.moves(opener) > seen);
	typed = aq(&req);
	typed.path = DATUM("/s/d/x", 6);
	typed.moves = seen;
	EQ(api.open(opener, &typed, &res), TNL_MOVED);
	EQ(res.handle, 0);
	typed.path = DATUM("/s/e/x", 6);
	typed.moves = api.moves(opener);
	OK(api.open(opener, &typed, &res));
	EQ(api.open_set_path(opener, res.handle, DATUM("/s/d/y", 6), seen, NULL), TNL_MOVED);
	token = 9;
	OK(api.open_set_path(opener, res.handle, DATUM("/s/f/y", 6), 0, &token));
	EQ(token, 0);
	OK(api.open_below(holder, DATUM("/s/e", 4), TNL_BELOW_HOLD, &count, NULL));
	EQ(count, 0);
	EQ(api.open_set_path(opener, res.handle, DATUM("/s/e/y", 6), 0, &token), TNL_BREAK_PENDING);
	NE(token, 0);
	OK(api.open_below_end(holder));
	TRUE(wait_tok(opener, TNL_EV_RETRY, token, 0, NULL, 1000));
	OK(api.open_set_path(opener, res.handle, DATUM("/s/e/y", 6), 0, NULL));
	EQ(api.open_set_path(opener, res.handle, DATUM(NULL, 0), 0, NULL), TNL_INVALID);
	OK(api.close(opener, res.handle, NULL));
	OK(api.open_below(holder, DATUM("/s/e", 4), TNL_BELOW_HOLD, &count, NULL));
	EQ(count, 0);
	EQ(api.path_moving(opener, &file, DATUM("/s/e/z", 6), &token), TNL_BREAK_PENDING);
	NE(token, 0);
	OK(api.open_below_end(holder));
	TRUE(wait_tok(opener, TNL_EV_RETRY, token, 0, NULL, 1000));
	OK(api.path_moving(opener, &file, DATUM("/s/e/z", 6), NULL));
	OK(api.path_moving(opener, &file, DATUM(NULL, 0), NULL));
	EQ(api.path_moving(opener, &file, DATUM(NULL, 0), NULL), TNL_NOT_FOUND);
	L_detach(holder);
	L_detach(opener);
	return 0;
}

/* S11.1: TNL_PATH_MAX is 8192. A path that long is kept whole, and a
 * delete on close hands it back whole (S3.5). A longer one, from an open
 * or a path set, keeps its longest part that ends at a '/'. A hold counts
 * the open at or above that part, and deeper than it, since the open is
 * somewhere below it. S3.9: a hold of a directory past the limit is
 * invalid. */
static int t_path_limit(void)
{
	static char big[TNL_PATH_MAX + 2];
	tnl_fileid file = FILE_ID(151, 1);
	struct areq req = open_req(file, TNL_READ | TNL_DELETE, SHARE_ALL);
	tnl_open_req typed;
	tnl_open_res res, cut_res;
	tnl_close_res close_res;
	tnl_ctx *opener, *holder;
	uint64_t count = 9;

	OK(L_attach(&opener));
	OK(L_attach(&holder));
	memset(big, 'p', sizeof(big));
	big[0] = big[100] = '/';
	req.cookie = 7;
	req.flags = TNL_OPEN_DELETE_ON_CLOSE;
	typed = aq(&req);
	typed.path = DATUM(big, TNL_PATH_MAX);
	OK(api.open(opener, &typed, &res));
	req = open_req(FILE_ID(151, 2), TNL_READ, SHARE_ALL);
	typed = aq(&req);
	typed.path = DATUM(big, TNL_PATH_MAX + 1);
	OK(api.open(opener, &typed, &cut_res));
	OK(api.open_below(holder, DATUM(big, 100), 0, &count, NULL));
	EQ(count, 2);
	OK(api.open_below(holder, DATUM(big, 200), 0, &count, NULL));
	EQ(count, 1);
	OK(api.open_set_path(opener, cut_res.handle, DATUM("/q/x", 4), 0, NULL));
	OK(api.open_below(holder, DATUM(big, 200), 0, &count, NULL));
	EQ(count, 0);
	OK(api.open_set_path(opener, cut_res.handle, DATUM(big, TNL_PATH_MAX + 1), 0, NULL));
	OK(api.open_below(holder, DATUM(big, 200), 0, &count, NULL));
	EQ(count, 1);
	EQ(api.open_below(holder, DATUM(big, TNL_PATH_MAX + 1), 0, &count, NULL), TNL_INVALID);
	OK(api.close(opener, res.handle, &close_res));
	EQ(close_res.flags, TNL_CLOSE_DELETE);
	EQ(close_res.path.len, TNL_PATH_MAX);
	EQ(memcmp(close_res.path.data, big, TNL_PATH_MAX), 0);
	OK(api.close_finish(opener, &file, 7));
	OK(api.close(opener, cut_res.handle, NULL));
	EQ(TNL_PATH_MAX, 8192);
	L_detach(holder);
	L_detach(opener);
	return 0;
}

/* S4.4, S4.7, S4.10, S5.1, S7.7: tnl_break(), grant releases, retry
 * tokens and lock conflict descriptions give the results those sections
 * define. */
static int t_break_release_and_conflict_results(void)
{
	tnl_fileid file = FILE_ID(131, 1), deleg_file = FILE_ID(131, 2);
	tnl_fileid lock_file = FILE_ID(131, 3);
	tnl_fileid none = FILE_ID(131, 99);
	tnl_key client1 = KEY(1, 0), lease1 = KEY(1, 1), client7 = KEY(7, 0);
	struct areq req;
	tnl_open_res res;
	tnl_lock_req lock, conflict;
	tnl_event event;
	tnl_ctx *holder, *opener;
	uint64_t holder_handle, opener_handle, deleg_handle, lock_handle, token = 0;

	OK(L_attach(&holder));
	OK(L_attach(&opener));
	req = lease_req(file, TNL_READ, SHARE_ALL, 1, 1, CACHE_READ_HANDLE);
	OK(lopen(holder, &req, &holder_handle));
	req = open_req(file, TNL_READ | TNL_DELETE, SHARE_ALL);
	OK(lopen(opener, &req, &opener_handle));
	EQ(api.brk(opener, opener_handle, 0, &token), TNL_INVALID);
	EQ(api.brk(opener, opener_handle, 0x10, &token), TNL_INVALID);
	EQ(api.brk(opener, opener_handle, TNL_BREAK_NAME, &token), TNL_BREAK_PENDING);
	NE(token, 0);
	TRUE(wait_ev(holder, TNL_EV_BREAK, &event, 1000));
	EQ(event.from, CACHE_READ_HANDLE);
	EQ(event.to, TNL_CACHE_READ);
	EQ(event.flags, TNL_EVF_ACK);
	req = lease_req(file, TNL_READ, SHARE_ALL, 1, 1, CACHE_READ_HANDLE);
	OK(a_open(holder, &req, &res));
	EQ(res.granted, CACHE_READ_HANDLE);
	EQ(res.flags, TNL_OPEN_RES_BREAKING);
	OK(api.close(holder, res.handle, NULL));
	OK(any_break_ack(holder, &file, &client1, &lease1, TNL_CACHE_READ));
	TRUE(wait_tok(opener, TNL_EV_RETRY, token, 0, NULL, 1000));
	OK(api.brk(opener, opener_handle, TNL_BREAK_NAME | TNL_BREAK_ATTR, NULL));
	OK(api.set_delete(opener, opener_handle, 1, &token));
	EQ(token, 0);
	OK(api.set_delete(opener, opener_handle, 0, NULL));
	/* A write breaks the lease's read caching without waiting. */
	OK(api.break_read(opener, opener_handle, &token));
	TRUE(wait_ev(holder, TNL_EV_BREAK, &event, 1000));
	EQ(event.to, 0);
	/* A write delegation is given back in part and then in full. */
	req = lease_req(deleg_file, TNL_READ | TNL_WRITE, SHARE_ALL, 7, 1,
			TNL_CACHE_READ | TNL_CACHE_WRITE);
	req.flags = A_RECALL;
	OK(a_open(holder, &req, &res));
	deleg_handle = res.handle;
	EQ(res.granted, TNL_CACHE_READ | TNL_CACHE_WRITE);
	EQ(api.grant_release(holder, &deleg_file, &client1, &lease1, 0), TNL_NOT_FOUND);
	/* An NFS4 delegation is keyed by its client, which goes in both key
	 * arguments. */
	EQ(api.grant_release(holder, &deleg_file, &client7, &client7, CACHE_ALL), TNL_INVALID);
	OK(api.grant_release(holder, &deleg_file, &client7, &client7, TNL_CACHE_READ));
	OK(api.close(holder, deleg_handle, NULL));
	OK(api.grant_release(holder, &deleg_file, &client7, &client7, 0));
	EQ(api.grant_release(holder, &deleg_file, &client7, &client7, 0), TNL_NOT_FOUND);
	/* A conflict description sets TNL_LK_MINE when the lock in the way
	 * belongs to the caller's process. */
	req = open_req(lock_file, TNL_READ | TNL_WRITE, SHARE_ALL);
	OK(lopen(holder, &req, &lock_handle));
	lock = LOCK_REQ(lock_handle, 0, 10, TNL_LK_EXCL);
	lock.owner = 5;
	OK(api.lock(holder, &lock, NULL, NULL));
	lock.owner = 6;
	memset(&conflict, 0xff, sizeof(conflict));
	EQ(api.lock(holder, &lock, NULL, &conflict), TNL_LOCK_CONFLICT);
	EQ(conflict.handle, 0);
	EQ(conflict.owner, 5);
	EQ(conflict.off, 0);
	EQ(conflict.len, 10);
	EQ(conflict.flags, TNL_LK_EXCL | TNL_LK_MINE);
	lock = LOCK_REQ(0, 5, 1, LK_POSIX);
	lock.owner = 9;
	memset(&conflict, 0, sizeof(conflict));
	EQ(api.lock_test_file(opener, &lock_file, &lock, &conflict), TNL_LOCK_CONFLICT);
	EQ(conflict.owner, 5);
	/* `opener` is a context of the same process. */
	EQ(conflict.flags, TNL_LK_EXCL | TNL_LK_MINE);
	OK(api.lock_test_file(opener, &none, &lock, &conflict));
	lock.len = 0;
	EQ(api.lock_test_file(opener, &lock_file, &lock, &conflict), TNL_INVALID);
	OK(api.close(holder, lock_handle, NULL));
	OK(api.close(opener, opener_handle, NULL));
	OK(api.close(holder, holder_handle, NULL));
	return 0;
}

/* S6.4 (MS-SMB2 3.3.5.9.12): a reconnect during a break sends the break
 * again. */
static int t_rebreak(void)
{
	tnl_fileid file = FILE_ID(132, 1);
	tnl_key client9 = KEY(9, 0), lease9 = KEY(9, 1);
	tnl_reconnect_res reconnect_res;
	struct areq req, opener_req;
	tnl_open_res remote_res, res;
	tnl_file_info info;
	tnl_event event;
	struct peer remote;
	tnl_ctx *ctx, *opener;

	OK(L_attach(&ctx));
	OK(L_attach(&opener));
	OK(peer_start(&remote));
	req = lease_req(file, TNL_READ | TNL_WRITE, SHARE_ALL, 9, 1, CACHE_ALL);
	/* The open is persistent because a durable open in a break closes when
	 * its owner ends (S6.2, MS-SMB2 3.3.7.1). */
	req.flags = TNL_OPEN_DURABLE | TNL_OPEN_PERSIST;
	req.cookie = 79;
	OK(p_open(&remote, 0, &req, &remote_res));
	opener_req = lease_req(file, TNL_READ, SHARE_ALL, 10, 1, TNL_CACHE_READ);
	EQ(a_open(opener, &opener_req, &res), TNL_BREAK_PENDING);
	peer_kill(&remote);
	TRUE(WITHIN(1100, api.file_info(ctx, &file, &info) == 0 && info.orphans == 1));
	memset(&reconnect_res, 0, sizeof(reconnect_res));
	OK(any_reconnect(ctx, &client9, 79, &reconnect_res));
	EQ(reconnect_res.granted, CACHE_ALL);
	EQ(reconnect_res.epoch, 2);
	EQ(reconnect_res.flags, TNL_RECONNECT_BREAKING);
	EQ(reconnect_res.break_to, CACHE_READ_HANDLE);
	TRUE(wait_ev(ctx, TNL_EV_BREAK, &event, 1000));
	EQ(event.from, CACHE_ALL);
	EQ(event.to, CACHE_READ_HANDLE);
	EQ(event.flags, TNL_EVF_ACK);
	OK(any_break_ack(ctx, &file, &client9, &lease9, CACHE_READ_HANDLE));
	TRUE(wait_tok(opener, TNL_EV_RETRY, res.token, 0, NULL, 1000));
	OK(a_open(opener, &opener_req, &res));
	EQ(res.granted, TNL_CACHE_READ);
	OK(api.close(opener, res.handle, NULL));
	OK(api.close(ctx, reconnect_res.handle, NULL));
	return 0;
}

/* S4.12: a context keeps two directory changes running. While both run, a
 * third gets TNL_BUSY, and goes on once one of them ends. Directories in
 * one file stripe share a change, so the test begins changes until one is
 * refused. */
static int t_dir_busy(void)
{
	tnl_ctx *ctx;
	tnl_fileid dir;
	uint64_t ino = 0, refused = 0;
	int status;

	OK(L_attach(&ctx));
	while (refused == 0 && ino < 64) {
		dir = FILE_ID(151, ++ino);
		status = api.dir_change(ctx, &dir, NULL, TNL_DIR_NAMES, NULL);
		if (status == TNL_BUSY)
			refused = ino;
		else
			OK(status);
	}
	NE(refused, 0);
	for (uint64_t begun = 1; begun < refused; begun++) {
		dir = FILE_ID(151, begun);
		OK(api.dir_change_end(ctx, &dir, NULL));
	}
	dir = FILE_ID(151, refused);
	OK(api.dir_change(ctx, &dir, NULL, TNL_DIR_NAMES, NULL));
	OK(api.dir_change_end(ctx, &dir, NULL));
	L_detach(ctx);
	return 0;
}

static int t_stress_open(void)
{
	return stress_run(S_EXCL_OPEN);
}

static int t_stress_lock(void)
{
	return stress_run(S_EXCL_LOCK);
}

static const struct {
	const char *name;
	int (*fn)(void);
} tests[] = {
	{ "validate_requests", t_validate },
	{ "durable_cookie", t_cookie },
	{ "attribute_open", t_stat },
	{ "share_local", t_share_local },
	{ "share_cross", t_share_cross },
	{ "handle_caching_break_and_ack", t_handle_caching_break_and_ack },
	{ "handle_caching_break_ended_by_close", t_handle_caching_break_ended_by_close },
	{ "write_caching_break_across_processes", t_write_caching_break_across_processes },
	{ "write_caching_limit_and_epoch", t_write_caching_limit_and_epoch },
	{ "break_ack_errors", t_ack_errors },
	{ "break_timeout", t_timeout },
	{ "break_read", t_break_read },
	{ "grant_goes", t_grant_goes },
	{ "delete_pending", t_delete },
	{ "delete_on_close", t_delete_on_close },
	{ "close_not_empty", t_close_not_empty },
	{ "close_orphan", t_close_orphan },
	{ "orphan_reconnect", t_reconnect },
	{ "orphan_purge", t_purge },
	{ "orphan_expiry", t_expiry },
	{ "foreign_handle", t_foreign },
	{ "fork_stale", t_fork },
	{ "kill_excl_open", t_kill_open },
	{ "kill_excl_lock", t_kill_lock },
	{ "killed_opens_vanish", t_kill_vanish },
	{ "owned_records", t_owned_recs },
	{ "two_contexts", t_two_ctx },
	{ "windows_locks", t_windows_locks },
	{ "posix_locks", t_posix },
	{ "lock_ranges", t_range },
	{ "io_check", t_io },
	{ "unknown_handle", t_unknown },
	{ "lock_wait", t_wait },
	{ "close_removes_locks", t_close_locks },
	{ "records", t_records },
	{ "event_fd", t_event_fd },
	{ "break_release_and_conflict_results", t_break_release_and_conflict_results },
	{ "moves", t_moves },
	{ "path_limit", t_path_limit },
	{ "reconnect_breaking", t_rebreak },
	{ "dir_change_busy", t_dir_busy },
	{ "stress_excl_open", t_stress_open },
	{ "stress_excl_lock", t_stress_lock },
};

static int selected(const char *name, int argc, char **argv)
{
	if (argc <= 2)
		return 1;
	for (int i = 2; i < argc; i++)
		if (strncmp(name, argv[i], strlen(argv[i])) == 0)
			return 1;
	return 0;
}

int main(int argc, char **argv)
{
	int npass = 0, nfail = 0;

	if (argc < 2) {
		fprintf(stderr, "usage: abi_test lib.so [test-prefix...]\n");
		return 2;
	}
	/* A misspelt prefix would run nothing and pass. */
	for (int j = 2; j < argc; j++) {
		size_t i = 0;

		while (i < sizeof(tests) / sizeof(tests[0]) &&
		       strncmp(tests[i].name, argv[j], strlen(argv[j])) != 0)
			i++;
		if (i == sizeof(tests) / sizeof(tests[0])) {
			fprintf(stderr, "abi_test: no test starts with %s\n", argv[j]);
			return 2;
		}
	}
	setvbuf(stdout, NULL, _IONBF, 0);
	api_load(argv[1]);
	run_pid = (int)getpid();
	run_dir = shmdir_make("/dev/shm/tnl-abi");
	stress_shm = mmap(NULL, sizeof(*stress_shm), PROT_READ | PROT_WRITE,
			  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (stress_shm == MAP_FAILED)
		return 2;
	for (unsigned i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		pid_t pid;
		int wait_status = 0, status;

		if (!selected(tests[i].name, argc, argv))
			continue;
		pid = fork();
		if (pid == 0) {
			alarm(5);
			cur_test = tests[i].name;
			status = env_up((int)i);
			if (status != 0) {
				printf("FAIL %s: setup rc %d\n", cur_test, status);
				env_down();
				_exit(1);
			}
			status = tests[i].fn();
			env_down();
			_exit(status == 0 ? 0 : 1);
		}
		waitpid(pid, &wait_status, 0);
		if (WIFEXITED(wait_status) && WEXITSTATUS(wait_status) == 0) {
			printf("PASS %s\n", tests[i].name);
			npass++;
			continue;
		}
		if (WIFSIGNALED(wait_status))
			printf("FAIL %s: killed by signal %d%s\n",
			       tests[i].name, WTERMSIG(wait_status),
			       WTERMSIG(wait_status) == SIGALRM ? " (5 s timeout)" : "");
		nfail++;
	}
	printf("%d passed, %d failed\n", npass, nfail);
	/* A run that tested nothing did not pass. */
	if (npass == 0)
		fprintf(stderr, "abi_test: no test passed\n");
	return nfail != 0 || npass == 0 ? 1 : 0;
}
