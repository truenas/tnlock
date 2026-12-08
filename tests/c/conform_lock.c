/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* tnl_conform's tests of byte-range locks and the I/O check (S7). */
#define _GNU_SOURCE
#include "conform.h"

/* S7.2-S7.4, S7.7, S7.9, S7.10 (MS-FSA 2.1.4.10): Windows locks of two
 * processes conflict, stack and unlock as those sections say. */
void t_locks_windows(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req = oreq(50, TNL_READ | TNL_WRITE, SHARE_ALL);
	tnl_open_res res_a, res_b;
	tnl_lock_req lock, conflict;
	uint64_t handle_a, handle_b;

	if (peer_a == NULL || peer_b == NULL)
		return;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	handle_a = res_a.handle;
	handle_b = res_b.handle;
	lock = lk(handle_a, 0, 10, TNL_LK_EXCL);
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	lock = lk(handle_b, 5, 1, 0);
	EQ(p_lock(peer_b, &lock, NULL), TNL_LOCK_CONFLICT);
	lock = lk(handle_b, 10, 5, TNL_LK_EXCL);
	EQ(p_lock(peer_b, &lock, NULL), TNL_OK);
	lock = lk(handle_a, 2, 3, 0);
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	lock = lk(handle_a, 0, 10, TNL_LK_EXCL);
	EQ(p_lock(peer_a, &lock, NULL), TNL_LOCK_CONFLICT);
	lock = lk(handle_a, 100, 10, 0);
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	EQ(p_unlock(peer_a, &lock), TNL_OK);
	lock = lk(handle_b, 100, 10, TNL_LK_EXCL);
	EQ(p_lock(peer_b, &lock, NULL), TNL_LOCK_CONFLICT);
	lock = lk(handle_a, 100, 10, 0);
	EQ(p_unlock(peer_a, &lock), TNL_OK);
	lock = lk(handle_b, 100, 10, TNL_LK_EXCL);
	EQ(p_lock(peer_b, &lock, NULL), TNL_OK);
	lock = lk(handle_a, 100, 10, 0);
	EQ(p_unlock(peer_a, &lock), TNL_NOT_LOCKED);
	lock = lk(handle_a, 0, 5, 0);
	EQ(p_unlock(peer_a, &lock), TNL_NOT_LOCKED);
	lock = lk(handle_a, 1000, 0, TNL_LK_EXCL);
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	lock = lk(handle_b, 1000, 0, TNL_LK_EXCL);
	EQ(p_lock(peer_b, &lock, NULL), TNL_OK);
	lock = lk(handle_a, UINT64_MAX - 5, 10, 0);
	EQ(p_lock(peer_a, &lock, NULL), TNL_RANGE);
	lock = lk(handle_b, 5, 1, 0);
	EQ(p_lock_test(peer_b, &lock, &conflict), TNL_LOCK_CONFLICT);
	EQ(conflict.off, 0);
	EQ(conflict.len, 10);
	EQ(conflict.flags & TNL_LK_EXCL, TNL_LK_EXCL);
	EQ(conflict.owner, handle_a);
	EQ(conflict.handle, 0);
	lock = lk(handle_a, 5000, 1, 0);
	EQ(p_lock(peer_b, &lock, NULL), TNL_NOT_FOUND);
	lock = lk(handle_b, 200, 10, TNL_LK_EXCL);
	lock.owner = 777;
	EQ(p_lock(peer_b, &lock, NULL), TNL_OK);
	lock = lk(handle_b, 205, 1, 0);
	lock.owner = 778;
	EQ(p_lock(peer_b, &lock, NULL), TNL_LOCK_CONFLICT);
	EQ(p_close(peer_a, 0, handle_a, NULL), TNL_OK);
	lock = lk(handle_b, 0, 10, TNL_LK_EXCL);
	EQ(p_lock(peer_b, &lock, NULL), TNL_OK);
}

/* S7.5 (RFC 8881 18.10.4, 18.12.4): POSIX locks split, convert and merge. */
void t_locks_posix(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req = oreq(51, TNL_READ | TNL_WRITE, SHARE_ALL);
	tnl_open_res res_a, res_b;
	tnl_lock_req lock;
	tnl_fileid file = fid(51);
	tnl_file_info file_info;

#define LOCK_A(offset, length, lock_flags) \
	(lock = (tnl_lock_req){ .handle = res_a.handle, .owner = 7, .off = (offset), \
	.len = (length), .flags = (lock_flags) }, &lock)
#define LOCK_B(offset, length, lock_flags) \
	(lock = (tnl_lock_req){ .handle = res_b.handle, .owner = 8, .off = (offset), \
	.len = (length), .flags = (lock_flags) }, &lock)
	if (peer_a == NULL || peer_b == NULL)
		return;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	EQ(p_lock(peer_a, LOCK_A(0, 100, TNL_LK_EXCL | T_LK_POSIX), NULL), TNL_OK);
	EQ(p_lock(peer_a, LOCK_A(40, 20, T_LK_POSIX), NULL), TNL_OK);
	EQ(p_lock_test(peer_b, LOCK_B(45, 10, T_LK_POSIX), NULL), TNL_OK);
	EQ(p_lock_test(peer_b, LOCK_B(10, 1, T_LK_POSIX), NULL), TNL_LOCK_CONFLICT);
	EQ(p_lock_test(peer_b, LOCK_B(45, 10, TNL_LK_EXCL | T_LK_POSIX), NULL), TNL_LOCK_CONFLICT);
	EQ(p_unlock(peer_a, LOCK_A(0, 50, T_LK_POSIX)), TNL_OK);
	EQ(p_lock_test(peer_b, LOCK_B(0, 50, TNL_LK_EXCL | T_LK_POSIX), NULL), TNL_OK);
	EQ(p_lock_test(peer_b, LOCK_B(55, 1, T_LK_POSIX), NULL), TNL_OK);
	EQ(p_lock_test(peer_b, LOCK_B(55, 1, TNL_LK_EXCL | T_LK_POSIX), NULL), TNL_LOCK_CONFLICT);
	EQ(p_unlock(peer_a, LOCK_A(200, 10, T_LK_POSIX)), TNL_OK);
	EQ(p_file_info(peer_a, &file, &file_info), TNL_OK);
	EQ(file_info.locks, 2);
	EQ(p_lock(peer_a, LOCK_A(100, 10, TNL_LK_EXCL | T_LK_POSIX), NULL), TNL_OK);
	EQ(p_lock(peer_a, LOCK_A(110, 10, TNL_LK_EXCL | T_LK_POSIX), NULL), TNL_OK);
	EQ(p_file_info(peer_a, &file, &file_info), TNL_OK);
	EQ(file_info.locks, 2);
	EQ(p_lock(peer_a, LOCK_A(50, 10, TNL_LK_EXCL | T_LK_POSIX), NULL), TNL_OK);
	EQ(p_file_info(peer_a, &file, &file_info), TNL_OK);
	EQ(file_info.locks, 1);
	EQ(p_lock_test(peer_b, LOCK_B(119, 1, T_LK_POSIX), NULL), TNL_LOCK_CONFLICT);
	EQ(p_lock_test(peer_b, LOCK_B(120, 1, T_LK_POSIX), NULL), TNL_OK);
#undef LOCK_A
#undef LOCK_B
}

/* S7.5, S7.10: POSIX locks of one owner through two handles stay apart. */
void t_posix_handles(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req = oreq(52, TNL_READ | TNL_WRITE, SHARE_ALL);
	tnl_open_res res1, res2, res_b;
	tnl_lock_req lock;

#define OWNER_LOCK(open_handle, offset, length, lock_flags) \
	(lock = (tnl_lock_req){ .handle = (open_handle), .owner = 7, .off = (offset), \
	.len = (length), .flags = (lock_flags) }, &lock)
	if (peer_a == NULL || peer_b == NULL)
		return;
	EQ(p_open(peer_a, 0, &req, &res1), TNL_OK);
	EQ(p_open(peer_a, 0, &req, &res2), TNL_OK);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	EQ(p_lock(peer_a, OWNER_LOCK(res1.handle, 0, 10, T_LK_POSIX), NULL), TNL_OK);
	EQ(p_lock(peer_a, OWNER_LOCK(res2.handle, 10, 10, T_LK_POSIX), NULL), TNL_OK);
	EQ(p_lock(peer_a, OWNER_LOCK(res2.handle, 5, 2, T_LK_POSIX), NULL), TNL_OK);
	/* res1.handle has [0,5) and [7,10), and res2.handle has [5,7) and
	 * [10,20). */
	EQ(p_close(peer_a, 0, res1.handle, NULL), TNL_OK);
	EQ(p_lock_test(peer_b, OWNER_LOCK(res_b.handle, 0, 5, TNL_LK_EXCL | T_LK_POSIX), NULL),
	   TNL_OK);
	EQ(p_lock_test(peer_b, OWNER_LOCK(res_b.handle, 7, 3, TNL_LK_EXCL | T_LK_POSIX), NULL),
	   TNL_OK);
	EQ(p_lock_test(peer_b, OWNER_LOCK(res_b.handle, 5, 2, TNL_LK_EXCL | T_LK_POSIX), NULL),
	   TNL_LOCK_CONFLICT);
	EQ(p_lock_test(peer_b, OWNER_LOCK(res_b.handle, 10, 10, TNL_LK_EXCL | T_LK_POSIX), NULL),
	   TNL_LOCK_CONFLICT);
	EQ(p_close(peer_a, 0, res2.handle, NULL), TNL_OK);
	EQ(p_lock_test(peer_b, OWNER_LOCK(res_b.handle, 0, 20, TNL_LK_EXCL | T_LK_POSIX), NULL),
	   TNL_OK);
#undef OWNER_LOCK
}

/* S7.8 (MS-FSA 2.1.4.10): the I/O check fails where another owner's lock
 * forbids the read or write. */
void t_io_check(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req = oreq(52, TNL_READ | TNL_WRITE, SHARE_ALL);
	tnl_open_res res_a, res_b;
	tnl_lock_req lock;
	uint64_t handle_a, handle_b;

	if (peer_a == NULL || peer_b == NULL)
		return;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	handle_a = res_a.handle;
	handle_b = res_b.handle;
	EQ(p_io_check(peer_b, handle_b, handle_b, 0, 65536, 0), TNL_OK);
	lock = lk(handle_a, 0, 100, TNL_LK_EXCL);
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	EQ(p_io_check(peer_b, handle_b, handle_b, 50, 10, 0), TNL_LOCK_CONFLICT);
	EQ(p_io_check(peer_b, handle_b, handle_b, 50, 10, 1), TNL_LOCK_CONFLICT);
	EQ(p_io_check(peer_a, handle_a, handle_a, 50, 10, 1), TNL_OK);
	EQ(p_io_check(peer_b, handle_b, handle_b, 100, 10, 0), TNL_OK);
	EQ(p_unlock(peer_a, &lock), TNL_OK);
	EQ(p_io_check(peer_b, handle_b, handle_b, 50, 10, 1), TNL_OK);
	lock = lk(handle_a, 0, 100, 0);
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	EQ(p_io_check(peer_b, handle_b, handle_b, 50, 10, 0), TNL_OK);
	EQ(p_io_check(peer_b, handle_b, handle_b, 50, 10, 1), TNL_LOCK_CONFLICT);
	EQ(p_io_check(peer_b, handle_b, handle_b, 0, 0, 1), TNL_OK);
	EQ(p_io_check(peer_b, handle_a, handle_a, 0, 1, 0), TNL_NOT_FOUND);
}

/* S7.8 (MS-FSA 2.1.4.10, MS-SMB2 2.2.26.1): a shared Windows lock stops its
 * owner's writes too, while a shared POSIX lock stops only other owners'
 * writes. */
void t_io_own(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req = oreq(53, TNL_READ | TNL_WRITE, SHARE_ALL);
	tnl_open_res res_a, res_b;
	tnl_lock_req lock;
	uint64_t handle_a, handle_b;

	if (peer_a == NULL || peer_b == NULL)
		return;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	handle_a = res_a.handle;
	handle_b = res_b.handle;
	lock = lk(handle_a, 0, 10, 0);
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	EQ(p_io_check(peer_a, handle_a, handle_a, 0, 10, 1), TNL_LOCK_CONFLICT);
	EQ(p_io_check(peer_a, handle_a, handle_a, 9, 1, 1), TNL_LOCK_CONFLICT);
	EQ(p_io_check(peer_a, handle_a, handle_a, 0, 10, 0), TNL_OK);
	EQ(p_io_check(peer_a, handle_a, handle_a, 10, 10, 1), TNL_OK);
	EQ(p_io_check(peer_b, handle_b, handle_b, 0, 10, 0), TNL_OK);
	EQ(p_io_check(peer_b, handle_b, handle_b, 0, 10, 1), TNL_LOCK_CONFLICT);
	lock = (tnl_lock_req){ .handle = handle_a, .owner = 7, .off = 100, .len = 10,
			       .flags = T_LK_POSIX };
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	EQ(p_io_check(peer_a, handle_a, 7, 100, 10, 1), TNL_OK);
	EQ(p_io_check(peer_a, handle_a, 8, 100, 10, 1), TNL_LOCK_CONFLICT);
	EQ(p_io_check(peer_a, handle_a, 8, 100, 10, 0), TNL_OK);
	EQ(p_io_check(peer_b, handle_b, 7, 100, 10, 1), TNL_LOCK_CONFLICT);
	lock = lk(handle_a, 200, 10, TNL_LK_EXCL);
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	EQ(p_io_check(peer_a, handle_a, handle_a, 200, 10, 1), TNL_OK);
	EQ(p_io_check(peer_a, handle_a, handle_a, 200, 10, 0), TNL_OK);
	EQ(p_io_check(peer_a, handle_a, 99, 200, 10, 0), TNL_LOCK_CONFLICT);
}

/* S7.6 (RFC 8881 9.6): a waiting lock gets TNL_EV_RETRY with its token. */
void t_lock_wait(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req = oreq(53, TNL_READ | TNL_WRITE, SHARE_ALL);
	tnl_open_res res_a, res_b;
	tnl_lock_req lock_a, lock_b;
	tnl_event event;
	uint64_t token = 0;

	if (peer_a == NULL || peer_b == NULL)
		return;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	lock_a = lk(res_a.handle, 0, 10, TNL_LK_EXCL);
	EQ(p_lock(peer_a, &lock_a, NULL), TNL_OK);
	lock_b = lk(res_b.handle, 0, 10, TNL_LK_EXCL | TNL_LK_WAIT);
	EQ(p_lock(peer_b, &lock_b, &token), TNL_BREAK_PENDING);
	EXPECT(token != 0, "no token");
	EQ(p_unlock(peer_a, &lock_a), TNL_OK);
	EXPECT(wait_event(peer_b, TNL_EV_RETRY, &event, 2000), "no retry event");
	EQ(event.token, token);
	lock_b.flags = TNL_LK_EXCL;
	EQ(p_lock(peer_b, &lock_b, NULL), TNL_OK);
}

/* S7.2 (MS-FSA 2.1.4.10, 2.1.5.8; RFC 8881 18.10.3): locks of zero length,
 * locks at the last byte and ranges that pass the end of the offset space
 * follow those sections. */
void t_ranges(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req;
	tnl_open_res res_a, res_b;
	tnl_lock_req lock;
	uint64_t handle_a, handle_b, top = UINT64_MAX, half = 1ull << 63;

#define LOCK_A(offset, length, lock_flags) \
	(lock = lk(handle_a, (offset), (length), (lock_flags)), &lock)
#define LOCK_B(offset, length, lock_flags) \
	(lock = lk(handle_b, (offset), (length), (lock_flags)), &lock)
	if (peer_a == NULL || peer_b == NULL)
		return;
	/* The first file checks zero-length Windows locks. */
	req = oreq(54, TNL_READ | TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	handle_a = res_a.handle;
	handle_b = res_b.handle;
	EQ(p_lock(peer_b, LOCK_B(10, 0, TNL_LK_EXCL), NULL), TNL_OK);
	EQ(p_lock(peer_a, LOCK_A(5, 10, TNL_LK_EXCL), NULL), TNL_LOCK_CONFLICT);
	EQ(p_lock(peer_a, LOCK_A(9, 2, 0), NULL), TNL_LOCK_CONFLICT);
	EQ(p_lock(peer_a, LOCK_A(5, 5, TNL_LK_EXCL), NULL), TNL_OK);
	EQ(p_lock(peer_a, LOCK_A(10, 5, TNL_LK_EXCL), NULL), TNL_OK);
	EQ(p_lock(peer_a, LOCK_A(100, 10, TNL_LK_EXCL), NULL), TNL_OK);
	EQ(p_lock(peer_b, LOCK_B(105, 0, 0), NULL), TNL_LOCK_CONFLICT);
	EQ(p_lock(peer_b, LOCK_B(100, 0, TNL_LK_EXCL), NULL), TNL_OK);
	EQ(p_lock(peer_b, LOCK_B(110, 0, TNL_LK_EXCL), NULL), TNL_OK);
	EQ(p_lock(peer_b, LOCK_B(0, 0, TNL_LK_EXCL), NULL), TNL_OK);
	EQ(p_lock(peer_a, LOCK_A(0, 5, TNL_LK_EXCL), NULL), TNL_OK);
	EQ(p_lock(peer_a, LOCK_A(200, 0, TNL_LK_EXCL), NULL), TNL_OK);
	EQ(p_lock(peer_b, LOCK_B(200, 0, TNL_LK_EXCL), NULL), TNL_OK);
	/* The second file checks the last byte and UINT64_MAX as a length. */
	req = oreq(55, TNL_READ | TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	handle_a = res_a.handle;
	handle_b = res_b.handle;
	EQ(p_lock(peer_a, LOCK_A(0, top, TNL_LK_EXCL), NULL), TNL_OK);
	EQ(p_lock(peer_b, LOCK_B(top, 1, TNL_LK_EXCL), NULL), TNL_OK);
	EQ(p_lock(peer_b, LOCK_B(top - 1, 1, 0), NULL), TNL_LOCK_CONFLICT);
	EQ(p_lock(peer_a, LOCK_A(top, 1, 0), NULL), TNL_LOCK_CONFLICT);
	/* The third file checks offset and length sums past 2^64 - 1. */
	req = oreq(56, TNL_READ | TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	handle_a = res_a.handle;
	EQ(p_lock(peer_a, LOCK_A(1, top, TNL_LK_EXCL), NULL), TNL_OK);
	EQ(p_unlock(peer_a, LOCK_A(1, top, TNL_LK_EXCL)), TNL_OK);
	EQ(p_lock(peer_a, LOCK_A(half, half, TNL_LK_EXCL), NULL), TNL_OK);
	EQ(p_unlock(peer_a, LOCK_A(half, half, TNL_LK_EXCL)), TNL_OK);
	EQ(p_lock(peer_a, LOCK_A(2, top, TNL_LK_EXCL), NULL), TNL_RANGE);
	EQ(p_lock(peer_a, LOCK_A(top, 2, 0), NULL), TNL_RANGE);
	EQ(p_lock(peer_a, LOCK_A(1ull << 40, top, TNL_LK_EXCL), NULL), TNL_RANGE);
	EQ(p_lock(peer_a, LOCK_A(300, 0, T_LK_POSIX), NULL), TNL_INVALID);
	EQ(p_lock(peer_a, LOCK_A(half, half, TNL_LK_EXCL | T_LK_POSIX), NULL), TNL_RANGE);
	EQ(p_lock(peer_a, LOCK_A(top - 5, 6, T_LK_POSIX), NULL), TNL_RANGE);
	EQ(p_lock(peer_a, LOCK_A(top - 5, 5, T_LK_POSIX), NULL), TNL_OK);
	EQ(p_unlock(peer_a, LOCK_A(top - 5, 5, T_LK_POSIX)), TNL_OK);
	/* The fourth file checks a POSIX lock to the end against Windows
	 * locks. */
	req = oreq(57, TNL_READ | TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	handle_a = res_a.handle;
	handle_b = res_b.handle;
	EQ(p_lock(peer_a, LOCK_A(1000, top, TNL_LK_EXCL | T_LK_POSIX), NULL), TNL_OK);
	EQ(p_lock(peer_b, LOCK_B(top, 1, 0), NULL), TNL_LOCK_CONFLICT);
	EQ(p_lock(peer_b, LOCK_B(half, 1, T_LK_POSIX), NULL), TNL_LOCK_CONFLICT);
	EQ(p_lock(peer_b, LOCK_B(999, 1, TNL_LK_EXCL), NULL), TNL_OK);
	EQ(p_lock(peer_b, LOCK_B(1000, 0, TNL_LK_EXCL), NULL), TNL_OK);
	EQ(p_lock(peer_b, LOCK_B(1001, 0, TNL_LK_EXCL), NULL), TNL_LOCK_CONFLICT);
#undef LOCK_A
#undef LOCK_B
}

/* S7.3 (MS-FSA 2.1.4.10): an owner's own locks block only its exclusive
 * requests. */
void t_lock_own(void)
{
	struct peer *peer_a = start();
	treq req = oreq(58, TNL_READ | TNL_WRITE, SHARE_ALL);
	tnl_open_res res_a;
	tnl_lock_req lock;

	if (peer_a == NULL)
		return;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	lock = lk(res_a.handle, 0, 10, 0);
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	lock = lk(res_a.handle, 5, 5, TNL_LK_EXCL);
	EQ(p_lock(peer_a, &lock, NULL), TNL_LOCK_CONFLICT);
	lock = lk(res_a.handle, 20, 10, TNL_LK_EXCL);
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	lock = lk(res_a.handle, 20, 10, 0);
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	lock = lk(res_a.handle, 25, 1, TNL_LK_EXCL);
	EQ(p_lock(peer_a, &lock, NULL), TNL_LOCK_CONFLICT);
	lock = lk(res_a.handle, 20, 10, 0);
	lock.owner = 99;
	EQ(p_lock(peer_a, &lock, NULL), TNL_LOCK_CONFLICT);
	lock = lk(res_a.handle, 0, 10, 0);
	lock.owner = 99;
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	lock = lk(res_a.handle, 0, 1, TNL_LK_EXCL);
	lock.owner = 99;
	EQ(p_lock(peer_a, &lock, NULL), TNL_LOCK_CONFLICT);
}

/* S7.4 (MS-FSA 2.1.5.9): an unlock removes the exclusive entry first, and
 * then the newest. */
void t_unlock_order(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req = oreq(59, TNL_READ | TNL_WRITE, SHARE_ALL);
	tnl_open_res res_a, res_b;
	tnl_lock_req lock_a, lock_b;

	if (peer_a == NULL || peer_b == NULL)
		return;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	lock_a = lk(res_a.handle, 0, 10, TNL_LK_EXCL);
	EQ(p_lock(peer_a, &lock_a, NULL), TNL_OK);
	lock_a.flags = 0;
	EQ(p_lock(peer_a, &lock_a, NULL), TNL_OK);
	EQ(p_lock(peer_a, &lock_a, NULL), TNL_OK);
	EQ(p_unlock(peer_a, &lock_a), TNL_OK);
	EQ(p_io_check(peer_b, res_b.handle, res_b.handle, 0, 10, 0), TNL_OK);
	lock_b = lk(res_b.handle, 0, 10, 0);
	EQ(p_lock(peer_b, &lock_b, NULL), TNL_OK);
	EQ(p_unlock(peer_b, &lock_b), TNL_OK);
	EQ(p_unlock(peer_a, &lock_a), TNL_OK);
	EQ(p_io_check(peer_b, res_b.handle, res_b.handle, 0, 10, 1), TNL_LOCK_CONFLICT);
	EQ(p_unlock(peer_a, &lock_a), TNL_OK);
	EQ(p_unlock(peer_a, &lock_a), TNL_NOT_LOCKED);
	lock_b.flags = TNL_LK_EXCL;
	EQ(p_lock(peer_b, &lock_b, NULL), TNL_OK);
}

/* S7.7 (RFC 8881 18.10.2, 18.11.4): a conflict describes the lock in the
 * way, and TNL_LK_MINE marks one of the caller's process. */
void t_lock_conflict(void)
{
	struct peer *peer_a = start(), *peer_b = start(), *peer_c = start();
	treq req = oreq(60, TNL_READ | TNL_WRITE, SHARE_ALL);
	tnl_open_res res_a, res_b;
	tnl_lock_req lock, conflict;
	tnl_fileid file = fid(60), file61 = fid(61);
	tnl_file_info file_info;
	uint64_t token = 0;

	if (peer_a == NULL || peer_b == NULL || peer_c == NULL)
		return;
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	lock = lk(res_a.handle, 10, 10, TNL_LK_EXCL);
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	lock = lk(res_b.handle, 15, 1, TNL_LK_EXCL);
	EQ(p_lock_cf(peer_b, &lock, &token, &conflict), TNL_LOCK_CONFLICT);
	EQ(conflict.off, 10);
	EQ(conflict.len, 10);
	EQ(conflict.flags & (TNL_LK_EXCL | TNL_LK_MINE), TNL_LK_EXCL);
	EQ(conflict.owner, res_a.handle);
	EQ(conflict.handle, 0);
	lock = lk(res_b.handle, 15, 1, 0);
	EQ(p_lock_test(peer_b, &lock, &conflict), TNL_LOCK_CONFLICT);
	EQ(conflict.flags & (TNL_LK_EXCL | TNL_LK_MINE), TNL_LK_EXCL);
	EQ(conflict.owner, res_a.handle);
	lock = lk(res_a.handle, 12, 1, 0);
	lock.owner = 99;
	EQ(p_lock_test(peer_a, &lock, &conflict), TNL_LOCK_CONFLICT);
	EQ(conflict.off, 10);
	EQ(conflict.flags & (TNL_LK_EXCL | TNL_LK_MINE), TNL_LK_EXCL | TNL_LK_MINE);
	EQ(conflict.owner, res_a.handle);
	lock.flags = TNL_LK_EXCL;
	EQ(p_lock_cf(peer_a, &lock, &token, &conflict), TNL_LOCK_CONFLICT);
	EQ(conflict.flags & (TNL_LK_EXCL | TNL_LK_MINE), TNL_LK_EXCL | TNL_LK_MINE);
	EQ(conflict.owner, res_a.handle);
	/* tnl_lock_test_file() needs no open and ignores req->handle. */
	lock = lk(12345, 15, 1, TNL_LK_EXCL);
	lock.owner = 5;
	EQ(p_lock_test_file(peer_c, &file, &lock, &conflict), TNL_LOCK_CONFLICT);
	EQ(conflict.off, 10);
	EQ(conflict.len, 10);
	EQ(conflict.flags & (TNL_LK_EXCL | TNL_LK_MINE), TNL_LK_EXCL);
	EQ(conflict.owner, res_a.handle);
	EQ(conflict.handle, 0);
	lock = lk(0, 30, 10, TNL_LK_EXCL);
	EQ(p_lock_test_file(peer_c, &file, &lock, &conflict), TNL_OK);
	lock = lk(0, 12, 1, 0);
	lock.owner = res_a.handle;
	EQ(p_lock_test_file(peer_a, &file, &lock, &conflict), TNL_OK);
	lock.flags = TNL_LK_EXCL;
	EQ(p_lock_test_file(peer_a, &file, &lock, &conflict), TNL_LOCK_CONFLICT);
	EQ(conflict.flags & TNL_LK_MINE, TNL_LK_MINE);
	lock = (tnl_lock_req){ .handle = res_a.handle, .owner = 7, .off = 100,
			       .len = 10, .flags = TNL_LK_EXCL | T_LK_POSIX };
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	lock.handle = 0;
	EQ(p_lock_test_file(peer_a, &file, &lock, &conflict), TNL_OK);
	lock.owner = 8;
	lock.flags = T_LK_POSIX;
	EQ(p_lock_test_file(peer_a, &file, &lock, &conflict), TNL_LOCK_CONFLICT);
	EQ(conflict.off, 100);
	EQ(conflict.len, 10);
	EQ(conflict.flags & (TNL_LK_EXCL | TNL_LK_MINE), TNL_LK_EXCL | TNL_LK_MINE);
	EQ(conflict.owner, 7);
	EQ(p_lock_test_file(peer_c, &file, &lock, &conflict), TNL_LOCK_CONFLICT);
	EQ(conflict.flags & TNL_LK_MINE, 0);
	EQ(p_lock_test_file(peer_c, &file61, &lock, &conflict), TNL_OK);
	EQ(p_file_info(peer_c, &file61, &file_info), TNL_NOT_FOUND);
}

/* S7.6, S4.7, S4.9 (MS-FSA 2.1.5.8, MS-SMB2 3.3.1.4, RFC 8881 18.10.4): a lock
 * breaks as TNL_BREAK_DATA does. It goes on past a break of read caching or
 * of read and handle caching, and waits for a recall. */
void t_lock_break(void)
{
	struct peer *peer_a = start(), *peer_b = start(), *peer_c = start();
	treq req;
	tnl_open_res res_a, res_b, res_c;
	tnl_lock_req lock;
	tnl_event event;
	tnl_fileid file = fid(64);
	tnl_file_info file_info;
	uint64_t token = 0;

	if (peer_a == NULL || peer_b == NULL || peer_c == NULL)
		return;
	req = lreq(62, TNL_READ, SHARE_ALL, 1, TNL_CACHE_READ);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req = oreq(62, TNL_READ | TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	lock = lk(res_b.handle, 0, 10, TNL_LK_EXCL);
	EQ(p_lock(peer_b, &lock, &token), TNL_OK);
	EXPECT(wait_break(peer_a, 62, &event, 2000), "no break");
	EQ(event.from, TNL_CACHE_READ);
	EQ(event.to, 0);
	EQ(event.flags & TNL_EVF_ACK, 0);
	/* A shared POSIX lock breaks read and handle caching. */
	req = lreq(63, TNL_READ, SHARE_ALL, 1, CACHE_READ_HANDLE);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req = oreq(63, TNL_READ | TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	lock = lk(res_b.handle, 0, 10, T_LK_POSIX);
	EQ(p_lock(peer_b, &lock, &token), TNL_OK);
	EXPECT(wait_break(peer_a, 63, &event, 2000), "no break");
	EQ(event.from, CACHE_READ_HANDLE);
	EQ(event.to, 0);
	EQ(event.flags & TNL_EVF_ACK, TNL_EVF_ACK);
	EQ(ack(peer_a, 63, 1, 0), TNL_OK);
	req = lreq(64, TNL_READ, SHARE_ALL, 3, TNL_CACHE_READ);
	req.flags = T_RECALL;
	EQ(p_open(peer_c, 0, &req, &res_c), TNL_OK);
	req = oreq(64, TNL_READ, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	lock = lk(res_b.handle, 0, 10, TNL_LK_EXCL);
	EQ(p_lock(peer_b, &lock, &token), TNL_BREAK_PENDING);
	EXPECT(token != 0, "no token");
	EQ(p_file_info(peer_b, &file, &file_info), TNL_OK);
	EQ(file_info.locks, 0);
	EXPECT(wait_break(peer_c, 64, &event, 2000), "no recall");
	EQ(event.to, 0);
	EQ(ack(peer_c, 64, 3, 0), TNL_OK);
	EXPECT(wait_retry(peer_b, token, 2000), "no retry");
	EQ(p_lock(peer_b, &lock, &token), TNL_OK);
	EQ(p_file_info(peer_b, &file, &file_info), TNL_OK);
	EQ(file_info.locks, 1);
	req = lreq(65, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	lock = lk(res_a.handle, 0, 10, TNL_LK_EXCL);
	EQ(p_lock(peer_a, &lock, &token), TNL_OK);
	EXPECT(no_break(peer_a, 65, 200), "the own grant was broken");
}

/*
 * S4.4, S7.6 (MS-FSA 2.1.5.18, 2.1.5.8): a lock that starts at or beyond the
 * allocation size keeps no shared grant away and breaks no lease. Without
 * TNL_OPEN_ALLOC or TNL_LK_ALLOC every lock counts.
 */
void t_lock_alloc(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req;
	tnl_open_res res_a, res_b, res_b2;
	tnl_lock_req lock;
	tnl_event event;

	if (peer_a == NULL || peer_b == NULL)
		return;
	/* In lock2 the file is empty, so A's lock on byte 0 lies beyond it. */
	req = lreq(140, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, CACHE_ALL);
	lock = lk(res_a.handle, 0, 1, TNL_LK_EXCL | TNL_LK_ALLOC);
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	req = lreq(140, TNL_READ | TNL_WRITE, SHARE_ALL, 2, CACHE_ALL);
	req.flags = TNL_OPEN_ALLOC;
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_a, 140, &event, 2000), "no break");
	EQ(event.to, CACHE_READ_HANDLE);
	EQ(ack(peer_a, 140, 1, CACHE_READ_HANDLE), TNL_OK);
	EQ(open_until(peer_b, &req, &res_b, TNL_OK, 2000), TNL_OK);
	EQ(res_b.granted, CACHE_READ_HANDLE);
	req = lreq(140, TNL_READ, SHARE_ALL, 3, TNL_CACHE_READ);
	EQ(p_open(peer_b, 0, &req, &res_b2), TNL_OK);
	EQ(res_b2.granted, 0);
	req = lreq(140, TNL_READ, SHARE_ALL, 4, TNL_CACHE_READ);
	req.flags = TNL_OPEN_ALLOC;
	req.alloc_size = 4096;
	EQ(p_open(peer_b, 0, &req, &res_b2), TNL_OK);
	EQ(res_b2.granted, 0);
	/* In lock3 an overwrite leaves the file empty, so the lock stops
	 * counting. */
	req = lreq(141, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	lock = lk(res_a.handle, 0, 1, TNL_LK_EXCL | TNL_LK_ALLOC);
	lock.alloc_size = 4096;
	EQ(p_lock(peer_a, &lock, NULL), TNL_OK);
	req = lreq(141, TNL_READ | TNL_WRITE, SHARE_ALL, 2, CACHE_ALL);
	req.flags = TNL_OPEN_TRUNCATE | TNL_OPEN_ALLOC;
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_BREAK_PENDING);
	EXPECT(wait_break(peer_a, 141, &event, 2000), "no break");
	EQ(event.to, 0);
	EQ(ack(peer_a, 141, 1, 0), TNL_OK);
	EQ(open_until(peer_b, &req, &res_b, TNL_OK, 2000), TNL_OK);
	EQ(res_b.granted, CACHE_READ_HANDLE);
	/* S7.6: only a lock below the allocation size breaks a lease. */
	req = lreq(142, TNL_READ, SHARE_ALL, 1, TNL_CACHE_READ);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	EQ(res_a.granted, TNL_CACHE_READ);
	req = oreq(142, TNL_READ | TNL_WRITE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req, &res_b), TNL_OK);
	lock = lk(res_b.handle, 100, 10, TNL_LK_EXCL | TNL_LK_ALLOC);
	lock.alloc_size = 100;
	EQ(p_lock(peer_b, &lock, NULL), TNL_OK);
	EXPECT(no_break(peer_a, 142, 100), "a lock beyond the allocation broke read caching");
	lock = lk(res_b.handle, 10, 10, TNL_LK_EXCL | TNL_LK_ALLOC);
	lock.alloc_size = 100;
	EQ(p_lock(peer_b, &lock, NULL), TNL_OK);
	EXPECT(wait_break(peer_a, 142, &event, 2000), "a lock below it broke nothing");
	EQ(event.to, 0);
}
