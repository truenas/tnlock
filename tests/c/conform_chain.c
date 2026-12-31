/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * tnl_conform's tests of breaks that follow one another: a break that an
 * ack starts again (S4.5, S4.9), and the grants that a break of another
 * key keeps back (S4.4).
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

/* The key's grant on ino as an attribute open reads it: its state, and
 * whether it is in a break. */
static void expect_grant(struct peer *proc, uint64_t ino, uint64_t key, uint32_t state,
			 uint32_t breaking)
{
	tnl_open_res res;

	EQ(probe(proc, ino, key, &res), TNL_OK);
	EQ(res.granted, state);
	EQ(res.flags & TNL_OPEN_RES_BREAKING, breaking);
}

/* S4.5, S4.9 (MS-FSA 2.1.4.12, 2.1.5.19; MS-SMB2 3.3.4.7 <249>): two opens
 * wait while a lease breaks from read, write and handle caching. One of
 * them overwrites, which lowers the break's target to none. The ack of read
 * and handle caching then breaks the lease to read caching, and the ack of
 * read caching breaks it to none with no ack. Both breaks keep the epoch of
 * the first, and both opens wait until the last one. */
void t_opens_wait_through_a_break_that_an_ack_starts_again(void)
{
	struct peer *holder = start(), *opener = start(), *writer = start();
	tnl_open_req req, all, overwrite;
	tnl_open_res res, res_all, res_over;
	tnl_event event;
	uint32_t epoch;

	if (holder == NULL || opener == NULL || writer == NULL)
		return;
	req = smb2(3100, ACC_READ_WRITE, OPLOCK_LEASE, 1, CACHE_ALL);
	EQ(p_open_t(holder, 0, &req, &res), TNL_OK);
	EQ(res.granted, CACHE_ALL);
	epoch = res.epoch + 1;
	all = smb2(3100, ACC_ALL, OPLOCK_NONE, 2, 0);
	EQ(p_open_t(opener, 0, &all, &res_all), TNL_BREAK_PENDING);
	EXPECT(wait_break(holder, 3100, &event, 2000), "no break");
	EQ(event.from, CACHE_ALL);
	EQ(event.to, CACHE_READ_HANDLE);
	EQ(event.epoch, epoch);
	/* The overwrite lowers the target with no new event, and waits. */
	overwrite = smb2(3100, ACC_ALL, OPLOCK_NONE, 3, 0);
	overwrite.flags = TNL_OPEN_TRUNCATE;
	EQ(p_open_t(writer, 0, &overwrite, &res_over), TNL_BREAK_PENDING);
	EXPECT(no_break(holder, 3100, 100), "a break event for the overwrite");
	/* The ack of read and handle caching breaks handle caching alone. */
	EQ(ack(holder, 3100, 1, CACHE_READ_HANDLE), TNL_OK);
	EXPECT(wait_break(holder, 3100, &event, 2000), "no second break");
	EQ(event.from, CACHE_READ_HANDLE);
	EQ(event.to, TNL_CACHE_READ);
	EQ(event.flags & TNL_EVF_ACK, TNL_EVF_ACK);
	EQ(event.epoch, epoch);
	/* The waiters retry, and wait again. */
	EXPECT(wait_retry(opener, res_all.token, 2000), "no retry of the open");
	EXPECT(wait_retry(writer, res_over.token, 2000), "no retry of the overwrite");
	EQ(p_open_t(opener, 0, &all, &res_all), TNL_BREAK_PENDING);
	EQ(p_open_t(writer, 0, &overwrite, &res_over), TNL_BREAK_PENDING);
	expect_grant(holder, 3100, 1, CACHE_READ_HANDLE, TNL_OPEN_RES_BREAKING);
	EXPECT(no_break(holder, 3100, 100), "a break event for an open of the lease");
	/* The ack of read caching breaks the lease to none with no ack, which
	 * ends the break, and both go on. */
	EQ(ack(holder, 3100, 1, TNL_CACHE_READ), TNL_OK);
	EXPECT(wait_break(holder, 3100, &event, 2000), "no third break");
	EQ(event.from, TNL_CACHE_READ);
	EQ(event.to, 0);
	EQ(event.flags & TNL_EVF_ACK, 0);
	EQ(event.epoch, epoch);
	EXPECT(wait_retry(opener, res_all.token, 2000), "no retry of the open");
	EXPECT(wait_retry(writer, res_over.token, 2000), "no retry of the overwrite");
	EQ(p_open_t(opener, 0, &all, &res_all), TNL_OK);
	EQ(p_open_t(writer, 0, &overwrite, &res_over), TNL_OK);
	EXPECT(no_break(holder, 3100, 100), "a break after the last ack");
}

/* S4.4 (MS-FSA 2.1.5.18.2, 2.1.4.13), S6.3, S6.4: while a lease of another
 * key breaks from read and handle caching to none, a lease asked for with
 * read, write and handle caching gets read and handle caching. The break
 * needs an ack that never comes. The write that began it removed the
 * orphan in its way, and the orphan's reconnect fails. */
void t_read_handle_break_keeps_no_other_key_back(void)
{
	struct peer *client_1 = start(), *client_2 = start();
	tnl_open_req req;
	tnl_open_res res_1a, res;
	tnl_reconnect_res reconnect_res;
	tnl_event event;
	uint64_t token = 0;

	if (client_1 == NULL || client_2 == NULL)
		return;
	req = smb2(3110, ACC_READ_WRITE, OPLOCK_LEASE, 11, CACHE_READ_HANDLE);
	EQ(p_open_t(client_1, 0, &req, &res_1a), TNL_OK);
	EQ(res_1a.granted, CACHE_READ_HANDLE);
	req = smb2(3110, TNL_ACC_READ_DATA, OPLOCK_LEASE, 12, CACHE_READ_HANDLE);
	EQ(p_open_t(client_1, 0, &req, &res), TNL_OK);
	EQ(res.granted, CACHE_READ_HANDLE);
	req = smb2(3110, TNL_ACC_READ_DATA, OPLOCK_LEASE, 2, CACHE_READ_HANDLE);
	req.flags = TNL_OPEN_DURABLE;
	req.cookie = 5;
	EQ(p_open_t(client_2, 0, &req, &res), TNL_OK);
	peer_kill(client_2);
	EXPECT(WAIT_UNTIL(3000, orphans(client_1, 3110) == 1), "no orphan");
	EQ(p_break(client_1, res_1a.handle, TNL_BREAK_DATA, &token), TNL_OK);
	EXPECT(wait_break(client_1, 3110, &event, 2000), "no break");
	EQ(event.lease.lo, lkey(12).lo);
	EQ(event.to, 0);
	EQ(orphans(client_1, 3110), 0);
	memset(&reconnect_res, 0, sizeof(reconnect_res));
	EQ(reconnect(client_1, 2, 5, &reconnect_res), TNL_NOT_FOUND);
	/* L1a goes with its open, and comes back with read and handle caching,
	 * since L1b holds read caching in its break. */
	EQ(p_close(client_1, 0, res_1a.handle, NULL), TNL_OK);
	req = smb2(3110, ACC_READ_WRITE, OPLOCK_LEASE, 11, CACHE_ALL);
	EQ(p_open_t(client_1, 0, &req, &res), TNL_OK);
	EQ(res.granted, CACHE_READ_HANDLE);
	EQ(res.flags, 0);
	expect_grant(client_1, 3110, 12, CACHE_READ_HANDLE, TNL_OPEN_RES_BREAKING);
}
