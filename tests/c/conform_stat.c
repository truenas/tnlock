/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* tnl_conform's tests of the NT access mask and attribute opens (S3.1,
 * S3.3, S4.4). */
#define _GNU_SOURCE
#include "conform.h"

/*
 * S3.3 (MS-FSA 2.1.4.12, the OPEN case): an open of another key breaks a
 * lease unless its access has no right but READ_ATTRIBUTES,
 * WRITE_ATTRIBUTES, READ_CONTROL and SYNCHRONIZE, and an oplock unless it
 * has no right but READ_ATTRIBUTES, WRITE_ATTRIBUTES and SYNCHRONIZE. Each
 * right of TNL_ACC_VALID is tried alone.
 */
void t_stat_classes(void)
{
	const uint32_t lease_attr = TNL_ACC_READ_ATTRIBUTES | TNL_ACC_WRITE_ATTRIBUTES |
				    TNL_ACC_READ_CONTROL | TNL_ACC_SYNCHRONIZE;
	const uint32_t oplock_attr = lease_attr & ~TNL_ACC_READ_CONTROL;
	struct peer *peer_a = start(), *peer_b = start();
	treq req, req_b;
	tnl_open_res res_a, res_b;
	tnl_event event;
	unsigned bit, n = 0, kind;

	if (peer_a == NULL || peer_b == NULL)
		return;
	for (bit = 0; bit < 32; bit++) {
		uint32_t acc = 1u << bit;

		if ((acc & TNL_ACC_VALID) == 0)
			continue;
		for (kind = 0; kind < 2; kind++) {
			uint64_t ino = 300 + 2 * n + kind;
			int breaks = (acc & ~(kind ? oplock_attr : lease_attr)) != 0;

			req = lreq(ino, 0x1ff, SHARE_ALL, 1, CACHE_ALL);
			req.flags = kind ? T_OPLOCK : 0;
			EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
			EQ(res_a.granted, CACHE_ALL);
			req_b = oreq(ino, 0, SHARE_ALL);
			req_b.access = acc;
			if (breaks) {
				EXPECT(p_open(peer_b, 0, &req_b, &res_b) == TNL_BREAK_PENDING,
				       "access 0x%x kind %u did not wait", acc, kind);
				EXPECT(wait_break(peer_a, ino, &event, 2000),
				       "access 0x%x kind %u broke nothing", acc, kind);
				EQ(event.from, CACHE_ALL);
				/* A lease loses write caching. A batch
				 * oplock goes to Level II (MS-FSA 2.1.4.12:
				 * BreakToTwo). */
				EQ(event.to, kind ? TNL_CACHE_READ : CACHE_READ_HANDLE);
				EQ(ack(peer_a, ino, 1, kind ? TNL_CACHE_READ : CACHE_READ_HANDLE),
				   TNL_OK);
				EQ(open_until(peer_b, &req_b, &res_b, TNL_OK, 2000), TNL_OK);
			} else {
				EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_OK);
				EXPECT(no_break(peer_a, ino, 50),
				       "access 0x%x kind %u broke a grant", acc, kind);
			}
			EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
			EQ(p_close(peer_a, 0, res_a.handle, NULL), TNL_OK);
		}
		n++;
	}
	/* S3.1: rights outside TNL_ACC_VALID are invalid, and generic rights
	 * must be mapped first. */
	req_b = oreq(399, 0, SHARE_ALL);
	req_b.access = 0x10000000;
	EQ(p_open(peer_b, 0, &req_b, NULL), TNL_INVALID);
	req_b.access = 0x02000000;
	EQ(p_open(peer_b, 0, &req_b, NULL), TNL_INVALID);
	/* S3.2: only the data rights count for share modes (MS-FSA
	 * 2.1.5.1.2.2). */
	req = oreq(398, TNL_ACC_EXECUTE | TNL_ACC_WRITE_EA, TNL_WRITE);
	EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
	req_b = oreq(398, 0, SHARE_ALL);
	req_b.access = TNL_ACC_APPEND_DATA;
	EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_OK);
	req_b = oreq(398, TNL_ACC_READ_DATA, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req_b, NULL), TNL_SHARING_VIOLATION);
	req_b = oreq(398, TNL_ACC_DELETE, SHARE_ALL);
	EQ(p_open(peer_b, 0, &req_b, NULL), TNL_SHARING_VIOLATION);
	req_b = oreq(398, TNL_ACC_WRITE_DAC | TNL_ACC_READ_EA, 0);
	EQ(p_open(peer_b, 0, &req_b, NULL), TNL_OK);
	/* Delete on close needs DELETE, not APPEND_DATA (S3.5). */
	req_b = oreq(397, 0, SHARE_ALL);
	req_b.access = TNL_ACC_APPEND_DATA;
	req_b.flags = TNL_OPEN_DELETE_ON_CLOSE;
	EQ(p_open(peer_b, 0, &req_b, NULL), TNL_ACCESS_DENIED);
}

/*
 * S3.3, S4.3, S4.9 (MS-FSA 2.1.5.1.2, 2.1.4.12): an overwrite by an
 * attribute-only open truncates the file, which is a write. It breaks the
 * caching of other keys to none, waits for the ack, and gets its grant
 * after the breaks. The holder of read, write and handle caching, a lease
 * or a batch oplock, acks none. The overwrite asks for all three, and gets
 * read and handle caching because the holder's open remains. For an
 * oplock it gets Level II, which is read caching, since no oplock state
 * has handle caching without write caching (S4.4). Without
 * TNL_OPEN_TRUNCATE the same open breaks nothing.
 */
void t_stat_overwrite(void)
{
	struct peer *peer_a = start(), *peer_b = start();
	treq req, req_b;
	tnl_open_res res_a, res_b;
	tnl_event event;
	unsigned kind;

	if (peer_a == NULL || peer_b == NULL)
		return;
	for (kind = 0; kind < 2; kind++) {
		uint32_t flags = kind ? T_OPLOCK : 0;
		uint64_t ino = 360 + kind, ino2 = 370 + kind;

		req = lreq(ino, 0x1f01ff, SHARE_ALL, 1, CACHE_ALL);
		req.flags = flags;
		EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
		EQ(res_a.granted, CACHE_ALL);
		req_b = lreq(ino, 0x00100180, SHARE_ALL, 2, CACHE_ALL);
		req_b.flags = flags | TNL_OPEN_TRUNCATE;
		EXPECT(p_open(peer_b, 0, &req_b, &res_b) == TNL_BREAK_PENDING,
		       "kind %u: the overwrite did not wait", kind);
		EXPECT(wait_break(peer_a, ino, &event, 2000), "kind %u: no break", kind);
		EQ(event.from, CACHE_ALL);
		EQ(event.to, 0);
		EXPECT(event.flags & TNL_EVF_ACK, "kind %u: no ack asked", kind);
		EQ(ack(peer_a, ino, 1, 0), TNL_OK);
		EQ(open_until(peer_b, &req_b, &res_b, TNL_OK, 2000), TNL_OK);
		EXPECT(res_b.granted == (kind ? TNL_CACHE_READ : CACHE_READ_HANDLE),
		       "kind %u: granted 0x%x after the breaks", kind,
		       res_b.granted);
		EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
		EQ(p_close(peer_a, 0, res_a.handle, NULL), TNL_OK);

		req = lreq(ino2, 0x1f01ff, SHARE_ALL, 1, CACHE_ALL);
		req.flags = flags;
		EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
		EQ(res_a.granted, CACHE_ALL);
		req_b = lreq(ino2, 0x00100180, SHARE_ALL, 2, CACHE_ALL);
		req_b.flags = flags;
		EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_OK);
		EXPECT(no_break(peer_a, ino2, 50),
		       "kind %u: an attribute open broke a grant", kind);
		EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
		EQ(p_close(peer_a, 0, res_a.handle, NULL), TNL_OK);
	}
}

/*
 * S4.4: an open of another key keeps write caching away unless its access
 * has no right but READ_ATTRIBUTES, WRITE_ATTRIBUTES and SYNCHRONIZE, as
 * Windows applies MS-FSA 2.1.5.18.1. An open with READ_CONTROL keeps write
 * caching away, though it breaks no lease (S3.3). A lease limited this way
 * gets read and handle caching, and an oplock gets Level II, which is read
 * caching. Each right of TNL_ACC_VALID is tried alone, and then the three
 * attribute rights together.
 */
void t_write_caching_next_to_attribute_opens(void)
{
	const uint32_t attr = TNL_ACC_READ_ATTRIBUTES | TNL_ACC_WRITE_ATTRIBUTES |
			      TNL_ACC_SYNCHRONIZE;
	struct peer *peer_a = start(), *peer_b = start();
	treq req, req_b;
	tnl_open_res res_a, res_b;
	unsigned bit, n = 0, kind;

	if (peer_a == NULL || peer_b == NULL)
		return;
	/* Bit 32 stands for the three attribute rights together. */
	for (bit = 0; bit <= 32; bit++) {
		uint32_t acc = bit < 32 ? 1u << bit : attr;

		if ((acc & TNL_ACC_VALID) == 0)
			continue;
		for (kind = 0; kind < 2; kind++) {
			uint64_t ino = 400 + 2 * n + kind;
			uint32_t want = CACHE_ALL;

			if (acc & ~attr)
				want = kind ? TNL_CACHE_READ : CACHE_READ_HANDLE;

			req_b = oreq(ino, 0, SHARE_ALL);
			req_b.access = acc;
			EQ(p_open(peer_b, 0, &req_b, &res_b), TNL_OK);
			req = lreq(ino, 0x1f01ff, SHARE_ALL, 1, CACHE_ALL);
			req.flags = kind ? T_OPLOCK : 0;
			EQ(p_open(peer_a, 0, &req, &res_a), TNL_OK);
			EXPECT(res_a.granted == want, "access 0x%x kind %u: granted 0x%x", acc,
			       kind, res_a.granted);
			EXPECT(no_break(peer_a, ino, 20), "access 0x%x kind %u: a break", acc,
			       kind);
			EQ(p_close(peer_a, 0, res_a.handle, NULL), TNL_OK);
			EQ(p_close(peer_b, 0, res_b.handle, NULL), TNL_OK);
		}
		n++;
	}
}
