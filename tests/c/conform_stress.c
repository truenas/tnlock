/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* tnl_conform's tests of concurrency, kills and event bursts (S1.6, S3.2,
 * S7.3, S9). */
#define _GNU_SOURCE
#include <string.h>
#include <unistd.h>

#include "conform.h"

static void stress_run(int kinds[], int count, int ms)
{
	struct peer *workers[16];
	struct stress_res res[16];
	uint64_t wins[3] = { 0 }, refused[3] = { 0 }, ops = 0;
	int used[3] = { 0 };

	for (int i = 0; i < count; i++) {
		workers[i] = start();
		if (workers[i] == NULL)
			return;
	}
	for (int i = 0; i < count; i++) {
		struct stress_args args = {
			.kind = kinds[i], .ms = ms,
			.seed = 0x9e3779b9u * (uint32_t)(i + 1), .k = i,
		};

		p_stress_start(workers[i], &args);
	}
	for (int i = 0; i < count; i++) {
		EQ(p_stress_wait(workers[i], &res[i], ms + 20000), 0);
		EQ(res[i].violations, 0);
		EXPECT(res[i].errors == 0, "peer %d: %llu errors, first %d at "
		       "step %d", i, (unsigned long long)res[i].errors,
		       res[i].first_err, res[i].first_step);
		wins[kinds[i]] += res[i].wins;
		refused[kinds[i]] += res[i].refused;
		used[kinds[i]] = 1;
		ops += res[i].ops;
	}
	/* Each kind must make progress, so some opens or locks get through and
	 * some are refused. */
	for (int kind = 0; kind < 3; kind++) {
		if (!used[kind])
			continue;
		EXPECT(wins[kind] > 0, "kind %d never won", kind);
		EXPECT(refused[kind] > 0, "kind %d was never refused", kind);
	}
	fprintf(stderr, "    %llu operations\n", (unsigned long long)ops);
}

/* S3.2, S7.3: exclusive opens and locks stay exclusive under
 * concurrency. */
void t_stress_excl(void)
{
	int kinds[8] = { S_EXCL_OPEN, S_EXCL_OPEN, S_EXCL_OPEN, S_EXCL_OPEN,
			 S_EXCL_LOCK, S_EXCL_LOCK, S_EXCL_LOCK, S_EXCL_LOCK };

	stress_run(kinds, 8, 1500);
}

/* S2.2, S3.2, S7.3, S7.8: random opens, locks and checks leave no state. */
void t_stress_mixed(void)
{
	int kinds[8] = { S_MIXED, S_MIXED, S_MIXED, S_MIXED,
			 S_MIXED, S_MIXED, S_MIXED, S_MIXED };
	struct peer *checker;
	tnl_file_info file_info;

	stress_run(kinds, 8, 1500);
	checker = start();
	if (checker == NULL)
		return;
	for (uint64_t i = 0; i < 4; i++) {
		tnl_fileid file = { .fsid = 8, .ino = i };

		EQ(p_file_info(checker, &file, &file_info), TNL_NOT_FOUND);
	}
}

/* S1.5, S1.6: kills at random moments wedge nothing and leave no state. */
void t_kill_storm(void)
{
	enum { NWORKERS = 8 };
	struct peer *workers[NWORKERS];
	int id[NWORKERS], next = 0, kills = 0;
	struct stress_res res;
	uint64_t end, violations = 0, errors = 0, wins[2] = { 0 };
	uint32_t seed = 12345;
	treq req1 = { .file = { 7, 1 }, .access = TNL_WRITE, .share = 0 };
	treq req2 = { .file = { 7, 2 }, .access = TNL_READ | TNL_WRITE,
			    .share = SHARE_ALL };
	tnl_open_res res1, res2;
	tnl_lock_req lock;
	tnl_fileid file1 = { .fsid = 7, .ino = 1 };
	tnl_file_info file_info;
	struct peer *checker, *witness;
	int status;

	/* The witness stays attached, so no variant can clean up by starting
	 * afresh. */
	witness = start();
	if (witness == NULL)
		return;
	for (int i = 0; i < NWORKERS; i++) {
		struct stress_args args = { .kind = i & 1, .ms = 2500,
					    .seed = (uint32_t)i + 1, .k = next,
					    .hold_us = 20 };

		workers[i] = start();
		if (workers[i] == NULL)
			return;
		id[i] = next++;
		p_stress_start(workers[i], &args);
	}
	end = now_ms() + 2000;
	while (now_ms() < end) {
		int i;
		struct stress_args args;

		sleep_ms(50 + (int)((seed = seed * 1103515245u + 12345u) %
				    100));
		i = (int)((seed >> 8) % NWORKERS);
		peer_mark_dead(id[i]);
		peer_kill(workers[i]);
		kills++;
		if (npeers >= (int)(sizeof(peers) / sizeof(peers[0])) - 2)
			break;
		workers[i] = start();
		if (workers[i] == NULL)
			break;
		id[i] = next++;
		args = (struct stress_args){ .kind = i & 1, .ms = 800,
					     .seed = seed, .k = id[i],
					     .hold_us = 20 };
		p_stress_start(workers[i], &args);
	}
	for (int i = 0; i < NWORKERS; i++) {
		if (p_stress_wait(workers[i], &res, 20000) != 0)
			continue;
		violations += res.violations;
		errors += res.errors;
		wins[i & 1] += res.wins;
		if (res.errors)
			fprintf(stderr, "  peer: %llu errors, first %d at "
				"step %d\n", (unsigned long long)res.errors,
				res.first_err, res.first_step);
	}
	EQ(violations, 0);
	EQ(errors, 0);
	EXPECT(wins[0] > 0 && wins[1] > 0, "no progress: %llu exclusive "
	       "opens, %llu exclusive locks", (unsigned long long)wins[0],
	       (unsigned long long)wins[1]);
	fprintf(stderr, "    %d kills\n", kills);
	for (int i = 0; i < NWORKERS; i++)
		peer_stop(workers[i]);
	checker = start();
	if (checker == NULL)
		return;
	EQ(open_until(checker, &req1, &res1, TNL_OK, 2000), TNL_OK);
	EQ(open_until(checker, &req2, &res2, TNL_OK, 2000), TNL_OK);
	lock = lk(res2.handle, 0, 100, TNL_LK_EXCL);
	WAIT_UNTIL(2000, (status = p_lock(checker, &lock, NULL)) == TNL_OK);
	EQ(status, TNL_OK);
	EQ(p_close(checker, 0, res1.handle, NULL), TNL_OK);
	EQ(p_close(checker, 0, res2.handle, NULL), TNL_OK);
	WAIT_UNTIL(2000, (status = p_file_info(checker, &file1, &file_info)) == TNL_NOT_FOUND);
	EQ(status, TNL_NOT_FOUND);
}

enum { BURST = 200, BURST_INO = 1000 };

/* Reads `remote`'s events until none come for quiet_ms, and counts the breaks and
 * retries. */
static void drain_events(struct peer *remote, int quiet_ms, int *breaks, int *acks,
			 const uint64_t *tokens, int ntokens, int *got)
{
	tnl_event events[16];
	int count;

	while ((count = p_events(remote, 0, events, 16, quiet_ms)) > 0) {
		for (int i = 0; i < count; i++) {
			uint64_t which = events[i].file.ino - BURST_INO;

			if (events[i].type == TNL_EV_BREAK && breaks != NULL &&
			    events[i].file.fsid == 100 && which < BURST) {
				breaks[which]++;
				if (events[i].flags & TNL_EVF_ACK)
					acks[which]++;
			}
			if (events[i].type != TNL_EV_RETRY || got == NULL)
				continue;
			for (int j = 0; j < ntokens; j++)
				if (tokens[j] == events[i].token)
					got[j] = 1;
		}
	}
}

/* S9.3, S9.4: no break and no retry is lost in a burst on many files. */
void t_event_burst(void)
{
	struct peer *holder = start(), *opener = start();
	static uint64_t tokens[BURST];
	static int breaks[BURST], acks[BURST], got[BURST];
	tnl_open_res res;
	tnl_key client1 = ckey(1), lease1 = lkey(1);
	int opened = 0, pending = 0, broken = 0, ack_asked = 0, acked = 0, retried = 0;

	if (holder == NULL || opener == NULL)
		return;
	memset(breaks, 0, sizeof(breaks));
	memset(acks, 0, sizeof(acks));
	memset(got, 0, sizeof(got));
	for (int i = 0; i < BURST; i++) {
		treq req = lreq(BURST_INO + (uint64_t)i,
				      TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);

		opened += p_open(holder, 0, &req, &res) == TNL_OK;
	}
	EQ(opened, BURST);
	for (int i = 0; i < BURST; i++) {
		treq req = lreq(BURST_INO + (uint64_t)i, TNL_READ, SHARE_ALL, 2,
				      TNL_CACHE_READ);

		pending += p_open(opener, 0, &req, &res) == TNL_BREAK_PENDING;
		tokens[i] = res.token;
	}
	EQ(pending, BURST);
	drain_events(holder, 300, breaks, acks, NULL, 0, NULL);
	for (int i = 0; i < BURST; i++) {
		tnl_fileid file = fid(BURST_INO + (uint64_t)i);

		broken += breaks[i] > 0;
		ack_asked += acks[i] > 0;
		acked += p_break_ack(holder, &file, &client1, &lease1, CACHE_READ_HANDLE) == TNL_OK;
	}
	EQ(broken, BURST);
	EQ(ack_asked, BURST);
	EQ(acked, BURST);
	drain_events(opener, 300, NULL, NULL, tokens, BURST, got);
	for (int i = 0; i < BURST; i++)
		retried += got[i];
	EQ(retried, BURST);
}

/* S9.3, S9.4: each of 20 waits of one context on one file gets a retry. */
void t_waiters_one_file(void)
{
	enum { NWAITS = 20 };
	struct peer *holder = start(), *opener = start();
	treq holder_req = lreq(70, TNL_READ | TNL_WRITE, SHARE_ALL, 1, CACHE_ALL);
	treq opener_req = lreq(70, TNL_READ, SHARE_ALL, 2, TNL_CACHE_READ);
	tnl_open_res res;
	tnl_fileid file = fid(70);
	tnl_key client1 = ckey(1), lease1 = lkey(1);
	uint64_t tokens[NWAITS];
	int got[NWAITS] = { 0 }, pending = 0, retried = 0;

	if (holder == NULL || opener == NULL)
		return;
	EQ(p_open(holder, 0, &holder_req, &res), TNL_OK);
	for (int i = 0; i < NWAITS; i++) {
		pending += p_open(opener, 0, &opener_req, &res) == TNL_BREAK_PENDING;
		tokens[i] = res.token;
	}
	EQ(pending, NWAITS);
	EXPECT(wait_event(holder, TNL_EV_BREAK, NULL, 2000), "no break event");
	EQ(p_break_ack(holder, &file, &client1, &lease1, CACHE_READ_HANDLE), TNL_OK);
	drain_events(opener, 300, NULL, NULL, tokens, NWAITS, got);
	for (int i = 0; i < NWAITS; i++)
		retried += got[i];
	EQ(retried, NWAITS);
}

/* S9.1, S9.4: one tnl_break_read() wakes the event fds of 40 processes. */
void t_break_many_ctx(void)
{
	enum { NREADERS = 40 };
	struct peer *readers[NREADERS], *writer = start();
	treq writer_req = oreq(80, TNL_READ | TNL_WRITE, SHARE_ALL);
	tnl_open_res res;
	tnl_event events[16];
	int opened = 0, ready = 0, broken = 0;

	/* A ring into another process needs CAP_SYS_PTRACE (bell.rs). Without
	 * it the events still queue, but no ring wakes the readers. */
	if (geteuid() != 0) {
		skip("a doorbell ring into another process needs root "
		     "(CAP_SYS_PTRACE)");
		return;
	}
	if (writer == NULL)
		return;
	for (int i = 0; i < NREADERS; i++) {
		treq req = lreq(80, TNL_READ, SHARE_ALL, 10 + (uint64_t)i,
				      TNL_CACHE_READ);

		readers[i] = start();
		if (readers[i] == NULL)
			return;
		opened += p_open(readers[i], 0, &req, &res) == TNL_OK &&
		       res.granted == TNL_CACHE_READ;
		EQ(p_poll_fd(readers[i], 0), 0);
	}
	EQ(opened, NREADERS);
	EQ(p_open(writer, 0, &writer_req, &res), TNL_OK);
	EQ(p_break_read(writer, res.handle, NULL), TNL_OK);
	for (int i = 0; i < NREADERS; i++) {
		int count;

		ready += p_poll_fd(readers[i], 2000) == 1;
		count = p_events(readers[i], 0, events, 16, 0);
		broken += count >= 1 && events[0].type == TNL_EV_BREAK && events[0].to == 0;
	}
	EQ(ready, NREADERS);
	EQ(broken, NREADERS);
}

/* S9.4: unread breaks of a grant replace each other, while another key's
 * break stays. */
void t_event_replace(void)
{
	struct peer *holder = start(), *writer = start();
	treq lease1_req = lreq(31, TNL_READ, SHARE_ALL, 1, TNL_CACHE_READ);
	treq writer_req = oreq(31, TNL_READ | TNL_WRITE, SHARE_ALL);
	treq lease2_req = lreq(31, TNL_READ, SHARE_ALL, 2, TNL_CACHE_READ);
	tnl_open_res lease1_res, writer_res, lease2_res;
	tnl_event events[16];
	uint32_t epoch = 0;
	int count, broken = 0;

	if (holder == NULL || writer == NULL)
		return;
	EQ(p_open(writer, 0, &writer_req, &writer_res), TNL_OK);
	EQ(p_open(holder, 0, &lease2_req, &lease2_res), TNL_OK);
	for (int i = 0; i < 300; i++) {
		EQ(p_open(holder, 0, &lease1_req, &lease1_res), TNL_OK);
		EQ(lease1_res.granted, TNL_CACHE_READ);
		EQ(p_break_read(writer, writer_res.handle, NULL), TNL_OK);
		/* The write is done, so its hold ends (S4.11). */
		EQ(p_break_end(writer, writer_res.handle), TNL_OK);
		epoch = lease1_res.epoch + 1;
	}
	count = p_events(holder, 0, events, 16, 200);
	EQ(count, 2);
	for (int i = 0; i < count; i++) {
		EQ(events[i].type, TNL_EV_BREAK);
		EQ(events[i].from, TNL_CACHE_READ);
		EQ(events[i].to, 0);
		EQ(events[i].flags, 0);
		if (events[i].lease.lo == 1) {
			EQ(events[i].epoch, epoch);
			broken++;
		} else {
			EQ(events[i].lease.lo, 2);
			EQ(events[i].epoch, lease2_res.epoch + 1);
		}
	}
	EQ(broken, 1);
	EQ(p_events(holder, 0, events, 16, 50), 0);
}
