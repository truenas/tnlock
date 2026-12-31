/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* The checks, request builders and event helpers that tnl_conform's files
 * share. */
#ifndef TNL_CONFORM_H
#define TNL_CONFORM_H

#include <stdint.h>
#include <stdio.h>

#include "peer.h"

extern const char *region_dir;
/* The library under test, as given on the command line. */
extern const char *lib_path;

#define SHARE_ALL (TNL_READ | TNL_WRITE | TNL_DELETE)
#define ACCESS_ALL (TNL_READ | TNL_WRITE | TNL_DELETE)
#define CACHE_ALL (TNL_CACHE_READ | TNL_CACHE_WRITE | TNL_CACHE_HANDLE)
#define CACHE_READ_HANDLE (TNL_CACHE_READ | TNL_CACHE_HANDLE)
#define CACHE_READ_WRITE (TNL_CACHE_READ | TNL_CACHE_WRITE)

extern uint32_t info;
extern int fails;
extern int skips;
extern struct peer peers[64];
extern int npeers;

#define EXPECT(condition, ...)                                                \
	do {                                                                  \
		if (!(condition)) {                                           \
			fails++;                                              \
			fprintf(stderr, "  %s:%d: %s: ", __func__, __LINE__,  \
				#condition);                                  \
			fprintf(stderr, __VA_ARGS__);                         \
			fputc('\n', stderr);                                  \
		}                                                             \
	} while (0)

#define EQ(got, want)                                                         \
	do {                                                                  \
		long long got_ = (long long)(got), want_ = (long long)(want); \
		if (got_ != want_) {                                          \
			fails++;                                              \
			fprintf(stderr, "  %s:%d: %s = %lld, want %lld\n",    \
				__func__, __LINE__, #got, got_, want_);       \
		}                                                             \
	} while (0)

const char *cur_region(void);
void sleep_ms(int ms);

/* Evaluates `condition` every 20 ms until it holds or `ms` milliseconds
 * pass, and gives whether it held. */
#define WAIT_UNTIL(ms, condition)                                             \
	({                                                                    \
		uint64_t wait_end_ = now_ms() + (uint64_t)(ms);               \
		int wait_held_;                                               \
		while (!(wait_held_ = (condition) != 0) &&                    \
		       now_ms() < wait_end_)                                  \
			sleep_ms(20);                                         \
		wait_held_;                                                   \
	})

struct peer *start(void);
/* Marks a part of the test that cannot run here. The test then counts as
 * skipped rather than passed, unless it fails. */
void skip(const char *why);

uint32_t nt(uint32_t mask);
/* These open file {100, ino}, and lreq() uses {key, key} as the client and
 * lease key. The access is as in nt(). */
treq oreq(uint64_t ino, uint32_t access, uint32_t share);
treq lreq(uint64_t ino, uint32_t access, uint32_t share,
		  uint64_t key, uint32_t want);
tnl_fileid fid(uint64_t ino);
tnl_key ckey(uint64_t key);
tnl_key lkey(uint64_t key);
/* A lock request whose owner is the handle. */
tnl_lock_req lk(uint64_t handle, uint64_t off, uint64_t len, uint32_t flags);

/* A wait takes the first match from proc's queue and keeps the other events.
 * It returns 1 if a match came. */
int wait_event(struct peer *proc, uint32_t type, tnl_event *out, int ms);
/* Waits for a TNL_EV_BREAK for {100, ino}. */
int wait_break(struct peer *proc, uint64_t ino, tnl_event *out, int ms);
/* Waits for a TNL_EV_RETRY with the token, or with any token when it is
 * 0. */
int wait_retry(struct peer *proc, uint64_t token, int ms);
/* Reads events for ms milliseconds, and returns 1 if no TNL_EV_BREAK for
 * {100, ino} is queued. */
int no_break(struct peer *proc, uint64_t ino, int ms);
/* Reads events for ms milliseconds and returns the number queued. */
int count_events(struct peer *proc, int ms);

/* These retry the open until it gives `want` or timeout_ms pass, and give
 * the last status. */
int open_until(struct peer *proc, const treq *req, tnl_open_res *res,
	       int want, int timeout_ms);
int open_until_t(struct peer *proc, const tnl_open_req *req, tnl_open_res *res,
		 int want, int timeout_ms);
/* The state, epoch and flags of key's grant on ino, read by an attribute
 * open that changes no grant and breaks none (S3.3, S4.4). */
int probe(struct peer *proc, uint64_t ino, uint64_t key, tnl_open_res *res);
int probe_recall(struct peer *proc, uint64_t ino, uint64_t key,
		 tnl_open_res *res);
/* The number of orphans of ino, which is 0 for a file without state and
 * -1 on an error. */
int orphans(struct peer *proc, uint64_t ino);
/* orphans() after a use of ino that only applies lazy expiries (S3.3,
 * S6.3). */
int orphans_used(struct peer *proc, uint64_t ino);
/* Attaches a context of the test process to the current region. It fails
 * the test with a message and gives NULL when `have` is 0, since the
 * library lacks the calls that `calls` names, or when the attach fails. */
tnl_ctx *own_ctx(int have, const char *calls);
/* orphans() as ctx reads them. */
int ctx_orphans(tnl_ctx *ctx, const tnl_fileid *file);
/* Reads file's orphans through ctx until there are `count` or ms
 * milliseconds pass, and gives the number last read. With `maintain`, a
 * tnl_maintain() between reads ends a dead owner that no call has ended
 * yet. */
int ctx_orphans_until(tnl_ctx *ctx, const tnl_fileid *file, int count, int ms, int maintain);
int same_file(const tnl_fileid *first, const tnl_fileid *second);
int ack(struct peer *proc, uint64_t ino, uint64_t key, uint32_t state);
int release(struct peer *proc, uint64_t ino, uint64_t key, uint32_t state);
int extend(struct peer *proc, uint64_t ino, uint64_t key, uint32_t ms);
int reconnect(struct peer *proc, uint64_t key, uint64_t cookie,
	      tnl_reconnect_res *reconnect_res);

/* conform_open.c: S1, S2, S3, S5, S8, S9, S10 */
void t_attach(void);
void t_unprivileged(void);
void t_dir_modes(void);
void t_foreign_handle(void);
void t_share_matrix(void);
void t_attr_open(void);
void t_invalid(void);
void t_delete_pending(void);
void t_delete_on_close(void);
void t_delete_path(void);
void t_file_waits_for_its_streams(void);
void t_set_delete_break(void);
void t_break_hold(void);
void t_delete_passes(void);
void t_orphan_delete_passes(void);
void t_create_reserves_the_name(void);
void t_dead_creator_frees_the_name(void);
void t_posix_open_holds_back_no_delete(void);
void t_posix_lock_binds_no_io(void);
void t_dir_change_breaks_leases(void);
void t_dir_change_recalls_delegation(void);
void t_open_below_breaks_and_counts(void);
void t_open_below_holds_windows_opens(void);
void t_open_after_a_move_gets_moved(void);
void t_path_moving_meets_holds(void);
void t_path_set_waits_for_a_hold(void);
void t_wait_no_token(void);
void t_owner_end_delete(void);
void t_death_cleanup(void);
void t_detach_cleanup(void);
void t_records(void);
void t_events_fd(void);
void t_fork_stale(void);
void t_fork_liveness(void);
void t_file_info(void);

/* conform_list.c: S10.1, S11 */
void t_names(void);
void t_list_walk(void);
void t_file_lists(void);
void t_rec_list(void);
void t_list_dead_owner(void);
void t_stats(void);
void t_maintain(void);
void t_purge_orphan(void);
void t_proc_list(void);
void t_serve(void);

/* conform_stat.c: S3.1, S3.3, S4.3, S4.4 */
void t_stat_classes(void);
void t_write_caching_next_to_attribute_opens(void);
void t_stat_overwrite(void);

/* conform_kind.c: S3.0, S4.3 for oplocks, S7.1, S7.8 */
void t_kind_invalid(void);
void t_kind_deny(void);
void t_kind_upgrade(void);
void t_kind_io(void);
void t_kind_deleg(void);
void t_kind_local(void);
void t_kind_oplock(void);
void t_kind_locks(void);
void t_courtesy(void);
void t_grace_end(void);
void t_orphan_deleg(void);
void t_open_once(void);
void t_lease_oplock_key(void);
void t_kind_keys(void);
void t_wait_ms(void);

/* conform_attach.c: S1, S9.1, S10 */
void t_attach_full(void);
void t_caps(void);
void t_attach_threads(void);
void t_attach_churn(void);
void t_fork_attach(void);
void t_bell_ids(void);
void t_bell_files(void);
void t_shutdown_only(void);
void t_shutdown_attached(void);
void t_bell_eventfd(void);

/* conform_grant.c: S4 */
void t_grant_basic(void);
void t_grant_limits(void);
void t_grant_promote(void);
void t_write_caching_break_and_ack(void);
void t_ack_rules(void);
void t_ack_delete_pending(void);
void t_handle_caching_break_ended_by_close(void);
void t_share_conflict_takes_handle_then_write_caching(void);
void t_violation_breaks_handle_caching(void);
void t_break_timeout(void);
void t_break_ms(void);
void t_break_noack(void);
void t_break_read(void);
void t_break_call(void);
void t_break_no_hold(void);
void t_wait_rules(void);
void t_break_lower(void);
void t_opens_wait_out_a_write_caching_break(void);
void t_home_moves(void);

/* conform_recall.c: recall grants (S4.3, S4.8, S4.10) */
void t_recall(void);
void t_recall_outlive(void);
void t_recall_triggers(void);
void t_grant_release(void);
void t_break_extend(void);

/* conform_durable.c: S6 */
void t_orphan_purge(void);
void t_orphan_purge_ops(void);
void t_orphan_violation(void);
void t_orphan_which(void);
void t_durable_open_in_a_break_closes(void);
void t_reconnect(void);
void t_no_handle(void);
void t_owner_data(void);
void t_reconnect_owner_data(void);
void t_reconnect_breaking(void);
void t_orphan_expiry(void);
void t_orphan_locks(void);
void t_durable_open_in_a_break_makes_no_orphan(void);
void t_orphan_break_close(void);
void t_persist(void);

/* conform_chain.c: S4.4, S4.5, S4.9 */
void t_opens_wait_through_a_break_that_an_ack_starts_again(void);
void t_read_handle_break_keeps_no_other_key_back(void);

/* conform_orphan.c: S4.9, S6.2, S6.3, S6.4 */
void t_close_makes_a_durable_open_an_orphan(void);
void t_cancelled_wait_ends_its_hold(void);
void t_lease_break_goes_to_a_context_of_its_client(void);
void t_unsent_lease_break_purges_the_orphan(void);

/* conform_lock.c: S7 */
void t_locks_windows(void);
void t_locks_posix(void);
void t_posix_handles(void);
void t_io_check(void);
void t_io_own(void);
void t_lock_wait(void);
void t_ranges(void);
void t_lock_own(void);
void t_unlock_order(void);
void t_lock_conflict(void);
void t_lock_break(void);
void t_lock_alloc(void);

/* conform_ident.c: S2.1, the file identity */
void t_ident_recycled(void);
void t_ident_fsid(void);
void t_ident_streams(void);
void t_stream_hash(void);
void t_ident_pad(void);
void t_stream_delete(void);
void t_stream_opens(void);

/* conform_revoke.c: S11.6 */
void t_revoke_grants(void);
void t_revoke_lower(void);
void t_revoke_orphans(void);
void t_revoke_keeps(void);

/* conform_protect.c: S10.8 */
void t_protect_config(void);
void t_protect_keys(void);
/* Serves `tnl_conform <lib.so> --protect <case> <config> <region>`. */
int protect_child(char **argv);

/* conform_stress.c: concurrency and event bursts */
void t_stress_excl(void);
void t_stress_mixed(void);
void t_kill_storm(void);
void t_event_burst(void);
void t_waiters_one_file(void);
void t_break_many_ctx(void);
void t_event_replace(void);

#endif
