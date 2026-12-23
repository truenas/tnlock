/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* A peer is a forked process with its own contexts, driven over pipes. */
#ifndef TNL_PEER_H
#define TNL_PEER_H

#include <stdatomic.h>
#include <stdint.h>
#include <sys/types.h>

#include "tnlock.h"
#include "tnlock_iter.h"	/* struct api holds the listing walks too. */
#include "tnlock_private.h"	/* struct api holds the private calls too. */

#define DATUM(bytes, size) ((tnl_datum){ .data = (bytes), .len = (size) })

/*
 * The suite's open request, in the terms that SPEC.md's rules use, which
 * are an NT access mask, share bits, a grant's key and state, and the
 * engine's flags (T_*). to_req() turns it into the typed tnl_open_req that
 * a server would send (SPEC S3.0).
 *   - With T_RECALL it is an NFS4 OPEN. The access's read and write become
 *     READ and WRITE, and the OPEN denies whichever of read and write the
 *     share lacks. A want of read caching asks for a read delegation, and 0
 *     asks for none. Read and write caching asks for any delegation, which
 *     is a write one where the rules allow it. The grant's key is the
 *     client.
 *   - With T_BREAK_HANDLE it is a LOCAL open with TNL_DELETE besides the
 *     access's read and write. It shares read, write and delete, and asks
 *     for no grant.
 *   - Otherwise it is an SMB2 CREATE with the access and the share as they
 *     are. With a lease key, T_OPLOCK asks for the oplock whose state want
 *     names, which is Level II for read caching, exclusive for read and
 *     write caching, and batch for read, write and handle caching. Without
 *     T_OPLOCK it asks for a lease of state want.
 * A request that none of these can express stops the suite with a message,
 * and the test must then be written another way.
 */
typedef struct treq {
	tnl_fileid file;
	tnl_key client;
	tnl_key lease;		/* zero for no grant */
	uint64_t cookie;
	const void *blob;
	uint32_t blob_len;
	uint32_t access;	/* NT access mask */
	uint32_t share;		/* TNL_READ | TNL_WRITE | TNL_DELETE */
	uint32_t flags;		/* TNL_OPEN_* and T_* */
	uint32_t want;		/* TNL_CACHE_* */
	uint32_t durable_ms;
	uint32_t epoch;
	uint32_t break_ms;
	uint64_t alloc_size;	/* with TNL_OPEN_ALLOC */
	const char *path;	/* with T_NAMED */
	const void *tag;
	uint32_t path_len;
	uint32_t tag_len;
	uint64_t moves;		/* tnl_moves() before the lookup, or 0 */
	const void *owner_data;
	uint32_t owner_data_len;
} treq;

#define T_RECALL	0x10000u	/* the grant is an NFS4 delegation */
#define T_BREAK_HANDLE	0x20000u	/* the open renames or deletes */
#define T_OPLOCK	0x40000u	/* the grant is an SMB2 oplock */
#define T_NAMED		0x80000u	/* path and tag are set */
/* A suite flag in tnl_lock_req.flags for a POSIX lock. The lock calls of
 * peer.c move it to kind, and move it back in a conflict they report. */
#define T_LK_POSIX	0x2u

tnl_open_req to_req(const treq *req);
/* api.lock(), api.unlock() and api.lock_test_file() for a lock request in
 * the suite's form, which may carry T_LK_POSIX. */
int api_lock(tnl_ctx *context, const tnl_lock_req *req, uint64_t *token,
	     tnl_lock_req *conflict);
int api_unlock(tnl_ctx *context, const tnl_lock_req *req);
int api_lock_test_file(tnl_ctx *context, const tnl_fileid *file_id,
		       const tnl_lock_req *req, tnl_lock_req *conflict);
/* Makes a random request one that to_req() can say. */
void treq_fit(treq *open_req);
/* Calls api.open() with to_req(req). */
int api_open(tnl_ctx *context, const treq *req, tnl_open_res *res);

struct api {
	const char *(*name)(void);
	uint32_t (*info)(void);
	int (*serve)(const char *, const tnl_config *);
	int (*shutdown)(const char *);
	int (*attach)(const char *, tnl_ctx **);
	void (*detach)(tnl_ctx *);
	int (*open)(tnl_ctx *, const tnl_open_req *, tnl_open_res *);
	int (*close)(tnl_ctx *, uint64_t, tnl_close_res *);
	int (*set_delete)(tnl_ctx *, uint64_t, tnl_bool, uint64_t *);
	int (*break_ack)(tnl_ctx *, const tnl_fileid *, uint32_t,
			 const tnl_key *, const tnl_key *, uint32_t);
	int (*break_read)(tnl_ctx *, uint64_t, uint64_t *);
	/* Up to lock_test_file, these are NULL when the library lacks them, as
	 * p_break() checks. */
	int (*brk)(tnl_ctx *, uint64_t, uint32_t, uint64_t *);
	int (*grant_release)(tnl_ctx *, const tnl_fileid *, const tnl_key *,
			     const tnl_key *, uint32_t);
	int (*break_extend)(tnl_ctx *, const tnl_fileid *, const tnl_key *,
			    const tnl_key *, uint32_t);
	int (*orphan_expired)(tnl_ctx *, uint64_t, uint32_t);
	int (*open_upgrade)(tnl_ctx *, uint64_t, uint32_t, uint32_t, uint32_t,
			    tnl_open_res *);
	int (*open_downgrade)(tnl_ctx *, uint64_t, uint32_t, uint32_t);
	int (*break_end)(tnl_ctx *, uint64_t);
	int (*close_finish)(tnl_ctx *, const tnl_fileid *, uint64_t);
	int (*delete_ctx)(tnl_ctx *, tnl_bool);
	int (*delete_take)(tnl_ctx *, const tnl_fileid *, uint64_t,
			   tnl_close_res *);
	uint64_t (*name_key)(const tnl_fileid *, tnl_datum, uint32_t);
	int (*create_begin)(tnl_ctx *, uint64_t, uint64_t *);
	int (*create_end)(tnl_ctx *, uint64_t);
	int (*dir_change)(tnl_ctx *, const tnl_fileid *, const tnl_key *,
			  uint32_t, uint64_t *);
	int (*dir_change_end)(tnl_ctx *, const tnl_fileid *, const tnl_key *);
	int (*dir_deleg)(tnl_ctx *, const tnl_fileid *, const tnl_key *,
			 uint32_t, uint32_t *);
	int (*open_below)(tnl_ctx *, tnl_datum, uint32_t, uint64_t *,
			  uint64_t *);
	int (*path_moved)(tnl_ctx *, const tnl_fileid *, tnl_datum, tnl_datum,
			  uint32_t);
	int (*open_below_end)(tnl_ctx *);
	uint64_t (*moves)(tnl_ctx *);
	int (*path_moving)(tnl_ctx *, const tnl_fileid *, tnl_datum,
			   uint64_t *);
	int (*grace_end)(tnl_ctx *, uint32_t, uint64_t *);
	int (*lock_test_file)(tnl_ctx *, const tnl_fileid *,
			      const tnl_lock_req *, tnl_lock_req *);
	int (*reconnect)(tnl_ctx *, uint32_t, const tnl_key *, uint64_t,
			 const tnl_datum *, tnl_reconnect_res *);
	/* orphan_get, token_wait, wait_cancel and close_flags are NULL when
	 * the library lacks them. api_load() requires reconnect and the
	 * calls after these. */
	int (*orphan_get)(tnl_ctx *, uint32_t, const tnl_key *, uint64_t,
			  void *, uint32_t *, void *, uint32_t *);
	int (*token_wait)(tnl_ctx *, uint64_t, uint32_t *);
	int (*wait_cancel)(tnl_ctx *, const tnl_fileid *);
	int (*close_flags)(tnl_ctx *, uint64_t, uint32_t, tnl_close_res *);
	int (*lock)(tnl_ctx *, const tnl_lock_req *, uint64_t *,
		    tnl_lock_req *);
	int (*unlock)(tnl_ctx *, const tnl_lock_req *);
	int (*lock_test)(tnl_ctx *, const tnl_lock_req *, tnl_lock_req *);
	int (*io_check)(tnl_ctx *, uint64_t, uint64_t, uint64_t, uint64_t,
			tnl_bool);
	int (*file_info)(tnl_ctx *, const tnl_fileid *, tnl_file_info *);
	int (*rec_put)(tnl_ctx *, uint32_t, const tnl_key *, tnl_datum,
		       uint32_t);
	int (*rec_get)(tnl_ctx *, uint32_t, const tnl_key *, void *,
		       uint32_t *);
	int (*rec_del)(tnl_ctx *, uint32_t, const tnl_key *);
	int (*event_fd)(tnl_ctx *);
	int (*events)(tnl_ctx *, tnl_event *, int, int);
	/* The S11 calls are NULL when the library lacks them. */
	int (*open_set_path)(tnl_ctx *, uint64_t, tnl_datum, uint64_t, uint64_t *);
	int (*open_set_tag)(tnl_ctx *, uint64_t, tnl_datum);
	int (*set_tag)(tnl_ctx *, tnl_datum);
	int (*forall)(tnl_ctx *, uint32_t, tnl_cursor *, tnl_file_cb, void *);
	int (*file_opens)(tnl_ctx *, const tnl_fileid *, tnl_open_cb, void *);
	int (*file_locks)(tnl_ctx *, const tnl_fileid *, tnl_lock_cb, void *);
	int (*rec_forall)(tnl_ctx *, uint32_t, tnl_cursor *, tnl_rec_cb,
			  void *);
	int (*proc_forall)(tnl_ctx *, tnl_proc_cb, void *);
	int (*stats_get)(tnl_ctx *, tnl_stats *);
	int (*maintain)(tnl_ctx *);
	int (*purge_orphan)(tnl_ctx *, uint32_t, const tnl_key *, uint64_t);
	/* The S2.1 and S8.1 calls are NULL when the library lacks them. */
	uint64_t (*stream_hash)(tnl_datum);
	int (*rec_put_file)(tnl_ctx *, uint32_t, const tnl_fileid *,
			    tnl_datum, uint32_t);
	int (*rec_get_file)(tnl_ctx *, uint32_t, const tnl_fileid *, void *,
			    uint32_t *);
	int (*rec_del_file)(tnl_ctx *, uint32_t, const tnl_fileid *);
	/* The S11.6 call is NULL when the library lacks it. */
	int (*fsid_revoke)(tnl_ctx *, uint64_t, uint32_t, tnl_revoke_res *);
	/* So is the private call of S10.8. */
	int (*config_file)(const char *);
};

extern struct api api;
void api_load(const char *lib);

/* Stress loops run inside a peer, in stress() of peer.c. */
enum stress_kind { S_EXCL_OPEN, S_EXCL_LOCK, S_MIXED };

struct stress_args {
	int kind;
	int ms;
	uint32_t seed;
	int k;
	int hold_us;	/* time inside an exclusive open or lock */
};

/* wins counts the exclusive sections entered, or for S_MIXED the opens
 * that succeeded. refused counts the opens and locks that a conflict
 * refused. A library that grants everything never refuses, and one that
 * refuses everything never wins. */
struct stress_res {
	uint64_t ops;
	uint64_t wins;
	uint64_t refused;
	uint64_t violations;
	uint64_t errors;
	int first_err;
	int first_step;
};

/* holder[] holds the id, k + 1, of the peer inside an exclusive open or
 * lock. dead[] marks the killed peers, whose stale holder entry is not a
 * violation. */
struct stress_shm {
	_Atomic int holder[4];
	_Atomic unsigned char dead[4096];
};

void peer_shm_init(void);
void peer_mark_dead(int k);

/* CLOCK_MONOTONIC in milliseconds and in microseconds. */
uint64_t now_ms(void);
uint64_t now_us(void);
/* Spins for `us` microseconds. */
void spin_us(int us);

struct peer {
	pid_t pid;
	int wfd;
	int rfd;
	int alive;
};

int peer_start(struct peer *proc, const char *path);
void peer_kill(struct peer *proc);
void peer_stop(struct peer *proc);
int peer_failed(void);	/* a peer died or timed out, or a call is missing */

int p_attach2(struct peer *proc);
/* The peer calls tnl_shutdown() on its region. */
int p_shutdown(struct peer *proc);
/* The S11.1 calls give -ENOSYS when the library lacks them. */
int p_set_path(struct peer *proc, uint64_t handle, const char *path, uint32_t len);
int p_set_tag(struct peer *proc, uint64_t handle, const void *tag, uint32_t len);
int p_owner_tag(struct peer *proc, const void *tag, uint32_t len);
void p_detach2(struct peer *proc);
void p_detach(struct peer *proc);
int p_open(struct peer *proc, int ctx, const treq *req, tnl_open_res *res);
/* p_open() with a typed request, sent as it is. */
int p_open_t(struct peer *proc, int ctx, const tnl_open_req *open_req,
	     tnl_open_res *res);
int p_close(struct peer *proc, int ctx, uint64_t handle, tnl_close_res *res);
/* A close that copies as much of the delete path as fits into buf (S3.5). */
int p_close_path(struct peer *proc, int ctx, uint64_t handle, tnl_close_res *res,
		 char *buf, uint32_t size);
int p_set_delete(struct peer *proc, uint64_t handle, int on);
/* tnl_open_upgrade() and tnl_open_downgrade() with an NFS4 OPEN's or
 * OPEN_DOWNGRADE's share_access and share_deny (S3.6). */
int p_open_upgrade(struct peer *proc, uint64_t handle, uint32_t flags,
		   uint32_t access, uint32_t deny, tnl_open_res *res);
int p_open_downgrade(struct peer *proc, uint64_t handle, uint32_t access,
		     uint32_t deny);
/* Calls tnl_break_end() in the peer (S4.11). */
int p_break_end(struct peer *proc, uint64_t handle);
/* tnl_close_finish() for a delete that a close handed over (S3.5). */
int p_close_finish(struct peer *proc, const tnl_fileid *file_id, uint64_t cookie);
/* The S3.8 call gives -ENOSYS when the library lacks it. */
int p_create_begin(struct peer *proc, uint64_t key, uint64_t *token);
/* The S4.12 calls give -ENOSYS when the library lacks them. */
int p_dir_change(struct peer *proc, const tnl_fileid *dir, const tnl_key *except,
		 uint32_t what, uint64_t *token);
int p_dir_change_end(struct peer *proc, const tnl_fileid *dir,
		     const tnl_key *except);
/* A NULL token passes NULL to tnl_set_delete() (S5.1). */
int p_set_delete_tok(struct peer *proc, uint64_t handle, int on, uint64_t *token);
/* Grant and durable keys are per protocol (S4.1, S6.1). Tests that do not
 * check that use these calls, which try each protocol in turn, SMB2 first,
 * and take the first that knows the key. Only SMB2 and NFS4 have grants. */
int any_break_ack(tnl_ctx *context, const tnl_fileid *file_id, const tnl_key *client,
		  const tnl_key *lease, uint32_t state);
int any_reconnect(tnl_ctx *context, const tnl_key *client, uint64_t cookie,
		  tnl_reconnect_res *res);
int any_purge_orphan(tnl_ctx *context, const tnl_key *client, uint64_t cookie);

int p_break_ack(struct peer *proc, const tnl_fileid *file_id, const tnl_key *client,
		const tnl_key *lease, uint32_t state);
int p_break_read(struct peer *proc, uint64_t handle, uint64_t *token);
/* A call the library lacks gives -ENOSYS and fails the test. */
int p_break(struct peer *proc, uint64_t handle, uint32_t what, uint64_t *token);
int p_grant_release(struct peer *proc, const tnl_fileid *file_id,
		    const tnl_key *client, const tnl_key *lease,
		    uint32_t state);
int p_break_extend(struct peer *proc, const tnl_fileid *file_id,
		   const tnl_key *client, const tnl_key *lease, uint32_t ms);
int p_orphan_expired(struct peer *proc, uint64_t handle, uint32_t life_ms);
int p_grace_end(struct peer *proc, uint32_t kind, uint64_t *purged);
/* A NULL owner_data keeps the orphan's (S6.4). */
int p_reconnect(struct peer *proc, const tnl_key *client, uint64_t cookie,
		const tnl_datum *owner_data, tnl_reconnect_res *res, void *blob);
int p_lock(struct peer *proc, const tnl_lock_req *req, uint64_t *token);
/* A NULL conflict passes NULL. Otherwise the conflict has 0xa5 bytes
 * wherever the library wrote none. */
int p_lock_cf(struct peer *proc, const tnl_lock_req *req, uint64_t *token,
	      tnl_lock_req *conflict);
int p_unlock(struct peer *proc, const tnl_lock_req *req);
int p_lock_test(struct peer *proc, const tnl_lock_req *req,
		tnl_lock_req *conflict);
int p_lock_test_file(struct peer *proc, const tnl_fileid *file_id,
		     const tnl_lock_req *req, tnl_lock_req *conflict);
int p_io_check(struct peer *proc, uint64_t handle, uint64_t owner, uint64_t off,
	       uint64_t len, int write);
int p_file_info(struct peer *proc, const tnl_fileid *file_id, tnl_file_info *out);
int p_rec_put(struct peer *proc, uint32_t ns, const tnl_key *key, const void *value,
	      uint32_t len, uint32_t flags);
int p_rec_get(struct peer *proc, uint32_t ns, const tnl_key *key, void *buf,
	      uint32_t *len);
int p_rec_del(struct peer *proc, uint32_t ns, const tnl_key *key);
int p_events(struct peer *proc, int ctx, tnl_event *event_buf, int max,
	     int timeout_ms);
int p_poll_fd(struct peer *proc, int timeout_ms);
int p_fork_stale(struct peer *proc);
/* Forks a child that lives for ms milliseconds. In mode 1 the child holds
 * its own exclusive open of file (100, 62) and has detached its inherited
 * context. */
int p_fork_hold(struct peer *proc, int mode, int ms);
int p_stress(struct peer *proc, const struct stress_args *args,
	     struct stress_res *res);
int p_stress_start(struct peer *proc, const struct stress_args *args);
int p_stress_wait(struct peer *proc, struct stress_res *res, int timeout_ms);

#endif
