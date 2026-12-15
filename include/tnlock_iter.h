/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 iXsystems Inc. dba TrueNAS */
/**
 * @file tnlock_iter.h
 *
 * The listings walk the files, opens, locks, records and processes in the
 * region (S11.2, S11.3), for status tools. A server that only
 * opens, locks and breaks needs tnlock.h alone.
 *
 * A walk reads each entry at one instant under its lock, into a buffer of
 * the call. The callback runs with no lock held. It may call tnlock, with
 * the same context too, but must not detach that context. An entry and
 * what it points to last until the callback returns. A non-zero return
 * stops the walk, and the walk returns it.
 *
 * @defgroup tnlock_iter The tnlock listings
 * @{
 */
#ifndef TNLOCK_ITER_H
#define TNLOCK_ITER_H

#include <stdint.h>

#include "tnlock.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * A walk's opaque position. Zero it to start. A stopped walk resumes
 * after the last entry its callback got.
 */
typedef struct tnl_cursor {
	uint64_t words[8];
} tnl_cursor;

#define TNL_OI_ORPHAN	 0x1u	/**< an orphan, with no owner and no handle */
#define TNL_OI_MINE	 0x2u	/**< the calling process owns the open */
#define TNL_OI_BREAKING	 0x4u	/**< the key's grant is in a break */

/** One open in a listing. */
typedef struct tnl_open_info {
	tnl_fileid file;
	tnl_key client;
	tnl_key lease;
	uint64_t cookie;
	uint64_t id;		/**< An id unique while the open lives,
				     which for a live open is its handle. */
	uint64_t opened;	/**< when it opened, in seconds since the
				     Unix epoch */
	uint64_t expires_ms;	/**< for an orphan, the ms until it expires */
	tnl_datum path;		/**< the path with a NUL after its bytes, or
				     a `len` of 0 for none or for a cut
				     path (S11.1) */
	tnl_datum tag;
	tnl_datum owner_tag;	/**< the owner's tag, with a `len` of 0
				     for an orphan */
	uint32_t access;	/**< TNL_ACC_* bits, as tnl_open() mapped
				     them for an NFS4 or LOCAL open */
	uint32_t share;		/**< TNL_READ | TNL_WRITE | TNL_DELETE */
	uint32_t flags;		/**< TNL_OPEN_* of the request */
	uint32_t info;		/**< TNL_OI_* */
	uint32_t granted;	/**< state of the key's grant, or 0 for none */
	uint32_t epoch;		/**< epoch of the key's grant */
	uint32_t break_to;	/**< the break target, with TNL_OI_BREAKING */
	int32_t pid;		/**< the owner's process, or 0 for an orphan */
	uint32_t durable_ms;	/**< how long an orphan lives */
	uint32_t kind;		/**< TNL_KIND_* of the request */
	tnl_datum owner_data;	/**< the owner data of the request (S6.5) */
} tnl_open_info;

#define TNL_GI_DELEG	 0x1u	/**< an NFS4 delegation */
#define TNL_GI_OPLOCK	 0x2u	/**< An SMB2 oplock. A grant with neither
				     bit is a lease. */
#define TNL_GI_BREAKING	 0x4u	/**< the grant is in a break */
#define TNL_GI_ORPHAN	 0x8u	/**< a delegation kept for a reclaim (S6.8) */

/** One caching grant in a listing. */
typedef struct tnl_grant_info {
	tnl_fileid file;
	tnl_key client;
	tnl_key lease;
	uint32_t state;
	uint32_t epoch;
	uint32_t break_to;	/**< the break target, with TNL_GI_BREAKING */
	uint32_t flags;		/**< TNL_GI_* */
	uint32_t opens;		/**< opens with the grant's key */
	int32_t pid;		/**< the home context's process, or 0 if none */
	uint64_t timeout_ms;	/**< With TNL_GI_ORPHAN, the ms until it
				     expires. Otherwise, with
				     TNL_GI_BREAKING, the ms until the
				     timeout. */
} tnl_grant_info;

/** One byte-range lock in a listing. */
typedef struct tnl_lock_info {
	tnl_fileid file;
	uint64_t owner;		/**< the lock owner of the request */
	uint64_t off;
	uint64_t len;
	uint64_t open;		/**< id of the open it was taken through */
	tnl_datum owner_tag;	/**< the owner's tag, with a `len` of 0
				     for an orphan's lock */
	uint32_t flags;		/**< TNL_LK_EXCL, TNL_LK_MINE */
	int32_t pid;		/**< the owning process, or 0 for an
				     orphan's lock */
	uint32_t kind;		/**< TNL_LOCK_WINDOWS or TNL_LOCK_POSIX */
	uint32_t pad;
} tnl_lock_info;

/** What tnl_forall() reads of each file besides the counts. */
#define TNL_LIST_OPENS	0x1u
#define TNL_LIST_GRANTS 0x2u
#define TNL_LIST_LOCKS	0x4u

/** One file in a tnl_forall() walk. */
typedef struct tnl_file_list {
	tnl_fileid file;
	tnl_file_info info;	/**< The counts, which give the lengths
				     of opens[], grants[] and locks[]. */
	uint64_t delete_cookie;	/**< with TNL_FILE_DELETE_PENDING */
	const tnl_open_info *opens;	/**< NULL without TNL_LIST_OPENS */
	const tnl_grant_info *grants;	/**< NULL without TNL_LIST_GRANTS */
	const tnl_lock_info *locks;	/**< NULL without TNL_LIST_LOCKS */
} tnl_file_list;

typedef int (*tnl_file_cb)(const tnl_file_list *file_list, void *arg);
typedef int (*tnl_open_cb)(const tnl_open_info *open_info, void *arg);
typedef int (*tnl_lock_cb)(const tnl_lock_info *lock_info, void *arg);

/**
 * Walk every file that has state, calling `callback` with `arg` for each
 * (S11.2). A file that has state from the walk's start to its end is
 * seen once. One that gains or loses state meanwhile may be missed.
 *
 * @param flags   TNL_LIST_* bits for what each entry carries.
 * @param cursor  Zeroed to start, and passed back to resume. NULL walks
 *                without resuming.
 * @return TNL_OK when the walk finished, the callback's non-zero value,
 *         TNL_INVALID for an unknown flag bit, or -errno.
 */
int tnl_forall(tnl_ctx *ctx, uint32_t flags, tnl_cursor *cursor,
	       tnl_file_cb callback, void *arg);

/**
 * Walk one file's opens, live and orphan, read at one instant (S11.2).
 *
 * @return TNL_OK, the callback's non-zero value, TNL_NOT_FOUND when the
 *         file has no state, TNL_INVALID for a `file` whose pad is not 0,
 *         or -errno.
 */
int tnl_file_opens(tnl_ctx *ctx, const tnl_fileid *file, tnl_open_cb callback,
		   void *arg);

/**
 * Walk one file's byte-range locks (S11.2).
 *
 * @return As tnl_file_opens().
 */
int tnl_file_locks(tnl_ctx *ctx, const tnl_fileid *file, tnl_lock_cb callback,
		   void *arg);

/** One record in a listing. */
typedef struct tnl_rec_info {
	tnl_key key;		/**< zero with TNL_REC_FILE */
	tnl_fileid file;	/**< the record's file with TNL_REC_FILE,
				     or zero */
	uint32_t ns;
	uint32_t flags;		/**< TNL_REC_OWNED, TNL_REC_FILE */
	tnl_datum val;
	tnl_datum owner_tag;	/**< the owner's tag, with TNL_REC_OWNED */
	int32_t pid;		/**< the owning process, with TNL_REC_OWNED */
	uint32_t pad;
} tnl_rec_info;

typedef int (*tnl_rec_cb)(const tnl_rec_info *rec_info, void *arg);

/**
 * Walk one namespace's records, each read whole under its lock (S11.3).
 * `cursor` works as for tnl_forall().
 *
 * @return TNL_OK when the walk finished, the callback's non-zero value,
 *         or -errno.
 */
int tnl_rec_forall(tnl_ctx *ctx, uint32_t ns, tnl_cursor *cursor,
		   tnl_rec_cb callback, void *arg);

#define TNL_PI_SELF 0x1u	/**< the calling process */

/** One attached process (owner) in a listing. */
typedef struct tnl_proc_info {
	int32_t pid;
	uint32_t contexts;
	uint32_t flags;		/**< TNL_PI_* */
	uint32_t pad;
	tnl_datum owner_tag;
	uint64_t attached;	/**< when it attached, in seconds since the
				     Unix epoch */
} tnl_proc_info;

typedef int (*tnl_proc_cb)(const tnl_proc_info *proc_info, void *arg);

/**
 * Walk the attached processes (owners).
 *
 * @return TNL_OK, the callback's non-zero value, or -errno.
 */
int tnl_proc_forall(tnl_ctx *ctx, tnl_proc_cb callback, void *arg);

/** @} */

#ifdef __cplusplus
}
#endif

#endif
