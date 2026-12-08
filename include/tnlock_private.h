/* SPDX-License-Identifier: LGPL-3.0-or-later */
/**
 * @file tnlock_private.h
 *
 * The calls of the daemon, the tools and the tests. They remove the
 * region, do the periodic work, revoke a filesystem's state, report the
 * region's statistics, and name another config file.
 *
 * This header is not installed. It is for tnlockd, tnlockctl and the
 * test suites in this repository, which ship with the library and change
 * with it. A server must not use it. Nothing here is part of the ABI that
 * TNL_ABI_VERSION covers, and a field may move or go without the version
 * changing. See ABI.md.
 *
 * The symbols are exported all the same, since a tool loads the library
 * with dlopen() and resolves them by name.
 *
 * @defgroup tnlock_private The private tnlock calls
 * @{
 */
#ifndef TNLOCK_PRIVATE_H
#define TNLOCK_PRIVATE_H

#include <stdint.h>

#include "tnlock.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Stop the daemon, or remove the region at `path` (S10.2), for
 * `tnlockctl shutdown`. Only a region is removed, and a link in the last
 * component is not followed.
 *
 * @param path  The path given to tnl_serve().
 * @return 0, -ENOENT when `path` holds no region, or -errno.
 */
int tnl_shutdown(const char *path);

/**
 * Do the periodic work now. It handles dead owners, break timeouts and
 * orphan expiries (S11.5). The library also does it as calls come in.
 * tnlockd calls this at least every 250 ms, so an idle region keeps its
 * deadlines.
 *
 * @return The ms until the next timeout or expiry it knows of, at most
 *         1000, or -errno.
 */
int tnl_maintain(tnl_ctx *ctx);

/** What tnl_fsid_revoke() acts on. */
#define TNL_REVOKE_GRANTS  0x1u	/**< break every grant to none, and drop
				     each delegation kept for a reclaim */
#define TNL_REVOKE_ORPHANS 0x2u	/**< purge every orphan and kept
				     delegation */

/** What tnl_fsid_revoke() dropped. */
typedef struct tnl_revoke_res {
	uint64_t grants;	/**< grants whose break it started or lowered,
				     or that it dropped */
	uint64_t orphans;	/**< orphans and kept delegations it purged */
} tnl_revoke_res;

/**
 * Drop the cached state of one filesystem (S11.6), for when its contents
 * change under ids that stay. `tnlockctl revoke` calls it after a rollback
 * or a receive. tnlockd calls it when the filesystem's last mount goes. It
 * acts on every file and stream whose id carries `fsid`, and waits for no
 * ack. Live opens, share modes, delete pending, locks and records stay, so
 * handles stay valid. An orphan it purges applies no delete on close and
 * passes no delete to the context that tnl_delete_ctx() registered, since
 * the ids may now name restored or received data. A part that fails stops
 * no other. The call returns the first error, and `res` counts what it
 * did. Calling again does the rest.
 *
 * @param fsid   The filesystem id to clear.
 * @param flags  TNL_REVOKE_* bits, not 0.
 * @param res    Zeroed, then filled. May be NULL.
 * @return TNL_OK, TNL_INVALID for `flags` 0 or an unknown bit, or
 *         -errno.
 */
int tnl_fsid_revoke(tnl_ctx *ctx, uint64_t fsid, uint32_t flags,
		    tnl_revoke_res *res);

/** The number of entries of tnl_stats.tables[] (S11.4). */
#define TNL_STATS_TABLES 16

/** One table of the region (S11.4). */
typedef struct tnl_table_stats {
	char name[16];		/**< NUL-terminated */
	uint64_t capacity;	/**< in slots */
	uint64_t used;		/**< Slots in use. Each context may keep
				     up to 16 more slots free in its cache,
				     where no other context can take them.
				     So a call can get -ENOSPC while used
				     is below capacity (S10.4). */
	uint64_t high;		/**< the most slots ever in use or cached */
	uint64_t slot_size;	/**< in bytes */
} tnl_table_stats;

/** The region's tables, counts and counters (S11.4). */
typedef struct tnl_stats {
	uint32_t size;		/**< The caller sets sizeof(tnl_stats), and
				     the call sets the bytes filled. */
	uint32_t ntables;	/**< the number of entries in tables[] */
	uint64_t created;	/**< when the region was made, in seconds
				     since the Unix epoch */
	uint64_t bytes;		/**< the region's size */
	tnl_table_stats tables[TNL_STATS_TABLES];
	/* Current counts, read without locks */
	uint64_t files;		/**< files with state */
	uint64_t opens;		/**< live opens */
	uint64_t orphans;
	uint64_t grants[8];	/**< grants indexed by state, as in
				     grants[TNL_CACHE_READ |
				     TNL_CACHE_HANDLE] */
	uint64_t breaks;	/**< grants in a break */
	uint64_t waiters;
	uint64_t locks;
	uint64_t records;
	uint64_t procs;		/**< attached processes */
	uint64_t contexts;
	/* Totals since the region was made */
	uint64_t n_opens;	/**< opens recorded (S3.4 step 7) */
	uint64_t n_closes;	/**< opens closed, by tnl_close() or an
				     owner's end */
	uint64_t n_breaks;	/**< breaks started */
	uint64_t n_acks;	/**< breaks acked */
	uint64_t n_timeouts;	/**< breaks ended by their timeout */
	uint64_t n_orphaned;	/**< opens that became orphans */
	uint64_t n_reclaimed;	/**< orphans reconnected */
	uint64_t n_purged;	/**< orphans purged or expired */
	uint64_t n_reaped;	/**< dead owners ended by others */
	uint64_t n_ring_fails;	/**< doorbell rings that could not be sent */
	uint64_t n_refused;	/**< values in the region that calls
				     refused and stepped over, such as a
				     link past its table (S11.4) */
} tnl_stats;

/**
 * Read the config from `path` instead of /etc/tnlock.conf (S10.8), for
 * tests, which must not change the file that every process on the host
 * reads. The process reads its config once, at its first attach, so the
 * call must come before that. The file is checked as /etc/tnlock.conf
 * is.
 *
 * @param path  An absolute path.
 * @return 0, -EINVAL for NULL or a relative path, or -EBUSY once the
 *         process has read its config.
 */
int tnl_config_file(const char *path);

/**
 * The region's totals and per-table usage (S11.4). Set `out->size` to
 * `sizeof(tnl_stats)` first. Nothing is read or written past it, so a
 * shorter struct from an older build works. The counters are kept per
 * context and summed here, so they add no contention.
 *
 * @param out  The counts, with `size` set to the bytes filled.
 * @return TNL_OK, -EINVAL when `size` is below 8, or -errno.
 */
int tnl_stats_get(tnl_ctx *ctx, tnl_stats *out);

#ifdef __cplusplus
}
#endif

/** @} */

#endif
