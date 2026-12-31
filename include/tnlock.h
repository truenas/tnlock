/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 iXsystems Inc. dba TrueNAS */
/**
 * @file tnlock.h
 *
 * Shared open, caching and lock state for file servers of any protocol.
 *
 * Every process that serves or uses files on one node records its opens,
 * caching grants and byte-range locks here. Each then sees what the
 * others hold. Every open names the protocol whose rules it follows
 * (tnl_open_req.kind), and comes in that protocol's terms:
 *
 *   - TNL_KIND_SMB2: SMB-style, an SMB2 CREATE by [MS-SMB2] and [MS-FSA].
 *   - TNL_KIND_NFS4: NFS-style, an NFSv4.1 or v4.2 OPEN by RFC 8881 and
 *     RFC 7862.
 *   - TNL_KIND_LOCAL: an open that denies and caches nothing, such as a
 *     local program's open or an NFS REMOVE.
 *
 * The library maps each kind to one model of access, share modes, caching
 * grants (TNL_CACHE_*) and byte-range locks. So the rules work across
 * protocols. For example, an NFS OPEN that denies writes keeps an SMB
 * client from writing. SPEC.md holds the rules, cited here by section
 * (S4.4).
 *
 * Unless noted, functions return 0 (TNL_OK) on success, a positive TNL_*
 * value for a protocol outcome, or -errno.
 *
 * A process attaches and gets a context, and may make more, such as one
 * per thread. A process's contexts share one owner. One thread at a time
 * uses each context. In a forked child, every call on an inherited
 * context gives -ESTALE, except tnl_detach() (S1.3).
 *
 * The tables are shared, and tnlock counts nothing per owner, client or
 * user. A server that must limit what one of its clients holds counts
 * that itself, and refuses a request past its limit before it calls
 * tnlock (S10.7).
 *
 * The listing calls are in tnlock_iter.h. The calls of the daemon and the
 * tools are in tnlock_private.h, which is not installed.
 *
 * @defgroup tnlock The tnlock API
 * @{
 */
#ifndef TNLOCK_H
#define TNLOCK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * The ABI this header describes. The library's SONAME is built from it. A
 * change that breaks a caller raises it (ABI.md).
 */
#define TNL_ABI_VERSION 2

/** TNL_OK and the protocol outcomes that calls return. */
enum {
	TNL_OK = 0,
	TNL_SHARING_VIOLATION = 1,	/**< An NFS server answers
					     NFS4ERR_SHARE_DENIED. */
	TNL_DELETE_PENDING = 2,
	TNL_BREAK_PENDING = 3,	/**< Retry with the token after
				     TNL_EV_RETRY. An NFS server answers
				     NFS4ERR_DELAY. */
	TNL_LOCK_CONFLICT = 4,	/**< An NFS server answers NFS4ERR_DENIED
				     or NFS4ERR_LOCKED. */
	TNL_NOT_LOCKED = 5,
	TNL_NOT_FOUND = 6,
	TNL_EXISTS = 7,
	TNL_ACCESS_DENIED = 8,
	TNL_INVALID = 9,
	TNL_RANGE = 10,
	TNL_TOO_BIG = 11,
	TNL_NOT_BREAKING = 12,	/**< an ack for a grant not in a break */
	TNL_UNAVAILABLE = 13,	/**< A persistent orphan, or a delegation
				     kept for a reclaim (S6.8), holds what
				     the call needs. An NFS server answers
				     NFS4ERR_GRACE in its grace period and
				     NFS4ERR_DELAY after it. */
	TNL_RESOURCES = 14,	/**< The request passes a cap of S10.7.
				     An SMB2 server answers
				     STATUS_INSUFFICIENT_RESOURCES.
				     An NFS server answers a LOCKU
				     NFS4ERR_LOCK_RANGE (RFC 8881
				     18.12.4). RFC 8881 has no error for
				     the other requests, so it answers
				     those NFS4ERR_SERVERFAULT
				     (15.1.1.6). */
	TNL_MOVED = 15,		/**< A rename moved the path after the
				     server looked it up (S11.1). Read
				     tnl_moves() again, look the path up
				     again, and retry. */
	TNL_BUSY = 16,		/**< Both directory changes that a
				     context keeps run (S4.12). End one,
				     and retry. */
};

/**
 * The share bits say what an open lets other opens do. They have the
 * values of SMB2's FILE_SHARE_READ, FILE_SHARE_WRITE and FILE_SHARE_DELETE.
 * Listings show every open's share in these bits.
 */
#define TNL_READ 0x1u
#define TNL_WRITE 0x2u
#define TNL_DELETE 0x4u

/**
 * NT access rights, for tnl_smb2_open.access (MS-SMB2 2.2.13.1.1). Pass
 * the access as granted, with generic rights mapped and MAXIMUM_ALLOWED
 * resolved (S3.1). Other bits give TNL_INVALID.
 *
 * Share modes count READ_DATA or EXECUTE as read access, WRITE_DATA or
 * APPEND_DATA as write access, and DELETE as delete access (S3.1). An
 * attribute open has no rights but READ_ATTRIBUTES, WRITE_ATTRIBUTES,
 * READ_CONTROL and SYNCHRONIZE. It breaks no lease or delegation unless
 * it truncates (S3.3). Without READ_CONTROL it breaks no oplock either,
 * and does not stop another key's lease or oplock from getting write
 * caching (S4.4). Listings show every open's access in these bits. For an
 * NFS4 or LOCAL open, that is the access as mapped (S3.0).
 */
#define TNL_ACC_READ_DATA	 0x00000001u
#define TNL_ACC_WRITE_DATA	 0x00000002u
#define TNL_ACC_APPEND_DATA	 0x00000004u
#define TNL_ACC_READ_EA		 0x00000008u
#define TNL_ACC_WRITE_EA	 0x00000010u
#define TNL_ACC_EXECUTE		 0x00000020u
#define TNL_ACC_DELETE_CHILD	 0x00000040u
#define TNL_ACC_READ_ATTRIBUTES	 0x00000080u
#define TNL_ACC_WRITE_ATTRIBUTES 0x00000100u
#define TNL_ACC_DELETE		 0x00010000u
#define TNL_ACC_READ_CONTROL	 0x00020000u
#define TNL_ACC_WRITE_DAC	 0x00040000u
#define TNL_ACC_WRITE_OWNER	 0x00080000u
#define TNL_ACC_SYNCHRONIZE	 0x00100000u
#define TNL_ACC_SYSTEM_SECURITY	 0x01000000u
#define TNL_ACC_VALID		 0x011f01ffu	/**< every bit above */

/**
 * Caching states (S4.2). TNL_CACHE_READ caches reads and TNL_CACHE_WRITE caches
 * writes. TNL_CACHE_HANDLE keeps a handle open after the application closed
 * it, so the client can reopen without a round trip. The states are 0,
 * read caching, read and handle caching, read and write caching, and
 * read, write and handle caching. An SMB2 lease state has these values.
 * A Level II oplock has read caching, an exclusive one read and write
 * caching, and a batch one read, write and handle caching. An NFS4 read
 * delegation has read caching, and a write delegation read and write
 * caching.
 */
#define TNL_CACHE_READ 0x1u
#define TNL_CACHE_HANDLE 0x2u
#define TNL_CACHE_WRITE 0x4u

#define TNL_BLOB_MAX 1024u	/**< bytes of the blob kept with an open */
#define TNL_OWNER_DATA_MAX 64u	/**< bytes of an open's owner data */
#define TNL_REC_MAX 4096u	/**< bytes of a record's value */
#define TNL_PATH_MAX 8192u	/**< bytes of an open's path that are kept */
#define TNL_TAG_MAX 64u		/**< bytes of an open's tag */
#define TNL_OWNER_TAG_MAX 32u	/**< bytes of an owner's tag */

/**
 * A datum names `len` bytes held elsewhere, at `data`. In a request the
 * caller owns them, and tnlock copies what it keeps before the call
 * returns. In a listing they live in the walk's buffer until the callback
 * returns. In a close's result they live in the context's buffer until
 * its next call.
 */
typedef struct tnl_datum {
	const void *data;	/**< may be NULL when `len` is 0 */
	uint64_t len;
} tnl_datum;

/**
 * The id of a file (S2.1). Ids that differ in any field are different
 * files. No fields are folded together, and a caller must not fold them
 * either, since that can make two files one. Every call that takes an id
 * returns TNL_INVALID when `pad` is not 0. So an id left partly unset
 * fails instead of naming another file.
 */
typedef struct tnl_fileid {
	uint64_t fsid;		/**< statfs's f_fsid, with val[0] as the
				     low half and val[1] as the high half.
				     It survives reboots and failovers. A
				     dev_t does not, so it is never used. */
	uint64_t ino;		/**< the inode (object) number */
	uint32_t gen;		/**< The inode's generation, so that a
				     recycled inode is another file. On
				     TrueNAS statx gives it with STATX_GEN,
				     and the FS_IOC_GETVERSION ioctl gives
				     the same on ZFS. It is 0 where the
				     filesystem has none. */
	uint32_t pad;		/**< must be 0 */
	uint64_t stream;	/**< tnl_stream_hash() of the stream's
				     canonical name, or 0 for the file
				     itself */
} tnl_fileid;

/**
 * The `stream` field of a stream's id (S2.1). The empty name, the file's
 * default data stream (`::$DATA`), gives 0. Any other name gives XXH3-64
 * of `name`, as xxHash's `XXH3_64bits` gives it, with the default secret
 * and a seed of 0. A hash of 0 comes back as UINT64_MAX, so a named
 * stream's id is never 0. Hash the server's canonical form of the name,
 * as it stores it, not as a client spelled it.
 *
 * @param name  The stream name without its leading `:` or its `:$DATA`
 *              suffix. No NUL is needed. A NULL `data` reads as the empty
 *              name.
 * @return The stream id.
 */
uint64_t tnl_stream_hash(tnl_datum name);

/** A 16-byte key, such as a client id, a lease key or a record key. */
typedef struct tnl_key {
	uint64_t hi;
	uint64_t lo;
} tnl_key;

/** A yes or no. TNL_FALSE is no, and anything else is yes (TNL_TRUE). */
typedef uint32_t tnl_bool;
enum { TNL_FALSE = 0, TNL_TRUE = 1 };

/** A context, one caller's opaque handle on the region. */
typedef struct tnl_ctx tnl_ctx;

/**
 * Sizes and timeouts for tnl_serve(). Zero means the default. Bytes past
 * the fields the library knows must be 0. So a library refuses a field
 * that a later version adds, rather than dropping it unseen.
 */
typedef struct tnl_config {
	uint32_t size;			/**< sizeof(tnl_config), or 0 for its
					     first 24 bytes */
	uint32_t max_files;		/**< files with state, by default
					     1 << 20 */
	uint32_t max_procs;		/**< attached processes, by default
					     4096 */
	uint32_t shards;		/**< broker threads, by default the
					     variant's choice. The direct
					     variant has none and ignores
					     it. tnl_serve() still compares
					     it with a region's config
					     (S10.1). */
	uint32_t break_timeout_ms;	/**< by default 35000 */
	uint32_t flags;			/**< must be 0, or tnl_serve() fails
					     with -EINVAL */
	uint32_t file_locks;		/**< byte-range locks per file, by
					     default 65536 */
	uint32_t file_streams;		/**< streams with state per file, by
					     default 4096 */
	uint32_t pad;			/**< must be 0, or tnl_serve() fails
					     with -EINVAL */
} tnl_config;

/** A tnl_info() bit that says tnl_serve() runs a daemon. */
#define TNL_INFO_DAEMON 0x1u

/** The implementation's name for logs. It is static and never NULL. */
const char *tnl_name(void);

/** How this build behaves, as TNL_INFO_* bits, or 0 if none apply. */
uint32_t tnl_info(void);

/**
 * Create the region at `path`, or accept the one there (S10.1).
 *
 * A region with this layout and the same `cfg` (after defaults) is kept
 * as it is. Any other file at `path` is kept too, and the call fails.
 * When calls race, one of them creates the region. Its directory is made
 * 0700 if missing, and the region 0600, whatever the umask. With
 * TNL_INFO_DAEMON the call then runs the daemon until SIGTERM or
 * tnl_shutdown() (tnlock_private.h).
 *
 * @param path  Absolute path of the region.
 * @param cfg   Sizes and timeouts, or NULL for all defaults.
 * @return 0, -EEXIST for another file at `path`, -EINVAL for a relative
 *         `path` or a `flags` bit, -E2BIG for a `size` over 4096 or a set
 *         byte past the fields the library knows, -EPERM for a directory
 *         or region file that others could change (S10.5), or another
 *         -errno.
 */
int tnl_serve(const char *path, const tnl_config *cfg);

/**
 * Join the region at `path` and make a context (S1.1, S10.3). A thread
 * that needs a context of its own calls this again. All contexts of a
 * process share one owner.
 *
 * @param path  The path given to tnl_serve().
 * @param out   The new context, set only on success.
 * @return 0, -ENOENT when `path` holds no region, -EINVAL for a relative
 *         `path`, -ENOSPC when the region holds as many processes or
 *         contexts as it was made for, -EPERM as for tnl_serve()
 *         (S10.5), or another -errno.
 */
int tnl_attach(const char *path, tnl_ctx **out);

/**
 * Release `ctx` (S1.5). A NULL `ctx` is ignored. Its events and doorbell
 * go. Each grant whose home it is moves to a context that can ack the
 * grant's breaks, if there is one. The opens and locks made through it
 * belong to the process and stay. The last detach of a process ends its
 * owner as its death would. Its opens close as with tnl_close() or become
 * orphans, and the call returns after that. Such a close applies delete
 * on close. A delete that it would hand back goes to the context that
 * tnl_delete_ctx() registered. In a forked child it only frees local
 * memory.
 */
void tnl_detach(tnl_ctx *ctx);

/** @name Opens
 * @{
 */

/** Which protocol's rules an open follows, for tnl_open_req.kind (S3.0). */
#define TNL_KIND_SMB2  1u	/**< an SMB2 CREATE, in tnl_open_req.args.smb2 */
#define TNL_KIND_NFS4  2u	/**< an NFSv4.1 or v4.2 OPEN, in args.nfs4 */
#define TNL_KIND_LOCAL 3u	/**< no deny and no grant, in args.local */

/**
 * Open flags, for tnl_open_req.flags, whatever the kind.
 *
 * A durable open may outlive its owner as an orphan. An orphan has no
 * handle, but keeps its share modes, frozen grant, locks, blob, owner
 * data and cookie until tnl_reconnect() takes it back (S6.4). A
 * durable open becomes an orphan if it is persistent, or if its grant has
 * handle caching and is not in a break. Otherwise it closes (S6.2). An
 * orphan goes when an open conflicts with it, when an operation would
 * break its grant, or when its durable_ms runs out (S6.3). A persistent
 * orphan survives the first two, unless its grant is an oplock. A request
 * it holds back waits for its grant to break if that grant is a lease
 * with read, write and handle caching. Otherwise the request gets
 * TNL_UNAVAILABLE (S3.4, S7.6). An SMB2 open of a file with the
 * persistent orphan of an SMB2 open gets TNL_UNAVAILABLE even when it
 * conflicts with nothing, as MS-SMB2 3.3.5.9 advises, unless that orphan
 * holds another key's lease with read, write and handle caching.
 * tnl_purge_orphan() and tnl_fsid_revoke() remove any orphan. An orphan
 * that goes closes as with tnl_close(), so its delete on close applies. A
 * delete that its close would hand back goes to the context that
 * tnl_delete_ctx() registered. Only tnl_fsid_revoke() drops both.
 *
 * A delegation that a persistent open had outlives its owner too, without
 * opens, until its client reclaims it with an open of its key (S6.8). A
 * request that would recall it gets TNL_UNAVAILABLE.
 *
 * SMB2 durable handles are durable opens, and SMB3 persistent handles are
 * persistent ones. An NFS server whose clients reclaim after it restarts
 * makes its opens persistent.
 */
#define TNL_OPEN_DELETE_ON_CLOSE 0x001u	/**< The file is delete pending when
					     this open closes (SMB2
					     FILE_DELETE_ON_CLOSE). It needs
					     delete access. */
#define TNL_OPEN_DURABLE	 0x002u	/**< The open may become an orphan. It
					     needs a cookie. */
#define TNL_OPEN_TRUNCATE	 0x004u	/**< The open truncates the file (SMB2
					     SUPERSEDE, OVERWRITE or
					     OVERWRITE_IF, an NFS4 OPEN that
					     sets the size to 0, an object
					     store's PUT). */
#define TNL_OPEN_DIR		 0x020u	/**< The file is a directory. No grant
					     has write caching, and an oplock
					     gets none (MS-FSA 2.1.5.18). */
#define TNL_OPEN_PERSIST	 0x040u	/**< The open is persistent, and needs
					     TNL_OPEN_DURABLE. A conflict
					     purges its orphan only if the
					     orphan's grant is an oplock, or
					     if it is a courtesy orphan (S6.3,
					     S6.6). */
#define TNL_OPEN_ALLOC		 0x100u	/**< args.smb2.alloc_size is set */
#define TNL_OPEN_IO		 0x200u	/**< A LOCAL open for one read or
					     write over args.local's range
					     (S3.7). */
#define TNL_OPEN_CREATED	0x2000u	/**< The calling context made the
					     file under its reservation of
					     `name_key`, which the open
					     ends (S3.8). */
#define TNL_OPEN_POSIX		0x4000u	/**< Only an SMB2 open passes it,
					     when the CREATE had the SMB3
					     POSIX create context. The open
					     holds back no delete (S3.5). */
#define TNL_OPEN_SUPERSEDE	0x8000u	/**< Only an SMB2 open with
					     TNL_OPEN_TRUNCATE passes it,
					     when its CreateDisposition is
					     FILE_SUPERSEDE. Share modes then
					     see delete access added, not
					     write access (S3.1). */

/**
 * A tnl_open() request (S3.0). Zero every field it does not use.
 *
 * `kind` says which member of `u` holds the protocol's request. That
 * member carries the values the client sent, so a server passes them
 * through. tnlock maps each request to one access, share and grant, and
 * the rules work across protocols from there.
 *
 * SMB2 (MS-SMB2 2.2.13): `access` is the DesiredAccess as the object
 * store grants it, with DELETE for a supersede and FILE_WRITE_DATA for
 * an overwrite (S3.1). A supersede passes TNL_OPEN_SUPERSEDE with
 * TNL_OPEN_TRUNCATE. `share` is the ShareAccess. `oplock` is the
 * RequestedOplockLevel: 0 none, 0x01 Level II, 0x08 exclusive, 0x09
 * batch, 0xff a lease. A lease passes its LeaseKey in `key`, the
 * LeaseState it asks for in `lease_state`, and for V2 the client's Epoch
 * in `epoch`, all as sent. tnlock applies the epoch and promotion rules
 * of MS-SMB2 3.3.5.9.11 (S4.4). An oplock needs a `key` of this open
 * alone, such as its persistent file id. It breaks by MS-FSA's oplock
 * rules (S4.3). If its key already has a grant on the file, held by
 * another open, the open gets TNL_INVALID (S4.1). So does a lease whose
 * key is the key of an oplock on the file. With TNL_OPEN_ALLOC,
 * `alloc_size` is the stream's AllocationSize as the create leaves it.
 * Then a lock at or beyond it keeps no shared grant away (S4.4). A CREATE
 * with the SMB3 POSIX create context passes TNL_OPEN_POSIX (POSIX-FSA
 * 2.1.1.3).
 *
 * NFS4 (RFC 8881 18.16): `share_access`, WANT bits included, and
 * `share_deny` are as in OPEN4args (S3.0). tnl_open_req.client is a key
 * the server makes from the client's client_owner4 (co_ownerid and
 * co_verifier, RFC 8881 18.35.4). So it survives a server restart and
 * changes when the client restarts. `cookie` is the server's id for the
 * open-owner and file, kept in its stable record, since a reclaim
 * carries no stateid. The claims:
 *
 *   - CLAIM_NULL and CLAIM_FH are plain opens.
 *   - CLAIM_PREVIOUS is tnl_reconnect() of the persistent orphan that the
 *     server's last run left. Without one it is a plain open when the
 *     server's stable record shows its state still valid, and
 *     NFS4ERR_NO_GRACE when not (RFC 8881 8.4.3). Its claimed delegation
 *     goes out with the recall field set when `granted` holds less (RFC
 *     8881 18.16.3).
 *   - CLAIM_DELEGATE_CUR and CLAIM_DELEG_CUR_FH are opens of the same
 *     client, which never wait for their own grant (S4.1).
 *   - CLAIM_DELEGATE_PREV and CLAIM_DELEG_PREV_FH are not supported.
 *
 * An OPEN of an open-owner that has the file open through the same file
 * handle is tnl_open_upgrade() of that open, not a new one (RFC 8881 9.9).
 *
 * LOCAL (S3.0): `access` is TNL_READ, TNL_WRITE, TNL_DELETE, or 0 to
 * read only the metadata. Such an open denies nothing and asks for no
 * grant. With TNL_DELETE it breaks handle caching first, so SMB2 clients
 * close cached handles before the name goes. Its uses:
 *
 *   - An object store's GET (TNL_READ), PUT (TNL_WRITE,
 *     TNL_OPEN_TRUNCATE), DELETE (TNL_DELETE) or HEAD (0).
 *   - An NFS4 REMOVE or RENAME of a file others have open. The server
 *     opens with TNL_DELETE, does the unlink, then calls tnl_close().
 *   - An NFS4 SETATTR of a client that has no open of the file. The
 *     server opens with 0, calls tnl_break(), sets the attributes, then
 *     calls tnl_close().
 *   - An NFS4 READ, WRITE or SETATTR of the size with a special stateid.
 *     The server passes TNL_OPEN_IO, TNL_READ or TNL_WRITE, and the bytes
 *     in `off` and `len` (S3.7). The open checks share modes and Windows
 *     locks over the bytes, breaks as the I/O must, and holds the bytes
 *     against new Windows locks until tnl_close().
 *
 * With the NFS4 client's key in `client`, a LOCAL open, and a break or a
 * lock through it, leaves that client's own delegation alone.
 *
 * Names (S3.8): an open of a file that the server found by name passes
 * that name's tnl_name_key() in `name_key`, with every kind. While
 * another context creates the name, the open gets TNL_BREAK_PENDING and
 * waits for the creator's open. The creator's own open of the new file
 * passes TNL_OPEN_CREATED too, which ends its reservation once the open
 * is made.
 *
 * Moves (S11.1): a server reads tnl_moves() before the lookup that gives
 * `path`, and passes it in `moves`. When a rename since then has moved a
 * path that `path` is at or below, the open gets TNL_MOVED and records
 * nothing. The server then reads tnl_moves() and looks the path up again.
 */
typedef struct tnl_open_req {
	uint32_t kind;		/**< TNL_KIND_* */
	uint32_t flags;		/**< TNL_OPEN_* */
	tnl_fileid file;
	tnl_key client;		/**< The client that opens. It is the
				     ClientGuid for SMB2 and a key of its
				     client_owner4 for NFS4. For LOCAL it
				     is the NFS4 client whose delegation
				     the open spares, or the caller's
				     choice. With `cookie`, it is the
				     durable id. */
	uint64_t cookie;	/**< The server's id for the open, or 0
				     for none. It serves as the durable id
				     and the delete cookie. */
	tnl_datum blob;		/**< Bytes kept with the open, at most
				     TNL_BLOB_MAX, that tnl_reconnect()
				     gives back. */
	tnl_datum path;		/**< The server's name for the file
				     (S11.1). Listings show it, the last
				     close hands it to a delete (S3.5), and
				     tnl_open_below() compares it (S3.9).
				     Its bytes are UTF-8 by convention, with
				     no NUL. A longer one than TNL_PATH_MAX
				     keeps its longest part that ends at a
				     `/`. One of 4 GiB or more is invalid. */
	tnl_datum tag;		/**< The caller's own bytes for listings,
				     at most TNL_TAG_MAX. */
	uint32_t durable_ms;	/**< how long an orphan lives (0 means 60000) */
	uint32_t break_ms;	/**< How long a break of a grant this open
				     makes waits for an ack. An NFS4 server
				     passes its lease time. 0 means the
				     region's break timeout. */
	union {
		struct tnl_smb2_open {
			uint32_t access;	/**< DesiredAccess as granted */
			uint32_t share;		/**< ShareAccess, as TNL_READ,
						     TNL_WRITE and TNL_DELETE */
			uint32_t oplock;	/**< RequestedOplockLevel */
			uint32_t lease_state;	/**< the LeaseState that a
						     lease asks for, in
						     TNL_CACHE_* bits */
			tnl_key key;		/**< the LeaseKey, or a key of
						     this open for an oplock */
			uint32_t epoch;		/**< the Epoch of a V2 lease */
			uint32_t pad;		/**< 0 */
			uint64_t alloc_size;	/**< with TNL_OPEN_ALLOC */
		} smb2;
		struct tnl_nfs4_open {
			uint32_t share_access;	/**< OPEN4args share_access */
			uint32_t share_deny;	/**< OPEN4args share_deny */
		} nfs4;
		struct tnl_local_open {
			uint32_t access;	/**< TNL_READ, TNL_WRITE and
						     TNL_DELETE bits */
			uint32_t pad;		/**< 0 */
			uint64_t off;		/**< the first byte of the I/O
						     with TNL_OPEN_IO, or 0 */
			uint64_t len;		/**< the length of the I/O with
						     TNL_OPEN_IO, or 0 */
		} local;
	} args;
	uint64_t name_key;	/**< tnl_name_key() of the name the file was
				     found by, or 0 for an open by handle */
	uint64_t moves;		/**< tnl_moves() as read before the lookup
				     that gave `path`, or 0 to skip the
				     check (S11.1) */
	tnl_datum owner_data;	/**< The bytes that the process making the
				     open keeps with it for itself, at most
				     TNL_OWNER_DATA_MAX. They are for a
				     process whose `blob` holds the record of
				     another server (S6.5). tnl_reconnect()
				     and tnl_orphan_get() give them back, and
				     listings show them. */
} tnl_open_req;

#define TNL_OPEN_RES_BREAKING 0x1u	/**< the key's grant is in a break */

/**
 * What tnl_open() gives back. `granted` is the state of the grant the
 * open shares, in TNL_CACHE_* bits. For SMB2 it is a lease's LeaseState
 * or an oplock's level. Level II is read caching, exclusive is read and
 * write caching, and batch is read, write and handle caching. For NFS4 it
 * is the delegation. A read delegation is read caching, and a write
 * delegation is read and write caching. With no oplock or delegation it
 * is 0. A server that got WANT bits and gives no delegation answers
 * OPEN_DELEGATE_NONE_EXT. It gives WND4_NOT_WANTED for NO_DELEG,
 * WND4_CANCELED for CANCEL, and WND4_CONTENTION when the client asked for
 * a delegation (RFC 8881 18.16.3).
 */
typedef struct tnl_open_res {
	uint64_t handle;	/**< non-zero only on TNL_OK */
	uint64_t token;		/**< the retry token on TNL_BREAK_PENDING */
	uint32_t granted;	/**< state of the key's grant */
	uint32_t epoch;		/**< epoch of the key's grant */
	uint32_t flags;		/**< TNL_OPEN_RES_* */
	uint32_t wait_ms;	/**< On TNL_BREAK_PENDING, the ms until the
				     file's next deadline, at least 1, or 0
				     for none (S4.9). */
} tnl_open_res;

/**
 * Open a file, taking share modes and any grant asked for (S3.4).
 *
 * A delete-pending file, or a stream of one, gives TNL_DELETE_PENDING. An
 * I/O open gets it only once a close has handed the delete over (S3.7).
 * Orphans in the way are purged, and other keys' grants that the open
 * must break are broken (S4.3). A share-mode conflict first breaks the
 * handle caching of other keys, and the delegations of the conflicting
 * opens. While those breaks are due the open gets TNL_BREAK_PENDING, and
 * then TNL_SHARING_VIOLATION if the conflict stays. An open that must
 * wait for a break gets TNL_BREAK_PENDING, and nothing is recorded.
 * Retry with `res->token` after TNL_EV_RETRY, or after the break timeout.
 *
 * @param req  The request.
 * @param res  Zeroed, then filled. Not NULL, since the handle comes back
 *             only here.
 * @return TNL_OK, TNL_SHARING_VIOLATION, TNL_DELETE_PENDING,
 *         TNL_BREAK_PENDING, TNL_UNAVAILABLE for a persistent orphan or a
 *         kept delegation, TNL_EXISTS for a durable cookie in use,
 *         TNL_ACCESS_DENIED for TNL_OPEN_DELETE_ON_CLOSE without delete
 *         access, TNL_MOVED for a path that a rename moved after
 *         `req->moves`, TNL_RESOURCES past the file's cap of streams
 *         (S10.7), TNL_INVALID, or -errno.
 */
int tnl_open(tnl_ctx *ctx, const tnl_open_req *req, tnl_open_res *res);

/**
 * Add an NFS4 OPEN's bits to an open of the same open-owner and file
 * handle (S3.6). RFC 8881 9.9 makes the two one open, with the union of
 * their access and deny bits. The new bits are checked as a tnl_open() of
 * the same client checks them, against every open, this one included
 * (RFC 8881 9.7). They break and recall as that open would. A failure
 * changes nothing. The handle, its locks and its grant stay.
 *
 * @param handle        An open of TNL_KIND_NFS4.
 * @param flags         TNL_OPEN_TRUNCATE if the OPEN truncates, else 0.
 * @param share_access  The OPEN's share_access, WANT bits included.
 * @param share_deny    The OPEN's share_deny.
 * @param res           Zeroed, then filled as by tnl_open(), with the same
 *                      handle. May be NULL.
 * @return TNL_OK, TNL_SHARING_VIOLATION, TNL_DELETE_PENDING,
 *         TNL_BREAK_PENDING, TNL_UNAVAILABLE, TNL_INVALID for bits or
 *         flags S3.0 refuses or a handle of another kind, TNL_NOT_FOUND,
 *         or -errno.
 */
int tnl_open_upgrade(tnl_ctx *ctx, uint64_t handle, uint32_t flags,
		     uint32_t share_access, uint32_t share_deny,
		     tnl_open_res *res);

/**
 * Set an NFS4 open's bits to those of an OPEN_DOWNGRADE (S3.6). Each must
 * be a subset of the open's. No share mode refuses it (RFC 8881
 * 18.18.3). The server checks that the bits are the union of some of the
 * open-owner's OPENs, which only it knows. The handle, its locks and its
 * grant stay. Waiters on the file get TNL_EV_RETRY.
 *
 * @param handle        An open of TNL_KIND_NFS4.
 * @param share_access  OPEN_DOWNGRADE's share_access. Its WANT bits are
 *                      ignored.
 * @param share_deny    OPEN_DOWNGRADE's share_deny.
 * @return TNL_OK, TNL_INVALID for bits that are not a subset, an access
 *         of 0 or a handle of another kind, TNL_NOT_FOUND, or -errno.
 */
int tnl_open_downgrade(tnl_ctx *ctx, uint64_t handle, uint32_t share_access,
		       uint32_t share_deny);

/** For tnl_name_key(), fold the name's case on a case-insensitive dataset. */
#define TNL_NAME_CASELESS 0x1u

/**
 * The key of a name in a directory, for tnl_create_begin() and
 * tnl_open_req's `name_key` (S3.8). It is a hash of the directory's id and
 * the name, and is never 0.
 *
 * Every server must get one key for one name. So on a dataset where any
 * lookup ignores case, every server passes TNL_NAME_CASELESS for every
 * name. tnlock then puts each character in upper case before it hashes.
 *
 * @param parent  The directory that holds the name.
 * @param name    The name as the client gave it, without a stream name.
 *                Bytes that are not UTF-8 are hashed as they are.
 * @param flags   0 or TNL_NAME_CASELESS.
 * @return The key, or 0 for unknown flags, a NULL `parent` or one whose
 *         pad is not 0.
 */
uint64_t tnl_name_key(const tnl_fileid *parent, tnl_datum name,
		      uint32_t flags);

/**
 * Reserve a name before making it (S3.8). RFC 8881 9 and MS-FSA 2.1.5.1.1
 * create a file and open it in one step, but a server must make the name
 * before it can open the file. While the calling context holds the name,
 * an open that passes the name's key from any other context waits, so it
 * meets the creator's share modes and grant. The creator's tnl_open() of
 * the new file with TNL_OPEN_CREATED ends the reservation. If the create
 * makes no file, or that open fails, tnl_create_end() ends it. So does
 * the context's end.
 *
 * The waiters' TNL_EV_RETRY names no file. Its `file` has the key in `ino`
 * and a `pad` of 1.
 *
 * @param key    tnl_name_key() of the name.
 * @param token  For TNL_BREAK_PENDING, the wait's token. May be NULL.
 * @return TNL_OK, also for a name this context holds already,
 *         TNL_BREAK_PENDING while another context holds it (retry after
 *         TNL_EV_RETRY), TNL_INVALID for a key of 0, or -errno.
 */
int tnl_create_begin(tnl_ctx *ctx, uint64_t key, uint64_t *token);

/**
 * End this context's reservation of a name whose create made no file, or
 * whose creator's open failed (S3.8). Waiters get TNL_EV_RETRY.
 *
 * @return TNL_OK, TNL_NOT_FOUND for a name this context does not hold,
 *         TNL_INVALID for a key of 0, or -errno.
 */
int tnl_create_end(tnl_ctx *ctx, uint64_t key);

/** A tnl_close_res flag that tells the caller to delete the file. */
#define TNL_CLOSE_DELETE 0x1u
/** A tnl_close_res flag that tells the caller to delete the whole file
 * whose stream the handle opened, not the stream alone (S3.5). */
#define TNL_CLOSE_DELETE_FILE 0x2u

/**
 * What tnl_close() gives back. With either delete flag, `path` is the
 * setter's path without a NUL, or has `len` 0 when it stored none. Its
 * bytes are the context's, and stay until the context's next call.
 */
typedef struct tnl_close_res {
	uint64_t delete_cookie;	/**< the setter's cookie, with either
				     delete flag */
	uint32_t flags;		/**< TNL_CLOSE_* */
	uint32_t pad;
	tnl_datum path;		/**< the setter's path, with either delete
				     flag */
} tnl_close_res;

/**
 * Close a handle. This releases its share modes and the locks taken
 * through it (S7.10). RFC 8881 9.8 lets a server free the locks at CLOSE.
 * A lease or an oplock goes with the last open of its key. A delegation
 * goes when it is returned or revoked (S4.8).
 *
 * With TNL_CLOSE_DELETE the caller deletes the file (S3.5). The result
 * has the cookie and the path of the open that set delete pending, so
 * any server can do it. Before it unlinks the path, the caller checks
 * that the path still names this file, by its fsid, ino and gen, since a
 * rename and a new file of the old name may have come between. The
 * path's bytes stay until the next call through `ctx`, so the caller
 * unlinks or copies them first.
 *
 * A delete-pending file waits for the Windows opens of its streams (MS-FSA
 * 2.1.5.5). The close of the last of them gives TNL_CLOSE_DELETE_FILE,
 * with the file's cookie and path, and the caller deletes the whole file.
 * A delete-pending stream waits for every open of it, POSIX ones too,
 * since MS-FSA 2.1.5.5 phase 2 removes a stream only at its last close.
 *
 * Do not use the handle after its close. It keeps only the low bits of
 * its slot's generation, so after many closes of one slot it can name a
 * later open (S1.4).
 *
 * @param handle  A handle from tnl_open() or tnl_reconnect().
 * @param res     May be NULL. See tnl_close_res.
 * @return TNL_OK, TNL_NOT_FOUND for a handle that is not the calling
 *         process's, or -errno.
 */
int tnl_close(tnl_ctx *ctx, uint64_t handle, tnl_close_res *res);

/** A tnl_close_flags() flag: the directory that the handle opened is not
 * empty, so the close sets no delete pending (S3.5; MS-FSA 2.1.5.5). */
#define TNL_CLOSE_NOT_EMPTY 0x4u
/** A tnl_close_flags() flag: the open's connection is gone, and its
 * process lives on. A durable open becomes an orphan as at its owner's
 * end (S6.2; MS-SMB2 3.3.7.1). */
#define TNL_CLOSE_ORPHAN 0x8u
/** A tnl_close_flags() flag: the open's session logged off. A durable open
 * becomes an orphan whatever its grant (S6.2; MS-SMB2 3.3.5.6). */
#define TNL_CLOSE_ORPHAN_ANY 0x10u
/** A tnl_close_res flag: the open became an orphan, and it did not close
 * (S6.2). */
#define TNL_CLOSE_ORPHANED 0x20u

/**
 * Close a handle as tnl_close() does, with flags. With
 * TNL_CLOSE_NOT_EMPTY, the server found the directory that the handle
 * opened not empty just before the close, so the open's
 * TNL_OPEN_DELETE_ON_CLOSE does not make it delete pending (S3.5). A
 * delete pending that another open set stays.
 *
 * With TNL_CLOSE_ORPHAN or TNL_CLOSE_ORPHAN_ANY, a durable open can become
 * an orphan while the calling process lives on (S6.2). The result then
 * has TNL_CLOSE_ORPHANED, and the open's durable_ms counts from the call.
 * The orphan keeps its locks, and tnl_reconnect() takes it back (S6.4).
 * Any other open closes as with tnl_close(), and TNL_CLOSE_NOT_EMPTY then
 * applies. A library that knows neither flag gives TNL_INVALID and leaves
 * the handle open.
 *
 * @param handle  A handle from tnl_open() or tnl_reconnect().
 * @param flags   0, or TNL_CLOSE_NOT_EMPTY, TNL_CLOSE_ORPHAN and
 *                TNL_CLOSE_ORPHAN_ANY, with at most one of the last two.
 * @param res     May be NULL. See tnl_close_res.
 * @return As tnl_close(), and TNL_INVALID for another flag, for both
 *         orphan flags, or for TNL_CLOSE_NOT_EMPTY on an open that is not
 *         of a directory's stream 0 made with TNL_OPEN_DIR.
 */
int tnl_close_flags(tnl_ctx *ctx, uint64_t handle, uint32_t flags,
		    tnl_close_res *res);

/**
 * Finish a delete that tnl_close() handed over, after the unlink (S3.5).
 * Until then the file stays delete pending, and no open reaches it, as
 * MS-FSA 2.1.5.5 removes the name inside the close. Call it whether the
 * unlink was made or not. Either way, a file that is still there stops
 * being delete pending.
 *
 * @param file    The file the close gave the delete of: the closed
 *                handle's file, or its stream 0 for TNL_CLOSE_DELETE_FILE.
 * @param cookie  The result's delete cookie.
 * @return TNL_OK, TNL_NOT_FOUND for a delete that is not the calling
 *         process's to finish, TNL_INVALID for a `file` whose pad is not
 *         0, or -errno.
 */
int tnl_close_finish(tnl_ctx *ctx, const tnl_fileid *file, uint64_t cookie);

/**
 * Make this context take the deletes that no closer takes (S3.5). One is
 * the delete of a closer whose owner ends before it finishes. Another is
 * the delete that a close with no closer would hand back, which is the
 * close of an orphan that expires or is purged, or of an open whose owner
 * ends (S1.5, S6.3). Such a delete comes as TNL_EV_DELETE, with the file
 * and, in `token`, the cookie. tnl_delete_take() gives its path, and
 * tnl_close_finish() ends it. Only the last context registered in the
 * region takes them, and not when its owner is the one that ends. With
 * none registered, such a delete is dropped. No server checked that a
 * directory is empty at a close with no closer, so the taker removes a
 * directory only if it is empty, as rmdir(2) does.
 *
 * @param on  TNL_TRUE to take them, TNL_FALSE to stop.
 * @return TNL_OK, or -errno.
 */
int tnl_delete_ctx(tnl_ctx *ctx, tnl_bool on);

/**
 * Get the delete that a TNL_EV_DELETE event passed to the calling process
 * (S3.5). `res` gets TNL_CLOSE_DELETE, the cookie and the path, as from
 * tnl_close(). The path's bytes stay until the context's next call.
 *
 * @return TNL_OK, TNL_NOT_FOUND for a delete that is not the calling
 *         process's, TNL_INVALID, or -errno.
 */
int tnl_delete_take(tnl_ctx *ctx, const tnl_fileid *file, uint64_t cookie,
		    tnl_close_res *res);

/**
 * Set or clear the file's delete-pending state (S5.1, S5.2). Setting it
 * first breaks other keys' grants. Leases lose handle caching, and
 * delegations are recalled, but oplocks do not break (MS-FSA 2.1.4.12;
 * RFC 8881 18.25.4). On TNL_BREAK_PENDING nothing is set.
 *
 * @param handle  A handle whose access has TNL_ACC_DELETE.
 * @param on      TNL_TRUE to set delete pending, TNL_FALSE to clear it.
 * @param token   A retry token, or NULL. The wait is the same either way.
 * @return TNL_OK, TNL_ACCESS_DENIED, TNL_BREAK_PENDING, TNL_UNAVAILABLE
 *         as for tnl_break(), TNL_NOT_FOUND, or -errno.
 */
int tnl_set_delete(tnl_ctx *ctx, uint64_t handle, tnl_bool on,
		   uint64_t *token);

/** @} */

/** @name Grants
 * @{
 */

/**
 * Acknowledge a break, lowering the grant to `state` (S4.5). This serves
 * an SMB2 lease or oplock break acknowledgment, or an NFS4 DELEGRETURN
 * during a recall. For an oplock, Level II is read caching, and none and
 * exclusive are 0. MS-SMB2 3.3.5.22.1 completes exclusive as none.
 *
 * @param file    The file the grant is on.
 * @param kind    The grant's protocol, TNL_KIND_SMB2 or TNL_KIND_NFS4, as
 *                in the event's `kind`. A key names a grant only within
 *                its protocol (S4.1).
 * @param client  The client key the grant belongs to.
 * @param lease   The grant's key, the event's `lease`.
 * @param state   The state kept, within the target that was sent. It is
 *                0, read caching, read and handle caching, read and write
 *                caching, or read, write and handle caching.
 * @return TNL_OK, TNL_NOT_BREAKING, TNL_NOT_FOUND, TNL_INVALID for a
 *         `state` that is not one of those or is above the target, for
 *         another `kind`, or for a `file` whose pad is not 0, or -errno.
 */
int tnl_break_ack(tnl_ctx *ctx, const tnl_fileid *file, uint32_t kind,
		  const tnl_key *client, const tnl_key *lease,
		  uint32_t state);

/**
 * What an operation through a handle changes, for tnl_break() (S4.7).
 * Each kind of grant breaks for some of them:
 *
 * | what     | lease                                   | oplock        | delegation |
 * |----------|-----------------------------------------|---------------|------------|
 * | DATA     | to none if it has read or write caching | to none       | recalled   |
 * | NAME     | loses handle caching                    | batch to none | recalled   |
 * | SECURITY | loses handle caching                    | no break      | recalled   |
 * | ATTR     | no break                                | no break      | recalled   |
 *
 * The table follows MS-FSA 2.1.4.12, MS-SMB2 3.3.1.4, and RFC 8881 10.4.4
 * and 18.30.4. The grants that break are those of other keys, and for
 * DATA the Level II oplock of the handle's own key too.
 */
#define TNL_BREAK_DATA	   0x1u	/**< a write, a size change, zeroing or
				     punching a range, or a copy or clone
				     into the file */
#define TNL_BREAK_NAME	   0x2u	/**< a rename, a hard link or a
				     short-name change */
#define TNL_BREAK_ATTR	   0x4u	/**< attribute and time changes */
#define TNL_BREAK_SECURITY 0x8u	/**< an ACL, owner, mode or security
				     descriptor change */
/**
 * A tnl_break() flag beside the bits above. The call then holds nothing
 * (S4.7, S4.11), and needs no tnl_break_end(). The holds of earlier breaks
 * through the handle stay.
 */
#define TNL_BREAK_NO_HOLD  0x100u

/**
 * Break other keys' grants before an operation on `handle` (S4.7). On
 * TNL_BREAK_PENDING, wait for TNL_EV_RETRY and call again. Orphans whose
 * grant it would break are purged, except persistent ones whose grant is
 * not an oplock (S4.7). The grant of `handle`'s own key does not break.
 * So an NFS4 server passes an open of the client making the change, and
 * that client's delegation stays. RFC 8881 18.30.4 has a SETATTR recall
 * only other clients' delegations. The breaks hold until tnl_break_end()
 * or the handle's close, so no grant that the change would break again
 * comes back first (S4.11). With TNL_BREAK_NO_HOLD they hold nothing.
 *
 * @param handle  Any open of the calling process but an I/O open, which
 *                breaks as it opens (S3.7).
 * @param what    TNL_BREAK_* bits, at least one of them a change.
 * @param token   A retry token, or NULL. The wait is the same either way.
 * @return TNL_OK, TNL_BREAK_PENDING, TNL_UNAVAILABLE for a persistent
 *         orphan's grant other than an oplock or a lease with read, write
 *         and handle caching, or for a kept delegation (S4.7),
 *         TNL_NOT_FOUND, TNL_INVALID for a `what` with no change, an
 *         unknown bit or an I/O open, or -errno.
 */
int tnl_break(tnl_ctx *ctx, uint64_t handle, uint32_t what, uint64_t *token);

/**
 * End the holds of the tnl_break() calls through `handle` (S4.11). Call
 * it once the change those breaks made way for is done, such as the
 * rename, the write or the new ACL. Until then, and until the handle
 * closes, other keys get no grant above what those breaks left. A delete
 * open and an I/O open that writes hold until they close, whatever this
 * call does.
 *
 * @return TNL_OK, TNL_NOT_FOUND, or -errno.
 */
int tnl_break_end(tnl_ctx *ctx, uint64_t handle);

/** A tnl_dir_change() bit for when a name in the directory is added,
 * removed or renamed, or the directory's own attributes change. */
#define TNL_DIR_NAMES 0x1u
/** A tnl_dir_change() bit for when an entry's attributes, times or size
 * change. */
#define TNL_DIR_ENTRY 0x2u

/**
 * Begin a change in a directory (S4.12). Call it before the change. After
 * TNL_OK, make the change, and then call tnl_dir_change_end(), whether the
 * change was made or not. After TNL_BREAK_PENDING the change waits. Call
 * this again after TNL_EV_RETRY, for every directory of the request, or
 * give the change up with tnl_dir_change_end(). After any other result no
 * change of this call runs.
 *
 * Every SMB2 lease of `dir` with read or handle caching breaks to none,
 * and the call does not wait for the acks (MS-SMB2 3.3.1.4). With
 * TNL_DIR_NAMES the NFS4 directory delegations of `dir` are recalled, and
 * the change waits until they are returned or revoked (RFC 8881 10.9.2).
 * No directory delegation is granted until the change ends (S4.13).
 *
 * @param dir     The directory that changes.
 * @param except  The key whose lease or delegation keeps its state, or
 *                NULL. It is the ParentLeaseKey of the SMB2 open that makes
 *                the change (MS-FSA 2.1.4.12.2), or the key of the NFS4
 *                client that makes it.
 * @param what    TNL_DIR_NAMES, TNL_DIR_ENTRY or both.
 * @param token   For TNL_BREAK_PENDING, the wait's token. May be NULL.
 * @return TNL_OK, TNL_BREAK_PENDING while recalls are due (retry after
 *         TNL_EV_RETRY), TNL_BUSY while two changes of `ctx` run and
 *         neither waits, TNL_INVALID, or -errno.
 */
int tnl_dir_change(tnl_ctx *ctx, const tnl_fileid *dir,
		   const tnl_key *except, uint32_t what, uint64_t *token);

/**
 * End a change in a directory (S4.12), which ran or waited. Leases granted
 * while the change ran break to none, but for the one whose key is
 * `except`. Each open that granted one kept an event node for its break,
 * so the end does not fail for want of one (MS-SMB2 3.3.1.4).
 *
 * @return TNL_OK, TNL_INVALID, or -errno.
 */
int tnl_dir_change_end(tnl_ctx *ctx, const tnl_fileid *dir,
		       const tnl_key *except);

/**
 * A read delegation of a directory for an NFS4 client, without an open, as
 * GET_DIR_DELEGATION asks (S4.13; RFC 8881 18.39). It is recall-only.
 * DELEGRETURN is tnl_grant_release() with the client's key as both keys.
 *
 * @param dir       The directory.
 * @param client    The NFS4 client's key, as its opens pass it.
 * @param break_ms  How long a recall may take, 0 for the default.
 * @param granted   TNL_CACHE_READ, or 0 while a change of a directory runs,
 *                  a hold keeps it back, or an open of another key
 *                  writes, deletes or denies reads (S4.4).
 * @return TNL_OK, TNL_DELETE_PENDING, TNL_INVALID, or -errno.
 */
int tnl_dir_deleg(tnl_ctx *ctx, const tnl_fileid *dir, const tnl_key *client,
		  uint32_t break_ms, uint32_t *granted);

/** For tnl_open_below(), break handle caching below the directory first. */
#define TNL_BELOW_BREAK 0x2u
/** For tnl_open_below(), hold new Windows opens below the directory until
 * the rename is done. */
#define TNL_BELOW_HOLD 0x4u

/**
 * Count the Windows opens, live or orphan, below a directory (S3.9). A
 * server calls it before a directory's rename, and refuses the rename
 * with STATUS_ACCESS_DENIED while the count is not 0 (MS-FSA
 * 2.1.5.15.12). POSIX opens, NFS4 opens and LOCAL opens do not count
 * (POSIX-FSA 2.1.3.1). It compares the paths that servers store with their
 * opens (S11.1).
 *
 * With TNL_BELOW_BREAK it first breaks the handle caching of every lease
 * and batch oplock of a file with an open below, and closes the orphans
 * there that hold it and are not persistent (MS-FSA 2.1.4.2; MS-SMB2
 * 3.3.4.7). It recalls no NFS4 delegation (RFC 8881 10.4.4).
 *
 * With TNL_BELOW_HOLD the calling context holds the directory before it
 * counts, so that the rename is atomic with the count. When 64 holds run
 * already, the call counts without one. Until the hold ends, a new
 * Windows open below `dir` from another context gets TNL_BREAK_PENDING
 * and retries after TNL_EV_RETRY. Other opens go on. A second hold of the
 * same directory waits for the first. So does a hold of a directory that
 * another context announced a move into (tnl_path_moving()), and the
 * server starts its rename again once the move is done. The hold ends at
 * tnl_path_moved() with a NULL file and `dir` as the old path, at
 * tnl_open_below_end(), at the context's end, and when this call returns
 * anything but TNL_OK. A call with TNL_BELOW_HOLD also ends the context's
 * earlier hold and its announced move.
 *
 * @param dir    The directory's path, at most TNL_PATH_MAX bytes, since
 *               below a longer one every stored path is cut.
 * @param flags  TNL_BELOW_BREAK, TNL_BELOW_HOLD and TNL_NAME_CASELESS.
 * @param count  The number of Windows opens below `dir`. May be NULL.
 * @param token  For TNL_BREAK_PENDING, the wait's token. May be NULL.
 * @return TNL_OK, TNL_BREAK_PENDING while acks are due, another hold of
 *         `dir` lasts or a move into `dir` is announced (retry after
 *         TNL_EV_RETRY), TNL_INVALID for an empty or longer `dir` or an
 *         unknown flag, or -errno.
 */
int tnl_open_below(tnl_ctx *ctx, tnl_datum dir, uint32_t flags,
		   uint64_t *count, uint64_t *token);

/**
 * End the calling context's hold from tnl_open_below() without a move,
 * when the rename is refused or fails (S3.9).
 *
 * @return TNL_OK, TNL_NOT_FOUND if the context holds nothing, or -errno.
 */
int tnl_open_below_end(tnl_ctx *ctx);

/**
 * Give the time until a wait can end without TNL_EV_RETRY (S4.9). It is
 * the ms until the next deadline of the file that `token` waits on, which
 * is a break timeout or an orphan's expiry. A server that polls only its
 * event descriptor arms a timer with it and retries when it fires. Any
 * TNL_BREAK_PENDING token of this context works.
 *
 * @param token  A token that a call of this context gave with
 *               TNL_BREAK_PENDING.
 * @param ms     The ms, at least 1, or 0 when the file has no deadline.
 * @return TNL_OK, TNL_NOT_FOUND when the token's wait has ended, or
 *         -errno.
 */
int tnl_token_wait(tnl_ctx *ctx, uint64_t token, uint32_t *ms);

/**
 * End the calling context's waits on a file, for a request that will not
 * be retried (S4.9). The client cancelled it (MS-SMB2 3.3.5.16), or its
 * connection went (MS-SMB2 3.3.7.1). The context gets no TNL_EV_RETRY for
 * those waits after the call, though one queued before it may still come.
 * Their hold ends (S4.11). The breaks that the request started go on, as
 * MS-FSA 2.1.5.20 undoes none of them. The waits of a context on a file
 * share one token, so a server with another request of the context
 * waiting on the file retries that request after the call. A library
 * without the call has no symbol of this name.
 *
 * @param file  The file of the requests that waited.
 * @return TNL_OK, TNL_NOT_FOUND when the context had no wait and no wait
 *         hold on the file, TNL_INVALID for a `file` whose pad is not 0, or
 *         -errno.
 */
int tnl_wait_cancel(tnl_ctx *ctx, const tnl_fileid *file);

/** tnl_break() with TNL_BREAK_DATA, returning as it does. */
int tnl_break_read(tnl_ctx *ctx, uint64_t handle, uint64_t *token);

/**
 * Return part or all of a delegation (S4.10). This serves NFS4
 * DELEGRETURN (RFC 8881 18.6), or an atomic downgrade to a read
 * delegation (RFC 8881 18.16.3). During a recall it counts as the ack.
 * Leases and oplocks are lowered by acks alone, so this takes delegations
 * only. A delegation at 0 goes unless its client still has opens of the
 * file.
 *
 * @param file    The file the delegation is on.
 * @param client  The client's key, as given to tnl_open().
 * @param lease   The grant's key, the same as `client`.
 * @param state   The state kept, within the grant's. It is 0, read
 *                caching, or read and write caching. 0 returns the whole
 *                delegation.
 * @return TNL_OK, TNL_NOT_FOUND when the key names no delegation, as the
 *         key of an SMB2 lease or oplock never does (S4.1), TNL_INVALID
 *         for a `state` that is not one of those or is above the grant's,
 *         or for a `file` whose pad is not 0, or -errno.
 */
int tnl_grant_release(tnl_ctx *ctx, const tnl_fileid *file,
		      const tnl_key *client, const tnl_key *lease,
		      uint32_t state);

/**
 * Give a delegation's recall more time while its client flushes (S4.6).
 * RFC 8881 10.2 lets a server extend the time allowed for a recall when
 * the client is "diligently flushing state", but not without bound. The
 * recall may run until `ms` from now, if that is later than its
 * deadline. Each call counts from its own time, so the server decides
 * how long a recall may go on.
 *
 * @param file    The delegation's file.
 * @param client  Its client key.
 * @param lease   Its lease key.
 * @param ms      How long from now, not 0.
 * @return TNL_OK, TNL_NOT_FOUND when the file has no such delegation (SMB
 *         has no such step, so an SMB lease or oplock is never one),
 *         TNL_NOT_BREAKING when it is not being recalled, TNL_INVALID for
 *         an `ms` of 0 or a `file` whose pad is not 0, or -errno.
 */
int tnl_break_extend(tnl_ctx *ctx, const tnl_fileid *file,
		     const tnl_key *client, const tnl_key *lease, uint32_t ms);

#define TNL_RECONNECT_BREAKING 0x1u	/**< the grant is in a break */

/** What tnl_reconnect() gives back. */
typedef struct tnl_reconnect_res {
	tnl_fileid file;
	uint64_t handle;
	uint32_t granted;
	uint32_t epoch;
	uint32_t break_to;	/**< the break target, with
				     TNL_RECONNECT_BREAKING */
	uint32_t flags;		/**< TNL_RECONNECT_* */
	uint32_t blob_len;	/**< The caller sets the size of `blob`,
				     and the call sets the size stored. */
	uint32_t owner_len;	/**< The same for `owner_data`. */
	void *blob;		/**< may be NULL */
	void *owner_data;	/**< may be NULL */
} tnl_reconnect_res;

/**
 * Take back an orphaned durable open (S6.4). This serves an SMB2 durable
 * or persistent reconnect, or an NFS4 reclaim (CLAIM_PREVIOUS). The
 * orphan becomes a live open of `ctx`, with its grant and its locks. The
 * locks keep their `owner` values and are held through the new handle.
 * The grant's home becomes `ctx` only if the old home has ended or holds
 * no live open of the grant (S6.4). A grant in a break then sends its
 * break event again, to the new home.
 *
 * @param kind            The open's protocol, TNL_KIND_*. A cookie names
 *                        an open only within its protocol (S6.1).
 * @param client          The client key the open was made under.
 * @param cookie          The durable id given at open.
 * @param new_owner_data  The owner data that the open keeps from now on in
 *                        place of the orphan's (S6.5), or NULL to keep the
 *                        orphan's.
 * @param res             The new handle, the file and the grant. The
 *                        orphan's blob comes when `res->blob` is not NULL,
 *                        and its owner data when `res->owner_data` is not
 *                        NULL.
 * @return TNL_OK, TNL_NOT_FOUND when no such orphan is left, or for an
 *         SMB2 orphan that is not persistent and whose grant lacks handle
 *         caching (MS-SMB2 3.3.5.9.7), TNL_EXISTS
 *         when the cookie names a live open, TNL_TOO_BIG when
 *         `res->blob` or `res->owner_data` is too small
 *         (`res->blob_len` and `res->owner_len` then hold the sizes
 *         stored), TNL_INVALID for an unknown `kind` or for
 *         `new_owner_data` longer than TNL_OWNER_DATA_MAX or with a NULL
 *         `data` and a `len`, or -errno.
 */
int tnl_reconnect(tnl_ctx *ctx, uint32_t kind, const tnl_key *client,
		  uint64_t cookie, const tnl_datum *new_owner_data,
		  tnl_reconnect_res *res);

/**
 * Read the blob and the owner data of the orphan that tnl_reconnect()
 * would take, and leave it an orphan (S6.4). A server checks the user who
 * made the open from them before it reconnects. MS-SMB2 3.3.5.9.7 fails
 * another user's reconnect with STATUS_ACCESS_DENIED and keeps the open.
 *
 * @param kind        As for tnl_reconnect().
 * @param client      As for tnl_reconnect().
 * @param cookie      As for tnl_reconnect().
 * @param blob        A buffer of `*len` bytes, or NULL to ask for the
 *                    size.
 * @param len         The buffer's size, which the call sets to the
 *                    blob's size.
 * @param owner_data  A buffer of `*owner_len` bytes, or NULL to ask for
 *                    the size.
 * @param owner_len   The buffer's size, which the call sets to the owner
 *                    data's size, or NULL to ask for no owner data.
 * @return TNL_OK, TNL_NOT_FOUND, TNL_EXISTS as for tnl_reconnect(),
 *         TNL_TOO_BIG when a buffer is too small (the call then sets
 *         both sizes and copies nothing), TNL_INVALID for an unknown
 *         `kind`, or -errno.
 */
int tnl_orphan_get(tnl_ctx *ctx, uint32_t kind, const tnl_key *client,
		   uint64_t cookie, void *blob, uint32_t *len, void *owner_data,
		   uint32_t *owner_len);

/** @} */

/** @name Byte-range locks
 * @{
 */

/**
 * The two kinds of byte-range lock, for tnl_lock_req.kind (S7). They
 * conflict with each other by range and owner. They differ in how one
 * owner's locks combine:
 *
 *   - TNL_LOCK_WINDOWS (MS-FSA 2.1.5.8, 2.1.5.9), for SMB2 LOCK. Each
 *     lock is its own entry, and an unlock removes one with exactly its
 *     range. An exclusive request conflicts with the owner's own
 *     overlapping locks too. A lock of length 0 holds no byte, but at
 *     off > 0 it overlaps a range that holds off - 1 and off (S7.2).
 *   - TNL_LOCK_POSIX (RFC 8881 9.2, 18.10.3; fcntl), for NFS4 LOCK and
 *     LOCKU. An owner's locks never conflict with each other. A new one
 *     replaces what it overlaps, and merges with the owner's neighbours
 *     of the same type and handle. A length of UINT64_MAX (fcntl's 0)
 *     runs to the end of the file. A length of 0 gives TNL_INVALID.
 *
 * Windows locks bind every read and write. POSIX locks bind lock
 * requests and SMB2 I/O. They are advisory to NFS4 and LOCAL I/O, as NFS
 * locks are to NFS clients (S7.8).
 */
#define TNL_LOCK_WINDOWS 1u
#define TNL_LOCK_POSIX	 2u

/** tnl_lock_req.flags. */
#define TNL_LK_EXCL  0x1u	/**< exclusive rather than shared */
#define TNL_LK_WAIT  0x4u	/**< Wait for a conflict to go instead of
				     returning TNL_LOCK_CONFLICT. It serves
				     an NFS4 READW_LT or WRITEW_LT, or an
				     SMB2 lock without FAIL_IMMEDIATELY. */
#define TNL_LK_MINE  0x8u	/**< Set on output when the lock is the
				     calling process's. */
#define TNL_LK_ALLOC 0x10u	/**< alloc_size is set */

/** A byte range, its kind and its owner. */
typedef struct tnl_lock_req {
	uint64_t handle;
	uint64_t owner;		/**< The lock owner. For SMB2 it is a
				     value of the open that survives a
				     reconnect, such as its persistent file
				     id. For NFS4 it is the lock-owner. */
	uint64_t off;
	uint64_t len;		/**< for a POSIX lock, UINT64_MAX runs to
				     the end of the file */
	uint32_t flags;		/**< TNL_LK_* */
	uint32_t kind;		/**< TNL_LOCK_WINDOWS or TNL_LOCK_POSIX */
	uint64_t alloc_size;	/**< With TNL_LK_ALLOC, the stream's
				     allocation size. A lock at or beyond
				     it breaks delegations only (MS-FSA
				     2.1.5.8; RFC 8881 18.10.4). */
} tnl_lock_req;

/**
 * Take a byte-range lock (S7.6). It first breaks other keys' grants, as
 * tnl_break() with TNL_BREAK_DATA does. With TNL_LK_ALLOC, a lock at or
 * beyond `alloc_size` breaks delegations only. A lock that would break a
 * persistent orphan's grant gets TNL_UNAVAILABLE, unless the grant is a
 * lease with read, write and handle caching, which breaks, or an oplock,
 * whose orphan is purged. A lock that would break a kept delegation gets
 * TNL_UNAVAILABLE too (S6.8). A conflict gives TNL_LOCK_CONFLICT. With
 * TNL_LK_WAIT it gives TNL_BREAK_PENDING instead, and a TNL_EV_RETRY
 * comes when a lock on the file goes. A Windows lock over the bytes of an
 * I/O open (TNL_OPEN_IO) that it would conflict with gets
 * TNL_BREAK_PENDING too, and the TNL_EV_RETRY comes when that open closes
 * (S3.7). Nothing is taken on TNL_BREAK_PENDING.
 *
 * @param req       The range, its kind and its owner.
 * @param token     A retry token, or NULL. The wait is the same either
 *                  way.
 * @param conflict  On TNL_LOCK_CONFLICT, and on TNL_BREAK_PENDING with
 *                  TNL_LK_WAIT, one conflicting lock's off, len, flags,
 *                  kind and owner, for an NFS4 denial (RFC 8881
 *                  18.10.3). Zeroed, with kind 0, when the wait is for a
 *                  break or an I/O open. May be NULL.
 * @return TNL_OK, TNL_LOCK_CONFLICT, TNL_BREAK_PENDING, TNL_UNAVAILABLE,
 *         TNL_RESOURCES past the file's cap of locks (S10.7),
 *         TNL_NOT_FOUND for an unknown handle, TNL_RANGE for a range
 *         past 64 bits, TNL_INVALID, or -errno.
 */
int tnl_lock(tnl_ctx *ctx, const tnl_lock_req *req, uint64_t *token,
	     tnl_lock_req *conflict);

/**
 * Release a byte-range lock (S7.4, S7.5). A Windows unlock removes one
 * entry with exactly this `off` and `len`, which is the exclusive one if
 * there is one, and otherwise the newest. A POSIX unlock clears the
 * owner's locks in the range, splitting them. It is TNL_OK even if
 * nothing was locked. A split adds a lock, so past the file's cap of
 * locks it gets TNL_RESOURCES, and with the lock table full -ENOSPC.
 * Either way it changes nothing (S10.7). An NFS server answers the
 * first NFS4ERR_LOCK_RANGE (RFC 8881 18.12.4), and the second
 * NFS4ERR_DELAY. An unlock that trims a lock or takes whole locks away
 * adds no lock, so it is never refused. The one exception is a trim that
 * leaves the range [0, 2^64 - 1), which takes two locks (S7.5).
 *
 * @param req  The range, kind and owner given to tnl_lock().
 * @return TNL_OK, TNL_NOT_LOCKED, TNL_NOT_FOUND for an unknown handle,
 *         TNL_RESOURCES, TNL_RANGE, TNL_INVALID, or -errno.
 */
int tnl_unlock(tnl_ctx *ctx, const tnl_lock_req *req);

/**
 * Would this lock conflict (S7.7)? Nothing is taken, no grant breaks,
 * and nothing waits.
 *
 * @param req       The range to test.
 * @param conflict  On TNL_LOCK_CONFLICT, one conflicting lock. May be
 *                  NULL.
 * @return TNL_OK, TNL_LOCK_CONFLICT, TNL_NOT_FOUND for an unknown
 *         handle, TNL_RANGE, TNL_INVALID, or -errno.
 */
int tnl_lock_test(tnl_ctx *ctx, const tnl_lock_req *req,
		  tnl_lock_req *conflict);

/**
 * tnl_lock_test() without an open, for NFS4 LOCKT (RFC 8881 18.11.4).
 * The owner is the calling process and `req->owner`, and `req->handle`
 * is ignored. A file without state has no locks, so it gives TNL_OK.
 *
 * @param file      The file to test.
 * @param req       The range.
 * @param conflict  On TNL_LOCK_CONFLICT, one conflicting lock. May be
 *                  NULL.
 * @return TNL_OK, TNL_LOCK_CONFLICT, TNL_RANGE, TNL_INVALID, or -errno.
 */
int tnl_lock_test_file(tnl_ctx *ctx, const tnl_fileid *file,
		       const tnl_lock_req *req, tnl_lock_req *conflict);

/**
 * May this read or write proceed (S7.8)? Any I/O conflicts with another
 * owner's overlapping exclusive lock. A write also conflicts with another
 * owner's shared lock, or the same owner's shared Windows lock (MS-FSA
 * 2.1.4.10). Through an NFS4 or LOCAL open, only Windows locks count.
 * Every server calls it on its read and write path. It is cheap for a
 * file without locks.
 *
 * @param handle  The handle the I/O is on.
 * @param owner   The lock owner the I/O is for.
 * @param off     The first byte.
 * @param len     The byte count. A count of 0 checks nothing.
 * @param write   TNL_TRUE for a write, TNL_FALSE for a read.
 * @return TNL_OK, TNL_LOCK_CONFLICT, TNL_NOT_FOUND for an unknown
 *         handle, or -errno.
 */
int tnl_io_check(tnl_ctx *ctx, uint64_t handle, uint64_t owner,
		 uint64_t off, uint64_t len, tnl_bool write);

/** @} */

/** A tnl_file_info flag for a file that is delete pending. */
#define TNL_FILE_DELETE_PENDING 0x1u

/** One file's counts. */
typedef struct tnl_file_info {
	uint32_t opens;		/**< live and orphan opens */
	uint32_t orphans;
	uint32_t grants;
	uint32_t locks;
	uint32_t waiters;
	uint32_t flags;		/**< TNL_FILE_* */
	uint32_t stream_opens;	/**< for stream 0, the opens of its streams,
				     live and orphan */
	uint32_t pad;
} tnl_file_info;

/**
 * One file's counts of opens, orphans, grants, locks and waiters. Break
 * timeouts and orphan expiries that are due are applied first.
 *
 * @param file  The file to ask about.
 * @param out   The counts.
 * @return TNL_OK, TNL_NOT_FOUND when the file has no state, TNL_INVALID
 *         for a `file` whose pad is not 0, or -errno. A file (stream 0)
 *         whose streams have opens gets TNL_OK even without state of its
 *         own.
 */
int tnl_file_info_get(tnl_ctx *ctx, const tnl_fileid *file,
		      tnl_file_info *out);

/** tnl_rec_put() flags (S8.2). */
#define TNL_REC_CREATE	0x1u	/**< give TNL_EXISTS if the record is there */
#define TNL_REC_OWNED	0x2u	/**< the record goes when the writer's owner
				     ends */
#define TNL_REC_DURABLE 0x4u	/**< reach the backend before returning */
#define TNL_REC_FILE	0x8u	/**< in tnl_rec_info, keyed by a file */

/**
 * Record namespaces by convention (S11.3). Their values are UTF-8 JSON
 * objects, also by convention, and opaque to tnlock. TNL_NS_RESERVED
 * and above are kept for this header's conventions.
 */
#define TNL_NS_RESERVED 0xfff00000u
#define TNL_NS_SESSION	0xfff00001u	/**< client sessions, keyed by id */
#define TNL_NS_SHARE	0xfff00002u	/**< share connections, keyed by id */

/**
 * Store a record under a key (S8.1, S8.2). The value is copied before
 * the call returns. Any process may read, replace or delete any record.
 *
 * @param ns     The namespace. Namespaces do not share keys.
 * @param key    The key.
 * @param val    The value, at most TNL_REC_MAX bytes.
 * @param flags  TNL_REC_* bits.
 * @return TNL_OK, TNL_EXISTS with TNL_REC_CREATE on a key already there,
 *         TNL_INVALID for a value over TNL_REC_MAX or an unknown flag
 *         bit, -ENOSPC when the table is full, -EINVAL for a NULL `data`
 *         with a `len`, or -errno.
 */
int tnl_rec_put(tnl_ctx *ctx, uint32_t ns, const tnl_key *key,
		tnl_datum val, uint32_t flags);

/**
 * Read a record (S8.3).
 *
 * @param ns   The namespace.
 * @param key  The key.
 * @param buf  Where to copy the value. It may be NULL with `*len` 0, to
 *             ask for the size alone.
 * @param len  The bytes of `buf`, which the call sets to the value's size.
 * @return TNL_OK, TNL_NOT_FOUND, TNL_TOO_BIG when `buf` is too small
 *         (`*len` then holds the size needed), or -errno.
 */
int tnl_rec_get(tnl_ctx *ctx, uint32_t ns, const tnl_key *key, void *buf,
		uint32_t *len);

/**
 * Remove a record (S8.4).
 *
 * @return TNL_OK, TNL_NOT_FOUND, or -errno.
 */
int tnl_rec_del(tnl_ctx *ctx, uint32_t ns, const tnl_key *key);

/**
 * tnl_rec_put() for a record keyed by a file. File-keyed and key-keyed
 * records are kept apart. One never finds the other, in any namespace.
 *
 * @param file  The file the record belongs to.
 * @return As tnl_rec_put(), and TNL_INVALID for a `file` whose pad is not
 *         0. The two calls below return that too.
 */
int tnl_rec_put_file(tnl_ctx *ctx, uint32_t ns, const tnl_fileid *file,
		     tnl_datum val, uint32_t flags);

/** tnl_rec_get() for a record keyed by a file. */
int tnl_rec_get_file(tnl_ctx *ctx, uint32_t ns, const tnl_fileid *file,
		     void *buf, uint32_t *len);

/** tnl_rec_del() for a record keyed by a file. */
int tnl_rec_del_file(tnl_ctx *ctx, uint32_t ns, const tnl_fileid *file);

/** Event types, for tnl_event.type (S9). */
enum {
	TNL_EV_BREAK = 1,
	TNL_EV_RETRY = 2,
	TNL_EV_DELETE = 3,	/**< a delete passed to this context (S3.5) */
	TNL_EV_PURGED = 4,	/**< the end of a courtesy orphan (S6.6) */
};

#define TNL_EVF_ACK 0x1u	/**< the break needs an ack */
#define TNL_EVF_TIMEOUT 0x2u	/**< a timeout ended the break at 0 */

/**
 * One event (S9.3).
 *
 * TNL_EV_BREAK goes to the grant's home context. That is the one that
 * made the grant, or one that took it over. The home moves to the context
 * of a live open of the grant when it ends or holds no live open itself
 * (S4.4). `from` and `to` are TNL_CACHE_* states. The server sends
 * them in its own terms: an SMB2 lease break, an oplock break to Level II
 * (read caching) or none (0), or an NFS4 CB_RECALL, since any `to` of a
 * delegation is a recall. With TNL_EVF_TIMEOUT the holder did not answer
 * in time, and the grant is at 0 already. An NFS4 server then revokes the
 * delegation.
 *
 * TNL_EV_RETRY goes to a context that got TNL_BREAK_PENDING, with its
 * token and file. Retry every request that has that token. A retry can
 * fail again, and a spurious event is allowed.
 *
 * TNL_EV_DELETE goes to the context that tnl_delete_ctx() registered,
 * with the file to delete and, in `token`, the delete cookie. Take it
 * with tnl_delete_take(), unlink, and end it with tnl_close_finish().
 *
 * TNL_EV_PURGED goes to the context that called tnl_orphan_expired(), once
 * that orphan is purged or expires. It has the orphan's file, its client
 * and, in `token`, its cookie. The client has lost that open and its
 * locks. The process's own tnl_purge_orphan() sends none.
 */
typedef struct tnl_event {
	uint32_t type;		/**< TNL_EV_* */
	uint32_t flags;		/**< TNL_EVF_* */
	uint32_t from;		/**< the old state of a TNL_EV_BREAK */
	uint32_t to;		/**< the target state of a TNL_EV_BREAK */
	uint32_t epoch;		/**< the grant's epoch in a TNL_EV_BREAK */
	uint32_t kind;		/**< the grant's protocol in a
				     TNL_EV_BREAK, TNL_KIND_SMB2 or
				     TNL_KIND_NFS4 */
	uint64_t token;		/**< the token of a TNL_EV_RETRY, the
				     delete cookie of a TNL_EV_DELETE
				     (S3.5), or the cookie of the orphan of
				     a TNL_EV_PURGED */
	tnl_fileid file;
	tnl_key client;
	tnl_key lease;
} tnl_event;

/**
 * A descriptor that is readable while the context has events (S9.1).
 * Poll it, but do not read or close it. tnl_events() drains it.
 *
 * @return The descriptor, owned by the library, or -errno.
 */
int tnl_event_fd(tnl_ctx *ctx);

/**
 * Take this context's waiting events (S9.2).
 *
 * @param events      Where to copy them.
 * @param max         How many `events` holds.
 * @param timeout_ms  How long to wait for the first, in ms. 0 returns at
 *                    once, and -1 waits without limit.
 * @return The number copied, at least 1 unless the timeout passed, or
 *         -errno.
 */
int tnl_events(tnl_ctx *ctx, tnl_event *events, int max, int timeout_ms);

/**
 * Record the server's name for an open (S11.1). The name changes
 * atomically with the open. After a rename, tnl_path_moved() moves the
 * paths of every process's opens.
 *
 * A rename's count sees only the opens that have a path (S3.9). So a
 * server that learns a Windows open's path after tnl_open() sets it here
 * before it answers the create. When the new `path` of a Windows open is
 * below a directory that another context holds (tnl_open_below() with
 * TNL_BELOW_HOLD), the call records nothing and gives TNL_BREAK_PENDING,
 * as tnl_open() would. The server waits for TNL_EV_RETRY and calls again
 * with the same `moves`. If the rename went ahead, that call gives
 * TNL_MOVED, and the server looks the name up again. Both checks take
 * the whole path.
 *
 * @param handle  An open of the calling process.
 * @param path    Bytes, UTF-8 by convention, with no NUL needed. A longer
 *                one than TNL_PATH_MAX keeps its longest part that ends at
 *                a `/`, marked as cut. It is copied before the call
 *                returns. A `len` of 0 removes the path, except from a
 *                Windows open.
 * @param moves   tnl_moves() as read before the lookup that gave `path`,
 *                or 0 to skip the check, as for tnl_open_req.moves.
 * @param token   For TNL_BREAK_PENDING, the wait's token. May be NULL.
 * @return TNL_OK, TNL_BREAK_PENDING (retry after TNL_EV_RETRY),
 *         TNL_NOT_FOUND, TNL_MOVED for a path that a rename moved after
 *         `moves`, TNL_INVALID for a `len` of 4 GiB or more, a NULL
 *         `data` with a `len`, or for a Windows open a `len` of 0 or a
 *         path that keeps nothing, or -errno.
 */
int tnl_open_set_path(tnl_ctx *ctx, uint64_t handle, tnl_datum path,
		      uint64_t moves, uint64_t *token);

/**
 * The region's count of moves (S11.1). Each tnl_path_moved() raises it.
 * A server reads it before the lookup that gives a path, and passes it in
 * tnl_open_req.moves or to tnl_open_set_path().
 *
 * @return The count, which is never 0, or 0 for a NULL context or one that
 *         a fork left stale. A `moves` of 0 checks nothing.
 */
uint64_t tnl_moves(tnl_ctx *ctx);

/**
 * Announce a move before the rename(2) that makes it (S3.9). MS-FSA
 * 2.1.5.15.12 refuses a directory's rename while a file below it is open,
 * so a hold of a directory and a move into it wait for each other. When
 * another context's hold from tnl_open_below() has a directory that
 * `new_path` is below, the call records nothing, ends the caller's own
 * hold, and gives TNL_BREAK_PENDING. The server then waits for
 * TNL_EV_RETRY and starts its rename again. A hold that comes later
 * waits for the move instead. That check takes the whole of `new_path`,
 * and the announcement keeps the part of it that an open would keep
 * (tnl_open_set_path()).
 *
 * A context announces one move at a time. A server that renames a
 * directory calls tnl_open_below() first and this after it. The
 * announcement ends at tnl_path_moved() of the move, at this call with an
 * empty `new_path` when the rename fails, at the caller's close of an open
 * of the file, at the context's next announcement or hold, and at the
 * context's end. A second move of the same file waits for the first.
 *
 * @param file      The file or directory that moves.
 * @param new_path  The path it moves to, or an empty one to end the
 *                  announcement of `file`.
 * @param token     For TNL_BREAK_PENDING, the wait's token. May be NULL.
 * @return TNL_OK, TNL_BREAK_PENDING (retry after TNL_EV_RETRY),
 *         TNL_NOT_FOUND for an empty `new_path` when the caller announced
 *         no move of `file`, TNL_INVALID for a `file` whose pad is not 0
 *         or a `new_path` that keeps nothing or is 4 GiB or more, or
 *         -errno.
 */
int tnl_path_moving(tnl_ctx *ctx, const tnl_fileid *file,
		    tnl_datum new_path, uint64_t *token);

/**
 * Move the paths that a rename changed (S11.1). Every open whose path is
 * `old_path` or below it gets the same place under `new_path`, whichever
 * process holds it, and so does the path of a delete pending (S3.5). An
 * open's path that would pass TNL_PATH_MAX keeps its longest part that
 * ends at a `/`, marked as cut. A rename's count still sees the open
 * there (S3.9). Listings show no path for it, and no delete takes it. A
 * delete's path that would pass TNL_PATH_MAX is removed. The move raises
 * tnl_moves(), so an open looked up before it at `old_path` or below gets
 * TNL_MOVED. Either path may be longer than TNL_PATH_MAX. After the move
 * the call ends the caller's announcement of it, and with a NULL `file`
 * also its hold of `old_path` from tnl_open_below() (S3.9).
 *
 * @param file   The renamed file, whose opens and streams' opens move, in
 *               one stripe. NULL for a directory, which walks every stripe.
 * @param flags  TNL_NAME_CASELESS, or 0.
 * @return TNL_OK, TNL_INVALID, or -errno. -ENOSPC leaves some paths where
 *         they were.
 */
int tnl_path_moved(tnl_ctx *ctx, const tnl_fileid *file, tnl_datum old_path,
		   tnl_datum new_path, uint32_t flags);

/**
 * Record the caller's own tag for an open, for listings (S11.1). The
 * bytes are opaque to the library.
 *
 * @param handle  An open of the calling process.
 * @param tag     At most TNL_TAG_MAX bytes, copied before the call
 *                returns. A `len` of 0 removes the tag.
 * @return TNL_OK, TNL_NOT_FOUND, TNL_INVALID for a `len` over
 *         TNL_TAG_MAX or a NULL `data` with a `len`, or -errno.
 */
int tnl_open_set_tag(tnl_ctx *ctx, uint64_t handle, tnl_datum tag);

/**
 * Tag this process's owner, for listings (S11.1). Listings show the tag
 * beside the owner's opens, locks and owned records. Other processes read
 * it without this one's help. It goes when the owner ends.
 *
 * @param tag  At most TNL_OWNER_TAG_MAX bytes, copied before the call
 *             returns. A `len` of 0 removes the tag.
 * @return TNL_OK, TNL_INVALID for a `len` over TNL_OWNER_TAG_MAX or a
 *         NULL `data` with a `len`, or -errno.
 */
int tnl_set_tag(tnl_ctx *ctx, tnl_datum tag);

/**
 * Remove an orphaned durable open before it expires, as tnl_close() would
 * close it (S6.3). Its delete on close applies, and a delete that its
 * close would hand back goes to the context that tnl_delete_ctx()
 * registered. This works on a persistent orphan too. Waiters on the file
 * get TNL_EV_RETRY.
 *
 * @param kind    The open's protocol, as for tnl_reconnect().
 * @param client  The client key the open was made under.
 * @param cookie  The durable id.
 * @return TNL_OK, TNL_NOT_FOUND when no such orphan is left, TNL_EXISTS
 *         when the cookie names a live open, TNL_INVALID for an unknown
 *         `kind`, or -errno.
 */
int tnl_purge_orphan(tnl_ctx *ctx, uint32_t kind, const tnl_key *client,
		     uint64_t cookie);

/**
 * Keep the open of an NFS4 client whose lease expired until another
 * client needs what it holds (S6.6). RFC 8881 8.4.3 lets a server keep
 * an expired client's state, but a conflicting request must not wait for
 * it. The open becomes an orphan at once, with its locks, grant, blob and
 * owner data. Any conflict purges it with all its locks, even when the
 * open is persistent. A conflict is an open that its share modes refuse,
 * an operation that would break its grant, or a lock or an I/O check that
 * meets one of its locks. A lock test does not count its locks. When the
 * orphan expires, or anything but this process purges it, `ctx` gets
 * TNL_EV_PURGED. So `ctx` must go on reading its events.
 *
 * When the client comes back, tnl_reconnect() takes the open back. From
 * then on an orphan of it lasts `durable_ms` again.
 *
 * @param handle   A durable NFS4 open of the calling process.
 * @param life_ms  How long the orphan lasts from this call, in place of
 *                 the open's `durable_ms`. 0 means 60000.
 * @return TNL_OK, TNL_NOT_FOUND for no such open of this process,
 *         TNL_INVALID for an open that is not a durable NFS4 one, or
 *         -errno.
 */
int tnl_orphan_expired(tnl_ctx *ctx, uint64_t handle, uint32_t life_ms);

/**
 * End the grace period of a server that restarted (S6.7). Until then,
 * persistent orphans hold what their opens held, so that clients can
 * reclaim it (RFC 8881 8.4.2.1), and so do delegations kept for a
 * reclaim (S6.8). This purges every orphan and kept delegation of
 * protocol `kind` whose open or delegation was made before the calling
 * process attached, as no client reclaimed it. It purges an orphan as
 * tnl_purge_orphan() does. A dead earlier instance that no one ended yet
 * is ended first. Courtesy orphans made since (tnl_orphan_expired())
 * stay. It fits a protocol that one process serves, as an NFS server may
 * serve NFS4.
 *
 * @param kind    The protocol, TNL_KIND_*.
 * @param purged  How many were purged, or NULL.
 * @return TNL_OK, TNL_INVALID for an unknown `kind`, or -errno.
 */
int tnl_grace_end(tnl_ctx *ctx, uint32_t kind, uint64_t *purged);

/** @} */

#ifdef __cplusplus
}
#endif

#endif
