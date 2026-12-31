/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* libtnl_null.so grants everything and records nothing. The conformance and
 * stress suites must fail on it, which shows that they catch broken
 * exclusion. */
#include <errno.h>
#include <stdatomic.h>
#include <stdlib.h>

#include "tnlock.h"
#include "tnlock_iter.h"	/* This stub defines the walks too. */
#include "tnlock_private.h"	/* This stub defines tnl_stats_get too. */

#define API __attribute__((visibility("default")))

struct tnl_ctx {
	int unused;
};

static _Atomic uint64_t next_handle = 1;

API const char *tnl_name(void) { return "null"; }
API uint32_t tnl_info(void) { return 0; }
API int tnl_serve(const char *path, const tnl_config *cfg)
{
	(void)path;
	(void)cfg;
	return 0;
}
API int tnl_shutdown(const char *path) { (void)path; return 0; }
API int tnl_attach(const char *path, tnl_ctx **out)
{
	(void)path;
	*out = calloc(1, sizeof(**out));
	return *out ? 0 : -ENOMEM;
}
API void tnl_detach(tnl_ctx *ctx) { free(ctx); }
API int tnl_open(tnl_ctx *ctx, const tnl_open_req *req, tnl_open_res *res)
{
	/* Every open succeeds, and an SMB2 lease gets what it asked for. */
	uint32_t want = req->kind == TNL_KIND_SMB2 ? req->args.smb2.lease_state : 0;
	int keyed = req->kind == TNL_KIND_SMB2 &&
		    (req->args.smb2.key.hi || req->args.smb2.key.lo);

	(void)ctx;
	if (res == NULL)
		return -EINVAL;
	res->handle = atomic_fetch_add(&next_handle, 1);
	res->token = 0;
	res->granted = keyed ? want : 0;
	res->epoch = res->granted ? 1 : 0;
	return TNL_OK;
}
API int tnl_close(tnl_ctx *ctx, uint64_t handle, tnl_close_res *res)
{
	(void)ctx;
	(void)handle;
	if (res != NULL)
		*res = (tnl_close_res){ 0 };
	return TNL_OK;
}
API int tnl_close_flags(tnl_ctx *ctx, uint64_t handle, uint32_t flags,
			tnl_close_res *res)
{
	(void)flags;
	return tnl_close(ctx, handle, res);
}
API int tnl_open_upgrade(tnl_ctx *ctx, uint64_t handle, uint32_t flags, uint32_t share_access,
			 uint32_t share_deny, tnl_open_res *res)
{
	(void)ctx; (void)flags; (void)share_access; (void)share_deny;
	if (res != NULL)
		*res = (tnl_open_res){ .handle = handle };
	return TNL_OK;
}
API int tnl_open_downgrade(tnl_ctx *ctx, uint64_t handle, uint32_t share_access,
			   uint32_t share_deny)
{
	(void)ctx; (void)handle; (void)share_access; (void)share_deny;
	return TNL_OK;
}
API uint64_t tnl_name_key(const tnl_fileid *parent, tnl_datum name, uint32_t flags)
{
	(void)parent; (void)name; (void)flags;
	return 1;
}
API int tnl_create_begin(tnl_ctx *ctx, uint64_t key, uint64_t *token)
{
	(void)ctx; (void)key;
	if (token != NULL)
		*token = 0;
	return TNL_OK;
}
API int tnl_dir_change(tnl_ctx *ctx, const tnl_fileid *dir, const tnl_key *except,
			uint32_t what, uint64_t *token)
{
	(void)ctx; (void)dir; (void)except; (void)what;
	if (token != NULL)
		*token = 0;
	return TNL_OK;
}
API int tnl_dir_change_end(tnl_ctx *ctx, const tnl_fileid *dir, const tnl_key *except)
{
	(void)ctx; (void)dir; (void)except;
	return TNL_OK;
}
API int tnl_dir_deleg(tnl_ctx *ctx, const tnl_fileid *dir, const tnl_key *client,
		      uint32_t ms, uint32_t *granted)
{
	(void)ctx; (void)dir; (void)client; (void)ms;
	if (granted != NULL)
		*granted = TNL_CACHE_READ;
	return TNL_OK;
}
API int tnl_create_end(tnl_ctx *ctx, uint64_t key)
{
	(void)ctx; (void)key;
	return TNL_OK;
}
API int tnl_close_finish(tnl_ctx *ctx, const tnl_fileid *file, uint64_t cookie)
{
	(void)ctx; (void)file; (void)cookie;
	return TNL_OK;
}
API int tnl_delete_ctx(tnl_ctx *ctx, tnl_bool on)
{
	(void)ctx; (void)on;
	return TNL_OK;
}
API int tnl_delete_take(tnl_ctx *ctx, const tnl_fileid *file, uint64_t cookie,
			tnl_close_res *res)
{
	(void)ctx; (void)file; (void)cookie; (void)res;
	return TNL_NOT_FOUND;
}
API int tnl_break_end(tnl_ctx *ctx, uint64_t handle)
{
	(void)ctx; (void)handle;
	return TNL_OK;
}
API int tnl_set_delete(tnl_ctx *ctx, uint64_t handle, tnl_bool on, uint64_t *token)
{
	(void)ctx; (void)handle; (void)on; (void)token;
	return TNL_OK;
}
API int tnl_break_ack(tnl_ctx *ctx, const tnl_fileid *file, uint32_t kind,
		      const tnl_key *client, const tnl_key *lease, uint32_t state)
{
	(void)ctx; (void)file; (void)kind; (void)client; (void)lease; (void)state;
	return TNL_NOT_FOUND;
}
API int tnl_break_read(tnl_ctx *ctx, uint64_t handle, uint64_t *token)
{
	(void)ctx; (void)handle; (void)token;
	return TNL_OK;
}
API int tnl_break(tnl_ctx *ctx, uint64_t handle, uint32_t what, uint64_t *token)
{
	(void)ctx; (void)handle; (void)what; (void)token;
	return TNL_OK;
}
API int tnl_grant_release(tnl_ctx *ctx, const tnl_fileid *file, const tnl_key *client,
			  const tnl_key *lease, uint32_t state)
{
	(void)ctx; (void)file; (void)client; (void)lease; (void)state;
	return TNL_NOT_FOUND;
}
API int tnl_reconnect(tnl_ctx *ctx, uint32_t kind, const tnl_key *client,
		      uint64_t cookie, const tnl_datum *new_owner_data,
		      tnl_reconnect_res *res)
{
	(void)ctx; (void)kind; (void)client; (void)cookie; (void)new_owner_data; (void)res;
	return TNL_NOT_FOUND;
}
API int tnl_orphan_get(tnl_ctx *ctx, uint32_t kind, const tnl_key *client,
		       uint64_t cookie, void *blob, uint32_t *len, void *owner_data,
		       uint32_t *owner_len)
{
	(void)ctx; (void)kind; (void)client; (void)cookie; (void)blob; (void)len;
	(void)owner_data; (void)owner_len;
	return TNL_NOT_FOUND;
}
API int tnl_orphan_expired(tnl_ctx *ctx, uint64_t handle, uint32_t life_ms)
{
	(void)ctx; (void)handle; (void)life_ms;
	return TNL_OK;
}
API int tnl_grace_end(tnl_ctx *ctx, uint32_t kind, uint64_t *purged)
{
	(void)ctx; (void)kind;
	if (purged != NULL)
		*purged = 0;
	return TNL_OK;
}
API int tnl_break_extend(tnl_ctx *ctx, const tnl_fileid *file, const tnl_key *client,
			 const tnl_key *lease, uint32_t ms)
{
	(void)ctx; (void)file; (void)client; (void)lease; (void)ms;
	return TNL_NOT_FOUND;
}
API int tnl_token_wait(tnl_ctx *ctx, uint64_t token, uint32_t *ms)
{
	(void)ctx; (void)token;
	if (ms != NULL)
		*ms = 0;
	return TNL_NOT_FOUND;
}
API int tnl_wait_cancel(tnl_ctx *ctx, const tnl_fileid *file)
{
	(void)ctx; (void)file;
	return TNL_NOT_FOUND;
}
API int tnl_lock(tnl_ctx *ctx, const tnl_lock_req *req, uint64_t *token,
	     tnl_lock_req *conflict)
{
	(void)ctx; (void)req; (void)token; (void)conflict;
	return TNL_OK;
}
API int tnl_unlock(tnl_ctx *ctx, const tnl_lock_req *req)
{
	(void)ctx; (void)req;
	return TNL_OK;
}
API int tnl_lock_test(tnl_ctx *ctx, const tnl_lock_req *req, tnl_lock_req *conflict)
{
	(void)ctx; (void)req; (void)conflict;
	return TNL_OK;
}
API int tnl_lock_test_file(tnl_ctx *ctx, const tnl_fileid *file,
			   const tnl_lock_req *req, tnl_lock_req *conflict)
{
	(void)ctx; (void)file; (void)req; (void)conflict;
	return TNL_OK;
}
API int tnl_io_check(tnl_ctx *ctx, uint64_t handle, uint64_t owner, uint64_t off,
		     uint64_t len, tnl_bool write)
{
	(void)ctx; (void)handle; (void)owner; (void)off; (void)len; (void)write;
	return TNL_OK;
}
API int tnl_file_info_get(tnl_ctx *ctx, const tnl_fileid *file,
			  tnl_file_info *out)
{
	(void)ctx; (void)file; (void)out;
	return TNL_NOT_FOUND;
}
API int tnl_rec_put(tnl_ctx *ctx, uint32_t ns, const tnl_key *key, tnl_datum val,
		    uint32_t flags)
{
	(void)ctx; (void)ns; (void)key; (void)val; (void)flags;
	return TNL_OK;
}
API int tnl_rec_get(tnl_ctx *ctx, uint32_t ns, const tnl_key *key, void *buf,
		    uint32_t *len)
{
	(void)ctx; (void)ns; (void)key; (void)buf; (void)len;
	return TNL_NOT_FOUND;
}
API int tnl_rec_del(tnl_ctx *ctx, uint32_t ns, const tnl_key *key)
{
	(void)ctx; (void)ns; (void)key;
	return TNL_NOT_FOUND;
}
API int tnl_rec_put_file(tnl_ctx *ctx, uint32_t ns, const tnl_fileid *file,
			 tnl_datum val, uint32_t flags)
{
	(void)ctx; (void)ns; (void)file; (void)val; (void)flags;
	return TNL_OK;
}
API int tnl_rec_get_file(tnl_ctx *ctx, uint32_t ns, const tnl_fileid *file,
			 void *buf, uint32_t *len)
{
	(void)ctx; (void)ns; (void)file; (void)buf; (void)len;
	return TNL_NOT_FOUND;
}
API int tnl_rec_del_file(tnl_ctx *ctx, uint32_t ns, const tnl_fileid *file)
{
	(void)ctx; (void)ns; (void)file;
	return TNL_NOT_FOUND;
}
API int tnl_fsid_revoke(tnl_ctx *ctx, uint64_t fsid, uint32_t flags,
			tnl_revoke_res *res)
{
	(void)ctx; (void)fsid; (void)flags;
	if (res != NULL)
		res->grants = res->orphans = 0;
	return TNL_OK;
}
API uint64_t tnl_stream_hash(tnl_datum name)
{
	(void)name;
	return 0;
}
API int tnl_event_fd(tnl_ctx *ctx) { (void)ctx; return -ENOSYS; }
API int tnl_events(tnl_ctx *ctx, tnl_event *events, int max, int ms)
{
	(void)ctx; (void)events; (void)max; (void)ms;
	return 0;
}
/* This stub keeps no names, listings or stats (S11), so it lists
 * nothing. */
API int tnl_open_set_path(tnl_ctx *ctx, uint64_t handle, tnl_datum path,
			  uint64_t moves, uint64_t *token)
{
	(void)ctx; (void)handle; (void)path; (void)moves;
	if (token != NULL)
		*token = 0;
	return -ENOSYS;
}
/* No move is ever counted, so every open's `moves` checks nothing. */
API uint64_t tnl_moves(tnl_ctx *ctx)
{
	(void)ctx;
	return 0;
}
API int tnl_path_moving(tnl_ctx *ctx, const tnl_fileid *file,
			tnl_datum new_path, uint64_t *token)
{
	(void)ctx; (void)file; (void)new_path;
	if (token != NULL)
		*token = 0;
	return TNL_OK;
}
API int tnl_path_moved(tnl_ctx *ctx, const tnl_fileid *file, tnl_datum old_path,
			tnl_datum new_path, uint32_t flags)
{
	(void)ctx; (void)file; (void)old_path; (void)new_path; (void)flags;
	return -ENOSYS;
}
API int tnl_open_below(tnl_ctx *ctx, tnl_datum dir, uint32_t flags, uint64_t *count,
			uint64_t *token)
{
	(void)ctx; (void)dir; (void)flags;
	if (count != NULL)
		*count = 0;
	if (token != NULL)
		*token = 0;
	return TNL_OK;
}
API int tnl_open_below_end(tnl_ctx *ctx)
{
	(void)ctx;
	return TNL_NOT_FOUND;
}
API int tnl_open_set_tag(tnl_ctx *ctx, uint64_t handle, tnl_datum tag)
{
	(void)ctx; (void)handle; (void)tag;
	return -ENOSYS;
}
API int tnl_set_tag(tnl_ctx *ctx, tnl_datum tag)
{
	(void)ctx; (void)tag;
	return -ENOSYS;
}
API int tnl_forall(tnl_ctx *ctx, uint32_t flags, tnl_cursor *cursor,
		   tnl_file_cb callback, void *arg)
{
	(void)ctx; (void)flags; (void)cursor; (void)callback; (void)arg;
	return -ENOSYS;
}
API int tnl_file_opens(tnl_ctx *ctx, const tnl_fileid *file, tnl_open_cb callback,
		       void *arg)
{
	(void)ctx; (void)file; (void)callback; (void)arg;
	return -ENOSYS;
}
API int tnl_file_locks(tnl_ctx *ctx, const tnl_fileid *file, tnl_lock_cb callback,
		       void *arg)
{
	(void)ctx; (void)file; (void)callback; (void)arg;
	return -ENOSYS;
}
API int tnl_rec_forall(tnl_ctx *ctx, uint32_t ns, tnl_cursor *cursor,
		       tnl_rec_cb callback, void *arg)
{
	(void)ctx; (void)ns; (void)cursor; (void)callback; (void)arg;
	return -ENOSYS;
}
API int tnl_proc_forall(tnl_ctx *ctx, tnl_proc_cb callback, void *arg)
{
	(void)ctx; (void)callback; (void)arg;
	return -ENOSYS;
}
API int tnl_stats_get(tnl_ctx *ctx, tnl_stats *out)
{
	(void)ctx; (void)out;
	return -ENOSYS;
}
API int tnl_maintain(tnl_ctx *ctx) { (void)ctx; return -ENOSYS; }
API int tnl_config_file(const char *path) { (void)path; return 0; }
API int tnl_purge_orphan(tnl_ctx *ctx, uint32_t kind, const tnl_key *client,
			 uint64_t cookie)
{
	(void)ctx; (void)kind; (void)client; (void)cookie;
	return -ENOSYS;
}
