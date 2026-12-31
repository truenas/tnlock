/* SPDX-License-Identifier: LGPL-3.0-or-later */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "peer.h"

struct api api;

/* The read, write and delete bits of NT access mask `mask` (MS-FSA 2.1.5.1.2.2). */
static uint32_t access_bits(uint32_t mask)
{
	return ((mask & (TNL_ACC_READ_DATA | TNL_ACC_EXECUTE)) ? TNL_READ : 0) |
	       ((mask & (TNL_ACC_WRITE_DATA | TNL_ACC_APPEND_DATA)) ? TNL_WRITE : 0) |
	       ((mask & TNL_ACC_DELETE) ? TNL_DELETE : 0);
}

static void cannot(const treq *req, const char *why)
{
	fprintf(stderr, "to_req: %s (access 0x%x share 0x%x flags 0x%x want 0x%x)\n",
		why, req->access, req->share, req->flags, req->want);
	exit(2);
}

/* The typed request that a server would send for req, as peer.h says. */
tnl_open_req to_req(const treq *req)
{
	const uint32_t public_flags = TNL_OPEN_DELETE_ON_CLOSE | TNL_OPEN_DURABLE |
			     TNL_OPEN_TRUNCATE | TNL_OPEN_DIR |
			     TNL_OPEN_PERSIST | TNL_OPEN_ALLOC;
	const uint32_t mine = T_RECALL | T_BREAK_HANDLE | T_OPLOCK | T_NAMED;
	int lease = req->lease.hi != 0 || req->lease.lo != 0;
	uint32_t bits = access_bits(req->access);
	tnl_open_req open_req = {
		/* Flags the suite does not know pass through for the library to
		 * refuse. */
		.flags = req->flags & ~mine,
		.file = req->file,
		.client = req->client,
		.cookie = req->cookie,
		.blob = { .data = req->blob, .len = req->blob_len },
		.durable_ms = req->durable_ms,
		.break_ms = req->break_ms,
		.moves = req->moves,
		.owner_data = { .data = req->owner_data, .len = req->owner_data_len },
	};

	(void)public_flags;
	if (req->flags & T_NAMED) {
		open_req.path = (tnl_datum){ .data = req->path, .len = req->path_len };
		open_req.tag = (tnl_datum){ .data = req->tag, .len = req->tag_len };
	}
	if (req->flags & T_RECALL) {
		uint32_t want = 0x0400; /* WANT_NO_DELEG */

		/* RFC 8881 18.25.4: an NFS4 deny of WRITE denies delete too. */
		if ((bits & ~(TNL_READ | TNL_WRITE)) || !(bits & (TNL_READ | TNL_WRITE)) ||
		    ((req->share & TNL_WRITE) != 0) != ((req->share & TNL_DELETE) != 0))
			cannot(req, "no NFS4 OPEN has this access and share");
		if (req->want == TNL_CACHE_READ)
			want = 0x0100; /* WANT_READ_DELEG */
		else if (req->want == (TNL_CACHE_READ | TNL_CACHE_WRITE))
			want = 0x0300; /* WANT_ANY_DELEG, write or else read */
		else if (req->want != 0)
			cannot(req, "no delegation has this state");
		open_req.kind = TNL_KIND_NFS4;
		open_req.args.nfs4.share_access = ((bits & TNL_READ) ? 1 : 0) |
					((bits & TNL_WRITE) ? 2 : 0) | want;
		open_req.args.nfs4.share_deny = ((req->share & TNL_READ) ? 0 : 1) |
				      ((req->share & TNL_WRITE) ? 0 : 2);
	} else if (req->flags & T_BREAK_HANDLE) {
		if (lease || req->share != (TNL_READ | TNL_WRITE | TNL_DELETE))
			cannot(req, "a LOCAL open shares read, write and delete, and has no grant");
		open_req.kind = TNL_KIND_LOCAL;
		open_req.args.local.access = (bits & (TNL_READ | TNL_WRITE)) | TNL_DELETE;
	} else {
		open_req.kind = TNL_KIND_SMB2;
		open_req.args.smb2.access = req->access;
		open_req.args.smb2.share = req->share;
		open_req.args.smb2.alloc_size = req->alloc_size;
		if (lease && (req->flags & T_OPLOCK)) {
			if (req->want == TNL_CACHE_READ)
				open_req.args.smb2.oplock = 0x01;
			else if (req->want == (TNL_CACHE_READ | TNL_CACHE_WRITE))
				open_req.args.smb2.oplock = 0x08;
			else if (req->want ==
				 (TNL_CACHE_READ | TNL_CACHE_WRITE | TNL_CACHE_HANDLE))
				open_req.args.smb2.oplock = 0x09;
			else
				cannot(req, "no oplock has this state");
			open_req.args.smb2.key = req->lease;
		} else if (lease) {
			open_req.args.smb2.oplock = 0xff;
			open_req.args.smb2.lease_state = req->want;
			open_req.args.smb2.key = req->lease;
			open_req.args.smb2.epoch = req->epoch;
		}
	}
	return open_req;
}

/* Makes a random request one that to_req() can say. The generators of
 * storm.c and trace.c draw any mix of bits. */
void treq_fit(treq *open_req)
{
	if (open_req->flags & T_RECALL) {
		open_req->flags &= ~(T_BREAK_HANDLE | T_OPLOCK);
		open_req->access &= ~TNL_ACC_DELETE;
		if (!(access_bits(open_req->access) & (TNL_READ | TNL_WRITE)))
			open_req->access |= TNL_ACC_READ_DATA;
		/* An NFS4 deny of WRITE is a deny of delete too. */
		open_req->share = (open_req->share & TNL_WRITE) ? open_req->share | TNL_DELETE :
						open_req->share & ~TNL_DELETE;
		if (open_req->want != 0 && open_req->want != TNL_CACHE_READ &&
		    open_req->want != (TNL_CACHE_READ | TNL_CACHE_WRITE))
			open_req->want = TNL_CACHE_READ;
	} else if (open_req->flags & T_BREAK_HANDLE) {
		open_req->flags &= ~T_OPLOCK;
		open_req->lease = (tnl_key){ 0, 0 };
		open_req->want = 0;
		open_req->share = TNL_READ | TNL_WRITE | TNL_DELETE;
	}
}

int api_open(tnl_ctx *context, const treq *req, tnl_open_res *res)
{
	tnl_open_req open_req = to_req(req);

	return api.open(context, &open_req, res);
}

/* Puts a suite lock request in the ABI's form by moving T_LK_POSIX to
 * kind. A request that set kind itself passes as it is. */
static tnl_lock_req lk_in(const tnl_lock_req *req)
{
	tnl_lock_req lock = *req;

	if (lock.kind == 0) {
		lock.kind = (lock.flags & T_LK_POSIX) ? TNL_LOCK_POSIX :
						  TNL_LOCK_WINDOWS;
		lock.flags &= ~T_LK_POSIX;
	}
	return lock;
}

/* Puts a conflict the library reported in the suite's form. */
static void lk_out(tnl_lock_req *lock)
{
	if (lock->kind == TNL_LOCK_POSIX)
		lock->flags |= T_LK_POSIX;
	lock->kind = 0;
}

/* The library's lock calls, for a request in the suite's form. */
int api_lock(tnl_ctx *context, const tnl_lock_req *req, uint64_t *token,
	     tnl_lock_req *conflict)
{
	tnl_lock_req lock = lk_in(req);
	int status = api.lock(context, &lock, token, conflict);

	if (status == TNL_LOCK_CONFLICT && conflict != NULL)
		lk_out(conflict);
	return status;
}

int api_unlock(tnl_ctx *context, const tnl_lock_req *req)
{
	tnl_lock_req lock = lk_in(req);

	return api.unlock(context, &lock);
}

int api_lock_test_file(tnl_ctx *context, const tnl_fileid *file_id,
		       const tnl_lock_req *req, tnl_lock_req *conflict)
{
	tnl_lock_req lock = lk_in(req);
	int status = api.lock_test_file(context, file_id, &lock, conflict);

	if (status == TNL_LOCK_CONFLICT && conflict != NULL)
		lk_out(conflict);
	return status;
}
static struct stress_shm *shm;
static int failed;

enum op {
	P_ATTACH2 = 1, P_DETACH2, P_OPEN, P_CLOSE, P_SET_DELETE,
	P_BREAK_ACK, P_BREAK_READ, P_RECONNECT, P_LOCK, P_UNLOCK,
	P_LOCK_TEST, P_IO_CHECK, P_FILE_INFO, P_REC_PUT, P_REC_GET,
	P_REC_DEL, P_EVENTS, P_POLL_FD, P_FORK_STALE, P_STRESS, P_DETACH,
	P_BREAK, P_GRANT_RELEASE, P_BREAK_EXTEND, P_ORPHAN_EXPIRED,
	P_GRACE_END, P_LOCK_TEST_FILE, P_FORK_HOLD, P_EXIT,
	P_SET_PATH, P_SET_TAG, P_OWNER_TAG, P_SHUTDOWN, P_OPEN_UPGRADE,
	P_OPEN_DOWNGRADE, P_BREAK_END, P_CLOSE_FINISH, P_CREATE_BEGIN,
	P_DIR_CHANGE, P_DIR_CHANGE_END,
};

/* An open's blob, path and tag go in cmd.data in that order. */
#define DATA_MAX (TNL_BLOB_MAX + TNL_PATH_MAX + TNL_TAG_MAX + TNL_OWNER_DATA_MAX)


struct cmd {
	int op;
	int ctx;
	int timeout_ms;
	int arg;
	uint64_t handle;
	uint64_t cookie;
	tnl_open_req open;
	tnl_lock_req lock;
	tnl_fileid file;
	tnl_key client;
	tnl_key lease;
	tnl_key key;
	uint32_t state;
	uint32_t ns;
	uint32_t len;
	uint32_t flags;
	struct stress_args st;
	uint8_t data[DATA_MAX];
};

struct reply {
	int rc;
	int n;
	tnl_open_res open;
	tnl_close_res close;
	tnl_reconnect_res rr;
	tnl_lock_req conflict;
	tnl_file_info info;
	uint64_t token;
	uint32_t len;
	struct stress_res st;
	tnl_event ev[16];
	uint8_t data[TNL_REC_MAX];
};

static void *sym(void *handle, const char *name)
{
	void *symbol = dlsym(handle, name);

	if (symbol == NULL) {
		fprintf(stderr, "missing symbol %s\n", name);
		exit(2);
	}
	return symbol;
}

void api_load(const char *lib)
{
	void *handle = dlopen(lib, RTLD_NOW | RTLD_LOCAL);

	if (handle == NULL) {
		fprintf(stderr, "dlopen %s: %s\n", lib, dlerror());
		exit(2);
	}
#define REQUIRE(field, name) *(void **)&api.field = sym(handle, name)
	REQUIRE(name, "tnl_name");
	REQUIRE(info, "tnl_info");
	REQUIRE(serve, "tnl_serve");
	REQUIRE(shutdown, "tnl_shutdown");
	REQUIRE(attach, "tnl_attach");
	REQUIRE(detach, "tnl_detach");
	REQUIRE(open, "tnl_open");
	REQUIRE(close, "tnl_close");
	REQUIRE(set_delete, "tnl_set_delete");
	REQUIRE(break_ack, "tnl_break_ack");
	REQUIRE(break_read, "tnl_break_read");
	REQUIRE(reconnect, "tnl_reconnect");
	REQUIRE(lock, "tnl_lock");
	REQUIRE(unlock, "tnl_unlock");
	REQUIRE(lock_test, "tnl_lock_test");
	REQUIRE(io_check, "tnl_io_check");
	REQUIRE(file_info, "tnl_file_info_get");
	REQUIRE(rec_put, "tnl_rec_put");
	REQUIRE(rec_get, "tnl_rec_get");
	REQUIRE(rec_del, "tnl_rec_del");
	REQUIRE(event_fd, "tnl_event_fd");
	REQUIRE(events, "tnl_events");
#undef REQUIRE
	*(void **)&api.brk = dlsym(handle, "tnl_break");
	*(void **)&api.grant_release = dlsym(handle, "tnl_grant_release");
	*(void **)&api.break_extend = dlsym(handle, "tnl_break_extend");
	*(void **)&api.orphan_expired = dlsym(handle, "tnl_orphan_expired");
	*(void **)&api.open_upgrade = dlsym(handle, "tnl_open_upgrade");
	*(void **)&api.open_downgrade = dlsym(handle, "tnl_open_downgrade");
	*(void **)&api.break_end = dlsym(handle, "tnl_break_end");
	*(void **)&api.close_finish = dlsym(handle, "tnl_close_finish");
	*(void **)&api.delete_ctx = dlsym(handle, "tnl_delete_ctx");
	*(void **)&api.delete_take = dlsym(handle, "tnl_delete_take");
	*(void **)&api.name_key = dlsym(handle, "tnl_name_key");
	*(void **)&api.create_begin = dlsym(handle, "tnl_create_begin");
	*(void **)&api.create_end = dlsym(handle, "tnl_create_end");
	*(void **)&api.dir_change = dlsym(handle, "tnl_dir_change");
	*(void **)&api.dir_change_end = dlsym(handle, "tnl_dir_change_end");
	*(void **)&api.dir_deleg = dlsym(handle, "tnl_dir_deleg");
	*(void **)&api.open_below = dlsym(handle, "tnl_open_below");
	*(void **)&api.path_moved = dlsym(handle, "tnl_path_moved");
	*(void **)&api.open_below_end = dlsym(handle, "tnl_open_below_end");
	*(void **)&api.moves = dlsym(handle, "tnl_moves");
	*(void **)&api.path_moving = dlsym(handle, "tnl_path_moving");
	*(void **)&api.grace_end = dlsym(handle, "tnl_grace_end");
	*(void **)&api.lock_test_file = dlsym(handle, "tnl_lock_test_file");
	*(void **)&api.open_set_path = dlsym(handle, "tnl_open_set_path");
	*(void **)&api.open_set_tag = dlsym(handle, "tnl_open_set_tag");
	*(void **)&api.set_tag = dlsym(handle, "tnl_set_tag");
	*(void **)&api.forall = dlsym(handle, "tnl_forall");
	*(void **)&api.file_opens = dlsym(handle, "tnl_file_opens");
	*(void **)&api.file_locks = dlsym(handle, "tnl_file_locks");
	*(void **)&api.rec_forall = dlsym(handle, "tnl_rec_forall");
	*(void **)&api.proc_forall = dlsym(handle, "tnl_proc_forall");
	*(void **)&api.stats_get = dlsym(handle, "tnl_stats_get");
	*(void **)&api.maintain = dlsym(handle, "tnl_maintain");
	*(void **)&api.purge_orphan = dlsym(handle, "tnl_purge_orphan");
	*(void **)&api.orphan_get = dlsym(handle, "tnl_orphan_get");
	*(void **)&api.token_wait = dlsym(handle, "tnl_token_wait");
	*(void **)&api.wait_cancel = dlsym(handle, "tnl_wait_cancel");
	*(void **)&api.close_flags = dlsym(handle, "tnl_close_flags");
	*(void **)&api.stream_hash = dlsym(handle, "tnl_stream_hash");
	*(void **)&api.rec_put_file = dlsym(handle, "tnl_rec_put_file");
	*(void **)&api.rec_get_file = dlsym(handle, "tnl_rec_get_file");
	*(void **)&api.rec_del_file = dlsym(handle, "tnl_rec_del_file");
	*(void **)&api.fsid_revoke = dlsym(handle, "tnl_fsid_revoke");
	*(void **)&api.config_file = dlsym(handle, "tnl_config_file");
	/* A protected run of the suites names its config file here, since a
	 * test must not change /etc/tnlock.conf (S10.8). */
	const char *config = getenv("TNL_TEST_CONFIG");

	if (config != NULL &&
	    (api.config_file == NULL || api.config_file(config) != 0)) {
		fprintf(stderr, "%s: no tnl_config_file, or it refused %s\n",
			lib, config);
		exit(2);
	}
}

void peer_shm_init(void)
{
	shm = mmap(NULL, sizeof(*shm), PROT_READ | PROT_WRITE,
		   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (shm == MAP_FAILED)
		exit(2);
}

void peer_mark_dead(int k)
{
	atomic_store(&shm->dead[(k + 1) & 4095], 1);
}

int peer_failed(void)
{
	int result = failed;

	failed = 0;
	return result;
}

static int writeall(int fd, const void *buf, size_t len)
{
	const uint8_t *ptr = buf;

	while (len > 0) {
		ssize_t written = write(fd, ptr, len);

		if (written < 0 && errno == EINTR)
			continue;
		if (written <= 0)
			return -1;
		ptr += written;
		len -= (size_t)written;
	}
	return 0;
}

static int readall(int fd, void *buf, size_t len, int timeout_ms)
{
	uint8_t *ptr = buf;

	while (len > 0) {
		struct pollfd poll_fd = { .fd = fd, .events = POLLIN };
		ssize_t got;
		int ready = poll(&poll_fd, 1, timeout_ms);

		if (ready < 0 && errno == EINTR)
			continue;
		if (ready <= 0)
			return -1;
		got = read(fd, ptr, len);
		if (got < 0 && errno == EINTR)
			continue;
		if (got <= 0)
			return -1;
		ptr += got;
		len -= (size_t)got;
	}
	return 0;
}

uint64_t now_ms(void)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return (uint64_t)now.tv_sec * 1000 + (uint64_t)now.tv_nsec / 1000000;
}

static uint32_t next_random(uint32_t *state)
{
	*state ^= *state << 13;
	*state ^= *state >> 17;
	*state ^= *state << 5;
	return *state;
}

static void bad(struct stress_res *result, int status, int step)
{
	if (result->errors++ == 0) {
		result->first_err = status;
		result->first_step = step;
	}
}

uint64_t now_us(void)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return (uint64_t)now.tv_sec * 1000000 + (uint64_t)now.tv_nsec / 1000;
}

void spin_us(int us)
{
	uint64_t end = now_us() + (uint64_t)us;

	while (now_us() < end)
		;
}

static void hold(int us)
{
	if (us > 0) {
		spin_us(us);
		return;
	}
	for (volatile int i = 0; i < 200; i++)
		;
}

/* Enters and leaves the critical section of slot `slot` as peer `id`. */
static void enter(struct stress_res *result, int slot, int id, int us)
{
	int prev = atomic_exchange(&shm->holder[slot], id);

	if (prev != 0 && !atomic_load(&shm->dead[prev & 4095]))
		result->violations++;
	result->wins++;
	hold(us);
	atomic_compare_exchange_strong(&shm->holder[slot], &id, 0);
}

static int stress(tnl_ctx *context, const struct stress_args *args,
		  struct stress_res *result)
{
	uint64_t end = now_ms() + (uint64_t)args->ms;
	uint32_t seed = args->seed | 1;
	tnl_open_res res;
	tnl_lock_req lock;
	uint64_t handles[4] = { 0 };
	int status;

	memset(result, 0, sizeof(*result));
	if (args->kind == S_EXCL_LOCK) {
		treq req = {
			.file = { 7, 2 }, .access = TNL_READ | TNL_WRITE,
			.share = TNL_READ | TNL_WRITE | TNL_DELETE,
		};

		status = api_open(context, &req, &res);
		if (status != TNL_OK) {
			bad(result, status, 1);
			return 0;
		}
		handles[0] = res.handle;
	}
	while (result->ops % 64 != 0 || now_ms() < end) {
		result->ops++;
		if (args->kind == S_EXCL_OPEN) {
			treq req = {
				.file = { 7, 1 }, .access = TNL_WRITE, .share = 0,
				.client = { (uint64_t)args->k + 1, 0 },
				.lease = { (uint64_t)args->k + 1, 1 },
				.want = (next_random(&seed) & 1) ? TNL_CACHE_READ : 0,
			};

			status = api_open(context, &req, &res);
			if (status == TNL_SHARING_VIOLATION) {
				result->refused++;
				continue;
			}
			if (status != TNL_OK) {
				bad(result, status, 2);
				continue;
			}
			enter(result, 0, args->k + 1, args->hold_us);
			status = api.close(context, res.handle, NULL);
			if (status != TNL_OK)
				bad(result, status, 3);
		} else if (args->kind == S_EXCL_LOCK) {
			lock = (tnl_lock_req){
				.handle = handles[0], .owner = handles[0], .off = 0,
				.len = 100, .flags = TNL_LK_EXCL,
				.kind = TNL_LOCK_WINDOWS,
			};
			status = api.lock(context, &lock, NULL, NULL);
			if (status == TNL_LOCK_CONFLICT) {
				result->refused++;
				continue;
			}
			if (status != TNL_OK) {
				bad(result, status, 4);
				continue;
			}
			enter(result, 1, args->k + 1, args->hold_us);
			status = api.unlock(context, &lock);
			if (status != TNL_OK)
				bad(result, status, 5);
		} else {
			unsigned slot = next_random(&seed) % 4, what = next_random(&seed) % 8;
			static const uint32_t modes[4][2] = {
				{ TNL_READ, TNL_READ | TNL_WRITE | TNL_DELETE },
				{ TNL_READ | TNL_WRITE, TNL_READ | TNL_WRITE | TNL_DELETE },
				{ TNL_READ, TNL_READ },
				{ TNL_WRITE, TNL_READ | TNL_WRITE },
			};
			const uint32_t *mode = modes[next_random(&seed) % 4];

			if (handles[slot] == 0) {
				treq req = {
					.file = { 8, next_random(&seed) % 4 },
					.access = mode[0] & 3, .share = mode[1],
					.client = { (uint64_t)args->k + 1, 0 },
					.lease = { (uint64_t)args->k + 1,
						   slot + 1 },
					.want = (what & 1) ? TNL_CACHE_READ : 0,
				};

				status = api_open(context, &req, &res);
				if (status == TNL_OK) {
					handles[slot] = res.handle;
					result->wins++;
				} else if (status == TNL_SHARING_VIOLATION) {
					result->refused++;
				} else {
					bad(result, status, 6);
				}
			} else if (what < 3) {
				lock = (tnl_lock_req){
					.handle = handles[slot], .owner = handles[slot],
					.off = (next_random(&seed) % 16) * 8, .len = 8,
					.flags = (what & 1) ? TNL_LK_EXCL : 0,
					.kind = TNL_LOCK_WINDOWS,
				};
				status = api.lock(context, &lock, NULL, NULL);
				if (status == TNL_LOCK_CONFLICT)
					result->refused++;
				else if (status != TNL_OK)
					bad(result, status, 7);
				if (status == TNL_OK) {
					status = api.unlock(context, &lock);
					if (status != TNL_OK)
						bad(result, status, 8);
				}
			} else if (what < 5) {
				status = api.io_check(context, handles[slot], handles[slot],
						      (next_random(&seed) % 16) * 8, 8,
						      (int)(what & 1));
				if (status == TNL_LOCK_CONFLICT)
					result->refused++;
				else if (status != TNL_OK)
					bad(result, status, 9);
			} else {
				status = api.close(context, handles[slot], NULL);
				if (status != TNL_OK)
					bad(result, status, 10);
				handles[slot] = 0;
			}
		}
	}
	for (int i = 0; i < 4; i++) {
		if (handles[i] != 0) {
			status = api.close(context, handles[i], NULL);
			if (status != TNL_OK)
				bad(result, status, 11);
		}
	}
	return 0;
}

static int fork_stale(tnl_ctx *context)
{
	pid_t pid = fork();
	int wait_status = 0;

	if (pid == 0) {
		treq req = {
			.file = { 9, 9 }, .access = TNL_READ,
			.share = TNL_READ | TNL_WRITE | TNL_DELETE,
		};
		tnl_open_res res;
		tnl_file_info file_info;
		tnl_fileid file_id = { .fsid = 9, .ino = 9 };
		int open_status = api_open(context, &req, &res);
		int info_status = api.file_info(context, &file_id, &file_info);

		api.detach(context);
		_exit((open_status == -ESTALE && info_status == -ESTALE) ? 0 : 1);
	}
	if (pid < 0)
		return -errno;
	waitpid(pid, &wait_status, 0);
	return WIFEXITED(wait_status) ? WEXITSTATUS(wait_status) : 99;
}

/* In mode 1 the child opens (100, 62) through its own context and detaches
 * the inherited one. In mode 0 it only lives. This returns once the child
 * is ready. */
static int fork_hold(tnl_ctx *context, const char *path, int mode, int ms)
{
	int fds[2];
	pid_t pid;
	char byte = 1;

	if (pipe(fds) != 0)
		return -errno;
	pid = fork();
	if (pid == 0) {
		close(fds[0]);
		if (mode == 1) {
			treq req = { .file = { 100, 62 },
					   .access = TNL_READ | TNL_WRITE };
			tnl_open_res res;
			tnl_ctx *own;

			if (api.attach(path, &own) != 0 ||
			    api_open(own, &req, &res) != TNL_OK)
				_exit(1);
			api.detach(context);
		}
		if (write(fds[1], &byte, 1) != 1)
			_exit(1);
		usleep((useconds_t)ms * 1000);
		_exit(0);
	}
	close(fds[1]);
	if (pid < 0) {
		close(fds[0]);
		return -errno;
	}
	if (read(fds[0], &byte, 1) != 1) {
		close(fds[0]);
		waitpid(pid, NULL, 0);
		return -EIO;
	}
	close(fds[0]);
	return 0;
}

static const uint32_t kinds[] = { TNL_KIND_SMB2, TNL_KIND_NFS4,
				   TNL_KIND_LOCAL };

int any_break_ack(tnl_ctx *context, const tnl_fileid *file_id, const tnl_key *client,
		  const tnl_key *lease, uint32_t state)
{
	int status = TNL_NOT_FOUND;

	for (int i = 0; i < 2 && status == TNL_NOT_FOUND; i++)
		status = api.break_ack(context, file_id, kinds[i], client, lease, state);
	return status;
}

static int reconnect_kinds(tnl_ctx *context, const tnl_key *client, uint64_t cookie,
			   const tnl_datum *owner_data, tnl_reconnect_res *res)
{
	int status = TNL_NOT_FOUND;

	for (int i = 0; i < 3 && status == TNL_NOT_FOUND; i++)
		status = api.reconnect(context, kinds[i], client, cookie, owner_data, res);
	return status;
}

int any_reconnect(tnl_ctx *context, const tnl_key *client, uint64_t cookie,
		  tnl_reconnect_res *res)
{
	return reconnect_kinds(context, client, cookie, NULL, res);
}

int any_purge_orphan(tnl_ctx *context, const tnl_key *client, uint64_t cookie)
{
	int status = TNL_NOT_FOUND;

	for (int i = 0; i < 3 && status == TNL_NOT_FOUND; i++)
		status = api.purge_orphan(context, kinds[i], client, cookie);
	return status;
}

/* Bits of a P_RECONNECT command's flags. */
#define RECONNECT_OWNER_DATA 0x1	/* new owner data, in `data` */
#define RECONNECT_NULL_DATA 0x2		/* its pointer was NULL */

static void do_reconnect(tnl_ctx *context, const struct cmd *command, struct reply *response)
{
	tnl_datum owner_data = {
		.data = command->flags & RECONNECT_NULL_DATA ? NULL : command->data,
		.len = command->len,
	};

	response->rr.blob = response->data;
	response->rr.blob_len = TNL_BLOB_MAX;
	response->rc = reconnect_kinds(context, &command->client, command->cookie,
				       command->flags & RECONNECT_OWNER_DATA ? &owner_data : NULL,
				       &response->rr);
	response->rr.blob = NULL;
}

static void child(int read_fd, int write_fd, const char *path)
{
	tnl_ctx *ctx[2] = { NULL, NULL };
	struct cmd *command = calloc(1, sizeof(*command));
	struct reply *response = calloc(1, sizeof(*response));
	tnl_ctx *context;

	response->rc = api.attach(path, &ctx[0]);
	writeall(write_fd, response, sizeof(*response));
	if (response->rc != 0)
		_exit(0);
	for (;;) {
		if (readall(read_fd, command, sizeof(*command), -1) != 0)
			_exit(0);
		memset(response, 0, sizeof(*response));
		context = ctx[command->ctx];
		switch (command->op) {
		case P_ATTACH2:
			response->rc = api.attach(path, &ctx[1]);
			break;
		case P_DETACH2:
			api.detach(ctx[1]);
			ctx[1] = NULL;
			break;
		case P_OPEN:
			command->open.blob.data = command->open.blob.len ? command->data : NULL;
			if (command->open.path.data != NULL)
				command->open.path.data = (char *)command->data +
						    command->open.blob.len;
			if (command->open.tag.data != NULL)
				command->open.tag.data = (char *)command->data +
						   command->open.blob.len +
						   command->open.path.len;
			if (command->open.owner_data.data != NULL)
				command->open.owner_data.data = (char *)command->data +
							 command->open.blob.len +
							 command->open.path.len +
							 command->open.tag.len;
			response->rc = api.open(context, &command->open, &response->open);
			break;
		case P_SET_PATH:
			response->rc = api.open_set_path ?
				api.open_set_path(context, command->handle,
						  DATUM((char *)command->data, command->len), 0,
						  NULL) :
				-ENOSYS;
			break;
		case P_SET_TAG:
			response->rc = api.open_set_tag ?
				api.open_set_tag(context, command->handle, DATUM(command->data,
										 command->len)) :
				-ENOSYS;
			break;
		case P_OWNER_TAG:
			response->rc = api.set_tag ? api.set_tag(context, DATUM(command->data,
										command->len)) :
					      -ENOSYS;
			break;
		case P_CLOSE:
			/* The context owns the path of the open that set the
			 * delete, so the path's bytes come back in data. */
			response->rc = api.close(context, command->handle, &response->close);
			if (response->close.path.len <= sizeof(response->data) &&
			    response->close.path.data != NULL)
				memcpy(response->data, response->close.path.data,
				       response->close.path.len);
			break;
		case P_OPEN_UPGRADE:
			/* The share bits are in the request's nfs4 member. */
			response->rc = api.open_upgrade ?
				api.open_upgrade(context, command->handle, command->open.flags,
						 command->open.args.nfs4.share_access,
						 command->open.args.nfs4.share_deny,
						 &response->open) :
				-ENOSYS;
			break;
		case P_OPEN_DOWNGRADE:
			response->rc = api.open_downgrade ?
				api.open_downgrade(context, command->handle,
						   command->open.args.nfs4.share_access,
						   command->open.args.nfs4.share_deny) :
				-ENOSYS;
			break;
		case P_CLOSE_FINISH:
			response->rc = api.close_finish ?
				api.close_finish(context, &command->file, command->cookie) :
				-ENOSYS;
			break;
		case P_CREATE_BEGIN:
			response->rc = api.create_begin ?
				api.create_begin(context, command->cookie, &response->token) :
				-ENOSYS;
			break;
		case P_DIR_CHANGE:
			response->rc = api.dir_change ?
				api.dir_change(context, &command->file, &command->key,
					       command->flags,
					       &response->token) :
				-ENOSYS;
			break;
		case P_DIR_CHANGE_END:
			response->rc = api.dir_change_end ?
				api.dir_change_end(context, &command->file, &command->key) :
				-ENOSYS;
			break;
		case P_BREAK_END:
			response->rc = api.break_end ? api.break_end(context, command->handle) :
						-ENOSYS;
			break;
		case P_SET_DELETE:
			response->rc = api.set_delete(context, command->handle, command->arg,
						      command->flags ? &response->token : NULL);
			break;
		case P_BREAK_ACK:
			response->rc = any_break_ack(context, &command->file, &command->client,
						     &command->lease, command->state);
			break;
		case P_BREAK_READ:
			response->rc = api.break_read(context, command->handle, &response->token);
			break;
		case P_RECONNECT:
			do_reconnect(context, command, response);
			break;
		case P_LOCK: {
			tnl_lock_req lock = lk_in(&command->lock);

			memset(&response->conflict, 0xa5, sizeof(response->conflict));
			response->rc = api.lock(context, &lock, &response->token,
						command->flags ? &response->conflict : NULL);
			if (response->rc == TNL_LOCK_CONFLICT && command->flags)
				lk_out(&response->conflict);
			break;
		}
		case P_UNLOCK: {
			tnl_lock_req lock = lk_in(&command->lock);

			response->rc = api.unlock(context, &lock);
			break;
		}
		case P_LOCK_TEST: {
			tnl_lock_req lock = lk_in(&command->lock);

			response->rc = api.lock_test(context, &lock, &response->conflict);
			if (response->rc == TNL_LOCK_CONFLICT)
				lk_out(&response->conflict);
			break;
		}
		case P_IO_CHECK:
			response->rc = api.io_check(context, command->handle,
						    command->lock.owner, command->lock.off,
						    command->lock.len, command->arg);
			break;
		case P_FILE_INFO:
			response->rc = api.file_info(context, &command->file, &response->info);
			break;
		case P_REC_PUT:
			response->rc = api.rec_put(context, command->ns, &command->key,
						   DATUM(command->data, command->len),
						   command->flags);
			break;
		case P_REC_GET:
			response->len = command->len;
			response->rc = api.rec_get(context, command->ns, &command->key,
						   response->data,
						   &response->len);
			break;
		case P_REC_DEL:
			response->rc = api.rec_del(context, command->ns, &command->key);
			break;
		case P_EVENTS:
			response->n = api.events(context, response->ev, 16, command->timeout_ms);
			response->rc = response->n < 0 ? response->n : 0;
			if (response->n < 0)
				response->n = 0;
			break;
		case P_POLL_FD: {
			struct pollfd poll_fd = { .fd = api.event_fd(context),
						  .events = POLLIN };

			response->rc = (poll_fd.fd < 0) ? poll_fd.fd :
					       poll(&poll_fd, 1, command->timeout_ms);
			break;
		}
		case P_FORK_STALE:
			response->rc = fork_stale(context);
			break;
		case P_FORK_HOLD:
			response->rc = fork_hold(context, path, command->arg, command->timeout_ms);
			break;
		case P_STRESS:
			response->rc = stress(context, &command->st, &response->st);
			break;
		case P_BREAK:
			response->rc = api.brk ? api.brk(context, command->handle, command->state,
							 &response->token) : -ENOSYS;
			break;
		case P_GRANT_RELEASE:
			response->rc = api.grant_release ?
				api.grant_release(context, &command->file, &command->client,
						  &command->lease, command->state) :
				-ENOSYS;
			break;
		case P_BREAK_EXTEND:
			/* `state` carries the milliseconds. */
			response->rc = api.break_extend ?
				api.break_extend(context, &command->file, &command->client,
						 &command->lease, command->state) :
				-ENOSYS;
			break;
		case P_ORPHAN_EXPIRED:
			/* `state` carries the life in milliseconds. */
			response->rc = api.orphan_expired ?
				api.orphan_expired(context, command->handle, command->state) :
				-ENOSYS;
			break;
		case P_GRACE_END:
			/* `state` carries the kind, and `token` the count. */
			response->rc = api.grace_end ?
				api.grace_end(context, command->state, &response->token) : -ENOSYS;
			break;
		case P_LOCK_TEST_FILE: {
			tnl_lock_req lock = lk_in(&command->lock);

			memset(&response->conflict, 0xa5, sizeof(response->conflict));
			response->rc = api.lock_test_file ?
				api.lock_test_file(context, &command->file, &lock,
						   &response->conflict) :
				-ENOSYS;
			if (response->rc == TNL_LOCK_CONFLICT)
				lk_out(&response->conflict);
			break;
		}
		case P_DETACH:
			for (int i = 1; i >= 0; i--) {
				if (ctx[i] != NULL)
					api.detach(ctx[i]);
				ctx[i] = NULL;
			}
			break;
		case P_SHUTDOWN:
			response->rc = api.shutdown(path);
			break;
		case P_EXIT:
			writeall(write_fd, response, sizeof(*response));
			_exit(0);
		}
		writeall(write_fd, response, sizeof(*response));
	}
}

static struct cmd *cmdbuf;
static struct reply *repbuf;

int peer_start(struct peer *proc, const char *path)
{
	int to[2], from[2];

	if (cmdbuf == NULL) {
		cmdbuf = calloc(1, sizeof(*cmdbuf));
		repbuf = calloc(1, sizeof(*repbuf));
	}
	memset(proc, 0, sizeof(*proc));
	if (pipe(to) != 0 || pipe(from) != 0)
		return -errno;
	proc->pid = fork();
	if (proc->pid == 0) {
		close(to[1]);
		close(from[0]);
		child(to[0], from[1], path);
		_exit(0);
	}
	close(to[0]);
	close(from[1]);
	proc->wfd = to[1];
	proc->rfd = from[0];
	if (readall(proc->rfd, repbuf, sizeof(*repbuf), 10000) != 0) {
		peer_kill(proc);
		return -ETIMEDOUT;
	}
	proc->alive = (repbuf->rc == 0);
	if (!proc->alive) {
		waitpid(proc->pid, NULL, 0);
		close(proc->wfd);
		close(proc->rfd);
	}
	return repbuf->rc;
}

void peer_kill(struct peer *proc)
{
	if (proc->pid <= 0)
		return;
	kill(proc->pid, SIGKILL);
	waitpid(proc->pid, NULL, 0);
	if (proc->alive) {
		close(proc->wfd);
		close(proc->rfd);
	}
	proc->alive = 0;
	proc->pid = 0;
}

static struct reply *call(struct peer *proc, struct cmd *command, int timeout_ms)
{
	memset(repbuf, 0, sizeof(*repbuf));
	if (!proc->alive) {
		repbuf->rc = -9999;
		failed = 1;
		return repbuf;
	}
	if (writeall(proc->wfd, command, sizeof(*command)) != 0 ||
	    readall(proc->rfd, repbuf, sizeof(*repbuf), timeout_ms) != 0) {
		fprintf(stderr, "  peer %d: no reply to op %d\n", (int)proc->pid,
			command->op);
		peer_kill(proc);
		memset(repbuf, 0, sizeof(*repbuf));
		repbuf->rc = -9999;
		failed = 1;
	}
	return repbuf;
}

static struct cmd *newcmd(int op)
{
	memset(cmdbuf, 0, offsetof(struct cmd, data));
	cmdbuf->op = op;
	return cmdbuf;
}

void peer_stop(struct peer *proc)
{
	if (!proc->alive)
		return;
	call(proc, newcmd(P_EXIT), 10000);
	/* A peer that did not answer was killed and reaped, and its pid is 0
	 * now, which waitpid() would take for any child. */
	if (!proc->alive)
		return;
	waitpid(proc->pid, NULL, 0);
	close(proc->wfd);
	close(proc->rfd);
	proc->alive = 0;
	proc->pid = 0;
}

int p_shutdown(struct peer *proc)
{
	return call(proc, newcmd(P_SHUTDOWN), 10000)->rc;
}

int p_attach2(struct peer *proc)
{
	return call(proc, newcmd(P_ATTACH2), 10000)->rc;
}

static int bytes_cmd(struct peer *proc, int op, uint64_t handle, const void *bytes,
		     uint32_t len)
{
	struct cmd *command = newcmd(op);

	command->handle = handle;
	command->len = len;
	if (bytes != NULL && len <= DATA_MAX)
		memcpy(command->data, bytes, len);
	return call(proc, command, 10000)->rc;
}

int p_set_path(struct peer *proc, uint64_t handle, const char *path, uint32_t len)
{
	return bytes_cmd(proc, P_SET_PATH, handle, path, len);
}

int p_set_tag(struct peer *proc, uint64_t handle, const void *tag, uint32_t len)
{
	return bytes_cmd(proc, P_SET_TAG, handle, tag, len);
}

int p_owner_tag(struct peer *proc, const void *tag, uint32_t len)
{
	return bytes_cmd(proc, P_OWNER_TAG, 0, tag, len);
}

void p_detach2(struct peer *proc)
{
	call(proc, newcmd(P_DETACH2), 10000);
}

void p_detach(struct peer *proc)
{
	call(proc, newcmd(P_DETACH), 10000);
}

int p_open_t(struct peer *proc, int ctx, const tnl_open_req *open_req,
	     tnl_open_res *res)
{
	struct cmd *command = newcmd(P_OPEN);
	struct reply *response;
	uint32_t blob_len = open_req->blob.len <= TNL_BLOB_MAX ? open_req->blob.len : 0;

	command->ctx = ctx;
	command->open = *open_req;
	command->open.blob.data = NULL;
	if (blob_len > 0 && open_req->blob.data != NULL)
		memcpy(command->data, open_req->blob.data, blob_len);
	/* A length past what the command holds goes as it is, without its
	 * bytes. */
	if (open_req->path.len <= DATA_MAX - blob_len && open_req->path.data != NULL)
		memcpy(command->data + blob_len, open_req->path.data, open_req->path.len);
	if (open_req->path.len <= DATA_MAX - blob_len &&
	    open_req->tag.len <= DATA_MAX - blob_len - open_req->path.len &&
	    open_req->tag.data != NULL)
		memcpy(command->data + blob_len + open_req->path.len, open_req->tag.data,
		       open_req->tag.len);
	if (open_req->path.len <= DATA_MAX - blob_len &&
	    open_req->tag.len <= DATA_MAX - blob_len - open_req->path.len &&
	    open_req->owner_data.len <=
	    DATA_MAX - blob_len - open_req->path.len - open_req->tag.len &&
	    open_req->owner_data.data != NULL)
		memcpy(command->data + blob_len + open_req->path.len + open_req->tag.len,
		       open_req->owner_data.data, open_req->owner_data.len);
	response = call(proc, command, 10000);
	if (res != NULL)
		*res = response->open;
	return response->rc;
}

int p_open(struct peer *proc, int ctx, const treq *req, tnl_open_res *res)
{
	tnl_open_req open_req = to_req(req);

	return p_open_t(proc, ctx, &open_req, res);
}

int p_close(struct peer *proc, int ctx, uint64_t handle, tnl_close_res *res)
{
	return p_close_path(proc, ctx, handle, res, NULL, 0);
}

int p_close_path(struct peer *proc, int ctx, uint64_t handle, tnl_close_res *res,
		 char *buf, uint32_t size)
{
	struct cmd *command = newcmd(P_CLOSE);
	struct reply *response;

	command->ctx = ctx;
	command->handle = handle;
	response = call(proc, command, 10000);
	if (res != NULL) {
		*res = response->close;
		/* The path pointed into the peer's memory, so here it points to
		 * `buf`, which keeps as much of the path as fits. */
		res->path = (tnl_datum){ .data = buf, .len = response->close.path.len };
		if (buf != NULL)
			memcpy(buf, response->data,
			       response->close.path.len < size ? response->close.path.len
							  : size);
	}
	return response->rc;
}

/* A call that the library lacks fails the test with a message. */
static int missing(const char *name)
{
	fprintf(stderr, "  the library has no %s\n", name);
	failed = 1;
	return -ENOSYS;
}

int p_set_delete_tok(struct peer *proc, uint64_t handle, int on, uint64_t *token)
{
	struct cmd *command = newcmd(P_SET_DELETE);
	struct reply *response;

	command->handle = handle;
	command->arg = on;
	command->flags = token != NULL;
	response = call(proc, command, 10000);
	if (token != NULL)
		*token = response->token;
	return response->rc;
}

int p_set_delete(struct peer *proc, uint64_t handle, int on)
{
	return p_set_delete_tok(proc, handle, on, NULL);
}

int p_open_upgrade(struct peer *proc, uint64_t handle, uint32_t flags,
		   uint32_t access, uint32_t deny, tnl_open_res *res)
{
	struct cmd *command;
	struct reply *response;

	if (api.open_upgrade == NULL)
		return missing("tnl_open_upgrade");
	command = newcmd(P_OPEN_UPGRADE);
	command->handle = handle;
	command->open.flags = flags;
	command->open.args.nfs4.share_access = access;
	command->open.args.nfs4.share_deny = deny;
	response = call(proc, command, 10000);
	if (res != NULL)
		*res = response->open;
	return response->rc;
}

int p_open_downgrade(struct peer *proc, uint64_t handle, uint32_t access,
		     uint32_t deny)
{
	struct cmd *command;

	if (api.open_downgrade == NULL)
		return missing("tnl_open_downgrade");
	command = newcmd(P_OPEN_DOWNGRADE);
	command->handle = handle;
	command->open.args.nfs4.share_access = access;
	command->open.args.nfs4.share_deny = deny;
	return call(proc, command, 10000)->rc;
}

int p_break_end(struct peer *proc, uint64_t handle)
{
	struct cmd *command;

	if (api.break_end == NULL)
		return missing("tnl_break_end");
	command = newcmd(P_BREAK_END);
	command->handle = handle;
	return call(proc, command, 10000)->rc;
}

int p_close_finish(struct peer *proc, const tnl_fileid *file_id, uint64_t cookie)
{
	struct cmd *command;

	if (api.close_finish == NULL)
		return missing("tnl_close_finish");
	command = newcmd(P_CLOSE_FINISH);
	command->file = *file_id;
	command->cookie = cookie;
	return call(proc, command, 10000)->rc;
}

int p_dir_change(struct peer *proc, const tnl_fileid *dir, const tnl_key *except,
		 uint32_t what, uint64_t *token)
{
	struct cmd *command;
	struct reply *response;

	if (api.dir_change == NULL)
		return missing("tnl_dir_change");
	command = newcmd(P_DIR_CHANGE);
	command->file = *dir;
	command->key = *except;
	command->flags = what;
	response = call(proc, command, 10000);
	if (token != NULL)
		*token = response->token;
	return response->rc;
}

int p_dir_change_end(struct peer *proc, const tnl_fileid *dir,
		     const tnl_key *except)
{
	struct cmd *command;

	if (api.dir_change_end == NULL)
		return missing("tnl_dir_change_end");
	command = newcmd(P_DIR_CHANGE_END);
	command->file = *dir;
	command->key = *except;
	return call(proc, command, 10000)->rc;
}

int p_create_begin(struct peer *proc, uint64_t key, uint64_t *token)
{
	struct cmd *command;
	struct reply *response;

	if (api.create_begin == NULL)
		return missing("tnl_create_begin");
	command = newcmd(P_CREATE_BEGIN);
	command->cookie = key;
	response = call(proc, command, 10000);
	if (token != NULL)
		*token = response->token;
	return response->rc;
}

int p_break_ack(struct peer *proc, const tnl_fileid *file_id, const tnl_key *client,
		const tnl_key *lease, uint32_t state)
{
	struct cmd *command = newcmd(P_BREAK_ACK);

	command->file = *file_id;
	command->client = *client;
	command->lease = *lease;
	command->state = state;
	return call(proc, command, 10000)->rc;
}

int p_break_read(struct peer *proc, uint64_t handle, uint64_t *token)
{
	struct cmd *command = newcmd(P_BREAK_READ);
	struct reply *response;

	command->handle = handle;
	response = call(proc, command, 10000);
	if (token != NULL)
		*token = response->token;
	return response->rc;
}

int p_break(struct peer *proc, uint64_t handle, uint32_t what, uint64_t *token)
{
	struct cmd *command;
	struct reply *response;

	if (api.brk == NULL)
		return missing("tnl_break");
	command = newcmd(P_BREAK);
	command->handle = handle;
	command->state = what;
	response = call(proc, command, 10000);
	if (token != NULL)
		*token = response->token;
	return response->rc;
}

int p_grant_release(struct peer *proc, const tnl_fileid *file_id,
		    const tnl_key *client, const tnl_key *lease,
		    uint32_t state)
{
	struct cmd *command;

	if (api.grant_release == NULL)
		return missing("tnl_grant_release");
	command = newcmd(P_GRANT_RELEASE);
	command->file = *file_id;
	command->client = *client;
	command->lease = *lease;
	command->state = state;
	return call(proc, command, 10000)->rc;
}

int p_break_extend(struct peer *proc, const tnl_fileid *file_id,
		   const tnl_key *client, const tnl_key *lease, uint32_t ms)
{
	struct cmd *command;

	if (api.break_extend == NULL)
		return missing("tnl_break_extend");
	command = newcmd(P_BREAK_EXTEND);
	command->file = *file_id;
	command->client = *client;
	command->lease = *lease;
	command->state = ms;
	return call(proc, command, 10000)->rc;
}

int p_orphan_expired(struct peer *proc, uint64_t handle, uint32_t life_ms)
{
	struct cmd *command;

	if (api.orphan_expired == NULL)
		return missing("tnl_orphan_expired");
	command = newcmd(P_ORPHAN_EXPIRED);
	command->handle = handle;
	command->state = life_ms;
	return call(proc, command, 10000)->rc;
}

int p_grace_end(struct peer *proc, uint32_t kind, uint64_t *purged)
{
	struct cmd *command;
	struct reply *response;

	if (api.grace_end == NULL)
		return missing("tnl_grace_end");
	command = newcmd(P_GRACE_END);
	command->state = kind;
	response = call(proc, command, 10000);
	*purged = response->token;
	return response->rc;
}

int p_reconnect(struct peer *proc, const tnl_key *client, uint64_t cookie,
		const tnl_datum *owner_data, tnl_reconnect_res *res, void *blob)
{
	struct cmd *command = newcmd(P_RECONNECT);
	struct reply *response;

	command->client = *client;
	command->cookie = cookie;
	if (owner_data != NULL) {
		command->flags = RECONNECT_OWNER_DATA;
		command->len = (uint32_t)owner_data->len;
		if (owner_data->data == NULL)
			command->flags |= RECONNECT_NULL_DATA;
		else if (owner_data->len <= DATA_MAX)
			memcpy(command->data, owner_data->data, owner_data->len);
	}
	response = call(proc, command, 10000);
	*res = response->rr;
	if (blob != NULL && response->rc == TNL_OK &&
	    response->rr.blob_len <= TNL_BLOB_MAX)
		memcpy(blob, response->data, response->rr.blob_len);
	return response->rc;
}

int p_lock_cf(struct peer *proc, const tnl_lock_req *req, uint64_t *token,
	      tnl_lock_req *conflict)
{
	struct cmd *command = newcmd(P_LOCK);
	struct reply *response;

	command->lock = *req;
	command->flags = conflict != NULL;
	response = call(proc, command, 10000);
	if (token != NULL)
		*token = response->token;
	if (conflict != NULL)
		*conflict = response->conflict;
	return response->rc;
}

int p_lock(struct peer *proc, const tnl_lock_req *req, uint64_t *token)
{
	return p_lock_cf(proc, req, token, NULL);
}

int p_unlock(struct peer *proc, const tnl_lock_req *req)
{
	struct cmd *command = newcmd(P_UNLOCK);

	command->lock = *req;
	return call(proc, command, 10000)->rc;
}

int p_lock_test(struct peer *proc, const tnl_lock_req *req,
		tnl_lock_req *conflict)
{
	struct cmd *command = newcmd(P_LOCK_TEST);
	struct reply *response;

	command->lock = *req;
	response = call(proc, command, 10000);
	if (conflict != NULL)
		*conflict = response->conflict;
	return response->rc;
}

int p_lock_test_file(struct peer *proc, const tnl_fileid *file_id,
		     const tnl_lock_req *req, tnl_lock_req *conflict)
{
	struct cmd *command;
	struct reply *response;

	if (api.lock_test_file == NULL)
		return missing("tnl_lock_test_file");
	command = newcmd(P_LOCK_TEST_FILE);
	command->file = *file_id;
	command->lock = *req;
	response = call(proc, command, 10000);
	if (conflict != NULL)
		*conflict = response->conflict;
	return response->rc;
}

int p_io_check(struct peer *proc, uint64_t handle, uint64_t owner, uint64_t off,
	       uint64_t len, int write)
{
	struct cmd *command = newcmd(P_IO_CHECK);

	command->handle = handle;
	command->lock.owner = owner;
	command->lock.off = off;
	command->lock.len = len;
	command->arg = write;
	return call(proc, command, 10000)->rc;
}

int p_file_info(struct peer *proc, const tnl_fileid *file_id, tnl_file_info *out)
{
	struct cmd *command = newcmd(P_FILE_INFO);
	struct reply *response;

	command->file = *file_id;
	response = call(proc, command, 10000);
	if (out != NULL)
		*out = response->info;
	return response->rc;
}

int p_rec_put(struct peer *proc, uint32_t ns, const tnl_key *key, const void *value,
	      uint32_t len, uint32_t flags)
{
	struct cmd *command = newcmd(P_REC_PUT);

	command->ns = ns;
	command->key = *key;
	command->len = len;
	command->flags = flags;
	memcpy(command->data, value, len <= TNL_REC_MAX ? len : TNL_REC_MAX);
	return call(proc, command, 10000)->rc;
}

int p_rec_get(struct peer *proc, uint32_t ns, const tnl_key *key, void *buf,
	      uint32_t *len)
{
	struct cmd *command = newcmd(P_REC_GET);
	struct reply *response;

	command->ns = ns;
	command->key = *key;
	command->len = *len;
	response = call(proc, command, 10000);
	if (response->rc == TNL_OK && response->len <= *len)
		memcpy(buf, response->data, response->len);
	*len = response->len;
	return response->rc;
}

int p_rec_del(struct peer *proc, uint32_t ns, const tnl_key *key)
{
	struct cmd *command = newcmd(P_REC_DEL);

	command->ns = ns;
	command->key = *key;
	return call(proc, command, 10000)->rc;
}

int p_events(struct peer *proc, int ctx, tnl_event *event_buf, int max,
	     int timeout_ms)
{
	struct cmd *command = newcmd(P_EVENTS);
	struct reply *response;
	int count;

	command->ctx = ctx;
	command->timeout_ms = timeout_ms;
	response = call(proc, command, timeout_ms + 10000);
	if (response->rc < 0)
		return response->rc;
	count = response->n < max ? response->n : max;
	memcpy(event_buf, response->ev, (size_t)count * sizeof(*event_buf));
	return count;
}

int p_poll_fd(struct peer *proc, int timeout_ms)
{
	struct cmd *command = newcmd(P_POLL_FD);

	command->timeout_ms = timeout_ms;
	return call(proc, command, timeout_ms + 10000)->rc;
}

int p_fork_stale(struct peer *proc)
{
	return call(proc, newcmd(P_FORK_STALE), 10000)->rc;
}

int p_fork_hold(struct peer *proc, int mode, int ms)
{
	struct cmd *command = newcmd(P_FORK_HOLD);

	command->arg = mode;
	command->timeout_ms = ms;
	return call(proc, command, 10000)->rc;
}

int p_stress(struct peer *proc, const struct stress_args *args,
	     struct stress_res *res)
{
	struct cmd *command = newcmd(P_STRESS);
	struct reply *response;

	command->st = *args;
	response = call(proc, command, args->ms + 20000);
	*res = response->st;
	return response->rc;
}

/* Starts a stress loop without waiting for its reply. */
int p_stress_start(struct peer *proc, const struct stress_args *args)
{
	struct cmd *command = newcmd(P_STRESS);

	command->st = *args;
	return writeall(proc->wfd, command, sizeof(*command));
}

int p_stress_wait(struct peer *proc, struct stress_res *res, int timeout_ms)
{
	memset(repbuf, 0, sizeof(*repbuf));
	if (readall(proc->rfd, repbuf, sizeof(*repbuf), timeout_ms) != 0) {
		peer_kill(proc);
		failed = 1;
		return -9999;
	}
	*res = repbuf->st;
	return repbuf->rc;
}
