/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* Loads the library, sets up each test's region and runs the peers. A
 * daemon variant adds a daemon child. Peers are forked processes driven
 * over pipes. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "abi_test.h"

struct api api;
const char *cur_test = "?";
char cur_path[256];
tnl_config cur_cfg;
int run_pid;
const char *run_dir;
struct stress_shm *stress_shm;

static pid_t daemon_pid;
static tnl_ctx *attached[32];
static int nattached;
/* Each running peer has a copy of its struct peer here. env_down stops the
 * peers after the test returns, when the test's own struct is gone. */
static struct peer peers[32];
static int npeers;

enum pop {
	P_ATTACH2 = 1, P_DETACH, P_OPEN, P_CLOSE, P_BREAK_ACK, P_LOCK,
	P_UNLOCK, P_FILE_INFO, P_REC_PUT, P_EVENTS, P_POLL_FD, P_STRESS,
};

struct cmd {
	int op;
	int ctx;
	int timeout_ms;
	int arg;
	int k;
	uint32_t ns;
	uint32_t len;
	uint32_t flags;
	uint32_t state;
	uint64_t handle;
	tnl_open_req open;
	tnl_lock_req lock;
	tnl_fileid file;
	tnl_key client;
	tnl_key lease;
	tnl_key key;
	uint8_t data[TNL_REC_MAX];
};

struct reply {
	int rc;
	int n;
	tnl_open_res open;
	tnl_close_res close;
	tnl_file_info info;
	uint64_t token;
	struct stress_res st;
	tnl_event ev[16];
};

static struct cmd COMMAND;

tnl_open_req aq(const struct areq *req)
{
	tnl_open_req typed_req = {
		.flags = req->flags & ~A_RECALL,
		.file = req->file,
		.client = req->client,
		.cookie = req->cookie,
		.blob = { .data = req->blob, .len = req->blob_len },
		.durable_ms = req->durable_ms,
		.break_ms = req->break_ms,
	};
	uint32_t access_mask = req->access;
	int reads = (access_mask & (TNL_ACC_READ_DATA | TNL_ACC_EXECUTE)) != 0;
	int writes = (access_mask & (TNL_ACC_WRITE_DATA | TNL_ACC_APPEND_DATA)) != 0;

	if (req->flags & A_RECALL) {
		typed_req.kind = TNL_KIND_NFS4;
		/* These are the OPEN4_SHARE_ACCESS_* bits with WANT_ANY_DELEG,
		 * WANT_READ_DELEG or WANT_NO_DELEG, and the OPEN4_SHARE_DENY_*
		 * bits. WANT_ANY_DELEG asks for a write delegation, or for a
		 * read one where write caching cannot be had. */
		typed_req.args.nfs4.share_access = (reads ? 1u : 0) | (writes ? 2u : 0) |
			(req->want & TNL_CACHE_WRITE ? 0x0300u :
			 req->want ? 0x0100u : 0x0400u);
		typed_req.args.nfs4.share_deny = (req->share & TNL_READ ? 0 : 1u) |
				      (req->share & TNL_WRITE ? 0 : 2u);
	} else {
		typed_req.kind = TNL_KIND_SMB2;
		typed_req.args.smb2.access = req->access;
		typed_req.args.smb2.share = req->share;
		if (req->lease.hi || req->lease.lo) {
			typed_req.args.smb2.oplock = 0xff; /* a lease */
			typed_req.args.smb2.key = req->lease;
			typed_req.args.smb2.lease_state = req->want;
			typed_req.args.smb2.epoch = req->epoch;
		}
	}
	return typed_req;
}

int a_open(tnl_ctx *ctx, const struct areq *req, tnl_open_res *res)
{
	tnl_open_req typed_req = aq(req);

	return api.open(ctx, &typed_req, res);
}
static struct reply REPLY;

uint64_t now_ms(void)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return (uint64_t)now.tv_sec * 1000u + (uint64_t)now.tv_nsec / 1000000u;
}

void sleep_ms(int ms)
{
	struct timespec remaining = { ms / 1000, (long)(ms % 1000) * 1000000L };

	while (nanosleep(&remaining, &remaining) != 0 && errno == EINTR)
		;
}

int fail_at(const char *file, int line, const char *expr, long long got,
	    long long want)
{
	printf("FAIL %s: %s:%d %s got %lld want %lld\n", cur_test, file, line,
	       expr, got, want);
	return -1;
}

int fail_msg(const char *file, int line, const char *msg)
{
	printf("FAIL %s: %s:%d %s\n", cur_test, file, line, msg);
	return -1;
}

static void *sym(void *handle, const char *name)
{
	void *address = dlsym(handle, name);

	if (address == NULL) {
		fprintf(stderr, "missing symbol %s\n", name);
		exit(2);
	}
	return address;
}

void api_load(const char *lib)
{
	void *handle = dlopen(lib, RTLD_NOW | RTLD_LOCAL);

	if (handle == NULL) {
		fprintf(stderr, "dlopen %s: %s\n", lib, dlerror());
		exit(2);
	}
#define LOAD(f, n) *(void **)&api.f = sym(handle, n)
	LOAD(name, "tnl_name");
	LOAD(info, "tnl_info");
	LOAD(serve, "tnl_serve");
	LOAD(shutdown, "tnl_shutdown");
	LOAD(attach, "tnl_attach");
	LOAD(detach, "tnl_detach");
	LOAD(open, "tnl_open");
	LOAD(close, "tnl_close");
	LOAD(close_flags, "tnl_close_flags");
	LOAD(close_finish, "tnl_close_finish");
	LOAD(set_delete, "tnl_set_delete");
	LOAD(break_ack, "tnl_break_ack");
	LOAD(break_read, "tnl_break_read");
	LOAD(brk, "tnl_break");
	LOAD(grant_release, "tnl_grant_release");
	LOAD(lock_test_file, "tnl_lock_test_file");
	LOAD(reconnect, "tnl_reconnect");
	LOAD(wait_cancel, "tnl_wait_cancel");
	LOAD(lock, "tnl_lock");
	LOAD(unlock, "tnl_unlock");
	LOAD(lock_test, "tnl_lock_test");
	LOAD(io_check, "tnl_io_check");
	LOAD(file_info, "tnl_file_info_get");
	LOAD(rec_put, "tnl_rec_put");
	LOAD(rec_get, "tnl_rec_get");
	LOAD(rec_del, "tnl_rec_del");
	LOAD(event_fd, "tnl_event_fd");
	LOAD(events, "tnl_events");
	LOAD(open_set_path, "tnl_open_set_path");
	LOAD(path_moved, "tnl_path_moved");
	LOAD(open_below, "tnl_open_below");
	LOAD(open_below_end, "tnl_open_below_end");
	LOAD(moves, "tnl_moves");
	LOAD(path_moving, "tnl_path_moving");
	LOAD(dir_change, "tnl_dir_change");
	LOAD(dir_change_end, "tnl_dir_change_end");
#undef LOAD
}

int env_up(int test_index)
{
	snprintf(cur_path, sizeof(cur_path), "%s/r%d", run_dir, test_index);
	cur_cfg = (tnl_config){
		.size = sizeof(tnl_config), .max_files = 4096,
		.max_procs = 64, .shards = 0, .break_timeout_ms = 300,
	};
	if ((api.info() & TNL_INFO_DAEMON) == 0)
		return api.serve(cur_path, &cur_cfg);
	daemon_pid = fork();
	if (daemon_pid < 0)
		return -errno;
	if (daemon_pid == 0) {
		prctl(PR_SET_PDEATHSIG, SIGKILL);
		_exit(api.serve(cur_path, &cur_cfg) == 0 ? 0 : 1);
	}
	for (int i = 0; i < 3000; i++) {
		tnl_ctx *ctx;

		if (api.attach(cur_path, &ctx) == 0) {
			api.detach(ctx);
			return 0;
		}
		sleep_ms(1);
	}
	return -ETIMEDOUT;
}

/* Kills a peer, waits for it to exit and closes its pipes. */
static void peer_stop(const struct peer *remote)
{
	int wait_status;

	kill(remote->pid, SIGKILL);
	waitpid(remote->pid, &wait_status, 0);
	close(remote->wfd);
	close(remote->rfd);
}

void env_down(void)
{
	int wait_status;

	for (int i = npeers - 1; i >= 0; i--)
		peer_stop(&peers[i]);
	npeers = 0;
	for (int i = nattached - 1; i >= 0; i--)
		api.detach(attached[i]);
	nattached = 0;
	api.shutdown(cur_path);
	if (daemon_pid <= 0)
		return;
	for (int i = 0; i < 300; i++) {
		if (waitpid(daemon_pid, &wait_status, WNOHANG) == daemon_pid) {
			daemon_pid = 0;
			return;
		}
		sleep_ms(10);
	}
	printf("note %s: daemon did not exit after tnl_shutdown\n", cur_test);
	kill(daemon_pid, SIGKILL);
	waitpid(daemon_pid, &wait_status, 0);
	daemon_pid = 0;
}

int L_attach(tnl_ctx **out)
{
	int status;

	*out = NULL;
	status = api.attach(cur_path, out);
	if (status == 0 && nattached < 32)
		attached[nattached++] = *out;
	return status;
}

void L_detach(tnl_ctx *ctx)
{
	for (int i = 0; i < nattached; i++) {
		if (attached[i] == ctx) {
			attached[i] = attached[--nattached];
			break;
		}
	}
	api.detach(ctx);
}

static int writeall(int fd, const void *data, size_t len)
{
	const uint8_t *cursor = data;

	while (len > 0) {
		ssize_t written = write(fd, cursor, len);

		if (written < 0 && errno == EINTR)
			continue;
		if (written <= 0)
			return -1;
		cursor += written;
		len -= (size_t)written;
	}
	return 0;
}

/* Reads len bytes, and returns -1 at end of file, on an error or on a
 * timeout. A negative timeout_ms waits without a limit. */
static int readall(int fd, void *data, size_t len, int timeout_ms)
{
	uint8_t *cursor = data;
	uint64_t end = now_ms() + (uint64_t)(timeout_ms < 0 ? 0 : timeout_ms);

	while (len > 0) {
		struct pollfd poll_fd = { fd, POLLIN, 0 };
		int left = timeout_ms < 0 ? -1 : (int)(end - now_ms());
		ssize_t got;

		if (timeout_ms >= 0 && (int64_t)(end - now_ms()) <= 0)
			return -1;
		if (poll(&poll_fd, 1, left) <= 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		got = read(fd, cursor, len);
		if (got < 0 && errno == EINTR)
			continue;
		if (got <= 0)
			return -1;
		cursor += got;
		len -= (size_t)got;
	}
	return 0;
}

static uint32_t rnd(uint32_t *state)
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

static void hold(void)
{
	for (volatile int i = 0; i < 200; i++)
		;
}

/* Takes an exclusive open or an exclusive lock over and over, and counts
 * each time another peer held it too. */
static void stress(tnl_ctx *ctx, int kind, int ms, int peer_index, struct stress_res *result)
{
	uint64_t end = now_ms() + (uint64_t)ms;
	uint32_t seed = (uint32_t)(peer_index * 7919 + 13) | 1;
	tnl_fileid file = { .fsid = 900, .ino = (uint64_t)kind };
	tnl_open_res res;
	tnl_lock_req lock;
	uint64_t handle = 0;
	int status;

	memset(result, 0, sizeof(*result));
	if (kind == S_EXCL_LOCK) {
		struct areq req = {
			.file = file, .access = TNL_READ | TNL_WRITE,
			.share = TNL_READ | TNL_WRITE | TNL_DELETE,
		};

		status = a_open(ctx, &req, &res);
		if (status != TNL_OK) {
			bad(result, status, 1);
			return;
		}
		handle = res.handle;
	}
	while (result->ops % 64 != 0 || now_ms() < end) {
		result->ops++;
		if (kind == S_EXCL_OPEN) {
			struct areq req = {
				.file = file, .access = TNL_WRITE, .share = 0,
				.client = { (uint64_t)peer_index + 1, 0 },
				.lease = { (uint64_t)peer_index + 1, 1 },
				.want = (rnd(&seed) & 1) ? TNL_CACHE_READ : 0,
			};

			status = a_open(ctx, &req, &res);
			if (status == TNL_SHARING_VIOLATION)
				continue;
			if (status != TNL_OK) {
				bad(result, status, 2);
				continue;
			}
			if (atomic_fetch_add(&stress_shm->inside[0], 1) != 0)
				result->violations++;
			result->wins++;
			hold();
			atomic_fetch_sub(&stress_shm->inside[0], 1);
			status = api.close(ctx, res.handle, NULL);
			if (status != TNL_OK)
				bad(result, status, 3);
		} else {
			lock = (tnl_lock_req){
				.kind = TNL_LOCK_WINDOWS,
				.handle = handle, .owner = handle, .off = 0, .len = 100,
				.flags = TNL_LK_EXCL,
			};
			status = api.lock(ctx, &lock, NULL, NULL);
			if (status == TNL_LOCK_CONFLICT)
				continue;
			if (status != TNL_OK) {
				bad(result, status, 4);
				continue;
			}
			if (atomic_fetch_add(&stress_shm->inside[1], 1) != 0)
				result->violations++;
			result->wins++;
			hold();
			atomic_fetch_sub(&stress_shm->inside[1], 1);
			status = api.unlock(ctx, &lock);
			if (status != TNL_OK)
				bad(result, status, 5);
		}
	}
	if (handle != 0 && (status = api.close(ctx, handle, NULL)) != TNL_OK)
		bad(result, status, 6);
}

static void peer_loop(int rfd, int wfd)
{
	tnl_ctx *ctx[2] = { NULL, NULL };
	struct cmd *command = calloc(1, sizeof(*command));
	struct reply *answer = calloc(1, sizeof(*answer));
	tnl_ctx *target;

	answer->rc = api.attach(cur_path, &ctx[0]);
	writeall(wfd, answer, sizeof(*answer));
	if (answer->rc != 0)
		_exit(0);
	for (;;) {
		if (readall(rfd, command, sizeof(*command), -1) != 0)
			_exit(0);
		memset(answer, 0, sizeof(*answer));
		target = ctx[command->ctx & 1];
		switch (command->op) {
		case P_ATTACH2:
			answer->rc = api.attach(cur_path, &ctx[1]);
			break;
		case P_DETACH:
			api.detach(target);
			ctx[command->ctx & 1] = NULL;
			break;
		case P_OPEN:
			command->open.blob.data = command->open.blob.len ? command->data : NULL;
			answer->rc = api.open(target, &command->open, &answer->open);
			break;
		case P_CLOSE:
			answer->rc = api.close(target, command->handle, &answer->close);
			break;
		case P_BREAK_ACK:
			answer->rc = any_break_ack(target, &command->file, &command->client,
						   &command->lease, command->state);
			break;
		case P_LOCK:
			answer->rc = api.lock(target, &command->lock, &answer->token, NULL);
			break;
		case P_UNLOCK:
			answer->rc = api.unlock(target, &command->lock);
			break;
		case P_FILE_INFO:
			answer->rc = api.file_info(target, &command->file, &answer->info);
			break;
		case P_REC_PUT:
			answer->rc = api.rec_put(target, command->ns, &command->key,
						 DATUM(command->data, command->len),
						 command->flags);
			break;
		case P_EVENTS:
			answer->n = api.events(target, answer->ev, 16, command->timeout_ms);
			answer->rc = answer->n < 0 ? answer->n : 0;
			break;
		case P_POLL_FD: {
			struct pollfd poll_fd = { api.event_fd(target), POLLIN, 0 };

			answer->rc = poll(&poll_fd, 1, command->timeout_ms);
			break;
		}
		case P_STRESS:
			stress(target, command->arg, command->timeout_ms, command->k, &answer->st);
			break;
		default:
			answer->rc = -EINVAL;
		}
		if (writeall(wfd, answer, sizeof(*answer)) != 0)
			_exit(0);
	}
}

int peer_start(struct peer *remote)
{
	int command_pipe[2], reply_pipe[2];

	remote->pid = 0;
	if (pipe(command_pipe) != 0)
		return -errno;
	if (pipe(reply_pipe) != 0)
		return -errno;
	remote->pid = fork();
	if (remote->pid < 0)
		return -errno;
	if (remote->pid == 0) {
		prctl(PR_SET_PDEATHSIG, SIGKILL);
		close(command_pipe[1]);
		close(reply_pipe[0]);
		for (int i = 0; i < npeers; i++) {
			close(peers[i].wfd);
			close(peers[i].rfd);
		}
		peer_loop(command_pipe[0], reply_pipe[1]);
		_exit(0);
	}
	close(command_pipe[0]);
	close(reply_pipe[1]);
	remote->wfd = command_pipe[1];
	remote->rfd = reply_pipe[0];
	if (npeers < 32)
		peers[npeers++] = *remote;
	if (readall(remote->rfd, &REPLY, sizeof(REPLY), 3000) != 0)
		return PEER_DEAD;
	return REPLY.rc;
}

void peer_kill(struct peer *remote)
{
	if (remote->pid <= 0)
		return;
	/* The peer leaves the list, since its pid and its fds may be reused once
	 * it is stopped. */
	for (int i = 0; i < npeers; i++) {
		if (peers[i].pid == remote->pid) {
			peers[i] = peers[--npeers];
			break;
		}
	}
	peer_stop(remote);
	remote->pid = 0;
}

static struct cmd *cmd(int op, int ctx)
{
	memset(&COMMAND, 0, sizeof(COMMAND));
	COMMAND.op = op;
	COMMAND.ctx = ctx;
	return &COMMAND;
}

static int call(struct peer *remote, struct cmd *command)
{
	if (remote->pid <= 0 || writeall(remote->wfd, command, sizeof(*command)) != 0)
		return PEER_DEAD;
	if (readall(remote->rfd, &REPLY, sizeof(REPLY), 4000) != 0)
		return PEER_DEAD;
	return REPLY.rc;
}

int p_attach2(struct peer *remote)
{
	return call(remote, cmd(P_ATTACH2, 1));
}

int p_detach(struct peer *remote, int ctx)
{
	return call(remote, cmd(P_DETACH, ctx));
}

int p_open(struct peer *remote, int ctx, const struct areq *req, tnl_open_res *res)
{
	struct cmd *command = cmd(P_OPEN, ctx);
	int status;

	command->open = aq(req);
	if (req->blob_len != 0 && req->blob_len <= TNL_REC_MAX)
		memcpy(command->data, req->blob, req->blob_len);
	status = call(remote, command);
	if (res != NULL && status != PEER_DEAD)
		*res = REPLY.open;
	return status;
}

int p_close(struct peer *remote, int ctx, uint64_t handle, tnl_close_res *res)
{
	struct cmd *command = cmd(P_CLOSE, ctx);
	int status;

	command->handle = handle;
	status = call(remote, command);
	if (res != NULL && status != PEER_DEAD)
		*res = REPLY.close;
	return status;
}

int any_break_ack(tnl_ctx *ctx, const tnl_fileid *file_id, const tnl_key *client,
		  const tnl_key *lease, uint32_t state)
{
	int status = api.break_ack(ctx, file_id, TNL_KIND_SMB2, client, lease, state);

	if (status == TNL_NOT_FOUND)
		status = api.break_ack(ctx, file_id, TNL_KIND_NFS4, client, lease, state);
	return status;
}

int any_reconnect(tnl_ctx *ctx, const tnl_key *client, uint64_t cookie,
		  tnl_reconnect_res *res)
{
	int status = api.reconnect(ctx, TNL_KIND_SMB2, client, cookie, NULL, res);

	if (status == TNL_NOT_FOUND)
		status = api.reconnect(ctx, TNL_KIND_NFS4, client, cookie, NULL, res);
	return status;
}

int p_break_ack(struct peer *remote, const tnl_fileid *file_id, const tnl_key *client,
		const tnl_key *lease, uint32_t state)
{
	struct cmd *command = cmd(P_BREAK_ACK, 0);

	command->file = *file_id;
	command->client = *client;
	command->lease = *lease;
	command->state = state;
	return call(remote, command);
}

int p_lock(struct peer *remote, int ctx, const tnl_lock_req *req, uint64_t *token)
{
	struct cmd *command = cmd(P_LOCK, ctx);
	int status;

	command->lock = *req;
	status = call(remote, command);
	if (token != NULL && status != PEER_DEAD)
		*token = REPLY.token;
	return status;
}

int p_unlock(struct peer *remote, int ctx, const tnl_lock_req *req)
{
	struct cmd *command = cmd(P_UNLOCK, ctx);

	command->lock = *req;
	return call(remote, command);
}

int p_file_info(struct peer *remote, const tnl_fileid *file_id, tnl_file_info *out)
{
	struct cmd *command = cmd(P_FILE_INFO, 0);
	int status;

	command->file = *file_id;
	status = call(remote, command);
	if (out != NULL && status != PEER_DEAD)
		*out = REPLY.info;
	return status;
}

int p_rec_put(struct peer *remote, uint32_t ns, const tnl_key *key, const void *value,
	      uint32_t len, uint32_t flags)
{
	struct cmd *command = cmd(P_REC_PUT, 0);

	command->ns = ns;
	command->key = *key;
	command->len = len;
	command->flags = flags;
	if (len <= TNL_REC_MAX)
		memcpy(command->data, value, len);
	return call(remote, command);
}

int p_events(struct peer *remote, int ctx, tnl_event *events, int max, int timeout_ms)
{
	struct cmd *command = cmd(P_EVENTS, ctx);
	int status;

	command->timeout_ms = timeout_ms;
	status = call(remote, command);
	if (status != 0)
		return status;
	if (REPLY.n > max)
		REPLY.n = max;
	memcpy(events, REPLY.ev, sizeof(tnl_event) * (size_t)(REPLY.n > 0 ? REPLY.n : 0));
	return REPLY.n;
}

int p_poll_fd(struct peer *remote, int ctx, int timeout_ms)
{
	struct cmd *command = cmd(P_POLL_FD, ctx);

	command->timeout_ms = timeout_ms;
	return call(remote, command);
}

int p_stress_start(struct peer *remote, int kind, int ms, int peer_index)
{
	struct cmd *command = cmd(P_STRESS, 0);

	command->arg = kind;
	command->timeout_ms = ms;
	command->k = peer_index;
	return writeall(remote->wfd, command, sizeof(*command)) == 0 ? 0 : PEER_DEAD;
}

int p_stress_wait(struct peer *remote, struct stress_res *res)
{
	if (readall(remote->rfd, &REPLY, sizeof(REPLY), 4000) != 0)
		return PEER_DEAD;
	*res = REPLY.st;
	return 0;
}
