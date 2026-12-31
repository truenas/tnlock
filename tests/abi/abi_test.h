/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* The library, test environment, checks and peers that abi_test's files
 * share. */
#ifndef ABI_TEST_H
#define ABI_TEST_H

#include <stdint.h>
#include <sys/types.h>

#include "tnlock.h"
#include "tnlock_iter.h"	/* abi_test checks the listing walks too. */
#include "tnlock_private.h"	/* abi_test checks tnl_stats too. */

#define DATUM(p, n) ((tnl_datum){ .data = (p), .len = (n) })

/*
 * The suite's open request, in the terms of SPEC.md's rules. aq() makes
 * the typed request it stands for (SPEC S3.0). With A_RECALL that request
 * is an NFS4 OPEN, which takes the read and write of the access, denies
 * what the share lacks, and asks for a delegation keyed by the client when
 * the want is read caching, or read and write caching. Without A_RECALL it
 * is an SMB2 CREATE, which asks for a lease when it has a lease key.
 */
struct areq {
	tnl_fileid file;
	tnl_key client;
	tnl_key lease;
	uint64_t cookie;
	const void *blob;
	uint32_t blob_len;
	uint32_t access;	/* NT access mask */
	uint32_t share;		/* TNL_READ | TNL_WRITE | TNL_DELETE */
	uint32_t flags;		/* TNL_OPEN_* and A_RECALL */
	uint32_t want;
	uint32_t durable_ms;
	uint32_t epoch;
	uint32_t break_ms;
};

#define A_RECALL 0x10000u

tnl_open_req aq(const struct areq *req);
/* Calls api.open() with aq(req). */
int a_open(tnl_ctx *ctx, const struct areq *req, tnl_open_res *res);

struct api {
	const char *(*name)(void);
	uint32_t (*info)(void);
	int (*serve)(const char *, const tnl_config *);
	int (*shutdown)(const char *);
	int (*attach)(const char *, tnl_ctx **);
	void (*detach)(tnl_ctx *);
	int (*open)(tnl_ctx *, const tnl_open_req *, tnl_open_res *);
	int (*close)(tnl_ctx *, uint64_t, tnl_close_res *);
	int (*close_flags)(tnl_ctx *, uint64_t, uint32_t, tnl_close_res *);
	int (*close_finish)(tnl_ctx *, const tnl_fileid *, uint64_t);
	int (*set_delete)(tnl_ctx *, uint64_t, tnl_bool, uint64_t *);
	int (*break_ack)(tnl_ctx *, const tnl_fileid *, uint32_t,
			 const tnl_key *, const tnl_key *, uint32_t);
	int (*break_read)(tnl_ctx *, uint64_t, uint64_t *);
	int (*brk)(tnl_ctx *, uint64_t, uint32_t, uint64_t *);
	int (*grant_release)(tnl_ctx *, const tnl_fileid *, const tnl_key *,
			     const tnl_key *, uint32_t);
	int (*lock_test_file)(tnl_ctx *, const tnl_fileid *,
			      const tnl_lock_req *, tnl_lock_req *);
	int (*reconnect)(tnl_ctx *, uint32_t, const tnl_key *, uint64_t,
			 const tnl_datum *, tnl_reconnect_res *);
	int (*wait_cancel)(tnl_ctx *, const tnl_fileid *);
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
	int (*open_set_path)(tnl_ctx *, uint64_t, tnl_datum, uint64_t, uint64_t *);
	int (*path_moved)(tnl_ctx *, const tnl_fileid *, tnl_datum, tnl_datum,
			  uint32_t);
	int (*open_below)(tnl_ctx *, tnl_datum, uint32_t, uint64_t *,
			  uint64_t *);
	int (*open_below_end)(tnl_ctx *);
	uint64_t (*moves)(tnl_ctx *);
	int (*path_moving)(tnl_ctx *, const tnl_fileid *, tnl_datum,
			   uint64_t *);
	int (*dir_change)(tnl_ctx *, const tnl_fileid *, const tnl_key *,
			  uint32_t, uint64_t *);
	int (*dir_change_end)(tnl_ctx *, const tnl_fileid *,
			      const tnl_key *);
};

extern struct api api;
void api_load(const char *lib);

/* abi_env.c keeps the environment of the running test. */
extern const char *cur_test;
extern char cur_path[256];
extern tnl_config cur_cfg;
extern int run_pid;
/* The private directory of the run's regions, made by tests/c/shmdir.h. */
extern const char *run_dir;

uint64_t now_ms(void);
void sleep_ms(int ms);
int fail_at(const char *file, int line, const char *expr, long long got,
	    long long want);
int fail_msg(const char *file, int line, const char *msg);
int env_up(int test_index);
void env_down(void);
int L_attach(tnl_ctx **c);
void L_detach(tnl_ctx *ctx);

#define EQ(a, b)							\
	do {								\
		long long g_ = (long long)(a), w_ = (long long)(b);	\
		if (g_ != w_)						\
			return fail_at(__FILE__, __LINE__, #a, g_, w_);	\
	} while (0)
#define NE(a, b)							\
	do {								\
		long long g_ = (long long)(a), w_ = (long long)(b);	\
		if (g_ == w_)						\
			return fail_at(__FILE__, __LINE__,		\
				       #a " (must differ)", g_, w_);	\
	} while (0)
#define OK(a) EQ(a, 0)
#define TRUE(c) EQ(!!(c), 1)
#define FAILM(m) return fail_msg(__FILE__, __LINE__, m)

/* Checks cond every 20 ms for up to ms milliseconds. It is 1 if cond held. */
#define WITHIN(ms, cond)						\
	({								\
		uint64_t t0_ = now_ms();				\
		int ok_ = 0;						\
		for (;;) {						\
			if (cond) {					\
				ok_ = 1;				\
				break;					\
			}						\
			if (now_ms() - t0_ > (uint64_t)(ms))		\
				break;					\
			sleep_ms(20);					\
		}							\
		ok_;							\
	})

/* A peer is a forked process with its own contexts. */
struct peer {
	pid_t pid;
	int wfd;
	int rfd;
};

#define PEER_DEAD (-9999)

enum stress_kind { S_EXCL_OPEN = 1, S_EXCL_LOCK };

struct stress_shm {
	_Atomic int inside[2];
};
extern struct stress_shm *stress_shm;

struct stress_res {
	uint64_t ops;
	uint64_t wins;
	uint64_t violations;
	uint64_t errors;
	int first_err;
	int first_step;
};

int peer_start(struct peer *remote);
void peer_kill(struct peer *remote);

int p_attach2(struct peer *remote);
int p_detach(struct peer *remote, int ctx);
int p_open(struct peer *remote, int ctx, const struct areq *req,
	   tnl_open_res *res);
int p_close(struct peer *remote, int ctx, uint64_t handle, tnl_close_res *res);
/* Keys are per protocol (S4.1, S6.1). These calls try SMB2 and then NFS4,
 * and use the first protocol that knows the key. */
int any_break_ack(tnl_ctx *ctx, const tnl_fileid *file_id, const tnl_key *client,
		  const tnl_key *lease, uint32_t state);
int any_reconnect(tnl_ctx *ctx, const tnl_key *client, uint64_t cookie,
		  tnl_reconnect_res *res);

int p_break_ack(struct peer *remote, const tnl_fileid *file_id, const tnl_key *client,
		const tnl_key *lease, uint32_t state);
int p_lock(struct peer *remote, int ctx, const tnl_lock_req *req, uint64_t *token);
int p_unlock(struct peer *remote, int ctx, const tnl_lock_req *req);
int p_file_info(struct peer *remote, const tnl_fileid *file_id, tnl_file_info *out);
int p_rec_put(struct peer *remote, uint32_t ns, const tnl_key *key, const void *value,
	      uint32_t len, uint32_t flags);
int p_events(struct peer *remote, int ctx, tnl_event *events, int max,
	     int timeout_ms);
int p_poll_fd(struct peer *remote, int ctx, int timeout_ms);
int p_stress_start(struct peer *remote, int kind, int ms, int peer_index);
int p_stress_wait(struct peer *remote, struct stress_res *res);

#endif
