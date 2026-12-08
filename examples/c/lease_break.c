/* SPDX-License-Identifier: MIT */
/*
 * A lease and its break, between two server processes. Client 1 holds a
 * lease with read, write and handle caching. Client 2's open needs that
 * write caching gone, so it waits. Client 1's server learns of the break
 * from its context's event descriptor. The client writes back what it
 * cached, then acks. Client 2's server gets a retry event, its open goes
 * through, and it reads what client 1 wrote.
 *
 * usage: example_lease_break REGION DIR
 *
 * REGION is the socket that tnlockd hands the region out on,
 * /run/tnlock/region on TrueNAS. DIR is a directory for the file.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include <tnlock.h>

#include "example.h"

/* RequestedOplockLevel for a lease (MS-SMB2 2.2.13). */
#define SMB2_OPLOCK_LEVEL_LEASE 0xffu

/* How long the example waits for the break before it gives up. */
#define WAIT_MS 10000

/* With a timeout of NO_WAIT, poll() and tnl_events() return at once, and
 * with NO_LIMIT they wait without limit. */
#define NO_WAIT 0
#define NO_LIMIT (-1)

/* How many events one call to tnl_events() takes at most. */
#define EVENTS_MAX 8

/* Room in a path after DIR for a slash and the file's name. */
#define NAME_ROOM 16

/* The clients' ClientGuids and LeaseKeys. */
static const tnl_key client1 = { 0x1111, 1 }, lease1 = { 0x1111, 0x1e };
static const tnl_key client2 = { 0x2222, 2 }, lease2 = { 0x2222, 0x2e };

/* Each open's lock owner is its persistent file id (S7.1). */
#define OWNER1 0x101u
#define OWNER2 0x202u

/* What client 1 wrote and kept in its cache. */
static const char cached[] = "written by client 1, cached until the break";

static void fail(const char *who, const char *what, int status)
{
	fprintf(stderr, "example_lease_break: %s: %s: %s\n", who, what,
		result_name(status));
	exit(1);
}

/*
 * Client 1's server. It holds the lease, and answers its break. `ready`
 * tells client 2's server that the lease is there. `peer` is that
 * server's process.
 */
static int holder(const char *region, const char *path, int ready, pid_t peer)
{
	const char *who = "client 1's server";
	tnl_event events[EVENTS_MAX];
	tnl_open_res res;
	tnl_fileid id;
	tnl_ctx *ctx;
	int fd, event_fd, status, count, wait_status, broken = 0;

	fd = open(path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (fd < 0)
		fail(who, path, -errno);
	status = file_id(fd, &id);
	if (status < 0)
		fail(who, "file id", status);
	status = tnl_attach(region, &ctx);
	if (status < 0)
		fail(who, region, status);

	tnl_open_req req = {
		.kind = TNL_KIND_SMB2,
		.file = id,
		.client = client1,
		.args.smb2 = {
			.access = TNL_ACC_READ_DATA | TNL_ACC_WRITE_DATA,
			.share = TNL_READ | TNL_WRITE | TNL_DELETE,
			.oplock = SMB2_OPLOCK_LEVEL_LEASE,
			.lease_state = TNL_CACHE_READ | TNL_CACHE_WRITE |
				       TNL_CACHE_HANDLE,
			.key = lease1,
		},
	};
	status = tnl_open(ctx, &req, &res);
	if (status != TNL_OK)
		fail(who, "open", status);
	printf("client 1 gets a lease with %s caching\n",
	       cache_name(res.granted));
	/* From here client 1 keeps its writes in its cache. */
	if (write(ready, "", 1) != 1)
		fail(who, "the pipe to client 2's server", -errno);

	/* The server polls this descriptor in its event loop, beside its
	 * sockets. It must not read or close it. tnl_events() drains it. */
	event_fd = tnl_event_fd(ctx);
	if (event_fd < 0)
		fail(who, "event descriptor", event_fd);
	while (!broken) {
		struct pollfd poll_fd = { .fd = event_fd, .events = POLLIN };

		/* Here the server would wait without limit. The example gives
		 * up after WAIT_MS, so a fault cannot hang it. */
		count = poll(&poll_fd, 1, WAIT_MS);
		if (count < 0 && errno == EINTR)
			continue;
		if (count <= 0)
			fail(who, "waiting for the break", count < 0 ? -errno : -ETIMEDOUT);
		count = tnl_events(ctx, events, EVENTS_MAX, NO_WAIT);
		if (count < 0)
			fail(who, "events", count);
		for (int i = 0; i < count; i++) {
			if (events[i].type != TNL_EV_BREAK)
				continue;
			broken = 1;
			printf("client 1's lease breaks from %s to %s caching\n",
			       cache_name(events[i].from), cache_name(events[i].to));
			if (!(events[i].flags & TNL_EVF_ACK))
				continue;
			/*
			 * MS-SMB2 3.3.4.7: the server sends client 1 a lease
			 * break notification. It asks for an ack, since the
			 * lease had more than read caching. Before it acks,
			 * the client writes back what it cached. The writes
			 * come in as any write does, and the server checks
			 * each one before it writes it.
			 */
			status = tnl_io_check(ctx, res.handle, OWNER1, 0,
					      sizeof(cached) - 1, TNL_TRUE);
			if (status != TNL_OK)
				fail(who, "the flush's write", status);
			if (pwrite(fd, cached, sizeof(cached) - 1, 0) < 0)
				fail(who, "the flush's write", -errno);
			/* MS-SMB2 3.3.5.22.2: the client's ack completes the
			 * break, at the state the client keeps. */
			status = tnl_break_ack(ctx, &events[i].file, events[i].kind,
					       &events[i].client, &events[i].lease, events[i].to);
			if (status != TNL_OK)
				fail(who, "ack", status);
			printf("client 1 writes back its cache and acks\n");
		}
	}

	/* Client 1 keeps its open until client 2 has read. */
	if (waitpid(peer, &wait_status, 0) != peer || !WIFEXITED(wait_status) ||
	    WEXITSTATUS(wait_status) != 0)
		fail(who, "client 2's server", -ECHILD);
	status = tnl_close(ctx, res.handle, NULL);
	if (status != TNL_OK)
		fail(who, "close", status);
	tnl_detach(ctx);
	close(fd);
	unlink(path);
	return 0;
}

/*
 * Wait until a retry is due. That is when an event comes, or when the
 * file's next deadline passes `wait_ms` from now (S4.9). A `wait_ms` of 0 means
 * the file has no deadline. A server parks the waiting request by its
 * token, and retries the requests that a TNL_EV_RETRY names. A retry may
 * have to wait again. It then gets a new token, and a spurious event
 * costs one retry.
 */
static int wait_retry(tnl_ctx *ctx, int event_fd, uint32_t wait_ms)
{
	struct pollfd poll_fd = { .fd = event_fd, .events = POLLIN };
	tnl_event events[EVENTS_MAX];
	int count;

	do
		count = poll(&poll_fd, 1, wait_ms != 0 ? (int)wait_ms : NO_LIMIT);
	while (count < 0 && errno == EINTR);
	if (count < 0)
		return -errno;
	if (count > 0) {
		count = tnl_events(ctx, events, EVENTS_MAX, NO_WAIT);
		if (count < 0)
			return count;
	}
	return 0;
}

/* Client 2's server. Its open waits out the break of client 1's lease. */
static int opener(const char *region, const char *path, int ready)
{
	const char *who = "client 2's server";
	char byte, buf[sizeof(cached) - 1];
	tnl_open_res res;
	tnl_fileid id;
	tnl_ctx *ctx;
	int fd, event_fd, status;

	/* Client 1 opens first. */
	if (read(ready, &byte, 1) != 1)
		fail(who, "the pipe from client 1's server", -EPIPE);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		fail(who, path, -errno);
	status = file_id(fd, &id);
	if (status < 0)
		fail(who, "file id", status);
	status = tnl_attach(region, &ctx);
	if (status < 0)
		fail(who, region, status);
	event_fd = tnl_event_fd(ctx);
	if (event_fd < 0)
		fail(who, "event descriptor", event_fd);

	tnl_open_req req = {
		.kind = TNL_KIND_SMB2,
		.file = id,
		.client = client2,
		.args.smb2 = {
			.access = TNL_ACC_READ_DATA,
			.share = TNL_READ | TNL_WRITE | TNL_DELETE,
			.oplock = SMB2_OPLOCK_LEVEL_LEASE,
			.lease_state = TNL_CACHE_READ,
			.key = lease2,
		},
	};
	while ((status = tnl_open(ctx, &req, &res)) == TNL_BREAK_PENDING) {
		/* Nothing is recorded yet. An SMB2 server sends an interim
		 * response, since the request may block (MS-SMB2 3.3.4.2). An
		 * NFS4 server answers NFS4ERR_DELAY, and the client retries. */
		printf("client 2's open waits for the break\n");
		status = wait_retry(ctx, event_fd, res.wait_ms);
		if (status < 0)
			fail(who, "waiting to retry", status);
	}
	if (status != TNL_OK)
		fail(who, "open", status);
	printf("client 2's open goes through with %s caching\n",
	       cache_name(res.granted));

	/* Client 1's writes reached the file before its ack. */
	status = tnl_io_check(ctx, res.handle, OWNER2, 0, sizeof(buf), TNL_FALSE);
	if (status != TNL_OK)
		fail(who, "read", status);
	if (pread(fd, buf, sizeof(buf), 0) != (ssize_t)sizeof(buf) ||
	    memcmp(buf, cached, sizeof(buf)) != 0)
		fail(who, "read", -EIO);
	printf("client 2 reads what client 1 had cached\n");

	status = tnl_close(ctx, res.handle, NULL);
	if (status != TNL_OK)
		fail(who, "close", status);
	tnl_detach(ctx);
	close(fd);
	return 0;
}

int main(int argc, char **argv)
{
	char dir[PATH_MAX], path[PATH_MAX + NAME_ROOM];
	int ready[2];
	pid_t pid;

	if (argc != 3) {
		fprintf(stderr, "usage: example_lease_break REGION DIR\n");
		return 2;
	}
	if (realpath(argv[2], dir) == NULL)
		fail("main", argv[2], -errno);
	snprintf(path, sizeof(path), "%s/lease_break.dat", dir);
	if (pipe(ready) < 0)
		fail("main", "pipe", -errno);
	/* Lines come out in the order the two processes print them. */
	setvbuf(stdout, NULL, _IOLBF, 0);

	/* Each process attaches for itself. A context made before a fork is
	 * of no use in the child (S1.3). */
	pid = fork();
	if (pid < 0)
		fail("main", "fork", -errno);
	if (pid == 0) {
		close(ready[1]);
		exit(opener(argv[1], path, ready[0]));
	}
	close(ready[0]);
	return holder(argv[1], path, ready[1], pid);
}
