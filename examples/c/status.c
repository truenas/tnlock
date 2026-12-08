/* SPDX-License-Identifier: MIT */
/*
 * A status listing through tnlock_iter.h. A server process holds some
 * state: a session record, two opens and a lock. A second process, the
 * tool, attaches and lists the processes, the sessions, and each file
 * with its opens and locks. It needs no help from the server to read any
 * of it.
 *
 * usage: example_status REGION DIR
 *
 * REGION is the socket that tnlockd hands the region out on,
 * /run/tnlock/region on TrueNAS. DIR is a directory for the files.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include <tnlock.h>
#include <tnlock_iter.h>

#include "example.h"

static const tnl_key client = { 0xa11ce, 1 };
/* The session's SessionId, as the key of its record. */
static const tnl_key session = { 0, 0x5e55 };
static const char session_value[] = "{\"user\":\"alice\",\"client\":\"192.0.2.10\"}";
/* The server's owner tag, and the tag of the client's opens. */
static const char owner_tag[] = "smb", open_tag[] = "alice";

/* Room in a path after DIR for a slash and the file's name. */
#define NAME_ROOM 16

static void fail(const char *who, const char *what, int status)
{
	fprintf(stderr, "example_status: %s: %s: %s\n", who, what,
		result_name(status));
	exit(1);
}

/*
 * The server. It opens two files for a client, locks part of one, and
 * keeps all of it until the tool is done. `ready` tells the tool to
 * start, and `done` comes back from it.
 */
static int server(const char *region, const char *dir, int ready, int done)
{
	const char *who = "server";
	char path[2][PATH_MAX + NAME_ROOM], byte;
	tnl_open_res res[2];
	tnl_fileid id;
	tnl_ctx *ctx;
	int fd, status;

	status = tnl_attach(region, &ctx);
	if (status < 0)
		fail(who, region, status);
	/* Listings show the owner's tag beside its opens, locks and owned
	 * records (S11.1). */
	status = tnl_set_tag(ctx, (tnl_datum){ owner_tag, sizeof(owner_tag) - 1 });
	if (status != TNL_OK)
		fail(who, "tag", status);
	/* A session record goes with its owner (TNL_REC_OWNED), so a dead
	 * server leaves none behind. */
	status = tnl_rec_put(ctx, TNL_NS_SESSION, &session,
			     (tnl_datum){ session_value, sizeof(session_value) - 1 },
			     TNL_REC_OWNED);
	if (status != TNL_OK)
		fail(who, "session record", status);

	for (int i = 0; i < 2; i++) {
		snprintf(path[i], sizeof(path[i]), "%s/status-%d.dat", dir, i);
		fd = open(path[i], O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
		if (fd < 0)
			fail(who, path[i], -errno);
		status = file_id(fd, &id);
		close(fd);
		if (status < 0)
			fail(who, "file id", status);
		/* Listings show the path and the tag (S11.1). */
		tnl_open_req req = {
			.kind = TNL_KIND_SMB2,
			.file = id,
			.client = client,
			.path = { path[i], strlen(path[i]) },
			.tag = { open_tag, sizeof(open_tag) - 1 },
			.args.smb2 = {
				.access = TNL_ACC_READ_DATA | TNL_ACC_WRITE_DATA,
				.share = TNL_READ,
			},
		};
		status = tnl_open(ctx, &req, &res[i]);
		if (status != TNL_OK)
			fail(who, "open", status);
	}
	tnl_lock_req lock = {
		.handle = res[0].handle,
		.owner = 0x101,
		.off = 0,
		.len = 10,
		.flags = TNL_LK_EXCL,
		.kind = TNL_LOCK_WINDOWS,
	};
	status = tnl_lock(ctx, &lock, NULL, NULL);
	if (status != TNL_OK)
		fail(who, "lock", status);

	if (write(ready, "", 1) != 1 || read(done, &byte, 1) != 1)
		fail(who, "the pipes to the tool", -EPIPE);
	for (int i = 0; i < 2; i++) {
		status = tnl_close(ctx, res[i].handle, NULL);
		if (status != TNL_OK)
			fail(who, "close", status);
		unlink(path[i]);
	}
	tnl_detach(ctx);
	return 0;
}

/* What the tool found of the server's. */
struct tally {
	pid_t server;
	int procs, sessions, opens, locks;
};

/*
 * Print bytes from the region. Each byte outside printable ASCII goes
 * out as \xNN, so no path or tag can break a line of the listing or steer
 * a terminal. A real tool prints valid UTF-8 as it is.
 */
static void put_bytes(const tnl_datum *datum)
{
	const unsigned char *bytes = datum->data;

	for (uint64_t i = 0; i < datum->len; i++) {
		if (bytes[i] >= 0x20 && bytes[i] < 0x7f && bytes[i] != '\\')
			putchar(bytes[i]);
		else
			printf("\\x%02x", bytes[i]);
	}
}

static const char *kind_name(uint32_t kind)
{
	switch (kind) {
	case TNL_KIND_SMB2:
		return "smb2";
	case TNL_KIND_NFS4:
		return "nfs4";
	case TNL_KIND_LOCAL:
		return "local";
	}
	return "unknown";
}

static void put_share(uint32_t share)
{
	printf("%s%s%s%s", share & TNL_READ ? " read" : "",
	       share & TNL_WRITE ? " write" : "",
	       share & TNL_DELETE ? " delete" : "", share == 0 ? " none" : "");
}

static int on_proc(const tnl_proc_info *proc, void *arg)
{
	struct tally *seen = arg;

	printf("  pid %d, %u context%s, tag \"", proc->pid, proc->contexts,
	       proc->contexts == 1 ? "" : "s");
	put_bytes(&proc->owner_tag);
	printf("\"%s\n", proc->flags & TNL_PI_SELF ? ", this tool" : "");
	if (proc->pid == seen->server)
		seen->procs++;
	return 0;
}

static int on_session(const tnl_rec_info *record, void *arg)
{
	struct tally *seen = arg;

	printf("  session %#llx of pid %d: ", (unsigned long long)record->key.lo,
	       record->pid);
	put_bytes(&record->val);
	putchar('\n');
	if (record->pid == seen->server)
		seen->sessions++;
	return 0;
}

/* One file, with its opens and locks, read at one instant (S11.2). */
static int on_file(const tnl_file_list *file, void *arg)
{
	struct tally *seen = arg;

	printf("  file %#llx:%llu:%u, %u open%s, %u lock%s%s\n",
	       (unsigned long long)file->file.fsid,
	       (unsigned long long)file->file.ino, file->file.gen, file->info.opens,
	       file->info.opens == 1 ? "" : "s", file->info.locks,
	       file->info.locks == 1 ? "" : "s",
	       file->info.flags & TNL_FILE_DELETE_PENDING ? ", delete pending" : "");
	for (uint32_t i = 0; i < file->info.opens; i++) {
		const tnl_open_info *open = &file->opens[i];

		if (open->info & TNL_OI_ORPHAN)
			printf("    orphan");
		else
			printf("    open by pid %d", open->pid);
		printf(", %s, access %#x, shares", kind_name(open->kind), open->access);
		put_share(open->share);
		printf(", %s caching, ", cache_name(open->granted));
		put_bytes(&open->path);
		printf(" (");
		put_bytes(&open->tag);
		printf(")\n");
		if (open->pid == seen->server)
			seen->opens++;
	}
	for (uint32_t i = 0; i < file->info.locks; i++) {
		const tnl_lock_info *lock = &file->locks[i];

		printf("    %s lock by pid %d, owner %#llx, %llu bytes at %llu\n",
		       lock->flags & TNL_LK_EXCL ? "exclusive" : "shared", lock->pid,
		       (unsigned long long)lock->owner, (unsigned long long)lock->len,
		       (unsigned long long)lock->off);
		if (lock->pid == seen->server)
			seen->locks++;
	}
	return 0;
}

/* The tool. It lists what is in the region, then checks that it saw the
 * server's state. */
static int tool(const char *region, pid_t server)
{
	const char *who = "tool";
	struct tally seen = { .server = server };
	tnl_ctx *ctx;
	int status;

	status = tnl_attach(region, &ctx);
	if (status < 0)
		fail(who, region, status);
	printf("processes:\n");
	status = tnl_proc_forall(ctx, on_proc, &seen);
	if (status != TNL_OK)
		fail(who, "processes", status);
	printf("sessions:\n");
	status = tnl_rec_forall(ctx, TNL_NS_SESSION, NULL, on_session, &seen);
	if (status != TNL_OK)
		fail(who, "sessions", status);
	/* A walk sees every file that has state from its start to its end.
	 * A cursor would let a tool list a page at a time. */
	printf("files:\n");
	status = tnl_forall(ctx, TNL_LIST_OPENS | TNL_LIST_LOCKS, NULL, on_file, &seen);
	if (status != TNL_OK)
		fail(who, "files", status);
	tnl_detach(ctx);
	if (seen.procs != 1 || seen.sessions != 1 || seen.opens != 2 || seen.locks != 1) {
		fprintf(stderr,
			"example_status: found %d processes, %d sessions, %d opens"
			" and %d locks of the server, not 1, 1, 2 and 1\n",
			seen.procs, seen.sessions, seen.opens, seen.locks);
		return 1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	char dir[PATH_MAX], byte;
	int ready[2], done[2], status, wait_status;
	pid_t pid;

	if (argc != 3) {
		fprintf(stderr, "usage: example_status REGION DIR\n");
		return 2;
	}
	if (realpath(argv[2], dir) == NULL)
		fail("main", argv[2], -errno);
	if (pipe(ready) < 0 || pipe(done) < 0)
		fail("main", "pipe", -errno);
	fflush(stdout);
	pid = fork();
	if (pid < 0)
		fail("main", "fork", -errno);
	if (pid == 0) {
		close(ready[0]);
		close(done[1]);
		exit(server(argv[1], dir, ready[1], done[0]));
	}
	close(ready[1]);
	close(done[0]);
	if (read(ready[0], &byte, 1) != 1)
		fail("main", "the server", -ECHILD);
	status = tool(argv[1], pid);
	/* The server ends once the tool is done. */
	if (write(done[1], "", 1) != 1 || waitpid(pid, &wait_status, 0) != pid ||
	    !WIFEXITED(wait_status) || WEXITSTATUS(wait_status) != 0)
		fail("main", "the server", -ECHILD);
	return status;
}
