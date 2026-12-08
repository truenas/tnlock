/* SPDX-License-Identifier: MIT */
/*
 * The basic flow of a file server. It attaches, opens a file by its name
 * with share modes, takes a byte-range lock, checks reads and writes
 * against the locks, unlocks, closes and detaches. Two SMB2 clients use
 * one file.
 *
 * usage: example_basic REGION DIR
 *
 * REGION is the socket that tnlockd hands the region out on,
 * /run/tnlock/region on TrueNAS. DIR is a directory for the file.
 * Build with: cc -o example_basic basic.c -ltnlock
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <tnlock.h>

#include "example.h"

/* The clients' ClientGuids. */
static const tnl_key client1 = { 0x1111, 1 };
static const tnl_key client2 = { 0x2222, 2 };

/* The file's name in DIR. */
static const char name[] = "basic.dat";

/* Each open's lock owner is its persistent file id, which survives a
 * durable reconnect (S7.1). */
#define OWNER1 0x101u
#define OWNER2 0x202u

/* Client 1 locks and writes LOCK_LEN bytes from 0, and client 2 reads
 * READ_LEN bytes from READ_OFF, inside them. */
#define LOCK_LEN 100
#define READ_OFF 10
#define READ_LEN 20

/* Room in a path after DIR for a slash and the file's name. */
#define NAME_ROOM 16

/*
 * The example stops at any result it does not expect. A server would
 * answer the request instead. A positive result is the protocol's answer
 * to the client. A negative one is -errno, a fault of the server's own.
 * The server logs it before it fails the request. If the process ends,
 * so do its opens and locks (S1.5).
 */
static void expect(const char *what, int status, int want)
{
	if (status == want)
		return;
	fprintf(stderr, "example_basic: %s: %s, not %s\n", what,
		result_name(status), result_name(want));
	exit(1);
}

static void fail(const char *what, int err)
{
	fprintf(stderr, "example_basic: %s: %s\n", what, strerror(err));
	exit(1);
}

int main(int argc, char **argv)
{
	char dir[PATH_MAX], path[PATH_MAX + NAME_ROOM], buf[LOCK_LEN];
	tnl_open_res res1, res2;
	tnl_lock_req conflict;
	tnl_fileid dir_id, id;
	uint64_t name_key, moves;
	tnl_ctx *ctx;
	int fd, fd1, fd2, status;

	if (argc != 3) {
		fprintf(stderr, "usage: example_basic REGION DIR\n");
		return 2;
	}
	if (realpath(argv[2], dir) == NULL)
		fail(argv[2], errno);
	snprintf(path, sizeof(path), "%s/%s", dir, name);

	/* A server attaches once, and again for each thread that needs a
	 * context of its own. -ENOENT or -ECONNREFUSED means that no tnlockd
	 * serves REGION. */
	status = tnl_attach(argv[1], &ctx);
	if (status < 0)
		fail(argv[1], -status);

	/* The file is there before the clients come. */
	fd = open(path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (fd < 0)
		fail(path, errno);
	close(fd);

	/* An open of a file that the server found by name passes the name's
	 * key, so that it waits while another context creates that name
	 * (S3.8). On a dataset whose lookups ignore case, every server passes
	 * TNL_NAME_CASELESS. */
	fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		fail(dir, errno);
	status = file_id(fd, &dir_id);
	close(fd);
	if (status < 0)
		fail("directory id", -status);
	name_key = tnl_name_key(&dir_id, (tnl_datum){ name, strlen(name) }, 0);

	/* The server reads the count of moves before it looks the name up. If
	 * a rename takes the path after the lookup, tnl_open() gives TNL_MOVED,
	 * and the server looks the name up again (S11.1). It opens the file
	 * itself, a descriptor for each client, since tnlock does no I/O on
	 * the files it keeps state for (S1.7). */
	moves = tnl_moves(ctx);
	fd1 = open(path, O_RDWR | O_CLOEXEC);
	if (fd1 < 0)
		fail(path, errno);
	fd2 = open(path, O_RDONLY | O_CLOEXEC);
	if (fd2 < 0)
		fail(path, errno);
	status = file_id(fd1, &id);
	if (status < 0)
		fail("file id", -status);

	/* Client 1 reads and writes, and lets others only read. Listings show
	 * the path, the last close hands it to a delete (S3.5), and
	 * tnl_open_below() compares it (S3.9). */
	tnl_open_req req1 = {
		.kind = TNL_KIND_SMB2,
		.file = id,
		.client = client1,
		.path = { path, strlen(path) },
		.args.smb2 = {
			.access = TNL_ACC_READ_DATA | TNL_ACC_WRITE_DATA,
			.share = TNL_READ,
		},
		.name_key = name_key,
		.moves = moves,
	};
	expect("client 1's open", tnl_open(ctx, &req1, &res1), TNL_OK);

	/* Client 2 asks to write, which client 1 does not share. A share
	 * conflict first breaks the handle caching of every other key, and
	 * gives TNL_BREAK_PENDING while those breaks are due (S3.4). Client 1
	 * holds no lease or oplock, so the server fails the create at once
	 * with STATUS_SHARING_VIOLATION (MS-FSA 2.1.5.1.2.2). */
	tnl_open_req req2 = {
		.kind = TNL_KIND_SMB2,
		.file = id,
		.client = client2,
		.path = { path, strlen(path) },
		.args.smb2 = {
			.access = TNL_ACC_WRITE_DATA,
			.share = TNL_READ | TNL_WRITE | TNL_DELETE,
		},
		.name_key = name_key,
		.moves = moves,
	};
	expect("client 2's open to write", tnl_open(ctx, &req2, &res2),
	       TNL_SHARING_VIOLATION);
	printf("client 2 may not write while client 1 has the file open\n");

	/* To read, client 2 must share writing, since client 1 writes. */
	req2.args.smb2.access = TNL_ACC_READ_DATA;
	req2.args.smb2.share = TNL_READ | TNL_WRITE;
	expect("client 2's open to read", tnl_open(ctx, &req2, &res2), TNL_OK);

	/* Client 1 locks its bytes. A Windows lock binds every read and write
	 * of other owners (S7.8). */
	tnl_lock_req lock1 = {
		.handle = res1.handle,
		.owner = OWNER1,
		.off = 0,
		.len = LOCK_LEN,
		.flags = TNL_LK_EXCL,
		.kind = TNL_LOCK_WINDOWS,
	};
	expect("client 1's lock", tnl_lock(ctx, &lock1, NULL, NULL), TNL_OK);

	/* The server checks each read and write before it does it. This read
	 * of client 2's meets client 1's lock. The server fails it with
	 * STATUS_FILE_LOCK_CONFLICT (MS-FSA 2.1.5.3). */
	expect("client 2's read",
	       tnl_io_check(ctx, res2.handle, OWNER2, READ_OFF, READ_LEN,
			    TNL_FALSE),
	       TNL_LOCK_CONFLICT);
	printf("client 2 may not read bytes %d to %d while client 1 locks them\n",
	       READ_OFF, READ_OFF + READ_LEN - 1);

	/* Client 2's lock fails at once, since it has no TNL_LK_WAIT. The
	 * server answers STATUS_LOCK_NOT_GRANTED (MS-FSA 2.1.5.8). The lock
	 * in the way comes back, as an NFS4 denial reports it. */
	tnl_lock_req lock2 = {
		.handle = res2.handle,
		.owner = OWNER2,
		.off = 50,
		.len = 10,
		.kind = TNL_LOCK_WINDOWS,
	};
	expect("client 2's lock", tnl_lock(ctx, &lock2, NULL, &conflict),
	       TNL_LOCK_CONFLICT);
	printf("client 2's lock meets owner %#llx's lock of %llu bytes at %llu\n",
	       (unsigned long long)conflict.owner,
	       (unsigned long long)conflict.len,
	       (unsigned long long)conflict.off);

	/* Client 1 writes inside its own lock. */
	memset(buf, 'x', sizeof(buf));
	expect("client 1's write",
	       tnl_io_check(ctx, res1.handle, OWNER1, 0, sizeof(buf), TNL_TRUE),
	       TNL_OK);
	if (pwrite(fd1, buf, sizeof(buf), 0) < 0)
		fail("write", errno);

	/* An unlock names the range and owner of the lock it removes. */
	expect("client 1's unlock", tnl_unlock(ctx, &lock1), TNL_OK);

	/* With the lock gone, client 2's read goes through. */
	expect("client 2's read",
	       tnl_io_check(ctx, res2.handle, OWNER2, READ_OFF, READ_LEN,
			    TNL_FALSE),
	       TNL_OK);
	if (pread(fd2, buf, READ_LEN, READ_OFF) < 0)
		fail("read", errno);
	printf("client 2 reads bytes %d to %d once client 1 unlocks\n", READ_OFF,
	       READ_OFF + READ_LEN - 1);

	/* A close drops the open's share modes and its locks (S7.10). */
	expect("client 1's close", tnl_close(ctx, res1.handle, NULL), TNL_OK);
	expect("client 2's close", tnl_close(ctx, res2.handle, NULL), TNL_OK);

	/* The last detach of a process ends its owner. A server detaches when
	 * it exits. */
	tnl_detach(ctx);
	close(fd1);
	close(fd2);
	unlink(path);
	return 0;
}
