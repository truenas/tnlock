/* SPDX-License-Identifier: MIT */
/*
 * Delete on close, and the path it hands to whichever server closes last
 * (S3.5). An SMB2 client opens a file with FILE_DELETE_ON_CLOSE, and a
 * second SMB2 client, served by another process of the same server, opens
 * it too. The first close makes the file delete pending. The second close
 * is the last, so the second process gets the delete, with the path that
 * the first one stored. It checks that the path still names the file,
 * then unlinks it. tnlock touches no file itself (S1.7).
 *
 * Only Windows opens hold a delete back. An NFS4 open, or an SMB2 open
 * with the POSIX create context, holds the file and not the name, so with
 * one of those in the second client's place the first close would hand
 * over the delete at once (S3.5; POSIX-FSA 2.1.4.2).
 *
 * Both servers run in this one process here. On a real system they are
 * two processes of one SMB server, and either may close last. If the last
 * closer's process ends before it finishes the delete, the delete goes to
 * the context that tnl_delete_ctx() registered, such as the server's
 * parent process (S3.5).
 *
 * The example runs three times. The second time, a local process moves
 * the file aside and makes a new one of the old name before the last
 * close. A rename through a server would move the stored path with
 * tnl_path_moved() (S11.1), but tnlock does not see a local process. The
 * check then finds another file at the path, and leaves it alone. The
 * third time, a client deletes a directory that still holds a file, and
 * the directory stays until the file is gone (MS-FSA 2.1.5.5).
 *
 * usage: example_delete_on_close REGION DIR
 *
 * REGION is the socket that tnlockd hands the region out on,
 * /run/tnlock/region on TrueNAS. DIR is a directory for the files.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <tnlock.h>

#include "example.h"

/* The two SMB2 clients' ClientGuids. */
static const tnl_key smb2_client = { 0x5353, 1 };
static const tnl_key other_client = { 0x5353, 2 };

/* Room in a path after DIR for the names below it. */
#define NAME_ROOM 32

static void fail(const char *what, int status)
{
	fprintf(stderr, "example_delete_on_close: %s: %s\n", what,
		result_name(status));
	exit(1);
}

static void expect(const char *what, int status, int want)
{
	if (status != want) {
		fprintf(stderr, "example_delete_on_close: %s: %s, not %s\n",
			what, result_name(status), result_name(want));
		exit(1);
	}
}

/* The id of the file or directory at `path`. */
static void path_id(const char *path, tnl_fileid *id)
{
	int fd, status;

	fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0)
		fail(path, -errno);
	status = file_id(fd, id);
	close(fd);
	if (status < 0)
		fail(path, status);
}

/*
 * The last closer's part of S3.5. A rename and a new file of the old
 * name may have come between, so the path may name another file by now.
 * The server deletes it only if it still names `file`. The unlink is a
 * change of the parent's names, so it runs between tnl_dir_change() and
 * tnl_dir_change_end() (S4.12). It returns 1 if it deleted, and 0 if it
 * left the path alone.
 */
static int delete_if_same(tnl_ctx *ctx, char *path, const tnl_fileid *file,
			  int unlink_flags)
{
	char *slash = strrchr(path, '/');
	tnl_fileid parent, now;
	int dir_fd, fd, status, deleted = 0;

	/* The stored path is absolute, so it has a slash. */
	*slash = '\0';
	dir_fd = open(slash == path ? "/" : path,
		      O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	*slash = '/';
	if (dir_fd < 0)
		fail(path, -errno);
	status = file_id(dir_fd, &parent);
	if (status < 0)
		fail("the parent's id", status);
	/* `except` is the ParentLeaseKey of the closing open, which has none
	 * here. TNL_BREAK_PENDING would say that an NFS4 client's delegation
	 * of the directory is being recalled, and the server would call again
	 * after TNL_EV_RETRY. */
	expect("the change of the parent",
	       tnl_dir_change(ctx, &parent, NULL, TNL_DIR_NAMES, NULL), TNL_OK);

	/* With O_NOFOLLOW, a link in the file's place is not taken for the
	 * file. O_NONBLOCK keeps a fifo there from hanging the server. */
	fd = openat(dir_fd, slash + 1,
		    O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	if (fd >= 0) {
		status = file_id(fd, &now);
		close(fd);
		if (status < 0)
			fail(path, status);
		/* A directory that took a name since its close stays, as
		 * rmdir(2) leaves it, and the delete still finishes. */
		if (now.fsid == file->fsid && now.ino == file->ino &&
		    now.gen == file->gen) {
			if (unlinkat(dir_fd, slash + 1, unlink_flags) == 0)
				deleted = 1;
			else if (errno != ENOTEMPTY && errno != EEXIST)
				fail(path, -errno);
		}
	} else if (errno != ENOENT && errno != ELOOP) {
		fail(path, -errno);
	}

	expect("the end of the change", tnl_dir_change_end(ctx, &parent, NULL),
	       TNL_OK);
	close(dir_fd);
	return deleted;
}

/*
 * The delete that the close `who` handed over, with TNL_CLOSE_DELETE. The
 * path's bytes are the context's until its next call, so the server
 * copies them first. A path of length 0 would say that the setter stored
 * none, and the server would delete the file by its own name for it.
 * Until tnl_close_finish() the file takes no open, since its name is
 * going (MS-FSA 2.1.5.5). The server calls it whether the delete was made
 * or not. It returns 1 if it deleted.
 */
static int take_delete(tnl_ctx *ctx, const char *who, const tnl_close_res *res,
		       const tnl_fileid *file, int unlink_flags)
{
	char path[TNL_PATH_MAX + 1];
	int deleted;

	if (!(res->flags & TNL_CLOSE_DELETE) || res->path.len == 0 ||
	    res->path.len > sizeof(path) - 1)
		fail(who, -EPROTO);
	memcpy(path, res->path.data, res->path.len);
	path[res->path.len] = '\0';
	printf("%s hands over the delete that open %#llx set\n", who,
	       (unsigned long long)res->delete_cookie);
	deleted = delete_if_same(ctx, path, file, unlink_flags);
	if (deleted)
		printf("the server deletes %s\n", path);
	else
		printf("the server leaves %s: another file has the name\n", path);
	expect("the finish", tnl_close_finish(ctx, file, res->delete_cookie),
	       TNL_OK);
	return deleted;
}

/* Run a round with a file. With `moved`, the file is swapped for another
 * of its name before the last close. */
static void run_file(tnl_ctx *ctx, const char *dir, int moved)
{
	char path[PATH_MAX + NAME_ROOM], aside[PATH_MAX + NAME_ROOM];
	tnl_open_res smb2_res, other_res, res;
	tnl_close_res close_res;
	tnl_fileid id;
	int fd, deleted;

	puts(moved ? "a local process swaps the file before the last close:"
		   : "nothing comes between the closes:");
	snprintf(path, sizeof(path), "%s/report.txt", dir);
	snprintf(aside, sizeof(aside), "%s/report.old", dir);
	fd = open(path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (fd < 0)
		fail(path, -errno);
	close(fd);
	path_id(path, &id);

	/* FILE_DELETE_ON_CLOSE needs delete access (S3.5). The server stores
	 * the file's absolute path, so the path means the same to every
	 * server (S11.1). The cookie is the server's id for the open, its
	 * persistent file id here. */
	tnl_open_req smb2 = {
		.kind = TNL_KIND_SMB2,
		.flags = TNL_OPEN_DELETE_ON_CLOSE,
		.file = id,
		.client = smb2_client,
		.cookie = 0x5001,
		.path = { path, strlen(path) },
		.args.smb2 = {
			.access = TNL_ACC_READ_DATA | TNL_ACC_DELETE,
			.share = TNL_READ | TNL_WRITE | TNL_DELETE,
		},
	};
	expect("the SMB2 open", tnl_open(ctx, &smb2, &smb2_res), TNL_OK);

	/* The second client opens to read, and shares everything. */
	tnl_open_req other = {
		.kind = TNL_KIND_SMB2,
		.file = id,
		.client = other_client,
		.cookie = 0x6001,
		.path = { path, strlen(path) },
		.args.smb2 = {
			.access = TNL_ACC_READ_DATA,
			.share = TNL_READ | TNL_WRITE | TNL_DELETE,
		},
	};
	expect("the second open", tnl_open(ctx, &other, &other_res), TNL_OK);

	/* MS-FSA 2.1.5.5: the close of an open with FILE_DELETE_ON_CLOSE
	 * makes the file delete pending, here with this open's cookie and
	 * path. The second open remains, so the close deletes nothing. */
	expect("the SMB2 close", tnl_close(ctx, smb2_res.handle, &close_res), TNL_OK);
	if (close_res.flags & (TNL_CLOSE_DELETE | TNL_CLOSE_DELETE_FILE))
		fail("the SMB2 close", -EPROTO);

	/* New opens fail while the file is delete pending. An SMB2 server
	 * answers STATUS_DELETE_PENDING (MS-FSA 2.1.5.1). */
	smb2.flags = 0;
	smb2.args.smb2.access = TNL_ACC_READ_DATA;
	expect("an open of a file delete pending", tnl_open(ctx, &smb2, &res),
	       TNL_DELETE_PENDING);
	printf("the file is delete pending once the SMB2 client closes\n");

	if (moved) {
		/* A local process, which tnlock does not see, moves the file
		 * aside and makes a new one of the old name. */
		if (rename(path, aside) < 0)
			fail("rename", -errno);
		fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
		if (fd < 0)
			fail(path, -errno);
		close(fd);
	}

	/* The second close is the last. Its server gets the delete, and the
	 * path the first server stored. */
	expect("the second close", tnl_close(ctx, other_res.handle, &close_res), TNL_OK);
	deleted = take_delete(ctx, "the second close", &close_res, &id, 0);

	/* The first round must unlink the file. The second must keep the
	 * new file, and the moved one too. */
	if (deleted != !moved || (access(path, F_OK) == 0) != moved ||
	    (moved && access(aside, F_OK) != 0))
		fail("the delete", -EPROTO);
	unlink(path);
	unlink(aside);
}

/* Whether the directory at `path` holds no names. It returns 1 or 0, or
 * -errno. */
static int dir_is_empty(const char *path)
{
	const struct dirent *entry;
	DIR *stream;
	int empty = 1, err;

	stream = opendir(path);
	if (stream == NULL)
		return -errno;
	errno = 0;
	while (empty && (entry = readdir(stream)) != NULL)
		empty = strcmp(entry->d_name, ".") == 0 ||
			strcmp(entry->d_name, "..") == 0;
	err = errno;
	closedir(stream);
	return err != 0 ? -err : empty;
}

/*
 * The close of a directory's open with FILE_DELETE_ON_CLOSE. MS-FSA
 * 2.1.5.5 marks a directory deleted at the close only if it is empty, and
 * tnlock reads no directory (S1.7). So the server looks, and passes
 * TNL_CLOSE_NOT_EMPTY when the directory holds a name. That close sets no
 * delete pending (S3.5).
 */
static void close_dir(tnl_ctx *ctx, uint64_t handle, const char *path,
		      tnl_close_res *res)
{
	int empty = dir_is_empty(path);

	if (empty < 0)
		fail(path, empty);
	expect("the directory's close",
	       tnl_close_flags(ctx, handle, empty ? 0 : TNL_CLOSE_NOT_EMPTY, res),
	       TNL_OK);
}

/* Run a round with a directory, which holds a file at its first close. */
static void run_dir(tnl_ctx *ctx, const char *dir)
{
	char path[PATH_MAX + NAME_ROOM], inner[PATH_MAX + NAME_ROOM];
	tnl_open_res res;
	tnl_close_res close_res;
	tnl_fileid id, inner_id;
	int fd;

	puts("a client deletes a directory that holds a file:");
	snprintf(path, sizeof(path), "%s/reports", dir);
	snprintf(inner, sizeof(inner), "%s/reports/draft.txt", dir);
	if (mkdir(path, 0700) < 0)
		fail(path, -errno);
	fd = open(inner, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	if (fd < 0)
		fail(inner, -errno);
	close(fd);
	path_id(path, &id);
	path_id(inner, &inner_id);

	/* TNL_CLOSE_NOT_EMPTY takes only an open made with TNL_OPEN_DIR
	 * (S3.5). */
	tnl_open_req req = {
		.kind = TNL_KIND_SMB2,
		.flags = TNL_OPEN_DIR | TNL_OPEN_DELETE_ON_CLOSE,
		.file = id,
		.client = smb2_client,
		.cookie = 0x7001,
		.path = { path, strlen(path) },
		.args.smb2 = {
			.access = TNL_ACC_DELETE | TNL_ACC_READ_ATTRIBUTES |
				  TNL_ACC_SYNCHRONIZE,
			.share = TNL_READ | TNL_WRITE | TNL_DELETE,
		},
	};
	expect("the directory's open", tnl_open(ctx, &req, &res), TNL_OK);
	close_dir(ctx, res.handle, path, &close_res);
	if (close_res.flags & (TNL_CLOSE_DELETE | TNL_CLOSE_DELETE_FILE))
		fail("the directory's close", -EPROTO);
	printf("the directory stays at its close, since it holds a file\n");

	/* The client deletes the file as in the first round. Its open is the
	 * file's only one, so its close hands the delete over at once. */
	tnl_open_req file_req = {
		.kind = TNL_KIND_SMB2,
		.flags = TNL_OPEN_DELETE_ON_CLOSE,
		.file = inner_id,
		.client = smb2_client,
		.cookie = 0x7002,
		.path = { inner, strlen(inner) },
		.args.smb2 = {
			.access = TNL_ACC_DELETE,
			.share = TNL_READ | TNL_WRITE | TNL_DELETE,
		},
	};
	expect("the file's open", tnl_open(ctx, &file_req, &res), TNL_OK);
	expect("the file's close", tnl_close(ctx, res.handle, &close_res), TNL_OK);
	if (!take_delete(ctx, "the file's close", &close_res, &inner_id, 0))
		fail("the file's delete", -EPROTO);

	/* The directory is not delete pending, so it takes the client's next
	 * open. Now it is empty, and its close hands the delete over. */
	expect("the directory's second open", tnl_open(ctx, &req, &res), TNL_OK);
	close_dir(ctx, res.handle, path, &close_res);
	if (!take_delete(ctx, "the directory's second close", &close_res, &id,
			 AT_REMOVEDIR) ||
	    access(path, F_OK) == 0)
		fail("the directory's delete", -EPROTO);
}

int main(int argc, char **argv)
{
	char dir[PATH_MAX];
	tnl_ctx *ctx;
	int status;

	if (argc != 3) {
		fprintf(stderr, "usage: example_delete_on_close REGION DIR\n");
		return 2;
	}
	if (realpath(argv[2], dir) == NULL)
		fail(argv[2], -errno);
	status = tnl_attach(argv[1], &ctx);
	if (status < 0)
		fail(argv[1], status);
	run_file(ctx, dir, 0);
	run_file(ctx, dir, 1);
	run_dir(ctx, dir);
	tnl_detach(ctx);
	return 0;
}
