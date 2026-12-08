/* SPDX-License-Identifier: MIT */
/*
 * The C examples share these helpers. They make the id of an open file,
 * and put tnlock's results and caching states in words.
 */
#ifndef TNLOCK_EXAMPLE_H
#define TNLOCK_EXAMPLE_H

#include <errno.h>
#include <linux/fs.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/vfs.h>

#include <tnlock.h>

/*
 * The id of the file open at `fd` (S2.1). Every server must make it the
 * same way, or one file gets two ids and their opens never meet. The
 * fsid is statfs's f_fsid, which survives a reboot. It is never st_dev.
 * The generation tells a reused inode number from the file that had it. On
 * ZFS this ioctl gives the same 32 bits as statx. A filesystem without
 * generations, such as tmpfs, refuses it, and then every server passes 0.
 */
static inline int file_id(int fd, tnl_fileid *id)
{
	struct statfs fs_stat;
	struct stat file_stat;
	uint32_t gen = 0;

	if (fstatfs(fd, &fs_stat) < 0 || fstat(fd, &file_stat) < 0)
		return -errno;
	if (ioctl(fd, FS_IOC_GETVERSION, &gen) < 0 && errno != ENOTTY &&
	    errno != EINVAL && errno != EOPNOTSUPP)
		return -errno;
	*id = (tnl_fileid){
		.fsid = (uint32_t)fs_stat.f_fsid.__val[0] |
			(uint64_t)(uint32_t)fs_stat.f_fsid.__val[1] << 32,
		.ino = file_stat.st_ino,
		.gen = gen,
	};
	return 0;
}

/* A result's name, for logs. A negative result is -errno. */
static inline const char *result_name(int status)
{
	switch (status) {
	case TNL_OK:
		return "TNL_OK";
	case TNL_SHARING_VIOLATION:
		return "TNL_SHARING_VIOLATION";
	case TNL_DELETE_PENDING:
		return "TNL_DELETE_PENDING";
	case TNL_BREAK_PENDING:
		return "TNL_BREAK_PENDING";
	case TNL_LOCK_CONFLICT:
		return "TNL_LOCK_CONFLICT";
	case TNL_NOT_LOCKED:
		return "TNL_NOT_LOCKED";
	case TNL_NOT_FOUND:
		return "TNL_NOT_FOUND";
	case TNL_EXISTS:
		return "TNL_EXISTS";
	case TNL_ACCESS_DENIED:
		return "TNL_ACCESS_DENIED";
	case TNL_INVALID:
		return "TNL_INVALID";
	case TNL_RANGE:
		return "TNL_RANGE";
	case TNL_TOO_BIG:
		return "TNL_TOO_BIG";
	case TNL_NOT_BREAKING:
		return "TNL_NOT_BREAKING";
	case TNL_UNAVAILABLE:
		return "TNL_UNAVAILABLE";
	case TNL_RESOURCES:
		return "TNL_RESOURCES";
	case TNL_MOVED:
		return "TNL_MOVED";
	case TNL_BUSY:
		return "TNL_BUSY";
	}
	return status < 0 ? strerror(-status) : "a result this example does not know";
}

/* A caching state in words (S4.2). */
static inline const char *cache_name(uint32_t state)
{
	switch (state) {
	case 0:
		return "no";
	case TNL_CACHE_READ:
		return "read";
	case TNL_CACHE_READ | TNL_CACHE_HANDLE:
		return "read and handle";
	case TNL_CACHE_READ | TNL_CACHE_WRITE:
		return "read and write";
	case TNL_CACHE_READ | TNL_CACHE_WRITE | TNL_CACHE_HANDLE:
		return "read, write and handle";
	}
	return "an unknown";
}

#endif
