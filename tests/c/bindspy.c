/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* tnl_conform's own bind(), which the library under test calls in place of
 * libc's because build.sh exports it from the executable. While bind_spy is
 * set, it sees each path socket the moment bind() makes it, so a test can
 * catch a mode that a chmod after bind() would fix too late. */
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

#include "bindspy.h"

void (*bind_spy)(const char *path, const struct stat *stat_buf);

int bind(int fd, const struct sockaddr *addr, socklen_t addr_len)
{
	const struct sockaddr_un *unix_addr = (const struct sockaddr_un *)addr;
	size_t path_offset = offsetof(struct sockaddr_un, sun_path), len;
	char path[sizeof(unix_addr->sun_path) + 1];
	struct stat stat_buf;
	int status = (int)syscall(SYS_bind, fd, addr, addr_len);

	if (status != 0 || bind_spy == NULL || addr->sa_family != AF_UNIX ||
	    addr_len <= path_offset || unix_addr->sun_path[0] == 0)
		return status;
	len = addr_len - path_offset < sizeof(unix_addr->sun_path) ?
		addr_len - path_offset : sizeof(unix_addr->sun_path);
	memcpy(path, unix_addr->sun_path, len);
	path[len] = 0;
	if (stat(path, &stat_buf) == 0)
		bind_spy(path, &stat_buf);
	return status;
}
