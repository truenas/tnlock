/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* The hook a test sets to watch tnl_conform's bind() in bindspy.c. */
#ifndef TNL_BINDSPY_H
#define TNL_BINDSPY_H

struct stat;

/* bind() calls this with each path socket it makes and the socket's stat. */
extern void (*bind_spy)(const char *path, const struct stat *stat_buf);

#endif
