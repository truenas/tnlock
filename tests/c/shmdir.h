/* SPDX-License-Identifier: LGPL-3.0-or-later */
/* tnlock refuses a region in a directory that others may write, /dev/shm
 * included (S10.5). Tests therefore make private directories and remove
 * them with what is in them at exit, or when a signal ends the process,
 * as `timeout`, ^C and a crash do. _exit() runs no atexit handler, so a
 * signal handler that leaves by _exit() calls shmdir_remove() first, which
 * is safe because it makes only async-signal-safe calls. */
#ifndef TNL_SHMDIR_H
#define TNL_SHMDIR_H

#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#define SHMDIR_MAX 4
/* How deep the removal goes into directories that a test made. */
#define SHMDIR_DEPTH 8

/* The directory made last, for callers that build paths in it. */
static char shmdir_path[96];
/* Every directory made, with the process that made it and removes it. */
static char shmdir_dirs[SHMDIR_MAX][96];
static pid_t shmdir_pids[SHMDIR_MAX];
static int shmdir_n;

/* Removes what directory `fd` holds, and what the directories in it hold.
 * A removal can move entries that a read has not reached yet, so it reads
 * again until it finds none. */
static void shmdir_empty(int fd, int depth)
{
	char buf[4096] __attribute__((aligned(8)));

	for (int pass = 0; pass < 16; pass++) {
		int found = 0;
		long filled;

		lseek(fd, 0, SEEK_SET);
		while ((filled = syscall(SYS_getdents64, fd, buf, sizeof(buf))) > 0) {
			for (long offset = 0; offset < filled;) {
				/* In struct linux_dirent64, d_reclen is at byte 16
				 * and the name at byte 19. */
				unsigned short len;
				const char *name = buf + offset + 19;
				int sub;

				memcpy(&len, buf + offset + 16, sizeof(len));
				offset += len;
				if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
					continue;
				found = 1;
				if (unlinkat(fd, name, 0) == 0 || depth == SHMDIR_DEPTH)
					continue;
				sub = openat(fd, name,
					     O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
				if (sub >= 0) {
					shmdir_empty(sub, depth + 1);
					close(sub);
				}
				unlinkat(fd, name, AT_REMOVEDIR);
			}
		}
		if (!found)
			return;
	}
}

/* Removes `dir` and what it holds. */
static void shmdir_drop(const char *dir)
{
	int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);

	if (fd < 0)
		return;
	shmdir_empty(fd, 0);
	close(fd);
	rmdir(dir);
}

/* Removes the directories this process made. A forked child's exit
 * leaves its parent's alone. */
static void shmdir_remove(void)
{
	pid_t pid = getpid();

	for (int i = 0; i < shmdir_n; i++)
		if (shmdir_pids[i] == pid) {
			shmdir_drop(shmdir_dirs[i]);
			shmdir_pids[i] = 0;
		}
}

/* The signals whose default action ends a process. */
static const int shmdir_signals[] = {
	SIGHUP, SIGINT, SIGQUIT, SIGPIPE, SIGALRM, SIGTERM,
	SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT,
};

/* SA_RESETHAND has put back the default action, so the signal raised here
 * ends the process once the handler returns, as it would have without
 * the handler. */
static void shmdir_on_signal(int sig)
{
	shmdir_remove();
	raise(sig);
}

/* Catches those signals whose action is still the default. A handler that
 * the program has set, as for a fault that it expects, stays. */
static void shmdir_catch(void)
{
	struct sigaction action, old;

	memset(&action, 0, sizeof(action));
	action.sa_handler = shmdir_on_signal;
	action.sa_flags = SA_RESETHAND;
	sigemptyset(&action.sa_mask);
	for (size_t i = 0; i < sizeof(shmdir_signals) / sizeof(shmdir_signals[0]); i++)
		if (sigaction(shmdir_signals[i], NULL, &old) == 0 && old.sa_handler == SIG_DFL)
			sigaction(shmdir_signals[i], &action, NULL);
}

/* Makes the directory <prefix>-XXXXXX with mode 0700 and returns its
 * path. */
static const char *shmdir_make(const char *prefix)
{
	if (shmdir_n == SHMDIR_MAX) {
		fprintf(stderr, "shmdir_make: more than %d directories\n",
			SHMDIR_MAX);
		exit(2);
	}
	snprintf(shmdir_path, sizeof(shmdir_path), "%s-XXXXXX", prefix);
	if (mkdtemp(shmdir_path) == NULL) {
		perror("mkdtemp");
		exit(2);
	}
	memcpy(shmdir_dirs[shmdir_n], shmdir_path, sizeof(shmdir_path));
	shmdir_pids[shmdir_n] = getpid();
	if (shmdir_n++ == 0) {
		atexit(shmdir_remove);
		shmdir_catch();
	}
	return shmdir_path;
}

#endif
