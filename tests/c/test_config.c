/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * Preloaded into a program that links the library, such as an example or
 * the client crate's tests, it names the config file in TNL_TEST_CONFIG
 * before main() runs (S10.8). The suites that load the library with
 * dlopen() do the same in api_load(). A program without the library
 * loaded, such as a shell or tnlockd, is left alone.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>

__attribute__((constructor)) static void test_config(void)
{
	const char *config = getenv("TNL_TEST_CONFIG");
	int (*config_file)(const char *);

	if (config == NULL)
		return;
	*(void **)&config_file = dlsym(RTLD_DEFAULT, "tnl_config_file");
	if (config_file != NULL && config_file(config) != 0) {
		fprintf(stderr, "tnl_config_file refused %s\n", config);
		exit(2);
	}
}
