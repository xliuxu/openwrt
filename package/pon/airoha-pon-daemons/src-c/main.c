/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include "pond.h"
#include <errno.h>
#include <libgen.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define POND_VERSION "0.3.0-c"
#define POND_URL                                                               \
	"https://github.com/pbs05/openwrt-pon-userspace/tree/main/"            \
	"airoha-pon-daemons"

static void help(const char *name)
{
	if (!strcmp(name, "pondctl"))
		printf("pondctl %s\n%s\n\nUsage:\n  pondctl status --line "
		       "NAME\n  pondctl datapath --line NAME\n  pondctl events "
		       "--line NAME [--after SEQUENCE]\n",
		       POND_VERSION, POND_URL);
	else
		printf("airoha-pond %s\n%s\n\nUsage:\n  airoha-pond --line "
		       "NAME [--mode MODE]\n",
		       POND_VERSION, POND_URL);
}
int main(int argc, char **argv)
{
	char namebuf[128];
	const char *name;
	signal(SIGPIPE, SIG_IGN);
	snprintf(namebuf, sizeof(namebuf), "%s", argv[0]);
	name = basename(namebuf);
	if (argc == 1 || (argc == 2 && (!strcmp(argv[1], "--help") ||
					!strcmp(argv[1], "-h") ||
					!strcmp(argv[1], "help")))) {
		help(name);
		return 0;
	}
	if (argc == 2 &&
	    (!strcmp(argv[1], "--version") || !strcmp(argv[1], "-V"))) {
		printf("%s %s\n%s\n", name, POND_VERSION, POND_URL);
		return 0;
	}
	if (!strcmp(name, "pondctl"))
		return pond_run_control(name, argc - 1, argv + 1);
	const char *line = NULL, *mode = NULL;
	for (int i = 1; i < argc; ++i) {
		if (!strcmp(argv[i], "--line") && i + 1 < argc)
			line = argv[++i];
		else if (!strcmp(argv[i], "--mode") && i + 1 < argc)
			mode = argv[++i];
		else {
			fprintf(
			    stderr,
			    "usage: airoha-pond --line NAME [--mode MODE]\n");
			return 2;
		}
	}
	if (!line || !*line) {
		fprintf(stderr,
			"usage: airoha-pond --line NAME [--mode MODE]\n");
		return 2;
	}
	return pond_run_daemon(line, mode);
}
