/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include "pond.h"
#include <dirent.h>
#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static int read_text(const char *path, char *buf, size_t cap)
{
	FILE *f = fopen(path, "r");
	if (!f)
		return -1;
	if (!fgets(buf, (int)cap, f)) {
		fclose(f);
		return -1;
	}
	fclose(f);
	buf[strcspn(buf, "\r\n")] = 0;
	return 0;
}
int pond_write_all(int fd, const void *data, size_t length)
{
	const uint8_t *bytes = data;
	size_t off = 0;
	while (off < length) {
		ssize_t n = write(fd, bytes + off, length - off);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0) {
			if (!n)
				errno = EIO;
			return -1;
		}
		off += (size_t)n;
	}
	return 0;
}
int pond_xpon_path(const char *iface, const char *attr, char *out, size_t cap)
{
	char path[256], buf[64];
	unsigned long link;
	DIR *d;
	struct dirent *e;
	if (!iface || strlen(iface) >= IFNAMSIZ || strlen(attr) > 128) {
		errno = ENAMETOOLONG;
		return -1;
	}
	snprintf(path, sizeof(path), "/sys/class/net/%s/iflink", iface);
	if (read_text(path, buf, sizeof(buf)))
		return -1;
	char *end;
	link = strtoul(buf, &end, 10);
	if (*end)
		return -1;
	d = opendir("/sys/class/net");
	if (!d)
		return -1;
	int found = 0;
	while ((e = readdir(d))) {
		if (e->d_name[0] == '.')
			continue;
		snprintf(path, sizeof(path), "/sys/class/net/%.*s/ifindex",
			 IFNAMSIZ - 1, e->d_name);
		if (read_text(path, buf, sizeof(buf)))
			continue;
		if (strtoul(buf, NULL, 10) == link) {
			int n =
			    snprintf(out, cap, "/sys/class/net/%.*s/xpon/%s",
				     IFNAMSIZ - 1, e->d_name, attr);
			found = n >= 0 && (size_t)n < cap;
			break;
		}
	}
	closedir(d);
	if (!found && errno == 0)
		errno = ENOENT;
	return found ? 0 : -1;
}
int pond_parent_mac(const char *iface, uint8_t mac[6])
{
	char path[256], buf[128], tail;
	if (!iface || strlen(iface) >= IFNAMSIZ) {
		errno = ENAMETOOLONG;
		return -1;
	}
	unsigned x[6];
	char iflink[64];
	unsigned long link;
	snprintf(iflink, sizeof(iflink), "/sys/class/net/%s/iflink", iface);
	if (read_text(iflink, buf, sizeof(buf)))
		return -1;
	link = strtoul(buf, NULL, 10);
	DIR *d = opendir("/sys/class/net");
	if (!d)
		return -1;
	struct dirent *e;
	int ret = -1;
	while ((e = readdir(d))) {
		if (e->d_name[0] == '.')
			continue;
		snprintf(path, sizeof(path), "/sys/class/net/%.*s/ifindex",
			 IFNAMSIZ - 1, e->d_name);
		if (read_text(path, buf, sizeof(buf)))
			continue;
		if (strtoul(buf, NULL, 10) != link)
			continue;
		snprintf(path, sizeof(path), "/sys/class/net/%.*s/address",
			 IFNAMSIZ - 1, e->d_name);
		if (!read_text(path, buf, sizeof(buf)) &&
		    sscanf(buf, "%x:%x:%x:%x:%x:%x%c", &x[0], &x[1], &x[2],
			   &x[3], &x[4], &x[5], &tail) == 6) {
			for (int i = 0; i < 6; i++)
				mac[i] = (uint8_t)x[i];
			ret = 0;
		}
		break;
	}
	closedir(d);
	return ret;
}
