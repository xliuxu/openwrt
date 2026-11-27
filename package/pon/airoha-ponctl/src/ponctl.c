// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/ethtool.h>
#include <linux/if.h>
#include <linux/if_arp.h>
#include <linux/sockios.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <math.h>
#include <stdbool.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#ifndef PONCTL_NET_CLASS
#define PONCTL_NET_CLASS "/sys/class/net"
#endif
#ifndef PONCTL_VERSION
#define PONCTL_VERSION "0.2.0"
#endif
#define PONCTL_PROJECT_URL "https://github.com/pbs05/openwrt-pon-userspace/tree/main/airoha-ponctl"
#define XPON_FAMILY_NAME "xpon"
#define XPON_VERSION 1
#define XPON_CMD_GET_LINE 1
#define XPON_CMD_SET_LINE 2
#define XPON_CMD_GET_STATUS 3
#define XPON_ATTR_IFINDEX 1
#define XPON_ATTR_MODE 2
#define XPON_ATTR_ACTIVE_MODE 3
#define STATUS_MAX_FIELDS 20

static char last_error[512];

static int fail(const char *format, ...)
{
	va_list ap;
	va_start(ap, format);
	vsnprintf(last_error, sizeof(last_error), format, ap);
	va_end(ap);
	return -1;
}

static int fail_errno(const char *path)
{
	int saved = errno;
	if (path)
		return fail("%s: %s", path, strerror(saved));
	return fail("%s", strerror(saved));
}

static char *duplicate_string(const char *text)
{
	char *copy = strdup(text);
	if (!copy)
		fail("out of memory");
	return copy;
}

static int utf8_decode(const unsigned char *s, size_t left, uint32_t *codepoint,
		       size_t *width)
{
	uint32_t cp;
	size_t n;
	if (!left)
		return 0;
	if (s[0] < 0x80) {
		cp = s[0];
		n = 1;
	} else if (s[0] >= 0xc2 && s[0] <= 0xdf) {
		if (left < 2 || (s[1] & 0xc0) != 0x80)
			return 0;
		cp = ((uint32_t)(s[0] & 0x1f) << 6) | (s[1] & 0x3f);
		n = 2;
	} else if (s[0] >= 0xe0 && s[0] <= 0xef) {
		if (left < 3 || (s[1] & 0xc0) != 0x80 || (s[2] & 0xc0) != 0x80)
			return 0;
		if ((s[0] == 0xe0 && s[1] < 0xa0) || (s[0] == 0xed && s[1] >= 0xa0))
			return 0;
		cp = ((uint32_t)(s[0] & 0x0f) << 12) |
		     ((uint32_t)(s[1] & 0x3f) << 6) | (s[2] & 0x3f);
		n = 3;
	} else if (s[0] >= 0xf0 && s[0] <= 0xf4) {
		if (left < 4 || (s[1] & 0xc0) != 0x80 || (s[2] & 0xc0) != 0x80 ||
		    (s[3] & 0xc0) != 0x80)
			return 0;
		if ((s[0] == 0xf0 && s[1] < 0x90) || (s[0] == 0xf4 && s[1] >= 0x90))
			return 0;
		cp = ((uint32_t)(s[0] & 0x07) << 18) |
		     ((uint32_t)(s[1] & 0x3f) << 12) |
		     ((uint32_t)(s[2] & 0x3f) << 6) | (s[3] & 0x3f);
		n = 4;
	} else {
		return 0;
	}
	if (codepoint)
		*codepoint = cp;
	if (width)
		*width = n;
	return 1;
}

static int valid_utf8(const unsigned char *s, size_t len)
{
	size_t at = 0;
	while (at < len) {
		size_t width;
		if (!utf8_decode(s + at, len - at, NULL, &width))
			return 0;
		at += width;
	}
	return 1;
}

static size_t invalid_utf8_span(const unsigned char *s, size_t left)
{
	size_t width, i;
	unsigned char lead = s[0];
	if (lead >= 0xc2 && lead <= 0xdf)
		width = 2;
	else if (lead >= 0xe0 && lead <= 0xef)
		width = 3;
	else if (lead >= 0xf0 && lead <= 0xf4)
		width = 4;
	else
		return 1;
	if (left < 2)
		return left;
	if ((s[1] & 0xc0) != 0x80)
		return 1;
	if ((lead == 0xe0 && s[1] < 0xa0) || (lead == 0xed && s[1] >= 0xa0) ||
	    (lead == 0xf0 && s[1] < 0x90) || (lead == 0xf4 && s[1] >= 0x90))
		return 1;
	for (i = 2; i < width; i++) {
		if (i >= left)
			return left;
		if ((s[i] & 0xc0) != 0x80)
			return i;
	}
	return 1;
}

static char *lossy_utf8(const char *text)
{
	const unsigned char *bytes = (const unsigned char *)text;
	size_t len = strlen(text), input = 0, output = 0;
	char *result;
	if (len > (SIZE_MAX - 1) / 3) {
		fail("string is too large");
		return NULL;
	}
	result = malloc(len * 3 + 1);
	if (!result) {
		fail("out of memory");
		return NULL;
	}
	while (input < len) {
		size_t width;
		if (utf8_decode(bytes + input, len - input, NULL, &width)) {
			memcpy(result + output, bytes + input, width);
			input += width;
			output += width;
		} else {
			result[output++] = (char)0xef;
			result[output++] = (char)0xbf;
			result[output++] = (char)0xbd;
			input += invalid_utf8_span(bytes + input, len - input);
		}
	}
	result[output] = '\0';
	return result;
}

static int unicode_space(uint32_t cp)
{
	return (cp >= 0x0009 && cp <= 0x000d) || cp == 0x0020 || cp == 0x0085 ||
	       cp == 0x00a0 || cp == 0x1680 || (cp >= 0x2000 && cp <= 0x200a) ||
	       cp == 0x2028 || cp == 0x2029 || cp == 0x202f || cp == 0x205f || cp == 0x3000;
}

static void trim_utf8(const unsigned char *s, size_t len, size_t *start, size_t *end)
{
	size_t first = 0, last = len;
	uint32_t cp;
	size_t width;
	while (first < last && utf8_decode(s + first, last - first, &cp, &width) && unicode_space(cp))
		first += width;
	while (last > first) {
		size_t begin = last - 1;
		while (begin > first && (s[begin] & 0xc0) == 0x80)
			begin--;
		if (!utf8_decode(s + begin, last - begin, &cp, &width) || begin + width != last ||
		    !unicode_space(cp))
			break;
		last = begin;
	}
	*start = first;
	*end = last;
}

static char *path_join(const char *a, const char *b)
{
	size_t alen = strlen(a), blen = strlen(b);
	char *path = malloc(alen + blen + 2);
	if (!path) {
		fail("out of memory");
		return NULL;
	}
	memcpy(path, a, alen);
	path[alen] = '/';
	memcpy(path + alen + 1, b, blen + 1);
	return path;
}

static int read_bytes(const char *path, unsigned char **out, size_t *out_len, int quiet)
{
	int fd = open(path, O_RDONLY);
	unsigned char *buf = NULL;
	size_t len = 0, cap = 0;
	if (fd < 0)
		return quiet ? -1 : fail_errno(path);
	for (;;) {
		ssize_t got;
		if (cap - len < 256) {
			size_t next = cap ? cap * 2 : 512;
			unsigned char *tmp;
			if (next < cap) {
				close(fd);
				free(buf);
				return quiet ? -1 : fail("file is too large: %s", path);
			}
			tmp = realloc(buf, next);
			if (!tmp) {
				close(fd);
				free(buf);
				return quiet ? -1 : fail("out of memory");
			}
			buf = tmp;
			cap = next;
		}
		got = read(fd, buf + len, cap - len);
		if (got < 0 && errno == EINTR)
			continue;
		if (got < 0) {
			int saved = errno;
			close(fd);
			free(buf);
			errno = saved;
			return quiet ? -1 : fail_errno(path);
		}
		if (!got)
			break;
		len += (size_t)got;
	}
	if (close(fd) < 0) {
		int saved = errno;
		free(buf);
		errno = saved;
		return quiet ? -1 : fail_errno(path);
	}
	if (!buf) {
		buf = malloc(1);
		if (!buf)
			return quiet ? -1 : fail("out of memory");
	}
	*out = buf;
	*out_len = len;
	return 0;
}

static int read_trimmed(const char *path, char **out, int quiet)
{
	unsigned char *bytes;
	size_t len, start, end;
	char *value;
	if (read_bytes(path, &bytes, &len, quiet) < 0)
		return -1;
	if (!valid_utf8(bytes, len)) {
		free(bytes);
		return quiet ? -1 : fail("%s: invalid UTF-8", path);
	}
	trim_utf8(bytes, len, &start, &end);
	value = malloc(end - start + 1);
	if (!value) {
		free(bytes);
		return quiet ? -1 : fail("out of memory");
	}
	memcpy(value, bytes + start, end - start);
	value[end - start] = '\0';
	free(bytes);
	*out = value;
	return 0;
}

static int write_value(const char *path, const char *value)
{
	int fd = open(path, O_WRONLY | O_TRUNC);
	char *line;
	size_t len = strlen(value) + 1, at = 0;
	if (fd < 0)
		return fail_errno(path);
	line = malloc(len + 1);
	if (!line) {
		close(fd);
		return fail("out of memory");
	}
	memcpy(line, value, len - 1);
	line[len - 1] = '\n';
	line[len] = '\0';
	while (at < len) {
		ssize_t written = write(fd, line + at, len - at);
		if (written < 0 && errno == EINTR)
			continue;
		if (written < 0) {
			int saved = errno;
			free(line);
			close(fd);
			errno = saved;
			return fail_errno(path);
		}
		if (!written) {
			free(line);
			close(fd);
			return fail("short write: %s", path);
		}
		at += (size_t)written;
	}
	free(line);
	if (close(fd) < 0)
		return fail_errno(path);
	return 0;
}

struct string_list {
	char **items;
	size_t len;
	size_t cap;
};

static void string_list_free(struct string_list *list)
{
	size_t i;
	for (i = 0; i < list->len; i++)
		free(list->items[i]);
	free(list->items);
	memset(list, 0, sizeof(*list));
}

static int string_list_add(struct string_list *list, const char *value)
{
	char **items;
	if (list->len == list->cap) {
		size_t cap = list->cap ? list->cap * 2 : 8;
		items = realloc(list->items, cap * sizeof(*items));
		if (!items)
			return fail("out of memory");
		list->items = items;
		list->cap = cap;
	}
	list->items[list->len] = strdup(value);
	if (!list->items[list->len])
		return fail("out of memory");
	list->len++;
	return 0;
}

struct pon_device {
	char *name;
	char *raw_name;
	char *net_path;
	char *xpon_path;
};

struct device_list {
	struct pon_device *items;
	size_t len;
	size_t cap;
};

static void device_list_free(struct device_list *list)
{
	size_t i;
	for (i = 0; i < list->len; i++) {
		free(list->items[i].name);
		free(list->items[i].raw_name);
		free(list->items[i].net_path);
		free(list->items[i].xpon_path);
	}
	free(list->items);
	memset(list, 0, sizeof(*list));
}

static void sort_devices(struct device_list *devices)
{
	size_t i;
	for (i = 1; i < devices->len; i++) {
		struct pon_device value = devices->items[i];
		size_t at = i;
		while (at && strcmp(devices->items[at - 1].name, value.name) > 0) {
			devices->items[at] = devices->items[at - 1];
			at--;
		}
		devices->items[at] = value;
	}
}

static int discover_pon_devices(struct device_list *devices)
{
	DIR *dir = opendir(PONCTL_NET_CLASS);
	struct dirent *entry;
	if (!dir)
		return fail_errno(PONCTL_NET_CLASS);
	errno = 0;
	while ((entry = readdir(dir)) != NULL) {
		char *net_path, *xpon_path, *serial_path;
		struct stat st;
		struct pon_device *item;
		if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, ".."))
			continue;
		net_path = path_join(PONCTL_NET_CLASS, entry->d_name);
		if (!net_path) {
			closedir(dir);
			return -1;
		}
		xpon_path = path_join(net_path, "xpon");
		serial_path = xpon_path ? path_join(xpon_path, "serial_number") : NULL;
		free(xpon_path);
		if (!serial_path) {
			free(net_path);
			closedir(dir);
			return -1;
		}
		if (stat(serial_path, &st) < 0 || !S_ISREG(st.st_mode)) {
			free(serial_path);
			free(net_path);
			errno = 0;
			continue;
		}
		free(serial_path);
		if (devices->len == devices->cap) {
			size_t cap = devices->cap ? devices->cap * 2 : 4;
			struct pon_device *items = realloc(devices->items, cap * sizeof(*items));
			if (!items) {
				free(net_path);
				closedir(dir);
				return fail("out of memory");
			}
			devices->items = items;
			devices->cap = cap;
		}
		item = &devices->items[devices->len];
		item->name = lossy_utf8(entry->d_name);
		item->raw_name = strdup(entry->d_name);
		item->net_path = net_path;
		item->xpon_path = path_join(net_path, "xpon");
		if (!item->name || !item->raw_name || !item->xpon_path) {
			if (!last_error[0])
				fail("out of memory");
			free(item->name);
			free(item->raw_name);
			free(item->net_path);
			free(item->xpon_path);
			closedir(dir);
			return -1;
		}
		devices->len++;
		errno = 0;
	}
	if (errno) {
		int saved = errno;
		closedir(dir);
		errno = saved;
		return fail_errno(PONCTL_NET_CLASS);
	}
	if (closedir(dir) < 0)
		return fail_errno(PONCTL_NET_CLASS);
	if (devices->len > 1)
		sort_devices(devices);
	return 0;
}

static int associated_controls(const struct pon_device *device, struct string_list *controls)
{
	char *ifindex_path = path_join(device->net_path, "ifindex");
	char *pon_ifindex = NULL;
	DIR *dir;
	struct dirent *entry;
	if (!ifindex_path)
		return -1;
	if (read_trimmed(ifindex_path, &pon_ifindex, 0) < 0) {
		free(ifindex_path);
		return -1;
	}
	free(ifindex_path);
	dir = opendir(PONCTL_NET_CLASS);
	if (!dir) {
		free(pon_ifindex);
		return fail_errno(PONCTL_NET_CLASS);
	}
	errno = 0;
	while ((entry = readdir(dir)) != NULL) {
		char *path, *type_path, *iflink_path, *type = NULL, *iflink = NULL;
		if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..") ||
		    !strcmp(entry->d_name, device->raw_name))
			continue;
		path = path_join(PONCTL_NET_CLASS, entry->d_name);
		type_path = path ? path_join(path, "type") : NULL;
		iflink_path = path ? path_join(path, "iflink") : NULL;
		free(path);
		if (!type_path || !iflink_path) {
			free(type_path);
			free(iflink_path);
			free(pon_ifindex);
			closedir(dir);
			return -1;
		}
		if (read_trimmed(type_path, &type, 1) == 0 &&
		    read_trimmed(iflink_path, &iflink, 1) == 0 &&
		    !strcmp(type, "65534") && !strcmp(iflink, pon_ifindex)) {
			char *display_name = lossy_utf8(entry->d_name);
			if (!display_name || string_list_add(controls, display_name) < 0) {
				free(display_name);
				free(type);
				free(iflink);
				free(type_path);
				free(iflink_path);
				free(pon_ifindex);
				closedir(dir);
				return -1;
			}
			free(display_name);
		}
		free(type);
		free(iflink);
		free(type_path);
		free(iflink_path);
		errno = 0;
	}
	if (errno) {
		int saved = errno;
		free(pon_ifindex);
		closedir(dir);
		errno = saved;
		return fail_errno(PONCTL_NET_CLASS);
	}
	free(pon_ifindex);
	if (closedir(dir) < 0)
		return fail_errno(PONCTL_NET_CLASS);
	if (controls->len > 1) {
		size_t i;
		for (i = 1; i < controls->len; i++) {
			char *value = controls->items[i];
			size_t at = i;
			while (at && strcmp(controls->items[at - 1], value) > 0) {
				controls->items[at] = controls->items[at - 1];
				at--;
			}
			controls->items[at] = value;
		}
	}
	return 0;
}

static int select_pon_device(struct device_list *devices, const char *requested,
			     const struct pon_device **selected)
{
	size_t i;
	if (requested) {
		for (i = 0; i < devices->len; i++) {
			if (!strcmp(devices->items[i].name, requested)) {
				*selected = &devices->items[i];
				return 0;
			}
		}
		return fail("PON device '%s' was not found or has no xpon binding", requested);
	}
	if (!devices->len)
		return fail("no PON device with an xpon binding was found");
	if (devices->len == 1) {
		*selected = &devices->items[0];
		return 0;
	}
	{
		size_t size = 128;
		char *names = malloc(size);
		if (!names)
			return fail("out of memory");
		names[0] = '\0';
		for (i = 0; i < devices->len; i++) {
			size_t need = strlen(devices->items[i].name) + (i ? 2 : 0);
			if (strlen(names) + need + 1 > size) {
				char *tmp;
				while (strlen(names) + need + 1 > size)
					size *= 2;
				tmp = realloc(names, size);
				if (!tmp) {
					free(names);
					return fail("out of memory");
				}
				names = tmp;
			}
			if (i)
				strcat(names, ", ");
			strcat(names, devices->items[i].name);
		}
		fail("multiple PON devices are present (%s); select one with --device ponX", names);
		free(names);
		return -1;
	}
}

static int parse_ifindex(const struct pon_device *device, uint32_t *ifindex)
{
	char *path = path_join(device->net_path, "ifindex");
	char *text, *end;
	unsigned long value;
	if (!path)
		return -1;
	if (read_trimmed(path, &text, 0) < 0) {
		free(path);
		return -1;
	}
	free(path);
	errno = 0;
	value = strtoul(text, &end, 10);
	if (errno || end == text || *end || value > UINT32_MAX) {
		free(text);
		return fail("invalid PON interface index");
	}
	free(text);
	*ifindex = (uint32_t)value;
	return 0;
}

struct outgoing_attr {
	uint16_t type;
	const void *data;
	size_t len;
};

struct attr_view {
	uint16_t type;
	const unsigned char *data;
	size_t len;
};

static size_t align4(size_t len)
{
	return (len + 3) & ~(size_t)3;
}

static void append_attr(unsigned char *buffer, size_t *len, uint16_t type,
			const void *data, size_t data_len)
{
	struct nlattr attr;
	size_t raw_len = sizeof(attr) + data_len;
	attr.nla_len = (uint16_t)raw_len;
	attr.nla_type = type;
	memcpy(buffer + *len, &attr, sizeof(attr));
	memcpy(buffer + *len + sizeof(attr), data, data_len);
	memset(buffer + *len + raw_len, 0, align4(raw_len) - raw_len);
	*len += align4(raw_len);
}

static int next_attr(const unsigned char *payload, size_t payload_len, size_t *offset,
		     struct attr_view *view)
{
	struct nlattr attr;
	size_t raw_len, step;
	if (*offset >= payload_len)
		return 0;
	if (payload_len - *offset < sizeof(attr))
		return fail("truncated netlink attribute");
	memcpy(&attr, payload + *offset, sizeof(attr));
	raw_len = attr.nla_len;
	if (raw_len < sizeof(attr) || raw_len > payload_len - *offset)
		return fail("invalid netlink attribute length");
	view->type = attr.nla_type & 0x3fff;
	view->data = payload + *offset + sizeof(attr);
	view->len = raw_len - sizeof(attr);
	step = align4(raw_len);
	if (step > payload_len - *offset)
		*offset = payload_len;
	else
		*offset += step;
	return 1;
}

static int open_netlink(void)
{
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
	struct sockaddr_nl local;
	struct timeval timeout = { .tv_sec = 5 };
	if (fd < 0) {
		fail_errno(NULL);
		return -1;
	}
	if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0) {
		int saved = errno;
		close(fd);
		errno = saved;
		fail_errno("set netlink receive timeout");
		return -1;
	}
	memset(&local, 0, sizeof(local));
	local.nl_family = AF_NETLINK;
	if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
		int saved = errno;
		close(fd);
		errno = saved;
		fail_errno(NULL);
		return -1;
	}
	return fd;
}

static int encode_genl_request(unsigned char *message, size_t message_cap,
			       uint16_t type, uint8_t command, uint8_t version, int ack,
			       uint32_t sequence, const struct outgoing_attr *attrs,
			       size_t attrs_len, size_t *message_len)
{
	struct nlmsghdr nlh;
	struct genlmsghdr genl;
	size_t len = NLMSG_HDRLEN + GENL_HDRLEN, i;
	if (!message || !message_len || len > message_cap)
		return fail("netlink request buffer is too small");
	memset(message, 0, message_cap);
	memset(&nlh, 0, sizeof(nlh));
	nlh.nlmsg_type = type;
	nlh.nlmsg_flags = NLM_F_REQUEST | (ack ? NLM_F_ACK : 0);
	nlh.nlmsg_seq = sequence;
	memset(&genl, 0, sizeof(genl));
	genl.cmd = command;
	genl.version = version;
	memcpy(message, &nlh, NLMSG_HDRLEN);
	memcpy(message + NLMSG_HDRLEN, &genl, GENL_HDRLEN);
	for (i = 0; i < attrs_len; i++) {
		size_t raw_len, padded_len;
		if (attrs[i].len > UINT16_MAX - sizeof(struct nlattr))
			return fail("netlink attribute is too large");
		raw_len = sizeof(struct nlattr) + attrs[i].len;
		padded_len = align4(raw_len);
		if (padded_len > message_cap - len)
			return fail("netlink request is too large");
		append_attr(message, &len, attrs[i].type, attrs[i].data, attrs[i].len);
	}
	nlh.nlmsg_len = (uint32_t)len;
	memcpy(message, &nlh, NLMSG_HDRLEN);
	*message_len = len;
	return 0;
}

/* Returns 1 for a matching reply/ACK, 0 for another sequence, and -1 on error. */
static int decode_genl_datagram(const unsigned char *datagram, size_t datagram_len,
				uint32_t sequence, unsigned char *reply, size_t reply_cap,
				size_t *reply_len)
{
	size_t offset = 0;
	while (offset <= datagram_len && datagram_len - offset >= NLMSG_HDRLEN) {
		struct nlmsghdr item;
		size_t item_len;
		memcpy(&item, datagram + offset, NLMSG_HDRLEN);
		item_len = item.nlmsg_len;
		if (item_len < NLMSG_HDRLEN || item_len > datagram_len - offset)
			return fail("invalid netlink message length");
		if (item.nlmsg_seq == sequence) {
			if (item.nlmsg_type == NLMSG_ERROR) {
				int32_t error;
				if (item_len < NLMSG_HDRLEN + sizeof(error))
					return fail("truncated netlink error");
				memcpy(&error, datagram + offset + NLMSG_HDRLEN, sizeof(error));
				if (!error) {
					*reply_len = 0;
					return 1;
				}
				errno = error < 0 ? -error : error;
				return fail_errno(NULL);
			}
			if (item_len < NLMSG_HDRLEN + GENL_HDRLEN)
				return fail("truncated generic netlink reply");
			*reply_len = item_len - NLMSG_HDRLEN - GENL_HDRLEN;
			if (*reply_len > reply_cap)
				return fail("generic netlink reply is too large");
			memcpy(reply, datagram + offset + NLMSG_HDRLEN + GENL_HDRLEN,
			       *reply_len);
			return 1;
		}
		offset += align4(item_len);
	}
	return 0;
}

static int genl_request(int fd, uint16_t type, uint8_t command, uint8_t version,
			int ack, const struct outgoing_attr *attrs, size_t attrs_len,
			unsigned char *reply, size_t reply_cap, size_t *reply_len)
{
	union {
		struct nlmsghdr header;
		unsigned char bytes[512];
	} message;
	struct sockaddr_nl kernel;
	size_t len = 0;
	uint32_t sequence = 1;
	ssize_t sent;
	union {
		struct nlmsghdr header;
		unsigned char bytes[8192];
	} response;
	if (encode_genl_request(message.bytes, sizeof(message.bytes), type, command,
			version, ack, sequence, attrs, attrs_len, &len) < 0)
		return -1;
	memset(&kernel, 0, sizeof(kernel));
	kernel.nl_family = AF_NETLINK;
	sent = sendto(fd, message.bytes, len, 0, (struct sockaddr *)&kernel, sizeof(kernel));
	if (sent < 0)
		return fail_errno(NULL);
	for (;;) {
		ssize_t received = recv(fd, response.bytes, sizeof(response.bytes), 0);
		int decoded;
		if (received < 0)
			return fail_errno(NULL);
		decoded = decode_genl_datagram(response.bytes, (size_t)received, sequence,
					       reply, reply_cap, reply_len);
		if (decoded < 0)
			return -1;
		if (decoded > 0)
			return 0;
	}
}

static int parse_family_id(const unsigned char *reply, size_t reply_len, uint16_t *id)
{
	size_t offset = 0;
	uint16_t parsed_id = 0;
	int found = 0, status;
	struct attr_view view = {0};
	while ((status = next_attr(reply, reply_len, &offset, &view)) > 0) {
		if (!found && view.type == CTRL_ATTR_FAMILY_ID &&
		    view.len == sizeof(parsed_id)) {
			memcpy(&parsed_id, view.data, sizeof(parsed_id));
			found = 1;
		}
	}
	if (status < 0)
		return -1;
	if (!found)
		return fail("generic netlink family xpon was not found");
	*id = parsed_id;
	return 0;
}

static int family_id(int fd, uint16_t *id)
{
	unsigned char reply[512];
	size_t reply_len;
	char family_name[] = XPON_FAMILY_NAME;
	struct outgoing_attr attr = {CTRL_ATTR_FAMILY_NAME, family_name, sizeof(family_name)};
	if (genl_request(fd, GENL_ID_CTRL, CTRL_CMD_GETFAMILY, 1, 0, &attr, 1,
			 reply, sizeof(reply), &reply_len) < 0)
		return -1;
	return parse_family_id(reply, reply_len, id);
}

struct line_state {
	int configured;
	int active;
};

static int mode_from_id(uint8_t id)
{
	return id >= 1 && id <= 6 ? id : -1;
}

static const char *mode_name(int mode)
{
	static const char *names[] = {NULL, "gpon", "xgpon", "xgspon", "epon-1g",
				      "epon-10g-1g", "epon-10g-10g"};
	return mode >= 1 && mode <= 6 ? names[mode] : "none";
}

static int mode_parse(const char *name)
{
	int mode;
	for (mode = 2; mode <= 6; mode++)
		if (!strcmp(name, mode_name(mode)))
			return mode;
	return -1;
}

static int get_line(uint32_t ifindex, struct line_state *state)
{
	int fd = open_netlink();
	uint16_t family;
	unsigned char reply[512], index_bytes[4];
	size_t reply_len, offset = 0;
	struct outgoing_attr attr;
	struct attr_view view = {0};
	state->configured = -1;
	state->active = -1;
	if (fd < 0)
		return -1;
	if (family_id(fd, &family) < 0)
		goto error;
	memcpy(index_bytes, &ifindex, sizeof(index_bytes));
	attr.type = XPON_ATTR_IFINDEX;
	attr.data = index_bytes;
	attr.len = sizeof(index_bytes);
	if (genl_request(fd, family, XPON_CMD_GET_LINE, XPON_VERSION, 0, &attr, 1,
			 reply, sizeof(reply), &reply_len) < 0)
		goto error;
	while (next_attr(reply, reply_len, &offset, &view) > 0) {
		if (view.len != 1)
			continue;
		if (view.type == XPON_ATTR_MODE)
			state->configured = mode_from_id(view.data[0]);
		else if (view.type == XPON_ATTR_ACTIVE_MODE)
			state->active = mode_from_id(view.data[0]);
	}
	if (last_error[0])
		goto error;
	close(fd);
	if (state->configured < 0)
		return fail("xpon reply has no valid configured mode");
	return 0;
error:
	close(fd);
	return -1;
}

static int set_line(uint32_t ifindex, int mode)
{
	int fd = open_netlink();
	uint16_t family;
	unsigned char reply[8], index_bytes[4], mode_byte = (unsigned char)mode;
	size_t reply_len;
	struct outgoing_attr attrs[2];
	if (fd < 0)
		return -1;
	if (family_id(fd, &family) < 0)
		goto error;
	memcpy(index_bytes, &ifindex, sizeof(index_bytes));
	attrs[0].type = XPON_ATTR_IFINDEX;
	attrs[0].data = index_bytes;
	attrs[0].len = sizeof(index_bytes);
	attrs[1].type = XPON_ATTR_MODE;
	attrs[1].data = &mode_byte;
	attrs[1].len = sizeof(mode_byte);
	if (genl_request(fd, family, XPON_CMD_SET_LINE, XPON_VERSION, 1, attrs, 2,
			 reply, sizeof(reply), &reply_len) < 0)
		goto error;
	close(fd);
	return 0;
error:
	close(fd);
	return -1;
}

enum status_type {
	STATUS_TEXT,
	STATUS_BOOL,
	STATUS_U32,
	STATUS_S32,
	STATUS_U64,
	STATUS_NUMBER
};

struct status_value {
	char name[48];
	enum status_type type;
	int present;
	union {
		struct { char *bytes; size_t len; } text;
		int boolean;
		int64_t integer;
		uint64_t unsigned_integer;
		double number;
	} value;
};

struct status_group {
	char name[24];
	int present;
	size_t field_count;
	struct status_value fields[STATUS_MAX_FIELDS];
};

struct status_snapshot {
	struct status_group groups[5];
};

struct field_desc {
	const char *name;
	enum status_type type;
};

struct group_desc {
	const char *name;
	const struct field_desc *fields;
	size_t field_count;
};

#define FIELD(n, t) {n, t}
static const struct field_desc line_fields[] = {
	FIELD("configured_mode", STATUS_TEXT), FIELD("active_mode", STATUS_TEXT),
	FIELD("mode_pending", STATUS_BOOL), FIELD("lifecycle", STATUS_TEXT),
	FIELD("last_start_error", STATUS_S32), FIELD("optical_signal", STATUS_BOOL),
	FIELD("rx_active", STATUS_BOOL), FIELD("phy_ready", STATUS_BOOL),
	FIELD("xgtc_sync", STATUS_TEXT), FIELD("pcs_sync", STATUS_BOOL),
	FIELD("pcs_profile_valid", STATUS_BOOL), FIELD("pcs_profile", STATUS_TEXT),
};
static const struct field_desc frontend_fields[] = {
	FIELD("error", STATUS_S32), FIELD("calibration", STATUS_TEXT),
	FIELD("tx_gate_enabled", STATUS_BOOL), FIELD("temperature_8472", STATUS_S32),
	FIELD("voltage_8472", STATUS_U32), FIELD("tx_bias_8472", STATUS_U32),
	FIELD("tx_power_8472", STATUS_U32), FIELD("rx_power_8472", STATUS_U32),
};
static const struct field_desc registration_fields[] = {
	FIELD("onu_state", STATUS_TEXT), FIELD("onu_id_valid", STATUS_BOOL),
	FIELD("onu_id", STATUS_U32), FIELD("mpcp_state", STATUS_TEXT),
	FIELD("llid_valid", STATUS_BOOL), FIELD("llid", STATUS_U32),
	FIELD("upstream_tx_armed", STATUS_BOOL), FIELD("serial_configured", STATUS_BOOL),
	FIELD("registration_id_configured", STATUS_BOOL),
};
static const struct field_desc datapath_fields[] = {
	FIELD("data_path_configured", STATUS_BOOL), FIELD("service_ready", STATUS_BOOL),
};
static const struct field_desc counter_fields[] = {
	FIELD("rx_start_count", STATUS_U32), FIELD("xgtc_rx", STATUS_U64),
	FIELD("upstream_bursts_tx", STATUS_U64), FIELD("ploamd_rx", STATUS_U64),
	FIELD("ploamu_tx", STATUS_U64), FIELD("xgem_rx", STATUS_U64),
	FIELD("xgem_tx", STATUS_U64), FIELD("discovery_gates", STATUS_U32),
	FIELD("register_requests", STATUS_U32), FIELD("register_messages", STATUS_U32),
	FIELD("register_acks", STATUS_U32), FIELD("register_nacks", STATUS_U32),
	FIELD("mpcp_timeouts", STATUS_U32), FIELD("mac_errors", STATUS_U32),
	FIELD("sync_losses", STATUS_U32), FIELD("recoveries", STATUS_U32),
	FIELD("full_reinitializations", STATUS_U32),
};
static const struct group_desc group_descs[] = {
	{"line", line_fields, sizeof(line_fields) / sizeof(line_fields[0])},
	{"frontend", frontend_fields, sizeof(frontend_fields) / sizeof(frontend_fields[0])},
	{"registration", registration_fields, sizeof(registration_fields) / sizeof(registration_fields[0])},
	{"datapath", datapath_fields, sizeof(datapath_fields) / sizeof(datapath_fields[0])},
	{"counters", counter_fields, sizeof(counter_fields) / sizeof(counter_fields[0])},
};
#undef FIELD

static void status_init(struct status_snapshot *snapshot)
{
	size_t i, j;
	memset(snapshot, 0, sizeof(*snapshot));
	for (i = 0; i < sizeof(group_descs) / sizeof(group_descs[0]); i++) {
		struct status_group *group = &snapshot->groups[i];
		snprintf(group->name, sizeof(group->name), "%s", group_descs[i].name);
		group->field_count = group_descs[i].field_count;
		for (j = 0; j < group->field_count; j++) {
			snprintf(group->fields[j].name, sizeof(group->fields[j].name), "%s",
				 group_descs[i].fields[j].name);
			group->fields[j].type = group_descs[i].fields[j].type;
		}
	}
}

static void status_clear(struct status_snapshot *snapshot)
{
	size_t i, j;
	for (i = 0; i < sizeof(snapshot->groups) / sizeof(snapshot->groups[0]); i++)
		for (j = 0; j < snapshot->groups[i].field_count; j++)
			if (snapshot->groups[i].fields[j].present &&
			    snapshot->groups[i].fields[j].type == STATUS_TEXT)
				free(snapshot->groups[i].fields[j].value.text.bytes);
}

static int status_decode(struct status_value *value, const unsigned char *data, size_t len)
{
	uint32_t u32;
	int32_t s32;
	uint64_t u64;
	switch (value->type) {
	case STATUS_TEXT:
		if (!len || data[len - 1] != 0 || !valid_utf8(data, len - 1))
			return fail("invalid status UTF-8");
		value->value.text.bytes = malloc(len);
		if (!value->value.text.bytes)
			return fail("out of memory");
		memcpy(value->value.text.bytes, data, len - 1);
		value->value.text.bytes[len - 1] = '\0';
		value->value.text.len = len - 1;
		break;
	case STATUS_BOOL:
		if (len != 1 || data[0] > 1)
			return fail("invalid status attribute type");
		value->value.boolean = data[0] != 0;
		break;
	case STATUS_U32:
		if (len != sizeof(u32))
			return fail("invalid status attribute type");
		memcpy(&u32, data, sizeof(u32));
		value->value.integer = u32;
		break;
	case STATUS_S32:
		if (len != sizeof(s32))
			return fail("invalid status attribute type");
		memcpy(&s32, data, sizeof(s32));
		value->value.integer = s32;
		break;
	case STATUS_U64:
		if (len != sizeof(u64))
			return fail("invalid status attribute type");
		memcpy(&u64, data, sizeof(u64));
		value->value.unsigned_integer = u64;
		break;
	case STATUS_NUMBER:
		return fail("invalid status attribute type");
	}
	value->present = 1;
	return 0;
}

static int status_group_index(uint16_t id)
{
	switch (id) {
	case 4: return 0;
	case 5: return 1;
	case 6: return 2;
	case 7: return 3;
	case 8: return 4;
	default: return -1;
	}
}

static int status_assign(struct status_snapshot *snapshot, uint16_t group_id,
			 uint16_t field_id, const unsigned char *data, size_t len)
{
	int index = status_group_index(group_id);
	struct status_group *group;
	struct status_value *value;
	if (index < 0)
		return 0;
	group = &snapshot->groups[index];
	group->present = 1;
	if (!field_id || field_id > group->field_count)
		return 0;
	value = &group->fields[field_id - 1];
	if (value->present && value->type == STATUS_TEXT)
		free(value->value.text.bytes);
	memset(&value->value, 0, sizeof(value->value));
	value->present = 0;
	return status_decode(value, data, len);
}

static void status_reset_group(struct status_group *group)
{
	size_t i;
	for (i = 0; i < group->field_count; i++) {
		if (group->fields[i].present && group->fields[i].type == STATUS_TEXT)
			free(group->fields[i].value.text.bytes);
		group->fields[i].present = 0;
		memset(&group->fields[i].value, 0, sizeof(group->fields[i].value));
	}
	group->present = 1;
}

static int get_status(uint32_t ifindex, struct status_snapshot *snapshot)
{
	int fd = open_netlink();
	uint16_t family;
	unsigned char reply[8192], index_bytes[4];
	size_t reply_len, offset = 0;
	struct outgoing_attr attr;
	struct attr_view group_view;
	status_init(snapshot);
	if (fd < 0)
		return -1;
	if (family_id(fd, &family) < 0)
		goto error;
	memcpy(index_bytes, &ifindex, sizeof(index_bytes));
	attr.type = XPON_ATTR_IFINDEX;
	attr.data = index_bytes;
	attr.len = sizeof(index_bytes);
	if (genl_request(fd, family, XPON_CMD_GET_STATUS, XPON_VERSION, 0, &attr, 1,
			 reply, sizeof(reply), &reply_len) < 0)
		goto error;
	while (next_attr(reply, reply_len, &offset, &group_view) > 0) {
		int group_index = status_group_index(group_view.type);
		size_t nested_offset = 0;
		struct attr_view field_view = {0};
		if (group_index < 0)
			continue;
		status_reset_group(&snapshot->groups[group_index]);
		while (next_attr(group_view.data, group_view.len, &nested_offset, &field_view) > 0)
			if (status_assign(snapshot, group_view.type, field_view.type,
					 field_view.data, field_view.len) < 0)
				goto error;
		if (last_error[0])
			goto error;
	}
	if (last_error[0])
		goto error;
	close(fd);
	return 0;
error:
	close(fd);
	status_clear(snapshot);
	return -1;
}

static struct status_value *find_status_value(struct status_group *group, const char *name)
{
	size_t i;
	for (i = 0; i < group->field_count; i++)
		if (group->fields[i].present && !strcmp(group->fields[i].name, name))
			return &group->fields[i];
	return NULL;
}

static void convert_optic(struct status_group *group, const char *raw, const char *name,
		  double factor, int power)
{
	struct status_value *value = find_status_value(group, raw);
		if (!value || (value->type != STATUS_U32 && value->type != STATUS_S32))
		return;
	if (power) {
		uint32_t raw_value = (uint32_t)value->value.integer;
		value->value.number = raw_value ? 10.0 * log10((double)raw_value) - 40.0 : -40.0;
	} else {
		value->value.number = (double)value->value.integer * factor;
	}
	value->type = STATUS_NUMBER;
	snprintf(value->name, sizeof(value->name), "%s", name);
}

static void status_convert_optics(struct status_snapshot *snapshot)
{
	struct status_group *frontend = &snapshot->groups[1];
	convert_optic(frontend, "temperature_8472", "temperature_celsius", 1.0 / 256.0, 0);
	convert_optic(frontend, "voltage_8472", "voltage_volts", 0.0001, 0);
	convert_optic(frontend, "tx_bias_8472", "tx_bias_ma", 0.002, 0);
	convert_optic(frontend, "tx_power_8472", "tx_power_dbm", 0, 1);
	convert_optic(frontend, "rx_power_8472", "rx_power_dbm", 0, 1);
}

static int compare_group_ptrs(const void *a, const void *b)
{
	const struct status_group *const *left = a;
	const struct status_group *const *right = b;
	return strcmp((*left)->name, (*right)->name);
}

static int compare_value_ptrs(const void *a, const void *b)
{
	const struct status_value *const *left = a;
	const struct status_value *const *right = b;
	return strcmp((*left)->name, (*right)->name);
}

static void json_string(const unsigned char *text, size_t len)
{
	size_t i;
	putchar('"');
	for (i = 0; i < len; i++) {
		unsigned char c = text[i];
		switch (c) {
		case '"': fputs("\\\"", stdout); break;
		case '\\': fputs("\\\\", stdout); break;
		case '\n': fputs("\\n", stdout); break;
		case '\r': fputs("\\r", stdout); break;
		case '\t': fputs("\\t", stdout); break;
		default:
			if (c < 0x20)
				printf("\\u%04x", c);
			else
				putchar(c);
		}
	}
	putchar('"');
}

static void status_value_json(const struct status_value *value)
{
	switch (value->type) {
	case STATUS_TEXT:
		json_string((const unsigned char *)value->value.text.bytes, value->value.text.len);
		break;
	case STATUS_BOOL:
		fputs(value->value.boolean ? "true" : "false", stdout);
		break;
	case STATUS_U32:
	case STATUS_S32:
		printf("%" PRId64, value->value.integer);
		break;
	case STATUS_U64:
		{
			char number[32];
			int len = snprintf(number, sizeof(number), "%" PRIu64, value->value.unsigned_integer);
			json_string((const unsigned char *)number, (size_t)len);
		}
		break;
	case STATUS_NUMBER:
		printf("%.4f", value->value.number);
		break;
	}
}

static void status_print_json(struct status_snapshot *snapshot)
{
	struct status_group *groups[5];
	size_t i, j;
	for (i = 0; i < 5; i++)
		groups[i] = &snapshot->groups[i];
	qsort(groups, 5, sizeof(groups[0]), compare_group_ptrs);
	fputs("{\"schema_version\":1", stdout);
	for (i = 0; i < 5; i++) {
		struct status_group *group = groups[i];
		struct status_value *values[STATUS_MAX_FIELDS];
		size_t value_count = 0;
		if (!group->present)
			continue;
		putchar(',');
		json_string((const unsigned char *)group->name, strlen(group->name));
		fputs(":{", stdout);
		for (j = 0; j < group->field_count; j++)
			if (group->fields[j].present)
				values[value_count++] = &group->fields[j];
		if (value_count > 1)
			qsort(values, value_count, sizeof(values[0]), compare_value_ptrs);
		for (j = 0; j < value_count; j++) {
			if (j)
				putchar(',');
			json_string((const unsigned char *)values[j]->name, strlen(values[j]->name));
			putchar(':');
			status_value_json(values[j]);
		}
		putchar('}');
	}
	puts("}");
}

static void status_value_text(const struct status_value *value)
{
	switch (value->type) {
	case STATUS_TEXT:
		fwrite(value->value.text.bytes, 1, value->value.text.len, stdout);
		break;
	case STATUS_BOOL:
		fputs(value->value.boolean ? "1" : "0", stdout);
		break;
	case STATUS_U32:
	case STATUS_S32:
		printf("%" PRId64, value->value.integer);
		break;
	case STATUS_U64:
		printf("%" PRIu64, value->value.unsigned_integer);
		break;
	case STATUS_NUMBER:
		printf("%.2f", value->value.number);
		break;
	}
}

static void status_print_human(struct status_snapshot *snapshot)
{
	static const char *order[] = {"line", "frontend", "registration", "datapath", "counters"};
	int any = 0;
	size_t i, j;
	for (i = 0; i < sizeof(order) / sizeof(order[0]); i++) {
		struct status_group *group = NULL;
		struct status_value *values[STATUS_MAX_FIELDS];
		size_t value_count = 0;
		for (j = 0; j < 5; j++)
			if (snapshot->groups[j].present && !strcmp(snapshot->groups[j].name, order[i]))
				group = &snapshot->groups[j];
		if (!group)
			continue;
		if (any)
			putchar('\n');
		any = 1;
		printf("[%s]\n", group->name);
		for (j = 0; j < group->field_count; j++)
			if (group->fields[j].present)
				values[value_count++] = &group->fields[j];
		if (value_count > 1)
			qsort(values, value_count, sizeof(values[0]), compare_value_ptrs);
		for (j = 0; j < value_count; j++) {
			printf("%s: ", values[j]->name);
			status_value_text(values[j]);
			putchar('\n');
		}
	}
}

static int ascii_hex(unsigned char c)
{
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static int ascii_alnum(unsigned char c)
{
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
	       (c >= 'A' && c <= 'Z');
}

static unsigned char ascii_lower(unsigned char c)
{
	return c >= 'A' && c <= 'Z' ? (unsigned char)(c + ('a' - 'A')) : c;
}

static int ascii_equal_ci(const unsigned char *text, size_t len, const char *literal)
{
	size_t i, literal_len = strlen(literal);
	if (len != literal_len)
		return 0;
	for (i = 0; i < len; i++)
		if (ascii_lower(text[i]) != (unsigned char)literal[i])
			return 0;
	return 1;
}

static char *normalize_serial(const char *input)
{
	const unsigned char *bytes = (const unsigned char *)input;
	size_t len = strlen(input), start, end, i;
	char output[17];
	if (!valid_utf8(bytes, len)) {
		fail("serial must be 'default', 16 raw hex digits, or VEND followed by 8 hex digits");
		return NULL;
	}
	trim_utf8(bytes, len, &start, &end);
	bytes += start;
	len = end - start;
	if (!len || ascii_equal_ci(bytes, len, "default"))
		return duplicate_string("default");
	if (len == 16) {
		for (i = 0; i < len; i++) {
			if (!ascii_hex(bytes[i]))
				break;
			output[i] = (char)ascii_lower(bytes[i]);
		}
		if (i == len) {
			output[16] = '\0';
			return duplicate_string(output);
		}
	}
	if (len == 12) {
		for (i = 0; i < 4 && ascii_alnum(bytes[i]); i++)
			;
		if (i == 4) {
			for (i = 4; i < 12 && ascii_hex(bytes[i]); i++)
				;
			if (i == 12) {
				for (i = 0; i < 4; i++)
					snprintf(output + i * 2, 3, "%02x", bytes[i]);
				for (i = 4; i < 12; i++)
					output[i + 4] = (char)ascii_lower(bytes[i]);
				output[16] = '\0';
				return duplicate_string(output);
			}
		}
	}
	fail("serial must be 'default', 16 raw hex digits, or VEND followed by 8 hex digits");
	return NULL;
}

static char *normalize_registration_id(const char *input)
{
	const unsigned char *bytes = (const unsigned char *)input;
	size_t len = strlen(input), start, end, i;
	char output[73];
	if (!valid_utf8(bytes, len)) {
		fail("text Registration-ID must not exceed 36 UTF-8 bytes");
		return NULL;
	}
	trim_utf8(bytes, len, &start, &end);
	bytes += start;
	len = end - start;
	if (!len || ascii_equal_ci(bytes, len, "default"))
		return duplicate_string("default");
	if (len >= 4 && !memcmp(bytes, "hex:", 4)) {
		if (len != 76) {
			fail("hex Registration-ID must contain exactly 72 hex digits");
			return NULL;
		}
		for (i = 4; i < len; i++) {
			if (!ascii_hex(bytes[i])) {
				fail("hex Registration-ID must contain exactly 72 hex digits");
				return NULL;
			}
			output[i - 4] = (char)ascii_lower(bytes[i]);
		}
		output[72] = '\0';
		return duplicate_string(output);
	}
	if (len == 72) {
		for (i = 0; i < len && ascii_hex(bytes[i]); i++)
			output[i] = (char)ascii_lower(bytes[i]);
		if (i == len) {
			output[72] = '\0';
			return duplicate_string(output);
		}
	}
	if (len >= 5 && !memcmp(bytes, "text:", 5)) {
		bytes += 5;
		len -= 5;
	}
	if (len > 36) {
		fail("text Registration-ID must not exceed 36 UTF-8 bytes");
		return NULL;
	}
	for (i = 0; i < len; i++)
		snprintf(output + i * 2, 3, "%02x", bytes[i]);
	for (; i < 36; i++)
		memcpy(output + i * 2, "00", 2);
	output[72] = '\0';
	return duplicate_string(output);
}

/* The netdevice API owns the data and EPON source MAC. The EPON MAC table
 * snapshots dev_addr during preparation, so a changed address requires down. */
static int parse_mac(const char *text, unsigned char mac[6])
{
	size_t i;
	bool nonzero = false;
	if (strlen(text) != 17)
		return fail("MAC must contain six colon-separated hexadecimal bytes");
	for (i = 0; i < 6; i++) {
		unsigned int byte;
		if (!isxdigit((unsigned char)text[i * 3]) ||
		    !isxdigit((unsigned char)text[i * 3 + 1]) ||
		    (i < 5 && text[i * 3 + 2] != ':') ||
		    sscanf(text + i * 3, "%2x", &byte) != 1)
			return fail("MAC must contain six colon-separated hexadecimal bytes");
		mac[i] = byte;
		nonzero |= byte != 0;
	}
	if (!nonzero || (mac[0] & 1))
		return fail("MAC must be a nonzero unicast address");
	return 0;
}

static int get_factory_mac(int fd, struct ifreq *ifr, unsigned char mac[6])
{
	struct ethtool_perm_addr *request;
	int result = -1;
	request = calloc(1, sizeof(*request) + 6);
	if (!request)
		return fail("out of memory");
	request->cmd = ETHTOOL_GPERMADDR;
	request->size = 6;
	ifr->ifr_data = (void *)request;
	if (ioctl(fd, SIOCETHTOOL, ifr) < 0)
		fail_errno("get factory MAC");
	else if (request->size != 6)
		fail("factory MAC is unavailable");
	else {
		char text[18];
		memcpy(mac, request->data, 6);
		snprintf(text, sizeof(text), "%02x:%02x:%02x:%02x:%02x:%02x",
		         mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
		result = parse_mac(text, mac);
	}
	free(request);
	return result;
}

static int mac_command(const struct pon_device *device, const char *value)
{
	struct ifreq ifr = {0};
	unsigned char mac[6], current[6];
	int fd, result = -1;
	if (strlen(device->raw_name) >= IFNAMSIZ)
		return fail("PON device name is too long");
	strcpy(ifr.ifr_name, device->raw_name);
	fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return fail_errno("MAC control socket");
	if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) {
		fail_errno("get PON MAC");
		goto done;
	}
	if (ifr.ifr_hwaddr.sa_family != ARPHRD_ETHER) {
		fail("PON interface is not Ethernet");
		goto done;
	}
	memcpy(current, ifr.ifr_hwaddr.sa_data, 6);
	if (!value) {
		if (get_factory_mac(fd, &ifr, mac) < 0)
			goto done;
		printf("current=%02x:%02x:%02x:%02x:%02x:%02x\n"
		       "factory=%02x:%02x:%02x:%02x:%02x:%02x\n",
		       current[0], current[1], current[2], current[3], current[4], current[5],
		       mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
		result = 0;
		goto done;
	}
	if (!strcmp(value, "default")) {
		if (get_factory_mac(fd, &ifr, mac) < 0)
			goto done;
	} else if (parse_mac(value, mac) < 0)
		goto done;
	/* Idempotent reloads must not disturb a running line. */
	if (!memcmp(mac, current, 6)) {
		result = 0;
		goto done;
	}
	if (ioctl(fd, SIOCGIFFLAGS, &ifr) < 0) {
		fail_errno("get PON flags");
		goto done;
	}
	if (ifr.ifr_flags & IFF_UP) {
		fail("stop the PON line before changing its MAC");
		goto done;
	}
	memset(&ifr.ifr_hwaddr, 0, sizeof(ifr.ifr_hwaddr));
	ifr.ifr_hwaddr.sa_family = ARPHRD_ETHER;
	memcpy(ifr.ifr_hwaddr.sa_data, mac, 6);
	if (ioctl(fd, SIOCSIFHWADDR, &ifr) < 0)
		fail_errno("set PON MAC");
	else
		result = 0;
 done:
	close(fd);
	return result;
}

static int show_identity(const struct pon_device *device)
{
	static const char *names[] = {"serial_number", "active_serial_number", "registration_id"};
	size_t i;
	for (i = 0; i < 3; i++) {
		char *path = path_join(device->xpon_path, names[i]);
		char *value;
		if (!path)
			return -1;
		if (read_trimmed(path, &value, 0) < 0) {
			free(path);
			return -1;
		}
		printf("%s: %s\n", names[i], value);
		free(path);
		free(value);
	}
	return 0;
}

static int set_identity(const struct pon_device *device, char **arguments, size_t count)
{
	char *serial = NULL, *registration = NULL;
	size_t i;
	int result = -1;
	for (i = 0; i + 1 < count; i += 2) {
		char *normalized;
		if (!strcmp(arguments[i], "--serial")) {
			normalized = normalize_serial(arguments[i + 1]);
			if (!normalized)
				goto done;
			free(serial);
			serial = normalized;
		} else if (!strcmp(arguments[i], "--registration-id")) {
			normalized = normalize_registration_id(arguments[i + 1]);
			if (!normalized)
				goto done;
			free(registration);
			registration = normalized;
		} else {
			fail("unknown argument '%s'", arguments[i]);
			goto done;
		}
	}
	if (i < count) {
		fail("%s requires a value", arguments[i]);
		goto done;
	}
	if (!serial && !registration) {
		fail("identity set requires --serial or --registration-id");
		goto done;
	}
	if (serial) {
		char *path = path_join(device->xpon_path, "serial_number");
		if (!path)
			goto done;
		if (write_value(path, serial) < 0) {
			free(path);
			goto done;
		}
		free(path);
	}
	if (registration) {
		char *path = path_join(device->xpon_path, "registration_id");
		if (!path)
			goto done;
		if (write_value(path, registration) < 0) {
			free(path);
			goto done;
		}
		free(path);
	}
	result = show_identity(device);
done:
	free(serial);
	free(registration);
	return result;
}

static int show_mode(const struct pon_device *device)
{
	uint32_t ifindex;
	struct line_state state;
	struct string_list controls = {0};
	size_t i;
	if (parse_ifindex(device, &ifindex) < 0 || get_line(ifindex, &state) < 0)
		return -1;
	printf("configured=%s\n", mode_name(state.configured));
	printf("active=%s\n", mode_name(state.active));
	if (associated_controls(device, &controls) < 0) {
		string_list_free(&controls);
		return -1;
	}
	fputs("controls=", stdout);
	if (!controls.len) {
		fputs("none", stdout);
	} else {
		for (i = 0; i < controls.len; i++)
			printf("%s%s", i ? "," : "", controls.items[i]);
	}
	putchar('\n');
	string_list_free(&controls);
	return 0;
}

static int print_list(struct device_list *devices)
{
	size_t i, j;
	if (!devices->len)
		return fail("no PON device with an xpon binding was found");
	for (i = 0; i < devices->len; i++) {
		struct string_list controls = {0};
		char *display_path;
		if (associated_controls(&devices->items[i], &controls) < 0) {
			string_list_free(&controls);
			return -1;
		}
		display_path = lossy_utf8(devices->items[i].xpon_path);
		if (!display_path) {
			string_list_free(&controls);
			return -1;
		}
		printf("device=%s controls=", devices->items[i].name);
		if (!controls.len)
			fputs("none", stdout);
		else
			for (j = 0; j < controls.len; j++)
				printf("%s%s", j ? "," : "", controls.items[j]);
		printf(" xpon=%s\n", display_path);
		free(display_path);
		string_list_free(&controls);
	}
	return 0;
}

static int print_data_path(const struct pon_device *device)
{
	char *path = path_join(device->xpon_path, "data_path");
	unsigned char *bytes;
	size_t len;
	if (!path)
		return -1;
	if (read_bytes(path, &bytes, &len, 0) < 0) {
		free(path);
		return -1;
	}
	if (!valid_utf8(bytes, len)) {
		int error = fail("%s: invalid UTF-8", path);
		free(bytes);
		free(path);
		return error;
	}
	fwrite(bytes, 1, len, stdout);
	free(path);
	free(bytes);
	return 0;
}

static void print_help(void)
{
	printf("ponctl %s\n%s\n\nUsage:\n"
	       "  ponctl list\n"
	       "  ponctl [--device ponX] status [--json]\n"
	       "  ponctl [--device ponX] control|identity\n"
	       "  ponctl [--device ponX] mac [show]\n"
	       "  ponctl [--device ponX] mac set ADDRESS|default\n"
	       "  ponctl [--device ponX] mode [show]\n"
	       "  ponctl [--device ponX] mode set MODE\n"
	       "  ponctl [--device ponX] identity set [--serial SN] [--registration-id ID]\n"
	       "  ponctl [--device ponX] data-path [show]\n",
	       PONCTL_VERSION, PONCTL_PROJECT_URL);
}

static int run_command(int argc, char **argv)
{
	char **args = argv + 1;
	size_t count = argc > 1 ? (size_t)argc - 1 : 0;
	const char *requested = NULL;
	const char *command;
	struct device_list devices = {0};
	const struct pon_device *device = NULL;
	int result = -1;
	if (count && (!strcmp(args[0], "-d") || !strcmp(args[0], "--device"))) {
		if (count < 2)
			return fail("--device requires a netdev name");
		requested = args[1];
		args += 2;
		count -= 2;
	}
	command = count ? args[0] : "help";
	if (!strcmp(command, "help") || !strcmp(command, "--help") || !strcmp(command, "-h")) {
		print_help();
		return 0;
	}
	if (!strcmp(command, "--version") || !strcmp(command, "-V")) {
		printf("ponctl %s\n%s\n", PONCTL_VERSION, PONCTL_PROJECT_URL);
		return 0;
	}
	if (!strcmp(command, "list")) {
		if (requested || count != 1)
			return fail("list does not accept --device or additional arguments");
		if (discover_pon_devices(&devices) < 0)
			goto done;
		result = print_list(&devices);
		goto done;
	}
	if (discover_pon_devices(&devices) < 0 ||
	    select_pon_device(&devices, requested, &device) < 0)
		goto done;
	if (!strcmp(command, "status") &&
	    (count == 1 || (count == 2 && !strcmp(args[1], "--json")))) {
		struct status_snapshot snapshot;
		uint32_t ifindex;
		if (parse_ifindex(device, &ifindex) < 0 || get_status(ifindex, &snapshot) < 0)
			goto done;
		status_convert_optics(&snapshot);
		if (count == 2)
			status_print_json(&snapshot);
		else
			status_print_human(&snapshot);
		status_clear(&snapshot);
		result = 0;
	} else if (!strcmp(command, "control") && count == 1) {
		struct string_list controls = {0};
		size_t i;
		if (associated_controls(device, &controls) < 0) {
			string_list_free(&controls);
			goto done;
		}
		for (i = 0; i < controls.len; i++)
			puts(controls.items[i]);
		string_list_free(&controls);
		result = 0;
	} else if (!strcmp(command, "mode") &&
		   (count == 1 || (count > 1 && !strcmp(args[1], "show")))) {
		if (count > 2) {
			fail("mode show accepts no additional arguments");
			goto done;
		}
		result = show_mode(device);
	} else if (!strcmp(command, "mode") && count > 1 && !strcmp(args[1], "set")) {
		uint32_t ifindex;
		int mode;
		if (count != 3) {
			fail("mode set requires one mode name");
			goto done;
		}
		mode = mode_parse(args[2]);
		if (mode < 0) {
			fail("mode must be xgpon, xgspon, epon-1g, epon-10g-1g, or epon-10g-10g");
			goto done;
		}
		if (parse_ifindex(device, &ifindex) < 0 || set_line(ifindex, mode) < 0)
			goto done;
		result = show_mode(device);
	} else if (!strcmp(command, "mac") &&
		   (count == 1 || (count == 2 && !strcmp(args[1], "show")))) {
		result = mac_command(device, NULL);
	} else if (!strcmp(command, "mac") && count == 3 && !strcmp(args[1], "set")) {
		result = mac_command(device, args[2]);
	} else if (!strcmp(command, "identity") &&
		   (count == 1 || (count > 1 && !strcmp(args[1], "show")))) {
		if (count > 2) {
			fail("identity show accepts no additional arguments");
			goto done;
		}
		result = show_identity(device);
	} else if (!strcmp(command, "identity") && count > 1 && !strcmp(args[1], "set")) {
		result = set_identity(device, args + 2, count - 2);
	} else if (!strcmp(command, "data-path") &&
		   (count == 1 || (count > 1 && !strcmp(args[1], "show")))) {
		if (count > 2) {
			fail("data-path show accepts no additional arguments");
			goto done;
		}
		result = print_data_path(device);
	} else {
		fail("unknown or malformed command '%s'; run 'ponctl --help'", command);
	}
done:
	device_list_free(&devices);
	return result;
}

int main(int argc, char **argv)
{
	last_error[0] = '\0';
	if (run_command(argc, argv) < 0) {
		fprintf(stderr, "ponctl: %s\n", last_error[0] ? last_error : "operation failed");
		return 1;
	}
	return 0;
}
