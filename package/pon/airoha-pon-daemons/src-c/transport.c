#include <arpa/inet.h>
/* SPDX-License-Identifier: GPL-2.0-only */
#include "pond.h"
#include <errno.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
int pond_packet_open(struct packet_socket *p, const char *iface)
{
	memset(p, 0, sizeof(*p));
	p->fd = -1;
	p->ifindex = (int)if_nametoindex(iface);
	if (!p->ifindex) {
		errno = ENODEV;
		return -1;
	}
	if (strlen(iface) >= sizeof(p->ifname)) {
		errno = ENAMETOOLONG;
		return -1;
	}
	strcpy(p->ifname, iface);
	p->fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ALL));
	if (p->fd < 0)
		return -1;
#ifdef PACKET_IGNORE_OUTGOING
	int one = 1;
	(void)setsockopt(p->fd, SOL_PACKET, PACKET_IGNORE_OUTGOING, &one,
			 sizeof(one));
#endif
	struct sockaddr_ll a = {.sll_family = AF_PACKET,
				.sll_protocol = htons(ETH_P_ALL),
				.sll_ifindex = p->ifindex};
	if (bind(p->fd, (struct sockaddr *)&a, sizeof(a)) < 0) {
		int e = errno;
		close(p->fd);
		p->fd = -1;
		errno = e;
		return -1;
	}
	return 0;
}
int pond_packet_receive(struct packet_socket *p, uint8_t *buf, size_t cap,
			struct packet_frame *f)
{
	struct sockaddr_ll from;
	socklen_t len = sizeof(from);
	ssize_t n =
	    recvfrom(p->fd, buf, cap, 0, (struct sockaddr *)&from, &len);
	if (n < 0)
		return -1;
	f->length = (size_t)n;
	f->type = from.sll_pkttype;
	return 0;
}
int pond_packet_send(struct packet_socket *p, const uint8_t *buf, size_t n)
{
	struct sockaddr_ll to = {.sll_family = AF_PACKET,
				 .sll_protocol = htons(ETH_P_ALL),
				 .sll_ifindex = p->ifindex,
				 .sll_halen = ETH_ALEN};
	ssize_t r =
	    sendto(p->fd, buf, n, 0, (struct sockaddr *)&to, sizeof(to));
	if (r < 0)
		return -1;
	if ((size_t)r != n) {
		errno = EIO;
		return -1;
	}
	return 0;
}
