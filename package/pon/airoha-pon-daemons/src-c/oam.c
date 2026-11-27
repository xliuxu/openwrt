#include <fcntl.h>
/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include "pond.h"
#include <errno.h>
#include <linux/if_packet.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define OAM_INFORMATION 0x00
#define OAM_EVENT 0x01
#define OAM_VARIABLE 0x02
#define OAM_LOOPBACK 0x04
#define OAM_ORG 0xfe
#define OAM_FLAGS 0x0050
#define OAM_HEADER 18
#define OAM_MIN_FRAME 60
#define CTC_AUTH 0x05
#define CTC_GET 0x01
#define CTC_GET_RSP 0x02
#define CTC_SET 0x03
#define CTC_SET_RSP 0x04
#define AUTH_REQ 1
#define AUTH_RSP 2
#define AUTH_OK 3
#define AUTH_FAIL 4
#define AUTH_LOID 1
#define AUTH_NAK 2
#define B1 0x36
#define B2 0x37
#define PORT_LEAF 1
#define BR_STD_ATTR 0x07
#define BR_STD_ACT 0x09
#define BR_EXT_ATTR 0xc7
#define BR_EXT_ACT 0xc9
#define LEAF_SN 1
#define LEAF_FW 2
#define LEAF_CHIP 3
#define LEAF_CAP1 4
#define LEAF_CAP2 7
#define LEAF_CAP3 12
#define LEAF_VLAN 0x21
#define SET_OK 0x80
#define BAD_PARAM 0x86
#define NO_RESOURCE 0x87
struct obuf {
	uint8_t b[4096];
	size_t n;
	bool failed;
};
struct oam_config {
	char operator[8];
	uint8_t oui[3], versions[32], nversions;
	char vendor[64], model[64], equipment[64], hardware[64], software[128],
	    firmware[128], loid[128], password[128];
	uint8_t chip[8], ge_ports;
};
struct ctc_session {
	int state, version, auth, auth_failure;
	uint64_t gets, sets, unsupported;
	int vlan_object, vlan_mode;
	uint8_t raw_vlan[512];
	size_t vlan_len;
};
static bool oam_service_ready(const struct oam_config *config,
			      const struct ctc_session *ctc,
			      bool ieee_operational)
{
	if (!strcmp(config->operator, "ieee"))
		return ieee_operational;
	/* A live IEEE OAM peer is sufficient when no configured or requested
	 * LOID authentication remains outstanding. Never override a rejection.
	 */
	return (ctc->state == 2 && ctc->auth == 2) ||
	       (ieee_operational && ctc->auth == 0 && !config->loid[0]);
}
static void append(struct obuf *o, const void *p, size_t n)
{
	if (o->failed)
		return;
	if (n > sizeof(o->b) - o->n) {
		o->failed = true;
		return;
	}
	memcpy(o->b + o->n, p, n);
	o->n += n;
}
static void b8(struct obuf *o, uint8_t v)
{
	append(o, &v, 1);
}
static void b16(struct obuf *o, uint16_t v)
{
	uint8_t b[2] = {(uint8_t)(v >> 8), (uint8_t)v};
	append(o, b, 2);
}
static void b32(struct obuf *o, uint32_t v)
{
	uint8_t b[4] = {(uint8_t)(v >> 24), (uint8_t)(v >> 16),
			(uint8_t)(v >> 8), (uint8_t)v};
	append(o, b, 4);
}
static uint16_t g16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}
static uint32_t g32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}
static void fixed_right(uint8_t *out, size_t n, const char *text)
{
	size_t l = text ? strlen(text) : 0;
	memset(out, 0, n);
	if (l > n)
		l = n;
	if (l)
		memcpy(out + n - l, text, l);
}
static int parse_hex(const char *s, uint8_t *out, size_t n)
{
	if (!s)
		return -1;
	if (!strncmp(s, "0x", 2))
		s += 2;
	if (strlen(s) != 2 * n)
		return -1;
	return pond_hex_decode(s, out, n) == (int)n ? 0 : -1;
}
static int load_oam_config(const struct pond_section *s, struct oam_config *c)
{
	memset(c, 0, sizeof(*c));
	snprintf(c->operator, sizeof(c->operator), "ctc");
	memcpy(c->oui, (uint8_t[]){0x11, 0x11, 0x11}, 3);
	c->versions[0] = 0x21;
	c->versions[1] = 0x30;
	c->nversions = 2;
	snprintf(c->vendor, sizeof(c->vendor), "OWRT");
	snprintf(c->model, sizeof(c->model), "AN75");
	snprintf(c->equipment, sizeof(c->equipment), "AN75");
	snprintf(c->hardware, sizeof(c->hardware), "AN7581");
	snprintf(c->software, sizeof(c->software), "OpenWrt");
	snprintf(c->firmware, sizeof(c->firmware), "OpenWrt");
	memcpy(c->chip, (uint8_t[]){0, 0, 0x75, 0x81, 0, 0, 0, 0}, 8);
	c->ge_ports = 1;
#define COPY_OPT(k, f)                                                         \
	do {                                                                   \
		const char *v = pond_option(s, k);                             \
		if (v && *v)                                                   \
			snprintf(c->f, sizeof(c->f), "%s", v);                 \
	} while (0)
	COPY_OPT("operator", operator);
	COPY_OPT("vendor_id", vendor);
	COPY_OPT("model", model);
	COPY_OPT("equipment_id", equipment);
	COPY_OPT("hardware_version", hardware);
	COPY_OPT("software_version", software);
	COPY_OPT("firmware_version", firmware);
	COPY_OPT("loid", loid);
	COPY_OPT("loid_password", password);
#undef COPY_OPT
	if (strcmp(c->operator, "ctc") && strcmp(c->operator, "ieee")) {
		fprintf(stderr, "OAM operator must be ieee or ctc\n");
		return -1;
	}
	if (strcmp(c->operator, "ctc"))
		return 0;
	const char *v = pond_option(s, "ctc_oui");
	if (v && *v && parse_hex(v, c->oui, 3)) {
		fprintf(stderr, "invalid ctc_oui\n");
		return -1;
	}
	v = pond_option(s, "chipset_id");
	if (v && *v && parse_hex(v, c->chip, 8)) {
		fprintf(stderr,
			"chipset_id must contain 16 hexadecimal digits\n");
		return -1;
	}
	v = pond_option(s, "ge_ports");
	if (v && *v) {
		char *end;
		unsigned long n = strtoul(v, &end, 10);
		if (*end || n > 255) {
			fprintf(stderr,
				"ge_ports must be an integer from 0 to 255\n");
			return -1;
		}
		c->ge_ports = (uint8_t)n;
	}
	v = pond_option(s, "ctc_versions");
	if (v && *v) {
		c->nversions = 0;
		char copy[512];
		snprintf(copy, sizeof(copy), "%s", v);
		for (char *p = strtok(copy, " ,\t\r\n"); p;
		     p = strtok(NULL, " ,\t\r\n")) {
			if (!strncmp(p, "0x", 2))
				p += 2;
			char *end;
			unsigned long n = strtoul(p, &end, 16);
			if (*end || n > 255 || c->nversions >= 32) {
				fprintf(stderr, "invalid ctc_versions\n");
				return -1;
			}
			bool duplicate = false;
			for (unsigned i = 0; i < c->nversions; i++)
				if (c->versions[i] == n)
					duplicate = true;
			if (!duplicate)
				c->versions[c->nversions++] = (uint8_t)n;
		}
		if (!c->nversions) {
			fprintf(stderr, "ctc_versions is empty\n");
			return -1;
		}
	}
	return 0;
}
static int parse_oam_pdu(const uint8_t *f, size_t n, uint8_t *code,
			 const uint8_t **payload, size_t *plen)
{
	if (n < OAM_HEADER || g16(f + 12) != 0x8809 || f[14] != 3)
		return -1;
	*code = f[17];
	*payload = f + OAM_HEADER;
	*plen = n - OAM_HEADER;
	return 0;
}
static size_t build_oam(uint8_t *out, size_t cap, const uint8_t src[6],
			uint8_t code, const uint8_t *payload, size_t n)
{
	if (cap < OAM_MIN_FRAME || n > cap - OAM_HEADER)
		return 0;
	memcpy(out, (uint8_t[]){1, 0x80, 0xc2, 0, 0, 2}, 6);
	memcpy(out + 6, src, 6);
	out[12] = 0x88;
	out[13] = 0x09;
	out[14] = 3;
	out[15] = 0;
	out[16] = 0x50;
	out[17] = code;
	if (n)
		memcpy(out + 18, payload, n);
	size_t len = 18 + n;
	if (len < 60) {
		memset(out + len, 0, 60 - len);
		len = 60;
	}
	return len;
}
struct ctc_object {
	uint8_t branch;
	uint16_t leaf;
	uint32_t index;
	size_t len;
};
static int parse_object(const uint8_t *d, size_t n, struct ctc_object *o)
{
	if (n < 4)
		return -1;
	o->branch = d[0];
	o->leaf = g16(d + 1);
	if (o->branch == B1 && d[3] == 1 && n >= 5) {
		o->index = d[4];
		o->len = 5;
		return 0;
	}
	if (o->branch == B2 && d[3] == 4 && n >= 8) {
		o->index = g32(d + 4);
		o->len = 8;
		return 0;
	}
	return -1;
}
static void encode_object(struct obuf *o, const struct ctc_object *x)
{
	b8(o, x->branch);
	b16(o, x->leaf);
	if (x->branch == B1) {
		b8(o, 1);
		b8(o, (uint8_t)x->index);
	} else {
		b8(o, 4);
		b32(o, x->index);
	}
}
static void encode_data(struct obuf *o, uint8_t branch, uint16_t leaf,
			const uint8_t *v, size_t n)
{
	size_t off = 0;
	while (off < n) {
		size_t z = n - off;
		if (z > 128)
			z = 128;
		b8(o, branch);
		b16(o, leaf);
		b8(o, z == 128 ? 0 : (uint8_t)z);
		append(o, v + off, z);
		off += z;
	}
}
static void encode_result(struct obuf *o, uint8_t branch, uint16_t leaf,
			  uint8_t code)
{
	b8(o, branch);
	b16(o, leaf);
	b8(o, code);
}
static void org_header(struct obuf *o, const struct oam_config *c, uint8_t op,
		       const uint8_t *body, size_t n)
{
	append(o, c->oui, 3);
	b8(o, op);
	append(o, body, n);
}
static int ctc_info(struct ctc_session *ctc, const uint8_t *tlv, size_t n,
		    const struct oam_config *c, struct obuf *reply)
{
	if (n < 7 || tlv[0] != 0xfe)
		return -1;
	size_t len = tlv[1];
	if (len < 7 || len > n || (len - 7) % 4)
		return -1;
	if (len > 7) {
		ctc->state = 1;
		ctc->version = -1;
		b8(reply, 0xfe);
		b8(reply, (uint8_t)(7 + c->nversions * 4));
		append(reply, c->oui, 3);
		b8(reply, 1);
		b8(reply, 0);
		for (unsigned i = 0; i < c->nversions; i++) {
			append(reply, c->oui, 3);
			b8(reply, c->versions[i]);
		}
		return 1;
	}
	if (ctc->state == 1 && tlv[5] == 1) {
		bool found = false;
		for (unsigned i = 0; i < c->nversions; i++)
			if (c->versions[i] == tlv[6])
				found = true;
		if (found) {
			ctc->state = 2;
			ctc->version = tlv[6];
			b8(reply, 0xfe);
			b8(reply, 7);
			append(reply, c->oui, 3);
			b8(reply, 1);
			b8(reply, tlv[6]);
			return 1;
		}
	}
	if (ctc->state == 2 && ctc->version == tlv[6]) {
		b8(reply, 0xfe);
		b8(reply, 7);
		append(reply, c->oui, 3);
		b8(reply, 1);
		b8(reply, tlv[6]);
		return 1;
	}
	ctc->state = 0;
	ctc->version = -1;
	b8(reply, 0xfe);
	b8(reply, 7);
	append(reply, c->oui, 3);
	b8(reply, 0);
	b8(reply, tlv[6]);
	return 1;
}
static int ctc_get_value(struct ctc_session *ctc, const struct oam_config *c,
			 const uint8_t mac[6], uint8_t branch, uint16_t leaf,
			 const struct ctc_object *obj, uint8_t *out,
			 size_t *len)
{
	if (branch != BR_EXT_ATTR)
		return BAD_PARAM;
	if (leaf == LEAF_SN && !obj) {
		size_t o = 0;
		pond_fixed_width(out, 4, c->vendor);
		pond_fixed_width(out + 4, 4, c->model);
		memcpy(out + 8, mac, 6);
		pond_fixed_width(out + 14, 8, c->hardware);
		pond_fixed_width(out + 22, 16, c->software);
		o = 38;
		if (ctc->version >= 0x30) {
			pond_fixed_width(out + o, 16, c->equipment);
			o += 16;
		}
		*len = o;
		return SET_OK;
	}
	if (leaf == LEAF_FW && !obj) {
		*len = strlen(c->firmware);
		if (*len > 127)
			*len = 127;
		memcpy(out, c->firmware, *len);
		return SET_OK;
	}
	if (leaf == LEAF_CHIP && !obj) {
		memcpy(out, c->chip, 8);
		*len = 8;
		return SET_OK;
	}
	if (leaf == LEAF_CAP1 && !obj) {
		memset(out, 0, 26);
		out[0] = 1;
		out[1] = c->ge_ports;
		for (unsigned i = 0; i < c->ge_ports && i < 64; i++)
			out[2 + 7 - i / 8] |= (uint8_t)(1u << (i % 8));
		out[21] = out[22] = out[23] = out[24] = 8;
		*len = 26;
		return SET_OK;
	}
	if (leaf == LEAF_CAP2 && !obj) {
		uint8_t b[15] = {0, 0, 0, 1, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0};
		b[13] = 0;
		b[14] = c->ge_ports;
		memcpy(out, b, 15);
		*len = 15;
		return SET_OK;
	}
	if (leaf == LEAF_CAP3 && !obj) {
		memcpy(out, (uint8_t[]){0, 0, 1}, 3);
		*len = 3;
		return SET_OK;
	}
	if (leaf == LEAF_VLAN && obj && obj->leaf == PORT_LEAF) {
		out[0] = 0;
		*len = 1;
		return SET_OK;
	}
	ctc->unsupported++;
	return leaf == 5 ? NO_RESOURCE : BAD_PARAM;
}
static uint8_t ctc_set_value(struct ctc_session *ctc, uint8_t branch,
			     uint16_t leaf, const struct ctc_object *obj,
			     const uint8_t *value, size_t n)
{
	if (branch != BR_EXT_ATTR || leaf != LEAF_VLAN) {
		ctc->unsupported++;
		return BAD_PARAM;
	}
	if (!obj || obj->leaf != PORT_LEAF || !n || value[0] > 4)
		return BAD_PARAM;
	if (n > sizeof(ctc->raw_vlan))
		return NO_RESOURCE;
	ctc->vlan_object = (int)obj->index;
	ctc->vlan_mode = value[0];
	memcpy(ctc->raw_vlan, value, n);
	ctc->vlan_len = n;
	return SET_OK;
}
static void update_vlan_status(struct ctc_session *ctc,
			       struct pond_control *ctl)
{
	pthread_mutex_lock(&ctl->lock);
	ctl->vlan_object = ctc->vlan_object;
	ctl->vlan_mode = ctc->vlan_mode;
	ctl->vlan_count = 0;
	if (ctc->vlan_len >= 5 && ctc->vlan_mode) {
		for (size_t i = 1; i + 3 < ctc->vlan_len; i += 4) {
			uint16_t id =
			    (uint16_t)(g32(ctc->raw_vlan + i) & 0x0fff);
			bool exists = false;
			for (size_t j = 0; j < ctl->vlan_count; j++)
				if (ctl->vlan_ids[j] == id)
					exists = true;
			if (!exists && ctl->vlan_count < 64)
				ctl->vlan_ids[ctl->vlan_count++] = id;
		}
	}
	pthread_mutex_unlock(&ctl->lock);
}
static void ctc_auth(struct ctc_session *ctc, const struct oam_config *c,
		     const uint8_t *d, size_t n, struct obuf *reply,
		     struct pond_control *ctl)
{
	if (n < 3)
		return;
	uint8_t code = d[0];
	uint16_t len = g16(d + 1);
	if (code == AUTH_REQ && (len == 1 || len == 0x0101)) {
		uint8_t type = len == 0x0101 ? AUTH_LOID : (n > 3 ? d[3] : 0);
		struct obuf b = {0};
		b8(&b, AUTH_RSP);
		if (type == AUTH_LOID) {
			b16(&b, 0x25);
			b8(&b, AUTH_LOID);
			uint8_t x[24];
			fixed_right(x, 24, c->loid);
			append(&b, x, 24);
			pond_fixed_width(x, 12, c->password);
			append(&b, x, 12);
		} else {
			b16(&b, 2);
			b8(&b, AUTH_NAK);
			b8(&b, AUTH_LOID);
		}
		org_header(reply, c, CTC_AUTH, b.b, b.n);
		ctc->auth = 1;
		ctc->auth_failure = -1;
		pond_control_event(ctl, "ctc",
				   "CTC authentication request received");
	} else if (code == AUTH_OK) {
		ctc->auth = 2;
		ctc->auth_failure = -1;
		pond_control_event(ctl, "ctc", "CTC authentication accepted");
	} else if (code == AUTH_FAIL) {
		ctc->auth = 3;
		ctc->auth_failure = n > 3 ? d[3] : -1;
		pond_control_event(ctl, "ctc", "CTC authentication rejected");
	} else
		pond_control_parse_error(ctl,
					 "invalid CTC authentication message");
}
static void ctc_variables(struct ctc_session *ctc, const struct oam_config *c,
			  const uint8_t mac[6], uint8_t opcode,
			  const uint8_t *d, size_t n, struct obuf *org,
			  struct pond_control *ctl)
{
	struct obuf body = {0};
	size_t off = 0;
	struct ctc_object object = {0};
	bool have_obj = false, obj_written = false;
	while (off < n) {
		uint8_t branch = d[off];
		if (!branch)
			break;
		if (branch == B1 || branch == B2) {
			if (parse_object(d + off, n - off, &object)) {
				pond_control_parse_error(
				    ctl, "invalid CTC object TLV");
				return;
			}
			have_obj = true;
			obj_written = false;
			off += object.len;
			continue;
		}
		if ((branch != BR_STD_ATTR && branch != BR_STD_ACT &&
		     branch != BR_EXT_ATTR && branch != BR_EXT_ACT) ||
		    off + 3 > n) {
			pond_control_parse_error(ctl,
						 "invalid CTC variable TLV");
			return;
		}
		uint16_t leaf = g16(d + off + 1);
		size_t consumed = 3, vlen = 0;
		const uint8_t *v = NULL;
		uint8_t result = BAD_PARAM;
		uint8_t value[256];
		if (opcode == CTC_GET) {
			result = (uint8_t)ctc_get_value(
			    ctc, c, mac, branch, leaf,
			    have_obj ? &object : NULL, value, &vlen);
			if (result == SET_OK) {
				if (have_obj && !obj_written) {
					encode_object(&body, &object);
					obj_written = true;
				}
				encode_data(&body, branch, leaf, value, vlen);
			} else {
				if (have_obj && !obj_written) {
					encode_object(&body, &object);
					obj_written = true;
				}
				encode_result(&body, branch, leaf, result);
			}
		} else {
			if (branch == BR_EXT_ACT && leaf == 1) {
				v = NULL;
				vlen = 0;
			} else {
				if (off + 4 > n) {
					pond_control_parse_error(
					    ctl, "CTC SET length missing");
					return;
				}
				vlen = d[off + 3] ? d[off + 3] : 128;
				if (off + 4 + vlen > n) {
					pond_control_parse_error(
					    ctl, "truncated CTC SET value");
					return;
				}
				v = d + off + 4;
				consumed = 4 + vlen;
			}
			result =
			    ctc_set_value(ctc, branch, leaf,
					  have_obj ? &object : NULL, v, vlen);
			if (have_obj && !obj_written) {
				encode_object(&body, &object);
				obj_written = true;
			}
			encode_result(&body, branch, leaf, result);
		}
		off += consumed;
	}
	b8(&body, 0);
	if (body.failed) {
		org->failed = true;
		return;
	}
	org_header(org, c, opcode == CTC_GET ? CTC_GET_RSP : CTC_SET_RSP,
		   body.b, body.n);
}
static void update_ctc_status(struct pond_control *ctl,
			      const struct ctc_session *ctc)
{
	pthread_mutex_lock(&ctl->lock);
	snprintf(ctl->discovery_state, sizeof(ctl->discovery_state), "%s",
		 ctc->state == 2   ? "operational"
		 : ctc->state == 1 ? "version-offered"
				   : "passive-wait");
	ctl->selected_version = ctc->version;
	snprintf(ctl->authentication_meaning,
		 sizeof(ctl->authentication_meaning), "%s",
		 ctc->auth == 2	  ? "accepted"
		 : ctc->auth == 3 ? "rejected"
		 : ctc->auth == 1 ? "pending"
				  : "not-requested");
	ctl->authentication_status = ctc->auth;
	ctl->authentication_failure = ctc->auth_failure;
	ctl->ctc_get_requests = ctc->gets;
	ctl->ctc_set_requests = ctc->sets;
	ctl->ctc_unsupported_requests = ctc->unsupported;
	pthread_mutex_unlock(&ctl->lock);
}
static int run_oam(const struct pond_section *section, const char *iface,
		   const char *sockpath, struct pond_control *ctl)
{
	struct oam_config c;
	if (load_oam_config(section, &c))
		return -1;
	uint8_t mac[6];
	if (pond_parent_mac(iface, mac)) {
		fprintf(stderr, "cannot resolve parent MAC for %s: %s\n", iface,
			strerror(errno));
		return -1;
	}
	struct packet_socket sock;
	if (pond_packet_open(&sock, iface)) {
		fprintf(stderr, "OAM packet socket: %s\n", strerror(errno));
		return -1;
	}
	char service[256] = {0};
	bool ieee_operational = false;
	(void)pond_xpon_path(iface, "service_ready", service, sizeof(service));
	if (service[0]) {
		int fd = open(service, O_WRONLY | O_CLOEXEC);
		if (fd >= 0) {
			(void)pond_write_all(fd, "0\n", 2);
			close(fd);
		}
	}
	if (pond_control_start(ctl, sockpath)) {
		close(sock.fd);
		return -1;
	}
	struct ctc_session ctc = {.state = 0,
				  .version = -1,
				  .auth = 0,
				  .auth_failure = -1,
				  .vlan_object = -1,
				  .vlan_mode = -1};
	uint64_t info_rx = 0, event_rx = 0, org_rx = 0;
	printf(
	    "OAM agent started: interface=%s operator=%s control_socket=%s\n",
	    iface, c.operator, sockpath);
	for (;;) {
		struct pollfd pfd = {.fd = sock.fd, .events = POLLIN};
		int pr = poll(&pfd, 1, -1);
		if (pr < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		uint8_t frame[2048];
		struct packet_frame meta;
		if (pond_packet_receive(&sock, frame, sizeof(frame), &meta)) {
			if (errno == EINTR)
				continue;
			if (errno == ENETDOWN) {
				pond_control_event(
				    ctl, "line", "PON control netdev is down");
				continue;
			}
			fprintf(stderr, "OAM receive: %s\n", strerror(errno));
			break;
		}
		if (meta.type == PACKET_OUTGOING)
			continue;
		uint8_t code;
		const uint8_t *payload;
		size_t plen;
		if (parse_oam_pdu(frame, meta.length, &code, &payload, &plen)) {
			pond_control_parse_error(ctl, "invalid OAMPDU frame");
			continue;
		}
		pond_control_rx(ctl);
		pthread_mutex_lock(&ctl->lock);
		ctl->last_code = code;
		pthread_mutex_unlock(&ctl->lock);
		uint8_t reply[4096];
		size_t reply_len = 0;
		struct obuf org = {0};
		if (code == OAM_INFORMATION) {
			info_rx++;
			size_t off = 0;
			const uint8_t *remote = NULL;
			size_t remote_len = 0;
			struct obuf ctc_reply = {0};
			while (off < plen) {
				uint8_t type = payload[off];
				if (!type)
					break;
				if (off + 2 > plen || payload[off + 1] < 2 ||
				    off + payload[off + 1] > plen) {
					pond_control_parse_error(
					    ctl,
					    "invalid IEEE information TLV");
					break;
				}
				size_t n = payload[off + 1];
				if (type == 1 && n == 16) {
					remote = payload + off;
					remote_len = n;
				} else if (type == 0xfe &&
					   !strcmp(c.operator, "ctc")) {
					int ret = ctc_info(&ctc, payload + off,
							   n, &c, &ctc_reply);
					if (ret < 0)
						pond_control_parse_error(
						    ctl, "invalid CTC "
							 "information TLV");
				}
				off += n;
			}
			if (remote) {
				ieee_operational = true;
				pthread_mutex_lock(&ctl->lock);
				ctl->ieee_operational = true;
				pthread_mutex_unlock(&ctl->lock);
				struct obuf b = {0};
				b8(&b, 1);
				b8(&b, 16);
				b8(&b, 1);
				b16(&b, 1);
				b8(&b, 0);
				b8(&b, 8);
				b16(&b, 1500);
				append(&b, mac, 3);
				uint8_t zero[4] = {0};
				append(&b, zero, 4);
				b8(&b, 2);
				b8(&b, remote[1]);
				append(&b, remote + 2, remote_len - 2);
				if (ctc_reply.failed)
					b.failed = true;
				append(&b, ctc_reply.b, ctc_reply.n);
				b8(&b, 0);
				if (!b.failed)
					reply_len = build_oam(
					    reply, sizeof(reply), mac,
					    OAM_INFORMATION, b.b, b.n);
				if (b.failed || !reply_len)
					pond_control_parse_error(
					    ctl, "OAM information response "
						 "exceeds capacity");
			}
		} else if (code == OAM_EVENT) {
			event_rx++;
			pond_control_event(ctl, "link-event",
					   "OAM event notification received");
		} else if (code == OAM_ORG && plen >= 4 &&
			   !memcmp(payload, c.oui, 3) && ctc.state == 2 &&
			   !strcmp(c.operator, "ctc")) {
			org_rx++;
			uint8_t op = payload[3];
			if (op == CTC_AUTH)
				ctc_auth(&ctc, &c, payload + 4, plen - 4, &org,
					 ctl);
			else if (op == CTC_GET) {
				ctc.gets++;
				ctc_variables(&ctc, &c, mac, CTC_GET,
					      payload + 4, plen - 4, &org, ctl);
			} else if (op == CTC_SET) {
				ctc.sets++;
				ctc_variables(&ctc, &c, mac, CTC_SET,
					      payload + 4, plen - 4, &org, ctl);
			} else {
				ctc.unsupported++;
				pond_control_event(
				    ctl, "unsupported",
				    "CTC organization opcode ignored");
			}
			if (org.n && !org.failed)
				reply_len = build_oam(reply, sizeof(reply), mac,
						      OAM_ORG, org.b, org.n);
			if (org.failed || (org.n && !reply_len))
				pond_control_parse_error(
				    ctl, "CTC response exceeds capacity");
		} else if (code == OAM_VARIABLE || code == OAM_LOOPBACK)
			pond_control_event(
			    ctl, "unsupported",
			    "IEEE variable or loopback capability is disabled");
		else
			pond_control_event(ctl, "unsupported",
					   "unsupported OAM code");
		/* Registration may clear the kernel flag without changing OAM
		 * state. Reconcile on every received PDU instead of caching the
		 * last write. */
		bool ready = oam_service_ready(&c, &ctc, ieee_operational);
		if (service[0]) {
			int fd = open(service, O_WRONLY | O_CLOEXEC);
			if (fd >= 0) {
				(void)pond_write_all(fd, ready ? "1\n" : "0\n",
						     2);
				close(fd);
			}
		}
		if (ready != ctl->channel_available) {
			pthread_mutex_lock(&ctl->lock);
			ctl->channel_available = ready;
			ctl->information_rx = info_rx;
			ctl->event_rx = event_rx;
			ctl->organization_rx = org_rx;
			pthread_mutex_unlock(&ctl->lock);
		} else {
			pthread_mutex_lock(&ctl->lock);
			ctl->information_rx = info_rx;
			ctl->event_rx = event_rx;
			ctl->organization_rx = org_rx;
			pthread_mutex_unlock(&ctl->lock);
		}
		update_vlan_status(&ctc, ctl);
		update_ctc_status(ctl, &ctc);
		if (reply_len) {
			if (pond_packet_send(&sock, reply, reply_len)) {
				if (errno == ENETDOWN) {
					pond_control_event(
					    ctl, "line",
					    "PON control netdev is down");
					continue;
				}
				fprintf(stderr, "OAM send: %s\n",
					strerror(errno));
				break;
			}
			pond_control_tx(ctl);
		}
	}
	close(sock.fd);
	return -1;
}
int pond_run_oam(const struct pond_section *section, const char *iface,
		 const char *sockpath, struct pond_control *ctl)
{
	return run_oam(section, iface, sockpath, ctl);
}
