/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include "pond.h"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/if_packet.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define OMCI_MAX_ENTITIES 768
#define OMCI_MAX_ROWS 64
#define OMCI_MAX_ROW 32
#define OMCI_BASELINE 44
#define OMCI_EXT_MAX 1980
#define OMCI_GET 0x09
#define OMCI_CREATE 0x04
#define OMCI_DELETE 0x06
#define OMCI_SET 0x08
#define OMCI_GET_ALL_ALARMS 0x0b
#define OMCI_GET_ALL_ALARMS_NEXT 0x0c
#define OMCI_UPLOAD 0x0d
#define OMCI_UPLOAD_NEXT 0x0e
#define OMCI_RESET 0x0f
#define OMCI_AVC 0x11
#define OMCI_SYNC_TIME 0x18
#define OMCI_GET_NEXT 0x1a
#define OMCI_GET_CURRENT 0x1c
#define OMCI_SET_TABLE 0x1d
#define OMCI_R_OK 0x00
#define R_UNSUPPORTED 0x02
#define R_PARAM 0x03
#define R_UNKNOWN_ME 0x04
#define R_UNKNOWN_INST 0x05
#define R_EXISTS 0x07
#define R_ATTR 0x09
#define C_ONU_DATA 2
#define C_CARDHOLDER 5
#define C_CIRCUIT_PACK 6
#define C_ETHERNET_PM 24
#define C_PPTP 11
#define C_BRIDGE_PORT_PM 52
#define C_BRIDGE 45
#define C_BRIDGE_PORT 47
#define C_FILTER_PREASSIGN 79
#define C_VLAN_FILTER 84
#define C_ETHERNET_PM_2 89
#define C_MAPPER 130
#define C_OLT_G 131
#define C_POWER_SHEDDING 133
#define C_VENDOR_247 247
#define C_ONU_G 256
#define C_ONU2_G 257
#define C_TCONT 262
#define C_ANI 263
#define C_UNI 264
#define C_IWTP 266
#define C_GEM 268
#define C_GEM_PM 267
#define C_GAL 272
#define C_THRESHOLD_1 273
#define C_THRESHOLD_2 274
#define C_QUEUE 277
#define C_SCHEDULER 278
#define C_TRAFFIC 280
#define C_MC_IWTP 281
#define C_OMCI 287
#define C_MC_PROFILE 309
#define C_MC_SUBSCRIBER 310
#define C_MC_MONITOR 311
#define C_FEC_PM 312
#define C_VEIP 329
#define C_SECURITY 332
#define C_ETHERNET_FRAME_EXT_PM 334
#define C_VENDOR_351 351
#define C_ETHERNET_PM_3 296
#define C_CTC_LOID 0xfffa
#define FIRMWARE_CONTROL_RESPONSE_MAX 128
#define ATTR_BIT(i) ((uint16_t)(0x8000u >> ((i) - 1)))

struct table_row {
	uint8_t key[8], data[OMCI_MAX_ROW];
	uint8_t keylen, len;
};
struct omci_attr {
	bool present, writable, table, upload;
	uint8_t len, rowlen;
	uint8_t value[64];
	struct table_row *rows;
	size_t nrows;
};
struct omci_entity {
	bool used, olt_created;
	uint16_t class_id, entity_id;
	struct omci_attr attrs[17];
};
struct omci_request {
	uint16_t tci, class_id, entity_id, mask;
	uint8_t type, action, device;
	bool extended;
	const uint8_t *payload, *content;
	size_t payload_len, content_len, frame_len;
};
struct omci_response {
	uint8_t bytes[OMCI_EXT_MAX];
	size_t len;
	int result;
	bool result_valid;
};
struct upload_record {
	uint16_t class_id, entity_id, mask;
	uint8_t values[26];
	uint8_t len;
};
struct avc_message {
	uint8_t index, bytes[30], len;
};
struct data_path {
	uint16_t alloc, gem, vlan;
	uint8_t pbit;
	bool multicast;
};
struct omci_mib {
	struct omci_entity *entities;
	size_t count;
	uint8_t serial[8];
	bool security_enabled;
	const struct pond_section *identity;
	struct omci_request table_req;
	uint8_t table_bytes[OMCI_EXT_MAX];
	size_t table_len;
	bool table_valid;
	struct upload_record *upload;
	size_t upload_count;
	uint8_t pending_msk[16];
	bool pending_key;
	uint32_t alloc_timeout;
	struct timespec alloc_wait_started;
	bool alloc_wait_active;
	char data_path[256], service_ready[256], msk_path[256],
	    serial_path[256];
	char backend_state[48], backend_error[256];
	int active_alloc, active_gem;
	bool all_vlans;
	struct pond_control *control;
	struct avc_message avcs[8];
	size_t avc_count;
};
struct attr_def {
	uint8_t index, len, writable, table, rowlen, upload;
	int16_t create_offset;
	const uint8_t *def;
	bool create_optional;
};
#define D(i, l, w, o) {i, l, w, 0, 0, 1, o, NULL, false}
#define DO(i, l, w, o) {i, l, w, 0, 0, 1, o, NULL, true}
#define DT(i, l, w, o, b) {i, l, w, 0, 0, 1, o, b, false}
#define T(i, r, w) {i, 0, w, 1, r, 0, -1, NULL, false}
#define U(i, l, w) {i, l, w, 0, 0, 1, -1, NULL, false}
#define R(i, l, w) {i, l, w, 0, 0, 0, -1, NULL, false}
static const uint8_t unused16[] = {0xff, 0xff}, tpid[] = {0x81, 0x00};
static const struct attr_def bridge_attrs[] = {
    D(1, 1, 1, 0),  D(2, 1, 1, 1),  D(3, 1, 1, 2), D(4, 2, 1, 3),
    D(5, 2, 1, 5),  D(6, 2, 1, 7),  D(7, 2, 1, 9), D(8, 1, 1, 11),
    D(9, 1, 1, 12), D(10, 4, 1, 13)};
static const struct attr_def bridge_port_attrs[] = {D(1, 2, 1, 0),
						    D(2, 1, 1, 2),
						    D(3, 1, 1, 3),
						    D(4, 2, 1, 4),
						    D(5, 2, 1, 6),
						    D(6, 2, 1, 8),
						    D(7, 1, 1, 10),
						    D(8, 1, 1, 11),
						    D(9, 1, 1, 12),
						    U(10, 6, 0),
						    DT(11, 2, 1, -1, unused16),
						    DT(12, 2, 1, -1, unused16),
						    D(13, 1, 1, 13)};
static const struct attr_def filter_attrs[] = {D(1, 24, 1, 0), D(2, 1, 1, 24),
					       D(3, 1, 1, 25)};
static const struct attr_def mapper_attrs[] = {
    D(1, 2, 1, 0),   D(2, 2, 1, 2),   D(3, 2, 1, 4),  D(4, 2, 1, 6),
    D(5, 2, 1, 8),   D(6, 2, 1, 10),  D(7, 2, 1, 12), D(8, 2, 1, 14),
    D(9, 2, 1, 16),  D(10, 1, 1, 18), U(11, 24, 1),   D(12, 1, 1, 19),
    DO(13, 1, 1, 20)};
static const struct attr_def vlan_tag_attrs[] = {
    D(1, 1, 1, 0),
    DT(2, 2, 0, -1, ((uint8_t[]){0, 32})),
    DT(3, 2, 1, -1, tpid),
    DT(4, 2, 1, -1, tpid),
    U(5, 1, 1),
    T(6, 16, 1),
    D(7, 2, 1, 1),
    U(8, 24, 1)};
static const struct attr_def iwtp_attrs[] = {
    D(1, 2, 1, 0), D(2, 1, 1, 2), D(3, 2, 1, 3), D(4, 2, 1, 5),
    U(5, 1, 0),	   U(6, 1, 0),	  D(7, 2, 1, 7), U(8, 1, 1)};
static const struct attr_def gem_attrs[] = {
    D(1, 2, 1, 0), D(2, 2, 1, 2), D(3, 1, 1, 4), D(4, 2, 1, 5),	 D(5, 2, 1, 7),
    U(6, 1, 0),	   D(7, 2, 1, 9), U(8, 1, 0),	 D(9, 2, 1, 11), U(10, 1, 1)};
static const struct attr_def traffic_attrs[] = {
    D(1, 4, 1, 0),  D(2, 4, 1, 4),  D(3, 4, 1, 8),  D(4, 4, 1, 12),
    D(5, 1, 1, 16), D(6, 1, 1, 17), D(7, 1, 1, 18), D(8, 1, 0, 19)};
static const struct attr_def mc_iwtp_attrs[] = {
    D(1, 2, 1, 0), D(2, 1, 1, 2), D(3, 2, 1, 3), D(4, 2, 1, 5), U(5, 1, 0),
    U(6, 1, 0),	   D(7, 2, 1, 7), D(8, 1, 1, 9), T(9, 12, 1)};
static const struct attr_def mc_profile_attrs[] = {
    D(1, 1, 1, 0),   D(2, 1, 1, 1),   D(3, 1, 1, 2),   D(4, 2, 1, 3),
    D(5, 1, 1, 5),   D(6, 4, 1, 6),   T(7, 24, 1),     T(8, 24, 1),
    T(9, 1, 0),	     D(10, 1, 1, 10), D(11, 4, 1, 11), D(12, 4, 1, 15),
    D(13, 4, 1, 19), U(14, 4, 1),     U(15, 1, 1),     D(16, 3, 1, 23)};
static const struct attr_def mc_sub_attrs[] = {
    D(1, 1, 1, 0), D(2, 2, 1, 1), D(3, 2, 1, 3), D(4, 4, 1, 5), D(5, 1, 1, 9)};
static const struct attr_def olt_g_attrs[] = {U(1, 4, 1), U(2, 20, 1),
					      U(3, 14, 1), U(4, 14, 1)};
static const struct attr_def security_attrs[] = {
    U(1, 16, 1),
    T(2, 17, 1),
    U(3, 1, 1),
    DT(4, 1, 0, -1, ((uint8_t[]){1})),
    T(5, 16, 0),
    T(6, 16, 0),
    T(7, 17, 1),
    U(8, 1, 1),
    DT(9, 1, 0, -1, ((uint8_t[]){0})),
    U(10, 16, 0),
    T(11, 18, 1),
    DT(12, 2, 0, -1, ((uint8_t[]){0, 128}))};
static const struct attr_def loid_attrs[] = {U(1, 4, 0), U(2, 24, 0),
					     U(3, 12, 0), U(4, 1, 1)};
static const struct attr_def cardholder_attrs[] = {
    U(1, 1, 0), U(2, 1, 1), U(3, 1, 1), U(4, 20, 1), U(5, 20, 0),
    U(6, 1, 1), U(7, 1, 1), U(8, 1, 1), U(9, 1, 1)};
static const struct attr_def circuit_pack_attrs[] = {
    U(1, 1, 0),	 U(2, 1, 0),  U(3, 8, 0),  U(4, 14, 0), U(5, 4, 0),
    U(6, 1, 1),	 U(7, 1, 0),  U(8, 1, 0),  U(9, 20, 0), U(10, 1, 1),
    U(11, 1, 0), U(12, 1, 0), U(13, 1, 0), U(14, 4, 1)};
static const struct attr_def ethernet_pm_attrs[] = {
    U(1, 1, 0),	 D(2, 2, 1, 0), R(3, 4, 0),  R(4, 4, 0),
    R(5, 4, 0),	 R(6, 4, 0),	R(7, 4, 0),  R(8, 4, 0),
    R(9, 4, 0),	 R(10, 4, 0),	R(11, 4, 0), R(12, 4, 0),
    R(13, 4, 0), R(14, 4, 0),	R(15, 4, 0), R(16, 4, 0)};
static const struct attr_def bridge_port_pm_attrs[] = {
    U(1, 1, 0), D(2, 2, 1, 0), R(3, 4, 0), R(4, 4, 0),
    R(5, 4, 0), R(6, 4, 0),    R(7, 4, 0)};
static const struct attr_def ethernet_pm_2_attrs[] = {U(1, 1, 0), D(2, 2, 1, 0),
						      R(3, 4, 0)};
static const struct attr_def power_shedding_attrs[] = {
    U(1, 2, 1), U(2, 2, 1), U(4, 2, 1),	 U(5, 2, 1),  U(6, 2, 1), U(7, 2, 1),
    U(8, 2, 1), U(9, 2, 1), U(10, 2, 1), U(11, 2, 1), U(12, 1, 0)};
static const struct attr_def ani_attrs[] = {
    U(1, 1, 0),	 U(2, 2, 0),  U(3, 2, 1),  U(4, 1, 0),
    U(5, 1, 0),	 U(6, 1, 1),  U(7, 1, 1),  U(8, 1, 1),
    U(9, 1, 1),	 U(10, 2, 0), U(11, 1, 1), U(12, 1, 1),
    U(13, 2, 0), U(14, 2, 0), U(15, 1, 1), U(16, 1, 1)};
static const struct attr_def gem_pm_attrs[] = {
    U(1, 1, 0), D(2, 2, 1, 0), R(3, 4, 0), R(4, 4, 0), R(5, 8, 0),
    R(6, 8, 0), R(7, 8, 0),    R(8, 4, 0), R(9, 8, 0)};
static const struct attr_def gal_attrs[] = {D(1, 2, 1, 0)};
static const struct attr_def threshold_attrs[] = {
    D(1, 4, 1, 0),  D(2, 4, 1, 4),  D(3, 4, 1, 8), D(4, 4, 1, 12),
    D(5, 4, 1, 16), D(6, 4, 1, 20), D(7, 4, 1, 24)};
static const struct attr_def mc_monitor_attrs[] = {
    D(1, 1, 1, 0), U(2, 4, 0), U(3, 4, 0), U(4, 4, 0), T(5, 1, 0), T(6, 1, 0)};
static const struct attr_def fec_pm_attrs[] = {
    U(1, 1, 0), D(2, 2, 1, 0), R(3, 4, 0), R(4, 4, 0),
    R(5, 4, 0), R(6, 4, 0),    R(7, 2, 0)};
static const struct attr_def ethernet_frame_ext_pm_attrs[] = {
    U(1, 1, 0),	 D(2, 16, 1, 0), R(3, 4, 0),  R(4, 4, 0),
    R(5, 4, 0),	 R(6, 4, 0),	 R(7, 4, 0),  R(8, 4, 0),
    R(9, 4, 0),	 R(10, 4, 0),	 R(11, 4, 0), R(12, 4, 0),
    R(13, 4, 0), R(14, 4, 0),	 R(15, 4, 0), R(16, 4, 0)};
static const struct attr_def vendor_351_attrs[] = {U(1, 1, 0), D(2, 2, 1, 0)};
static const struct attr_def *defs_for(uint16_t c, size_t *n)
{
#define RET(a)                                                                 \
	do {                                                                   \
		*n = sizeof(a) / sizeof((a)[0]);                               \
		return a;                                                      \
	} while (0)
	switch (c) {
	case C_CARDHOLDER:
		RET(cardholder_attrs);
	case C_CIRCUIT_PACK:
		RET(circuit_pack_attrs);
	case C_ETHERNET_PM:
	case C_ETHERNET_PM_3:
		RET(ethernet_pm_attrs);
	case C_BRIDGE_PORT_PM:
		RET(bridge_port_pm_attrs);
	case C_ETHERNET_PM_2:
		RET(ethernet_pm_2_attrs);
	case C_POWER_SHEDDING:
		RET(power_shedding_attrs);
	case C_ANI:
		RET(ani_attrs);
	case C_GEM_PM:
		RET(gem_pm_attrs);
	case C_GAL:
		RET(gal_attrs);
	case C_THRESHOLD_1:
	case C_THRESHOLD_2:
		RET(threshold_attrs);
	case C_MC_MONITOR:
		RET(mc_monitor_attrs);
	case C_FEC_PM:
		RET(fec_pm_attrs);
	case C_ETHERNET_FRAME_EXT_PM:
		RET(ethernet_frame_ext_pm_attrs);
	case C_VENDOR_351:
		RET(vendor_351_attrs);
	case C_BRIDGE:
		RET(bridge_attrs);
	case C_BRIDGE_PORT:
		RET(bridge_port_attrs);
	case C_VLAN_FILTER:
		RET(filter_attrs);
	case C_MAPPER:
		RET(mapper_attrs);
	case C_OLT_G:
		RET(olt_g_attrs);
	case 171:
		RET(vlan_tag_attrs);
	case C_IWTP:
		RET(iwtp_attrs);
	case C_GEM:
		RET(gem_attrs);
	case C_TRAFFIC:
		RET(traffic_attrs);
	case C_MC_IWTP:
		RET(mc_iwtp_attrs);
	case C_MC_PROFILE:
		RET(mc_profile_attrs);
	case C_MC_SUBSCRIBER:
		RET(mc_sub_attrs);
	case C_SECURITY:
		RET(security_attrs);
	case C_CTC_LOID:
		RET(loid_attrs);
	default:
		*n = 0;
		return NULL;
	}
#undef RET
}
static void row_add(struct omci_attr *, const uint8_t *, size_t,
		    const uint8_t *, size_t);
static struct omci_entity *entity_find(struct omci_mib *m, uint16_t c,
				       uint16_t id)
{
	for (size_t i = 0; i < m->count; i++)
		if (m->entities[i].used && m->entities[i].class_id == c &&
		    m->entities[i].entity_id == id)
			return &m->entities[i];
	return NULL;
}
static struct omci_entity *entity_new(struct omci_mib *m, uint16_t c,
				      uint16_t id, bool olt)
{
	if (m->count >= OMCI_MAX_ENTITIES)
		return NULL;
	struct omci_entity *e = &m->entities[m->count++];
	memset(e, 0, sizeof(*e));
	e->used = true;
	e->class_id = c;
	e->entity_id = id;
	e->olt_created = olt;
	return e;
}
static void attr_set(struct omci_entity *e, uint8_t i, const void *data,
		     size_t n, bool wr)
{
	if (i > 16 || n > sizeof(e->attrs[i].value))
		return;
	struct omci_attr *a = &e->attrs[i];
	a->present = true;
	a->writable = wr;
	a->upload = true;
	a->len = (uint8_t)n;
	if (n)
		memcpy(a->value, data, n);
}
static void attr_u8(struct omci_entity *e, uint8_t i, uint8_t v, bool wr)
{
	attr_set(e, i, &v, 1, wr);
}
static void attr_be16(struct omci_entity *e, uint8_t i, uint16_t v, bool wr)
{
	uint8_t b[2] = {(uint8_t)(v >> 8), (uint8_t)v};
	attr_set(e, i, b, 2, wr);
}
static void seed_schema_entity(struct omci_entity *e, uint16_t c)
{
	size_t n;
	const struct attr_def *d = defs_for(c, &n);
	for (size_t k = 0; k < n; k++) {
		const struct attr_def *x = &d[k];
		struct omci_attr *a = &e->attrs[x->index];
		a->present = true;
		a->writable = x->writable;
		a->table = x->table;
		a->rowlen = x->rowlen;
		a->upload = x->upload;
		if (!x->table) {
			a->len = x->len;
			if (x->def)
				memcpy(a->value, x->def, x->len);
			else
				memset(a->value, 0, x->len);
		}
	}
}
static bool class_declared(uint16_t c)
{
	switch (c) {
	case 2:
	case 5:
	case 6:
	case 7:
	case 11:
	case 24:
	case 45:
	case 47:
	case 52:
	case 79:
	case 84:
	case 89:
	case 130:
	case 131:
	case 133:
	case 171:
	case 247:
	case 256:
	case 257:
	case 262:
	case 263:
	case 264:
	case 266:
	case 267:
	case 268:
	case 272:
	case 273:
	case 274:
	case 277:
	case 278:
	case 280:
	case 281:
	case 287:
	case 296:
	case 309:
	case 310:
	case 311:
	case 312:
	case 329:
	case 332:
	case 334:
	case 351:
	case 0xfffa:
		return true;
	default:
		return false;
	}
}
static bool class_known(uint16_t c)
{
	return class_declared(c);
}
static bool class_olt_created(uint16_t c)
{
	switch (c) {
	case 24:
	case 45:
	case 47:
	case 52:
	case 84:
	case 89:
	case 130:
	case 171:
	case 267:
	case 268:
	case 272:
	case 273:
	case 274:
	case 280:
	case 281:
	case 296:
	case 309:
	case 310:
	case 311:
	case 312:
	case 334:
	case 351:
		return true;
	default:
		return false;
	}
}
static void mib_init(struct omci_mib *m, const struct pond_section *s)
{
	const char *v;
	size_t n;
	uint8_t b[64];
	m->identity = s;
	memset(m->entities, 0, sizeof(*m->entities) * OMCI_MAX_ENTITIES);
	m->count = 0;
	m->security_enabled =
	    !(pond_option(s, "disable_enhanced_security") &&
	      !strcmp(pond_option(s, "disable_enhanced_security"), "1"));
	struct omci_entity *e = entity_new(m, C_ONU_DATA, 0, false);
	attr_u8(e, 1, 0, true);
	v = pond_option(s, "software_version");
	if (!v || !*v)
		v = "OpenWrt";
	pond_fixed_width(b, 14, v);
	e = entity_new(m, 7, 0, false);
	attr_set(e, 1, b, 14, false);
	attr_u8(e, 2, 1, false);
	attr_u8(e, 3, 1, false);
	attr_u8(e, 4, 1, false);
	e = entity_new(m, 7, 1, false);
	attr_set(e, 1, b, 14, false);
	attr_u8(e, 2, 0, false);
	attr_u8(e, 3, 0, false);
	attr_u8(e, 4, 1, false);
	v = pond_option(s, "vendor_id");
	if (!v || !*v)
		v = "OWRT";
	e = entity_new(m, C_ONU_G, 0, false);
	pond_fixed_width(b, 4, v);
	attr_set(e, 1, b, 4, false);
	v = pond_option(s, "hardware_version");
	if (!v || !*v)
		v = "AN7581";
	pond_fixed_width(b, 14, v);
	attr_set(e, 2, b, 14, false);
	attr_set(e, 3, m->serial, 8, false);
	attr_u8(e, 4, 2, false);
	attr_u8(e, 5, 0, false);
	attr_u8(e, 6, 0, true);
	attr_u8(e, 7, 0, true);
	attr_u8(e, 8, 0, false);
	attr_u8(e, 9, 0, false);
	v = pond_option(s, "loid");
	pond_fixed_width(b, 24, v);
	attr_set(e, 10, b, 24, false);
	v = pond_option(s, "loid_password");
	pond_fixed_width(b, 12, v);
	attr_set(e, 11, b, 12, false);
	attr_u8(e, 12, 0, true);
	attr_u8(e, 13, 0, false);
	e = entity_new(m, C_POWER_SHEDDING, 0, false);
	seed_schema_entity(e, C_POWER_SHEDDING);
	e = entity_new(m, C_ONU2_G, 0, false);
	v = pond_option(s, "equipment_id");
	if (!v || !*v)
		v = "AN7581-XG-PON-ONU";
	pond_fixed_width(b, 20, v);
	attr_set(e, 1, b, 20, false);
	uint8_t omcc = !strcmp(pond_option(s, "omcc_version")
				   ? pond_option(s, "omcc_version")
				   : "0xb0",
			       "0x86")
			   ? 0x86
			   : 0xb0;
	attr_u8(e, 2, omcc, false);
	uint8_t z2[2] = {0, 0};
	attr_set(e, 3, z2, 2, false);
	attr_u8(e, 4, 1, false);
	attr_u8(e, 5, 1, true);
	uint8_t qn[2] = {0, 192};
	attr_set(e, 6, qn, 2, false);
	attr_u8(e, 7, 16, false);
	attr_u8(e, 8, 1, false);
	uint8_t gn[2] = {1, 0};
	attr_set(e, 9, gn, 2, false);
	uint8_t zero4[4] = {0};
	attr_set(e, 10, zero4, 4, false);
	attr_set(e, 11, z2, 2, false);
	attr_u8(e, 12, 0, true);
	uint8_t tm[2] = {0, 0x3f};
	attr_set(e, 13, tm, 2, false);
	attr_be16(e, 14, 1, true);
	for (uint16_t id = 1; id <= 4; id++) {
		e = entity_new(m, C_PPTP, id, false);
		attr_u8(e, 1, 0x2f, true);
		attr_u8(e, 2, 0x2f, false);
		for (int i = 3; i <= 5; i++)
			attr_u8(e, (uint8_t)i, 0, true);
		attr_u8(e, 6, 1, false);
		attr_u8(e, 7, 0, false);
		attr_be16(e, 8, 0x05ee, true);
		for (int i = 9; i <= 15; i++)
			attr_u8(e, (uint8_t)i, 0, true);
	}
	e = entity_new(m, C_CTC_LOID, 0, false);
	v = pond_option(s, "operator_id");
	if (!v || !*v)
		v = "CTC";
	pond_fixed_width(b, 4, v);
	attr_set(e, 1, b, 4, false);
	v = pond_option(s, "loid");
	pond_fixed_width(b, 24, v);
	attr_set(e, 2, b, 24, false);
	v = pond_option(s, "loid_password");
	pond_fixed_width(b, 12, v);
	attr_set(e, 3, b, 12, false);
	attr_u8(e, 4, 0, true);
	if (m->security_enabled) {
		e = entity_new(m, C_SECURITY, 0, false);
		seed_schema_entity(e, C_SECURITY);
	}
	for (uint16_t i = 0; i < 16; i++) {
		e = entity_new(m, C_TCONT, (uint16_t)(0x8000 + i), false);
		attr_be16(e, 1, 0xffff, true);
		attr_u8(e, 2, 1, false);
		attr_u8(e, 3, 0, true);
	}
	for (uint16_t i = 0; i < 16 * 8; i++) {
		uint16_t id = (uint16_t)(0x8000 + i);
		e = entity_new(m, C_QUEUE, id, false);
		attr_u8(e, 1, 1, false);
		attr_be16(e, 2, 0xffff, false);
		attr_be16(e, 3, 4, true);
		attr_be16(e, 6, (uint16_t)(0x8000 + i / 8), true);
		attr_u8(e, 7, (uint8_t)(7 - i % 8), true);
		attr_u8(e, 8, 1, true);
	}
	for (uint16_t i = 0; i < 4 * 8; i++) {
		uint16_t id = i;
		e = entity_new(m, C_QUEUE, id, false);
		attr_u8(e, 1, 1, false);
		attr_be16(e, 2, 0xffff, false);
		attr_be16(e, 3, 4, true);
		attr_be16(e, 6, (uint16_t)(0x0101 + i / 8), true);
		attr_u8(e, 7, (uint8_t)(i % 8), true);
		attr_u8(e, 8, 1, true);
	}
	for (uint16_t i = 0; i < 16; i++) {
		uint16_t id = (uint16_t)(0x8000 + i);
		e = entity_new(m, C_SCHEDULER, id, false);
		attr_be16(e, 1, id, true);
		attr_be16(e, 2, 0, false);
		attr_u8(e, 3, 1, true);
		attr_u8(e, 4, 0, true);
	}
	e = entity_new(m, C_VEIP, 0x0a01, false);
	attr_u8(e, 1, 0, true);
	attr_u8(e, 2, 0, false);
	memset(b, 0, 25);
	attr_set(e, 3, b, 25, true);
	attr_be16(e, 4, 0xffff, true);
	attr_set(e, 5, z2, 2, false);
	e = entity_new(m, C_OLT_G, 0, false);
	seed_schema_entity(e, C_OLT_G);
	for (uint16_t id = 1; id <= 4; id++) {
		e = entity_new(m, C_UNI, id, false);
		attr_be16(e, 1, 0, false);
		attr_u8(e, 2, 0, true);
		attr_u8(e, 3, 0, false);
		attr_be16(e, 4, 0xffff, true);
		attr_be16(e, 5, 0xffff, true);
	}
	e = entity_new(m, C_OMCI, 0, false);
	e->attrs[1].present = true;
	e->attrs[1].table = true;
	e->attrs[1].rowlen = 2;
	e->attrs[2].present = true;
	e->attrs[2].table = true;
	e->attrs[2].rowlen = 1;
	static const uint16_t classes[] = {
	    2,	 5,   6,   7,	11,  24,  45,  47,  52,	   79,	84,
	    89,	 130, 131, 133, 171, 247, 256, 257, 262,   263, 264,
	    266, 267, 268, 272, 273, 274, 277, 278, 280,   281, 287,
	    296, 309, 310, 311, 312, 329, 332, 334, 0xfffa};
	for (size_t i = 0; i < sizeof(classes) / sizeof(classes[0]); i++) {
		if (classes[i] == 332 && !m->security_enabled)
			continue;
		uint8_t row[2] = {(uint8_t)(classes[i] >> 8),
				  (uint8_t)classes[i]};
		row_add(&e->attrs[1], row, 2, row, 2);
	}
	static const uint8_t actions[] = {OMCI_GET,
					  OMCI_SET,
					  OMCI_CREATE,
					  OMCI_DELETE,
					  OMCI_GET_ALL_ALARMS,
					  OMCI_GET_ALL_ALARMS_NEXT,
					  OMCI_UPLOAD,
					  OMCI_UPLOAD_NEXT,
					  OMCI_RESET,
					  OMCI_SYNC_TIME,
					  OMCI_GET_NEXT,
					  OMCI_GET_CURRENT,
					  OMCI_SET_TABLE};
	for (size_t i = 0; i < sizeof(actions); i++)
		row_add(&e->attrs[2], &actions[i], 1, &actions[i], 1);
	(void)n;
}
static void row_add(struct omci_attr *a, const uint8_t *key, size_t keylen,
		    const uint8_t *data, size_t len)
{
	if (keylen > 8 || len > OMCI_MAX_ROW || !a->table)
		return;
	size_t i = 0;
	while (i < a->nrows && memcmp(a->rows[i].key, key, keylen) < 0)
		i++;
	if (i < a->nrows && a->rows[i].keylen == keylen &&
	    !memcmp(a->rows[i].key, key, keylen)) {
		a->rows[i].len = (uint8_t)len;
		memcpy(a->rows[i].data, data, len);
		return;
	}
	if (a->nrows >= OMCI_MAX_ROWS)
		return;
	if (!a->rows) {
		a->rows = calloc(OMCI_MAX_ROWS, sizeof(*a->rows));
		if (!a->rows)
			return;
	}
	memmove(&a->rows[i + 1], &a->rows[i],
		(a->nrows - i) * sizeof(*a->rows));
	struct table_row *r = &a->rows[i];
	memset(r, 0, sizeof(*r));
	memcpy(r->key, key, keylen);
	r->keylen = (uint8_t)keylen;
	r->len = (uint8_t)len;
	memcpy(r->data, data, len);
	a->nrows++;
}
static void row_remove(struct omci_attr *a, const uint8_t *key, size_t keylen)
{
	for (size_t i = 0; i < a->nrows; i++)
		if (a->rows[i].keylen == keylen &&
		    !memcmp(a->rows[i].key, key, keylen)) {
			memmove(&a->rows[i], &a->rows[i + 1],
				(a->nrows - i - 1) * sizeof(*a->rows));
			a->nrows--;
			return;
		}
}
static bool table_row_is_delete(const uint8_t *row, size_t len)
{
	if (len <= 8)
		return false;
	for (size_t i = 8; i < len; i++)
		if (row[i] != 0xff)
			return false;
	return true;
}
static void entity_free(struct omci_entity *e);
static void mib_increment_sync(struct omci_mib *m)
{
	struct omci_entity *e = entity_find(m, C_ONU_DATA, 0);
	if (!e || !e->attrs[1].present)
		return;
	uint8_t *v = &e->attrs[1].value[0];
	*v = *v == 255 ? 1 : (uint8_t)(*v + 1);
}
static void mib_reset(struct omci_mib *m)
{
	struct omci_entity ctc;
	bool preserve = false;
	struct omci_entity *e = entity_find(m, C_CTC_LOID, 0);
	if (e) {
		ctc = *e;
		preserve = true;
	}
	for (size_t i = 0; i < m->count; i++)
		entity_free(&m->entities[i]);
	free(m->upload);
	m->upload = NULL;
	m->upload_count = 0;
	m->count = 0;
	m->table_valid = false;
	m->pending_key = false;
	m->avc_count = 0;
	mib_init(m, m->identity);
	if (preserve) {
		e = entity_find(m, C_CTC_LOID, 0);
		if (e)
			*e = ctc;
	}
}
static void entity_free(struct omci_entity *e)
{
	for (size_t i = 1; i <= 16; i++)
		free(e->attrs[i].rows);
	memset(e, 0, sizeof(*e));
}
static void mib_free(struct omci_mib *m)
{
	if (m->entities) {
		for (size_t i = 0; i < m->count; i++)
			entity_free(&m->entities[i]);
		free(m->entities);
	}
	free(m->upload);
}
static uint16_t get_be16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}
static void put_be16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}
static void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}
static uint16_t attr_u16(const struct omci_entity *e, unsigned i,
			 uint16_t fallback)
{
	return i <= 16 && e->attrs[i].present && e->attrs[i].len >= 2
		   ? get_be16(e->attrs[i].value)
		   : fallback;
}
static uint8_t attr_u8v(const struct omci_entity *e, unsigned i,
			uint8_t fallback)
{
	return i <= 16 && e->attrs[i].present && e->attrs[i].len
		   ? e->attrs[i].value[0]
		   : fallback;
}
static bool class_pm(uint16_t c)
{
	switch (c) {
	case 24:
	case 52:
	case 89:
	case 267:
	case 296:
	case 312:
	case 334:
	case 351:
		return true;
	default:
		return false;
	}
}
static bool class_olt_table(uint16_t c)
{
	return c == 171 || c == 281 || c == 309 || c == 311;
}
static bool class_action_supported(uint16_t c, uint8_t a)
{
	if (!class_known(c))
		return false;
	if (c == C_ONU_DATA)
		return a == OMCI_GET || a == OMCI_SET || a == OMCI_UPLOAD ||
		       a == OMCI_UPLOAD_NEXT || a == OMCI_RESET ||
		       a == OMCI_GET_ALL_ALARMS ||
		       a == OMCI_GET_ALL_ALARMS_NEXT;
	if (c == C_ONU_G)
		return a == OMCI_GET || a == OMCI_SET || a == OMCI_SYNC_TIME;
	if (c == C_OMCI)
		return a == OMCI_GET || a == OMCI_GET_NEXT;
	if (c == C_SECURITY)
		return a == OMCI_GET || a == OMCI_SET || a == OMCI_GET_NEXT;
	if (c == 7 || c == C_VENDOR_247)
		return a == OMCI_GET;
	if (class_pm(c))
		return a == OMCI_GET || a == OMCI_SET || a == OMCI_CREATE ||
		       a == OMCI_DELETE || a == OMCI_GET_CURRENT;
	if (class_olt_created(c)) {
		if (a == OMCI_GET || a == OMCI_SET || a == OMCI_CREATE ||
		    a == OMCI_DELETE)
			return true;
		return class_olt_table(c) &&
		       (a == OMCI_GET_NEXT || a == OMCI_SET_TABLE);
	}
	return a == OMCI_GET || a == OMCI_SET;
}
static size_t row_bytes(const struct omci_attr *a, uint8_t *out, size_t cap)
{
	size_t n = 0;
	for (size_t i = 0; i < a->nrows; i++) {
		if (n + a->rows[i].len > cap)
			break;
		memcpy(out + n, a->rows[i].data, a->rows[i].len);
		n += a->rows[i].len;
	}
	return n;
}
static struct omci_response response_header(const struct omci_request *r,
					    bool with_result, int result)
{
	struct omci_response o;
	memset(&o, 0, sizeof(o));
	o.result = result;
	o.result_valid = with_result;
	if (!r->extended) {
		o.len = OMCI_BASELINE;
		put_be16(o.bytes, r->tci);
		o.bytes[2] = (r->type & 0x1f) | 0x20;
		o.bytes[3] = 0x0a;
		put_be16(o.bytes + 4, r->class_id);
		put_be16(o.bytes + 6, r->entity_id);
		put_be16(o.bytes + 42, 40);
		if (with_result)
			o.bytes[8] = (uint8_t)result;
		return o;
	}
	put_be16(o.bytes, r->tci);
	o.bytes[2] = (r->type & 0x1f) | 0x20;
	o.bytes[3] = 0x0b;
	put_be16(o.bytes + 4, r->class_id);
	put_be16(o.bytes + 6, r->entity_id);
	o.len = 10;
	return o;
}
static void response_extended(struct omci_response *o,
			      const struct omci_request *r, const uint8_t *data,
			      size_t n)
{
	if (n > OMCI_EXT_MAX - 10)
		n = OMCI_EXT_MAX - 10;
	put_be16(o->bytes + 8, (uint16_t)n);
	if (n && data)
		memcpy(o->bytes + 10, data, n);
	o->len = 10 + n;
	(void)r;
}
static struct omci_response response_result(const struct omci_request *r,
					    int result)
{
	struct omci_response o = response_header(r, true, result);
	if (r->extended) {
		uint8_t b[8];
		size_t n = 1;
		b[0] = (uint8_t)result;
		if (r->action == OMCI_CREATE) {
			b[1] = b[2] = 0;
			n = 3;
		} else if (r->action == OMCI_GET ||
			   r->action == OMCI_GET_CURRENT) {
			memset(b + 1, 0, 6);
			n = 7;
		} else if (r->action == OMCI_SET && result == R_ATTR) {
			b[1] = b[2] = 0;
			put_be16(b + 3, r->mask);
			n = 5;
		}
		response_extended(&o, r, b, n);
	}
	return o;
}
static struct omci_response response_get(const struct omci_request *r,
					 uint16_t mask, const uint8_t *values,
					 size_t n)
{
	struct omci_response o = response_header(r, true, OMCI_R_OK);
	if (!r->extended) {
		put_be16(o.bytes + 9, mask);
		if (n > 29)
			n = 29;
		if (n && values)
			memcpy(o.bytes + 11, values, n);
	} else {
		uint8_t *b = o.bytes + 10;
		b[0] = 0;
		put_be16(b + 1, mask);
		memset(b + 3, 0, 4);
		if (n && values)
			memcpy(b + 7, values, n);
		response_extended(&o, r, b, n + 7);
	}
	return o;
}
static struct omci_response response_get_next(const struct omci_request *r,
					      uint16_t mask,
					      const uint8_t *values, size_t n)
{
	struct omci_response o = response_header(r, true, OMCI_R_OK);
	if (!r->extended) {
		put_be16(o.bytes + 9, mask);
		if (n > 29)
			n = 29;
		if (n && values)
			memcpy(o.bytes + 11, values, n);
	} else {
		uint8_t *b = o.bytes + 10;
		if (n > OMCI_EXT_MAX - 13)
			n = OMCI_EXT_MAX - 13;
		b[0] = 0;
		put_be16(b + 1, mask);
		if (n && values)
			memcpy(b + 3, values, n);
		response_extended(&o, r, b, n + 3);
	}
	return o;
}
static struct omci_response response_no_result(const struct omci_request *r,
					       const uint8_t *data, size_t n)
{
	struct omci_response o = response_header(r, false, 0);
	if (!r->extended) {
		if (n > 34)
			n = 34;
		if (n && data)
			memcpy(o.bytes + 8, data, n);
	} else
		response_extended(&o, r, data, n);
	return o;
}
static bool parse_request(const uint8_t *f, size_t len, struct omci_request *r)
{
	if (len < 4)
		return false;
	memset(r, 0, sizeof(*r));
	r->device = f[3];
	r->extended = f[3] == 0x0b;
	r->frame_len = len;
	r->tci = get_be16(f);
	r->type = f[2];
	r->action = f[2] & 0x1f;
	if (r->device == 0x0a) {
		if (len != 44 && len != 48)
			return false;
		r->payload = f + 8;
		r->payload_len = 32;
	} else if (r->device == 0x0b) {
		if (len < 10)
			return false;
		size_t n = get_be16(f + 8);
		if (n > OMCI_EXT_MAX - 10 || (len != 10 + n && len != 14 + n))
			return false;
		r->payload = f + 10;
		r->payload_len = n;
	} else
		return false;
	r->class_id = get_be16(f + 4);
	r->entity_id = get_be16(f + 6);
	r->mask = r->payload_len >= 2 ? get_be16(r->payload) : 0;
	r->content = r->payload_len >= 2 ? r->payload + 2 : r->payload;
	r->content_len = r->payload_len >= 2 ? r->payload_len - 2 : 0;
	return true;
}
static bool entity_build_create(struct omci_entity *e,
				const struct omci_request *r)
{
	size_t n;
	const struct attr_def *defs = defs_for(r->class_id, &n);
	if (!defs || !n)
		return false;
	memset(e, 0, sizeof(*e));
	e->used = true;
	e->olt_created = true;
	e->class_id = r->class_id;
	e->entity_id = r->entity_id;
	for (size_t i = 0; i < n; i++) {
		const struct attr_def *d = &defs[i];
		struct omci_attr *a = &e->attrs[d->index];
		a->present = true;
		a->writable = d->writable;
		a->table = d->table;
		a->rowlen = d->rowlen;
		a->upload = d->upload;
		if (d->table)
			continue;
		a->len = d->len;
		if (d->create_offset >= 0) {
			size_t end = (size_t)d->create_offset + d->len;
			if (end > r->payload_len) {
				if (!d->create_optional)
					return false;
				if (d->def)
					memcpy(a->value, d->def, d->len);
			} else
				memcpy(a->value, r->payload + d->create_offset,
				       d->len);
		} else if (d->def)
			memcpy(a->value, d->def, d->len);
	}
	return true;
}
static bool entity_equal(const struct omci_entity *a,
			 const struct omci_entity *b)
{
	if (a->used != b->used || a->olt_created != b->olt_created ||
	    a->class_id != b->class_id || a->entity_id != b->entity_id)
		return false;
	for (unsigned i = 1; i <= 16; i++) {
		const struct omci_attr *x = &a->attrs[i], *y = &b->attrs[i];
		if (x->present != y->present || x->writable != y->writable ||
		    x->table != y->table || x->rowlen != y->rowlen ||
		    x->upload != y->upload || x->len != y->len ||
		    x->nrows != y->nrows)
			return false;
		if (!x->present)
			continue;
		if (!x->table && memcmp(x->value, y->value, x->len))
			return false;
		for (size_t j = 0; j < x->nrows; j++)
			if (x->rows[j].keylen != y->rows[j].keylen ||
			    x->rows[j].len != y->rows[j].len ||
			    memcmp(x->rows[j].key, y->rows[j].key,
				   x->rows[j].keylen) ||
			    memcmp(x->rows[j].data, y->rows[j].data,
				   x->rows[j].len))
				return false;
	}
	return true;
}
static bool entity_create(struct omci_mib *m, const struct omci_request *r)
{
	struct omci_entity candidate;
	if (!entity_build_create(&candidate, r))
		return false;
	struct omci_entity *e = entity_new(m, r->class_id, r->entity_id, true);
	if (!e)
		return false;
	*e = candidate;
	if (r->class_id == C_BRIDGE_PORT) {
		struct omci_entity *f =
		    entity_new(m, C_FILTER_PREASSIGN, r->entity_id, false);
		if (f) {
			for (unsigned i = 1; i <= 10; i++)
				attr_u8(f, (uint8_t)i, 0, true);
		}
	}
	return true;
}
static bool entity_compare_create(const struct omci_entity *e,
				  const struct omci_request *r)
{
	struct omci_entity candidate;
	return entity_build_create(&candidate, r) &&
	       entity_equal(e, &candidate);
}
static void mib_remove(struct omci_mib *m, uint16_t c, uint16_t id)
{
	for (size_t i = 0; i < m->count; i++)
		if (m->entities[i].used && m->entities[i].class_id == c &&
		    m->entities[i].entity_id == id) {
			entity_free(&m->entities[i]);
			memmove(&m->entities[i], &m->entities[i + 1],
				(m->count - i - 1) * sizeof(m->entities[0]));
			m->count--;
			return;
		}
}
static int upload_cmp(const void *a, const void *b)
{
	const struct upload_record *x = a, *y = b;
	if (x->class_id != y->class_id)
		return x->class_id < y->class_id ? -1 : 1;
	if (x->entity_id != y->entity_id)
		return x->entity_id < y->entity_id ? -1 : 1;
	return 0;
}
static void build_upload(struct omci_mib *m)
{
	free(m->upload);
	m->upload = calloc(4096, sizeof(*m->upload));
	m->upload_count = 0;
	if (!m->upload)
		return;
	for (size_t i = 0; i < m->count; i++) {
		struct omci_entity *e = &m->entities[i];
		if (!e->used || e->class_id == C_CTC_LOID)
			continue;
		struct upload_record cur = {.class_id = e->class_id,
					    .entity_id = e->entity_id};
		for (unsigned j = 1; j <= 16; j++) {
			struct omci_attr *a = &e->attrs[j];
			if (!a->present || !a->upload || a->table)
				continue;
			if (cur.len + a->len > 26) {
				if (cur.mask && m->upload_count < 4096)
					m->upload[m->upload_count++] = cur;
				cur = (struct upload_record){
				    .class_id = e->class_id,
				    .entity_id = e->entity_id};
			}
			if (a->len > 26)
				continue;
			cur.mask |= ATTR_BIT(j);
			memcpy(cur.values + cur.len, a->value, a->len);
			cur.len += a->len;
		}
		if (cur.mask && m->upload_count < 4096)
			m->upload[m->upload_count++] = cur;
	}
	qsort(m->upload, m->upload_count, sizeof(*m->upload), upload_cmp);
}
static struct omci_response handle_get(struct omci_mib *m,
				       const struct omci_request *r)
{
	struct omci_entity *e = entity_find(m, r->class_id, r->entity_id);
	if (!e)
		return response_result(r, class_known(r->class_id)
					      ? R_UNKNOWN_INST
					      : R_UNKNOWN_ME);
	if (!r->mask)
		return response_result(r, R_PARAM);
	uint8_t vals[OMCI_EXT_MAX];
	size_t n = 0;
	uint16_t got = 0;
	m->table_valid = false;
	for (unsigned i = 1; i <= 16; i++) {
		if (!(r->mask & ATTR_BIT(i)))
			continue;
		struct omci_attr *a = &e->attrs[i];
		if (!a->present)
			return response_result(r, R_ATTR);
		if (a->table) {
			if (__builtin_popcount((unsigned)r->mask) != 1)
				return response_result(r, R_PARAM);
			size_t bytes = row_bytes(a, m->table_bytes,
						 sizeof(m->table_bytes));
			m->table_req = *r;
			m->table_len = bytes;
			m->table_valid = true;
			if (n + 4 > sizeof(vals))
				return response_result(r, R_PARAM);
			put_be32(vals + n, (uint32_t)bytes);
			n += 4;
		} else {
			if (n + a->len > sizeof(vals))
				return response_result(r, R_PARAM);
			memcpy(vals + n, a->value, a->len);
			n += a->len;
		}
		got |= ATTR_BIT(i);
	}
	if (n > (r->extended ? OMCI_EXT_MAX - 17 : 29))
		return response_result(r, R_PARAM);
	return response_get(r, got, vals, n);
}
static struct omci_response handle_set(struct omci_mib *m,
				       const struct omci_request *r)
{
	struct omci_entity *e = entity_find(m, r->class_id, r->entity_id);
	if (!e)
		return response_result(r, class_known(r->class_id)
					      ? R_UNKNOWN_INST
					      : R_UNKNOWN_ME);
	if (!r->mask)
		return response_result(r, R_PARAM);
	struct {
		unsigned i;
		size_t n;
		const uint8_t *p;
		bool table;
	} updates[16];
	size_t count = 0, offset = 0;
	for (unsigned i = 1; i <= 16; i++)
		if (r->mask & ATTR_BIT(i)) {
			struct omci_attr *a = &e->attrs[i];
			if (!a->present || !a->writable)
				return response_result(r, R_ATTR);
			if (a->table &&
			    __builtin_popcount((unsigned)r->mask) != 1)
				return response_result(r, R_PARAM);
			size_t n = a->table ? a->rowlen : a->len;
			if (offset + n > r->content_len)
				return response_result(r, R_PARAM);
			const uint8_t *value = r->content + offset;
			if (r->class_id == C_SECURITY) {
				if (!a->table && (i == 3 || i == 8) &&
				    value[0] > 1)
					return response_result(r, R_PARAM);
				if (a->table && i == 11 && (value[0] & 3) == 3)
					return response_result(r, R_ATTR);
			}
			updates[count++] =
			    (typeof(updates[0])){i, n, value, a->table};
			offset += n;
		}
	for (size_t k = 0; k < count; k++) {
		unsigned i = updates[k].i;
		struct omci_attr *a = &e->attrs[i];
		const uint8_t *value = updates[k].p;
		if (!updates[k].table) {
			memcpy(a->value, value, updates[k].n);
			if (a->len == 1 && a->value[0] == 0xff)
				a->value[0] = 0;
			if (r->class_id == C_SECURITY && i == 1)
				e->attrs[3].value[0] = 0;
			continue;
		}
		if (r->class_id == C_SECURITY) {
			if (i == 2 || i == 7) {
				if (!value[0])
					a->nrows = 0;
				else
					row_add(a, value, 1, value,
						updates[k].n);
				e->attrs[i == 2 ? 3 : 8].value[0] = 0;
			} else if (i == 11) {
				uint8_t key[1] = {value[1]};
				switch (value[0] & 3) {
				case 0:
					row_add(a, key, 1, value, updates[k].n);
					break;
				case 1:
					row_remove(a, key, 1);
					break;
				case 2:
					a->nrows = 0;
					break;
				}
			}
			continue;
		}
		uint8_t key[8] = {0};
		size_t keylen =
		    updates[k].n < sizeof(key) ? updates[k].n : sizeof(key);
		memcpy(key, value, keylen);
		if (table_row_is_delete(value, updates[k].n))
			row_remove(a, key, 8);
		else
			row_add(a, key, keylen, value, updates[k].n);
	}
	mib_increment_sync(m);
	return response_result(r, OMCI_R_OK);
}
static void emit_avc(struct omci_mib *m, struct packet_socket *sock,
		     uint8_t idx, const uint8_t *data, size_t n)
{
	(void)sock;
	if (m->avc_count >= 8)
		return;
	struct avc_message *a = &m->avcs[m->avc_count++];
	a->index = idx;
	if (n > 30)
		n = 30;
	a->len = (uint8_t)n;
	memcpy(a->bytes, data, n);
}
static void send_avcs(struct omci_mib *m, struct packet_socket *sock)
{
	for (size_t i = 0; i < m->avc_count; i++) {
		uint8_t frame[44] = {0};
		put_be16(frame, 0);
		frame[2] = OMCI_AVC;
		frame[3] = 0x0a;
		put_be16(frame + 4, C_SECURITY);
		put_be16(frame + 6, 0);
		put_be16(frame + 8, ATTR_BIT(m->avcs[i].index));
		memcpy(frame + 10, m->avcs[i].bytes, m->avcs[i].len);
		put_be16(frame + 42, 40);
		if (pond_packet_send(sock, frame, sizeof(frame)))
			pond_control_event(
			    m->control, "transport-error",
			    "failed to send OMCI attribute value change");
	}
	m->avc_count = 0;
}
static void event_backend(struct omci_mib *m, const char *state,
			  const char *error)
{
	snprintf(m->backend_state, sizeof(m->backend_state), "%s", state);
	snprintf(m->backend_error, sizeof(m->backend_error), "%s",
		 error ? error : "");
	pthread_mutex_lock(&m->control->lock);
	snprintf(m->control->backend_state, sizeof(m->control->backend_state),
		 "%s", m->backend_state);
	snprintf(m->control->backend_error, sizeof(m->control->backend_error),
		 "%s", m->backend_error);
	m->control->active_alloc_id = m->active_alloc;
	m->control->active_gem_id = m->active_gem;
	m->control->all_vlans = m->all_vlans;
	pthread_mutex_unlock(&m->control->lock);
}
static bool alloc_id_wait_timed_out(struct omci_mib *m)
{
	struct timespec now;
	time_t elapsed;

	if (clock_gettime(CLOCK_MONOTONIC, &now))
		return false;
	if (!m->alloc_wait_active) {
		m->alloc_wait_started = now;
		m->alloc_wait_active = true;
		return false;
	}
	if (!m->alloc_timeout)
		return false;

	elapsed = now.tv_sec - m->alloc_wait_started.tv_sec;
	return elapsed > (time_t)m->alloc_timeout ||
	       (elapsed == (time_t)m->alloc_timeout &&
		now.tv_nsec >= m->alloc_wait_started.tv_nsec);
}
static uint16_t resolve_ctp(struct omci_mib *m, uint16_t iwtp)
{
	struct omci_entity *e = entity_find(m, C_IWTP, iwtp);
	if (!e)
		return iwtp;
	return attr_u16(e, 1, iwtp);
}
static int add_path(struct data_path *paths, size_t *n, struct data_path p)
{
	for (size_t i = 0; i < *n; i++)
		if (paths[i].alloc == p.alloc && paths[i].gem == p.gem &&
		    paths[i].vlan == p.vlan && paths[i].pbit == p.pbit &&
		    paths[i].multicast == p.multicast)
			return 0;
	if (*n >= POND_MAX_PATHS)
		return -1;
	paths[(*n)++] = p;
	return 0;
}
static void summarize_paths(const struct data_path *paths, size_t n,
			    int *active_alloc, int *active_gem, bool *all_vlans)
{
	*active_alloc = -1;
	*active_gem = -1;
	*all_vlans = false;
	bool have_unicast = false;
	for (size_t i = 0; i < n; i++) {
		if (paths[i].multicast)
			continue;
		if (!have_unicast) {
			*active_alloc = paths[i].alloc;
			*active_gem = paths[i].gem;
			*all_vlans = true;
			have_unicast = true;
		}
		if (paths[i].vlan != POND_VLAN_ANY)
			*all_vlans = false;
	}
}
static void reconcile_paths(struct omci_mib *m)
{
	struct data_path desired[POND_MAX_PATHS];
	size_t nd = 0;
	char buf[16384];
	m->active_alloc = -1;
	m->active_gem = -1;
	m->all_vlans = false;
	/* Resolve each CTP against its currently provisioned T-CONT Alloc-ID.
	 */
	for (size_t i = 0; i < m->count; i++) {
		struct omci_entity *ctp = &m->entities[i];
		if (!ctp->used || ctp->class_id != C_GEM)
			continue;
		uint16_t gem = attr_u16(ctp, 1, 0xffff),
			 tcont = attr_u16(ctp, 2, 0xffff);
		if (gem == 0xffff || attr_u8v(ctp, 3, 0) != 3)
			continue;
		struct omci_entity *tc = entity_find(m, C_TCONT, tcont);
		uint16_t alloc = tc ? attr_u16(tc, 1, 0xffff) : 0xffff;
		if (alloc == 0xffff)
			continue;
		struct data_path p = {alloc, gem, POND_VLAN_ANY, 0, false};
		add_path(desired, &nd, p);
	}
	size_t base_unicast = nd;
	/* Mapper attribute 2..9 selects each P-bit; pointers may reference an
	 * IWTP or a CTP. */
	struct data_path mapped[POND_MAX_PATHS];
	size_t nm = 0;
	for (size_t i = 0; i < m->count; i++) {
		struct omci_entity *map = &m->entities[i];
		if (!map->used || map->class_id != C_MAPPER)
			continue;
		for (unsigned bit = 0; bit < 8; bit++) {
			uint16_t ptr = attr_u16(map, bit + 2, 0xffff);
			if (ptr == 0xffff)
				continue;
			uint16_t ctp = resolve_ctp(m, ptr);
			for (size_t k = 0; k < base_unicast; k++)
				if (desired[k].gem ==
				    attr_u16(entity_find(m, C_GEM, ctp)
						 ? entity_find(m, C_GEM, ctp)
						 : map,
					     1, 0xfffe)) {
					struct data_path p = desired[k];
					p.pbit |= (uint8_t)(1u << bit);
					add_path(mapped, &nm, p);
					break;
				}
		}
	}
	/* Class 281 directly provisions a downstream multicast GEM. */
	for (size_t i = 0; i < m->count; i++) {
		struct omci_entity *e = &m->entities[i];
		if (!e->used || e->class_id != C_MC_IWTP)
			continue;
		uint16_t ctp = attr_u16(e, 1, 0xffff);
		struct omci_entity *g = entity_find(m, C_GEM, ctp);
		if (g) {
			struct data_path p = {0xffff, attr_u16(g, 1, 0xffff),
					      POND_VLAN_ANY, 0xff, true};
			add_path(desired, &nd, p);
		}
	}
	/* Resolve MAC bridge port TP types 3 (mapper), 5 (unicast IWTP), and 6
	 * (multicast IWTP). */
	struct data_path bridged[POND_MAX_PATHS];
	size_t nb = 0;
	for (size_t i = 0; i < m->count; i++) {
		struct omci_entity *bp = &m->entities[i];
		if (!bp->used || bp->class_id != C_BRIDGE_PORT)
			continue;
		uint8_t type = attr_u8v(bp, 3, 0);
		uint16_t ptr = attr_u16(bp, 4, 0xffff);
		if (type == 3) {
			for (size_t k = 0; k < nm; k++)
				add_path(bridged, &nb, mapped[k]);
		} else if (type == 5) {
			uint16_t ctp = resolve_ctp(m, ptr);
			for (size_t k = 0; k < base_unicast; k++)
				if (desired[k].gem ==
				    attr_u16(entity_find(m, C_GEM, ctp)
						 ? entity_find(m, C_GEM, ctp)
						 : bp,
					     1, 0xfffe))
					add_path(bridged, &nb, desired[k]);
		} else if (type == 6) {
			struct omci_entity *mc = entity_find(m, C_MC_IWTP, ptr);
			if (mc) {
				struct omci_entity *g = entity_find(
				    m, C_GEM, attr_u16(mc, 1, 0xffff));
				if (g) {
					struct data_path p = {
					    0xffff, attr_u16(g, 1, 0xffff),
					    POND_VLAN_ANY, 0xff, true};
					add_path(bridged, &nb, p);
				}
			}
		}
	}
	if (nb) {
		nd = 0;
		for (size_t i = 0; i < nb; i++)
			add_path(desired, &nd, bridged[i]);
	}
	/* Class 84 filter rows are (TCI, operation, count); retain tags in the
	 * path table. */
	for (size_t i = 0; i < m->count; i++) {
		struct omci_entity *vf = &m->entities[i];
		if (!vf->used || vf->class_id != C_VLAN_FILTER)
			continue;
		uint8_t op = attr_u8v(vf, 2, 0), count = attr_u8v(vf, 3, 0);
		if (count > 12)
			count = 12;
		size_t end = nd;
		for (size_t k = 0; k < end; k++) {
			if (desired[k].multicast)
				continue;
			struct data_path p = desired[k];
			for (unsigned j = 0; j < count; j++) {
				uint16_t tci = get_be16(vf->attrs[1].value +
							2 * j),
					 vid = (uint16_t)(tci & 0x0fff);
				if (op == 3 || op == 4 || op == 15 ||
				    op == 16 || op == 22) {
					if (vid < 1 || vid > 4094)
						continue;
					p.vlan = vid;
					if (!p.pbit)
						p.pbit = 0xff;
					add_path(desired, &nd, p);
				} else if (op == 7 || op == 8 || op == 17 ||
					   op == 18) {
					uint8_t bit =
					    (uint8_t)((tci >> 13) & 7);
					if (!p.pbit || (p.pbit & (1u << bit))) {
						p.pbit = (uint8_t)(1u << bit);
						add_path(desired, &nd, p);
					}
				}
			}
		}
	}
	if (!nd && nm)
		for (size_t i = 0; i < nm; i++)
			add_path(desired, &nd, mapped[i]);
	/* A single upstream GEM is VLAN-agnostic; the kernel still filters
	 * multicast separately. */
	size_t gems = 0;
	uint16_t firstgem = 0;
	for (size_t i = 0; i < nd; i++)
		if (!desired[i].multicast) {
			bool seen = false;
			for (size_t j = 0; j < i; j++)
				if (!desired[j].multicast &&
				    desired[j].gem == desired[i].gem)
					seen = true;
			if (!seen) {
				gems++;
				firstgem = desired[i].gem;
			}
		}
	if (gems == 1) {
		struct data_path unicast = {0};
		bool found = false;
		size_t kept = 0;
		for (size_t i = 0; i < nd; i++) {
			if (desired[i].multicast)
				desired[kept++] = desired[i];
			else if (!found) {
				unicast = desired[i];
				found = true;
			}
		}
		unicast.vlan = POND_VLAN_ANY;
		unicast.pbit = 0xff;
		memmove(desired + 1, desired, kept * sizeof(*desired));
		desired[0] = unicast;
		nd = kept + 1;
	}
	if (gems > 1) {
		for (size_t i = 0; i < nd; i++)
			if (!desired[i].multicast) {
				if (!desired[i].pbit) {
					event_backend(
					    m, "ambiguous-gem-mapping",
					    "unicast path has no P-bit rule");
					goto clear_paths;
				}
				for (size_t j = 0; j < i; j++)
					if (!desired[j].multicast &&
					    desired[j].vlan ==
						desired[i].vlan &&
					    (desired[j].pbit &
					     desired[i].pbit)) {
						event_backend(
						    m, "ambiguous-gem-mapping",
						    "overlapping VLAN/P-bit "
						    "GEM rules");
						goto clear_paths;
					}
			}
	}
	(void)firstgem;
	char text[16384];
	int fd = open(m->data_path, O_RDONLY | O_CLOEXEC);
	bool same = false;
	if (fd >= 0) {
		ssize_t n = read(fd, buf, sizeof(buf) - 1);
		close(fd);
		if (n > 0) {
			buf[n] = 0;
			char *cfg = strstr(buf, "configured=1");
			if (!nd && (!cfg || !strstr(buf, "path=")))
				same = true;
			if (nd &&
			    cfg) { /* Avoid reapplying an identical mapping by
				      comparing canonical path fields. */
				same = true;
				for (size_t i = 0; i < nd; i++) {
					char token[96];
					snprintf(
					    token, sizeof(token),
					    "path=%u:%u:%u:%02x:%u",
					    desired[i].alloc, desired[i].gem,
					    desired[i].vlan, desired[i].pbit,
					    desired[i].multicast ? 1 : 0);
					if (!strstr(buf, token)) {
						same = false;
						break;
					}
				}
				size_t paths = 0;
				for (char *p = buf; (p = strstr(p, "path="));
				     p += 5)
					paths++;
				if (paths != nd)
					same = false;
			}
		}
	}
	if (same) {
		m->alloc_wait_active = false;
		snprintf(m->backend_state, sizeof(m->backend_state), "applied");
		m->backend_error[0] = 0;
		goto ready;
	}
	if (!nd)
		snprintf(text, sizeof(text), "clear\n");
	else {
		size_t off = (size_t)snprintf(text, sizeof(text), "replace");
		for (size_t i = 0; i < nd && off < sizeof(text) - 96; i++)
			off += (size_t)snprintf(
			    text + off, sizeof(text) - off, " %u:%u:%u:%02x:%u",
			    desired[i].alloc, desired[i].gem, desired[i].vlan,
			    desired[i].pbit, desired[i].multicast ? 1 : 0);
		snprintf(text + off, sizeof(text) - off, "\n");
	}
	fd = open(m->data_path, O_WRONLY | O_CLOEXEC);
	if (fd < 0) {
		m->alloc_wait_active = false;
		snprintf(m->backend_state, sizeof(m->backend_state),
			 "apply-failed");
		snprintf(m->backend_error, sizeof(m->backend_error), "%s",
			 strerror(errno));
		goto not_ready;
	}
	size_t len = strlen(text), off = 0;
	while (off < len) {
		ssize_t w = write(fd, text + off, len - off);
		if (w < 0 && errno == EINTR)
			continue;
		if (w < 0) {
			int er = errno;
			close(fd);
			if (er == EAGAIN || er == EWOULDBLOCK) {
				snprintf(m->backend_state,
					 sizeof(m->backend_state),
					 alloc_id_wait_timed_out(m)
					     ? "alloc-id-timeout"
					     : "waiting-for-alloc-id");
				snprintf(
				    m->backend_error, sizeof(m->backend_error),
				    "PLOAM has not assigned every Alloc-ID");
				goto not_ready;
			}
			m->alloc_wait_active = false;
			snprintf(m->backend_state, sizeof(m->backend_state),
				 "apply-failed");
			snprintf(m->backend_error, sizeof(m->backend_error),
				 "%s", strerror(er));
			goto not_ready;
		}
		off += (size_t)w;
	}
	close(fd);
	m->alloc_wait_active = false;
	snprintf(m->backend_state, sizeof(m->backend_state),
		 nd ? "applied" : "waiting-for-gem");
	m->backend_error[0] = 0;
ready:
	summarize_paths(desired, nd, &m->active_alloc, &m->active_gem,
			&m->all_vlans);
	if (m->service_ready[0]) {
		fd = open(m->service_ready, O_WRONLY | O_CLOEXEC);
		if (fd >= 0) {
			const char *ready =
			    nd && m->active_alloc >= 0 ? "1\n" : "0\n";
			(void)pond_write_all(fd, ready, strlen(ready));
			close(fd);
		}
	}
	goto publish;
clear_paths:
	m->alloc_wait_active = false;
	(void)snprintf(text, sizeof(text), "clear\n");
	fd = open(m->data_path, O_WRONLY | O_CLOEXEC);
	if (fd >= 0) {
		(void)pond_write_all(fd, text, strlen(text));
		close(fd);
	}
not_ready:
	if (m->service_ready[0]) {
		fd = open(m->service_ready, O_WRONLY | O_CLOEXEC);
		if (fd >= 0) {
			(void)pond_write_all(fd, "0\n", 2);
			close(fd);
		}
	}
publish:
	if (m->backend_state[0]) {
		pthread_mutex_lock(&m->control->lock);
		snprintf(m->control->backend_state,
			 sizeof(m->control->backend_state), "%s",
			 m->backend_state);
		snprintf(m->control->backend_error,
			 sizeof(m->control->backend_error), "%s",
			 m->backend_error);
		m->control->active_alloc_id = m->active_alloc;
		m->control->active_gem_id = m->active_gem;
		m->control->all_vlans = m->all_vlans;
		pthread_mutex_unlock(&m->control->lock);
	}
}
static void update_active_serial(struct omci_mib *m)
{
	if (!m->serial_path[0])
		return;
	char buf[64];
	int fd = open(m->serial_path, O_RDONLY);
	if (fd < 0)
		return;
	ssize_t n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return;
	buf[n] = 0;
	buf[strcspn(buf, "\r\n")] = 0;
	if (!strcmp(buf, "none"))
		return;
	uint8_t serial[8];
	if (pond_hex_decode(buf, serial, sizeof(serial)) != 8)
		return;
	memcpy(m->serial, serial, 8);
	struct omci_entity *e = entity_find(m, C_ONU_G, 0);
	if (e && e->attrs[3].present)
		memcpy(e->attrs[3].value, serial, 8);
}
static void install_pending_key(struct omci_mib *m, struct packet_socket *sock)
{
	if (!m->pending_key)
		return;
	char text[34];
	for (size_t i = 0; i < 16; i++)
		snprintf(text + 2 * i, 3, "%02x", m->pending_msk[i]);
	text[32] = '\n';
	text[33] = 0;
	int fd = open(m->msk_path, O_WRONLY | O_CLOEXEC);
	bool ok = false;
	if (fd >= 0) {
		ok = write(fd, text, 33) == 33;
		close(fd);
	}
	struct omci_entity *e = entity_find(m, C_SECURITY, 0);
	if (e) {
		e->attrs[9].value[0] = ok ? 3 : 4;
		emit_avc(m, sock, 9, e->attrs[9].value, 1);
	}
	m->pending_key = false;
}
static struct omci_response mib_dispatch(struct omci_mib *m,
					 const struct omci_request *r)
{
	if (r->class_id == C_SECURITY && !m->security_enabled)
		return response_result(r, R_UNKNOWN_ME);
	if (!class_known(r->class_id))
		return response_result(r, class_declared(r->class_id)
					      ? R_UNSUPPORTED
					      : R_UNKNOWN_ME);
	if (!class_action_supported(r->class_id, r->action))
		return response_result(r, R_UNSUPPORTED);
	if (r->action == OMCI_GET || r->action == OMCI_GET_CURRENT)
		return handle_get(m, r);
	if (r->action == OMCI_SET)
		return handle_set(m, r);
	if (r->action == OMCI_CREATE) {
		if (!class_olt_created(r->class_id))
			return response_result(r, class_known(r->class_id)
						      ? R_UNSUPPORTED
						      : R_UNKNOWN_ME);
		struct omci_entity *old =
		    entity_find(m, r->class_id, r->entity_id);
		if (old)
			return response_result(r, entity_compare_create(old, r)
						      ? OMCI_R_OK
						      : R_EXISTS);
		if (!entity_create(m, r))
			return response_result(r, R_PARAM);
		mib_increment_sync(m);
		return response_result(r, OMCI_R_OK);
	}
	if (r->action == OMCI_DELETE) {
		struct omci_entity *e =
		    entity_find(m, r->class_id, r->entity_id);
		if (!e)
			return response_result(r, class_known(r->class_id)
						      ? R_UNKNOWN_INST
						      : R_UNKNOWN_ME);
		if (!e->olt_created)
			return response_result(r, R_UNSUPPORTED);
		if (r->class_id == C_BRIDGE_PORT)
			mib_remove(m, C_FILTER_PREASSIGN, r->entity_id);
		mib_remove(m, r->class_id, r->entity_id);
		mib_increment_sync(m);
		return response_result(r, OMCI_R_OK);
	}
	if (r->action == OMCI_SET_TABLE) {
		struct omci_entity *e =
		    entity_find(m, r->class_id, r->entity_id);
		if (!e)
			return response_result(r, class_known(r->class_id)
						      ? R_UNKNOWN_INST
						      : R_UNKNOWN_ME);
		if (__builtin_popcount((unsigned)r->mask) != 1)
			return response_result(r, R_PARAM);
		unsigned idx = 1;
		while (idx <= 16 && r->mask != ATTR_BIT(idx))
			idx++;
		if (idx > 16)
			return response_result(r, R_PARAM);
		struct omci_attr *a = &e->attrs[idx];
		if (!a->present || !a->table || !a->writable || a->rowlen < 8 ||
		    !r->content_len || r->content_len % a->rowlen)
			return response_result(r, R_PARAM);
		for (size_t off = 0; off < r->content_len; off += a->rowlen) {
			const uint8_t *p = r->content + off;
			uint8_t key[8];
			memcpy(key, p, 8);
			if (table_row_is_delete(p, a->rowlen))
				row_remove(a, key, 8);
			else
				row_add(a, key, 8, p, a->rowlen);
		}
		mib_increment_sync(m);
		return response_result(r, OMCI_R_OK);
	}
	if (r->action == OMCI_GET_NEXT) {
		if (!m->table_valid || m->table_req.class_id != r->class_id ||
		    m->table_req.entity_id != r->entity_id ||
		    m->table_req.mask != r->mask || r->content_len < 2)
			return response_result(r, R_PARAM);
		size_t cap = r->extended ? OMCI_EXT_MAX - 13 : 29,
		       seq = get_be16(r->content), start = seq * cap;
		if (start >= m->table_len && m->table_len)
			return response_result(r, R_PARAM);
		size_t n = m->table_len - start;
		if (n > cap)
			n = cap;
		return response_get_next(r, r->mask, m->table_bytes + start, n);
	}
	if (r->action == OMCI_UPLOAD) {
		if (r->class_id != C_ONU_DATA || r->entity_id)
			return response_result(r, R_UNKNOWN_INST);
		build_upload(m);
		uint8_t b[2];
		put_be16(b, (uint16_t)m->upload_count);
		return response_no_result(r, b, 2);
	}
	if (r->action == OMCI_UPLOAD_NEXT) {
		if (r->class_id != C_ONU_DATA || r->entity_id)
			return response_result(r, R_UNKNOWN_INST);
		size_t seq = r->mask;
		if (!m->upload || seq >= m->upload_count) {
			if (r->extended)
				return response_no_result(r, NULL, 0);
			uint8_t z[6] = {0};
			return response_no_result(r, z, 6);
		}
		struct upload_record *u = &m->upload[seq];
		uint8_t b[34] = {0};
		size_t off = 0;
		if (r->extended) {
			put_be16(b, (uint16_t)u->len);
			off = 2;
		}
		put_be16(b + off, u->class_id);
		put_be16(b + off + 2, u->entity_id);
		put_be16(b + off + 4, u->mask);
		memcpy(b + off + 6, u->values, u->len);
		return response_no_result(r, b, off + 6 + u->len);
	}
	if (r->action == OMCI_GET_ALL_ALARMS) {
		uint8_t z[2] = {0};
		return response_no_result(r, z, 2);
	}
	if (r->action == OMCI_GET_ALL_ALARMS_NEXT)
		return response_no_result(r, NULL, 0);
	if (r->action == OMCI_RESET) {
		if (r->class_id != C_ONU_DATA || r->entity_id)
			return response_result(r, R_UNKNOWN_INST);
		mib_reset(m);
		return response_result(r, OMCI_R_OK);
	}
	if (r->action == OMCI_SYNC_TIME) {
		if (r->class_id != C_ONU_G || r->entity_id)
			return response_result(r, R_UNKNOWN_INST);
		if (!r->extended)
			return response_result(r, OMCI_R_OK);
		uint8_t b[2] = {0, 0};
		struct omci_response o = response_header(r, false, 0);
		response_extended(&o, r, b, 2);
		return o;
	}
	return response_result(r, R_UNSUPPORTED);
}
static bool apply_class332(struct omci_mib *m, struct packet_socket *sock,
			   const struct omci_request *r, uint16_t trigger)
{
	if (r->class_id != C_SECURITY || r->action != OMCI_SET)
		return true;
	struct omci_entity *e = entity_find(m, C_SECURITY, 0);
	if (!e)
		return trigger == 0;
	if (trigger & ATTR_BIT(3)) {
		struct omci_attr *olt = &e->attrs[2], *onu = &e->attrs[5],
				 *res = &e->attrs[6];
		size_t n = olt->nrows;
		if (!n || n > OMCI_MAX_ROWS)
			return false;
		uint8_t ob[OMCI_MAX_ROWS * 16], nb[OMCI_MAX_ROWS * 16],
		    random[16], result[16];
		for (size_t i = 0; i < n; i++) {
			if (olt->rows[i].len < 17)
				return false;
			memcpy(ob + i * 16, olt->rows[i].data + 1, 16);
			if (pond_random(random, 16))
				return false;
			for (size_t j = 0; j < 16; j++)
				nb[i * 16 + j] =
				    (uint8_t)(ob[i * 16 + j] + random[j]);
		}
		onu->nrows = 0;
		for (size_t i = 0; i < n; i++) {
			uint8_t key = (uint8_t)(i + 1);
			row_add(onu, &key, 1, nb + i * 16, 16);
		}
		pond_omci_auth_result(ob, nb, n, (uint8_t[8]){0}, true, result);
		res->nrows = 0;
		row_add(res, (uint8_t[]){1}, 1, result, 16);
		uint8_t l[4];
		put_be32(l, (uint32_t)(n * 16));
		emit_avc(m, sock, 5, l, 4);
		put_be32(l, 16);
		emit_avc(m, sock, 6, l, 4);
	}
	if (trigger & ATTR_BIT(8)) {
		struct omci_attr *olt = &e->attrs[2], *onu = &e->attrs[5],
				 *oltres = &e->attrs[7];
		size_t n = olt->nrows;
		if (!n || n > OMCI_MAX_ROWS || onu->nrows != n ||
		    !oltres->nrows)
			return false;
		uint8_t ob[OMCI_MAX_ROWS * 16], nb[OMCI_MAX_ROWS * 16],
		    expect[16], name[16];
		for (size_t i = 0; i < n; i++) {
			if (olt->rows[i].len < 17 || onu->rows[i].len < 16 ||
			    oltres->rows[0].len < 17)
				return false;
			memcpy(ob + i * 16, olt->rows[i].data + 1, 16);
			memcpy(nb + i * 16, onu->rows[i].data, 16);
		}
		pond_omci_auth_result(ob, nb, n, m->serial, false, expect);
		if (memcmp(expect, oltres->rows[0].data + 1, 16)) {
			e->attrs[9].value[0] = 4;
			emit_avc(m, sock, 9, e->attrs[9].value, 1);
			return true;
		}
		pond_omci_msk(ob, nb, n, NULL, 0, m->pending_msk);
		pond_omci_msk_name(ob, nb, n, name);
		memcpy(e->attrs[10].value, name, 16);
		m->pending_key = true;
	}
	return true;
}
static struct omci_response process_omci_request(struct omci_mib *m,
						 struct packet_socket *sock,
						 const struct omci_request *r)
{
	struct omci_entity *security = entity_find(m, C_SECURITY, 0),
			   *data = entity_find(m, C_ONU_DATA, 0);
	uint8_t old3 = security ? attr_u8v(security, 3, 0) : 0,
		old8 = security ? attr_u8v(security, 8, 0) : 0,
		old_sync = data ? attr_u8v(data, 1, 0) : 0;
	struct omci_response response = mib_dispatch(m, r);
	if (r->action == OMCI_SET && r->class_id == C_SECURITY &&
	    response.result == OMCI_R_OK) {
		uint16_t trigger = 0;
		security = entity_find(m, C_SECURITY, 0);
		if (security) {
			if ((r->mask & ATTR_BIT(3)) &&
			    (!old3 ||
			     (r->mask & (ATTR_BIT(1) | ATTR_BIT(2)))) &&
			    security->attrs[3].value[0])
				trigger |= ATTR_BIT(3);
			if ((r->mask & ATTR_BIT(8)) &&
			    (!old8 || (r->mask & ATTR_BIT(7))) &&
			    security->attrs[8].value[0])
				trigger |= ATTR_BIT(8);
		}
		if (!apply_class332(m, sock, r, trigger)) {
			data = entity_find(m, C_ONU_DATA, 0);
			if (data && data->attrs[1].present)
				data->attrs[1].value[0] = old_sync;
			response = response_result(r, R_ATTR);
		} else
			install_pending_key(m, sock);
	}
	return response;
}
static int parse_serial(const struct pond_section *s, uint8_t out[8])
{
	const char *v = pond_option(s, "serial_number");
	if (!v || !*v) {
		const char *id = pond_option(s, "vendor_id");
		if (!id || !*id)
			id = "OWRT";
		pond_fixed_width(out, 4, id);
		memset(out + 4, 0, 4);
		return 0;
	}
	if (strlen(v) == 8) {
		memcpy(out, v, 8);
		return 0;
	}
	const char *h = !strncmp(v, "hex:", 4) ? v + 4 : v;
	if (strlen(h) == 16 && pond_hex_decode(h, out, 8) == 8)
		return 0;
	if (strlen(v) == 12) {
		memcpy(out, v, 4);
		if (pond_hex_decode(v + 4, out + 4, 4) == 4)
			return 0;
	}
	const char *id = pond_option(s, "vendor_id");
	if (!id || !*id)
		id = "OWRT";
	pond_fixed_width(out, 4, id);
	memset(out + 4, 0, 4);
	return 0;
}
static const char *ctc_authentication_status_name(uint8_t status)
{
	switch (status) {
	case 0:
		return "not-authenticated";
	case 1:
		return "accepted";
	case 2:
		return "loid-not-found";
	case 3:
		return "password-mismatch";
	case 4:
		return "loid-conflict";
	default:
		return "reserved-status";
	}
}
struct response_cache {
	uint8_t request[2048];
	size_t request_len;
	struct omci_response response;
};
static bool is_line_down(void)
{
	return errno == ENETDOWN || errno == ENODEV;
}
static void copy_sysfs_path(const char *iface, const char *name, char *out,
			    size_t cap)
{
	if (pond_xpon_path(iface, name, out, cap) || !access(out, F_OK))
		return;
	out[0] = 0;
}
static int omci_loop(const struct pond_section *section, const char *iface,
		     const char *sockpath, struct pond_control *control)
{
	struct omci_mib m;
	memset(&m, 0, sizeof(m));
	m.entities = calloc(OMCI_MAX_ENTITIES, sizeof(*m.entities));
	if (!m.entities)
		return -1;
	m.control = control;
	snprintf(m.backend_state, sizeof(m.backend_state), "waiting-for-gem");
	m.active_alloc = m.active_gem = -1;
	parse_serial(section, m.serial);
	copy_sysfs_path(iface, "data_path", m.data_path, sizeof(m.data_path));
	copy_sysfs_path(iface, "omci_msk", m.msk_path, sizeof(m.msk_path));
	copy_sysfs_path(iface, "active_serial_number", m.serial_path,
			sizeof(m.serial_path));
	copy_sysfs_path(iface, "service_ready", m.service_ready,
			sizeof(m.service_ready));
	if (!m.data_path[0] || !m.msk_path[0] || !m.serial_path[0]) {
		fprintf(
		    stderr,
		    "OMCI interface %s lacks required xpon sysfs attributes\n",
		    iface);
		mib_free(&m);
		return -1;
	}
	const char *timeout = pond_option(section, "alloc_id_timeout");
	m.alloc_timeout =
	    timeout && *timeout ? (uint32_t)strtoul(timeout, NULL, 10) : 30;
	if (timeout && *timeout && !m.alloc_timeout && strcmp(timeout, "0"))
		m.alloc_timeout = 30;
	update_active_serial(&m);
	mib_init(&m, section);
	struct packet_socket sock;
	if (pond_packet_open(&sock, iface)) {
		fprintf(stderr, "OMCI packet socket: %s\n", strerror(errno));
		mib_free(&m);
		return -1;
	}
	pond_control_omci_started(control);
	if (pond_control_start(control, sockpath)) {
		fprintf(stderr, "OMCI control socket: %s\n", strerror(errno));
		close(sock.fd);
		mib_free(&m);
		return -1;
	}
	struct response_cache cache[32];
	memset(cache, 0, sizeof(cache));
	size_t cache_next = 0;
	reconcile_paths(&m);
	printf("OMCI agent started: interface=%s control_socket=%s "
	       "loid_configured=%s\n",
	       iface, sockpath, control->loid_configured ? "true" : "false");
	for (;;) {
		struct pollfd pfd = {.fd = sock.fd, .events = POLLIN};
		int pr = poll(&pfd, 1, 1000);
		if (pr < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (pr == 0) {
			if (!strcmp(m.backend_state, "waiting-for-alloc-id") ||
			    !strcmp(m.backend_state, "alloc-id-timeout"))
				reconcile_paths(&m);
			continue;
		}
		uint8_t frame[2048];
		struct packet_frame meta;
		if (pond_packet_receive(&sock, frame, sizeof(frame), &meta)) {
			if (errno == EINTR)
				continue;
			if (is_line_down()) {
				pond_control_event(control, "transport-error",
						   strerror(errno));
				memset(cache, 0, sizeof(cache));
				continue;
			}
			pond_control_event(control, "transport-error",
					   strerror(errno));
			fprintf(stderr, "OMCI receive: %s\n", strerror(errno));
			break;
		}
		if (meta.type == PACKET_OUTGOING)
			continue;
		struct omci_request req;
		if (!parse_request(frame, meta.length, &req)) {
			pond_control_parse_error(control, "invalid OMCI frame");
			continue;
		}
		bool sequence_selector =
		    req.action == OMCI_GET_ALL_ALARMS_NEXT ||
		    req.action == OMCI_UPLOAD_NEXT;
		pond_control_omci_rx(control, req.tci, req.action, req.class_id,
				     req.entity_id, req.mask,
				     sequence_selector);
		if (req.action == OMCI_SET && req.class_id == C_CTC_LOID &&
		    req.entity_id == 0 && req.mask == 0x1000 && req.content_len)
			pond_control_omci_auth(
			    control, req.content[0],
			    ctc_authentication_status_name(req.content[0]));
		struct omci_response response;
		bool retrans = false;
		for (size_t i = 0; i < 32; i++)
			if (cache[i].request_len == meta.length &&
			    !memcmp(cache[i].request, frame, meta.length)) {
				response = cache[i].response;
				retrans = true;
				break;
			}
		if (!retrans) {
			update_active_serial(&m);
			response = process_omci_request(&m, &sock, &req);
			reconcile_paths(&m);
			if (req.action == OMCI_RESET &&
			    response.result == OMCI_R_OK) {
				memset(cache, 0, sizeof(cache));
				cache_next = 0;
			}
			cache[cache_next].request_len = meta.length;
			if (meta.length <= sizeof(cache[cache_next].request))
				memcpy(cache[cache_next].request, frame,
				       meta.length);
			cache[cache_next].response = response;
			cache_next = (cache_next + 1) % 32;
		}
		if (pond_packet_send(&sock, response.bytes, response.len)) {
			pond_control_event(control, "transport-error",
					   strerror(errno));
			if (is_line_down()) {
				memset(cache, 0, sizeof(cache));
				continue;
			}
			fprintf(stderr, "OMCI send: %s\n", strerror(errno));
			break;
		}
		pond_control_omci_tx(control, req.tci, req.action, req.class_id,
				     req.entity_id, req.mask,
				     response.result_valid,
				     (uint8_t)response.result, retrans);
		send_avcs(&m, &sock);
	}
	close(sock.fd);
	mib_free(&m);
	return -1;
}
int pond_run_omci(const struct pond_section *section, const char *iface,
		  const char *sockpath, struct pond_control *control)
{
	if (!pond_option(section, "device")) {
		fprintf(stderr, "OMCI UCI section has no device option\n");
		return -1;
	}
	return omci_loop(section, iface, sockpath, control);
}
