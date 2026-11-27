/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include "pond.h"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

uint64_t pond_now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts);
	return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}
void pond_json_string(char *out, size_t cap, const char *s)
{
	size_t n = 0;
	if (cap < 3) {
		if (cap)
			out[0] = 0;
		return;
	}
	out[n++] = '"';
	for (; s && *s && n + 7 < cap; s++) {
		unsigned char c = (unsigned char)*s;
		if (c == '"' || c == '\\') {
			out[n++] = '\\';
			out[n++] = (char)c;
		} else if (c == '\n') {
			out[n++] = '\\';
			out[n++] = 'n';
		} else if (c == '\r') {
			out[n++] = '\\';
			out[n++] = 'r';
		} else if (c == '\t') {
			out[n++] = '\\';
			out[n++] = 't';
		} else if (c < 32) {
			n += (size_t)snprintf(out + n, cap - n, "\\u%04x", c);
		} else
			out[n++] = (char)c;
	}
	if (n + 2 > cap)
		n = cap - 2;
	out[n++] = '"';
	out[n] = 0;
}
void pond_control_event(struct pond_control *c, const char *kind,
			const char *msg)
{
	pthread_mutex_lock(&c->lock);
	uint64_t seq = ++c->event_sequence;
	struct pond_event *e = &c->events[(seq - 1) % POND_EVENT_CAPACITY];
	e->sequence = seq;
	e->timestamp_ms = pond_now_ms();
	snprintf(e->kind, sizeof(e->kind), "%s", kind ? kind : "event");
	snprintf(e->message, sizeof(e->message), "%s", msg ? msg : "");
	pthread_mutex_unlock(&c->lock);
}
void pond_control_rx(struct pond_control *c)
{
	pthread_mutex_lock(&c->lock);
	c->rx_messages++;
	pthread_mutex_unlock(&c->lock);
}
void pond_control_tx(struct pond_control *c)
{
	pthread_mutex_lock(&c->lock);
	c->tx_messages++;
	pthread_mutex_unlock(&c->lock);
}
void pond_control_omci_started(struct pond_control *c)
{
	pond_control_event(c, "lifecycle", "OMCI daemon started");
}
static void omci_transaction_update(struct pond_control *c, uint16_t tci,
				    uint8_t action, uint16_t class_id,
				    uint16_t entity_id, uint16_t mask,
				    bool result_valid, uint8_t result)
{
	c->last_transaction_valid = true;
	c->last_transaction_result_valid = result_valid;
	c->last_tci = tci;
	c->last_action = action;
	c->last_class_id = class_id;
	c->last_entity_id = entity_id;
	c->last_attribute_mask = mask;
	c->last_result = result;
}
void pond_control_omci_rx(struct pond_control *c, uint16_t tci, uint8_t action,
			  uint16_t class_id, uint16_t entity_id, uint16_t mask,
			  bool sequence_selector)
{
	char message[160];
	pthread_mutex_lock(&c->lock);
	c->rx_messages++;
	omci_transaction_update(c, tci, action, class_id, entity_id, mask,
				false, 0);
	pthread_mutex_unlock(&c->lock);
	snprintf(message, sizeof(message),
		 "tci=0x%04x action=0x%02x class=%u entity=%u %s=0x%04x", tci,
		 action, class_id, entity_id,
		 sequence_selector ? "sequence" : "mask", mask);
	pond_control_event(c, "rx", message);
}
void pond_control_omci_tx(struct pond_control *c, uint16_t tci, uint8_t action,
			  uint16_t class_id, uint16_t entity_id, uint16_t mask,
			  bool result_valid, uint8_t result,
			  bool retransmission)
{
	char message[160], result_text[16];
	pthread_mutex_lock(&c->lock);
	c->tx_messages++;
	omci_transaction_update(c, tci, action, class_id, entity_id, mask,
				result_valid, result);
	pthread_mutex_unlock(&c->lock);
	if (result_valid)
		snprintf(result_text, sizeof(result_text), "0x%02x", result);
	else
		snprintf(result_text, sizeof(result_text), "none");
	snprintf(message, sizeof(message),
		 "tci=0x%04x action=0x%02x class=%u entity=%u result=%s "
		 "retransmission=%s",
		 tci, action, class_id, entity_id, result_text,
		 retransmission ? "true" : "false");
	pond_control_event(c, "tx", message);
}
void pond_control_omci_auth(struct pond_control *c, uint8_t status,
			    const char *meaning)
{
	char message[96];
	pthread_mutex_lock(&c->lock);
	c->authentication_status = status;
	snprintf(c->authentication_meaning, sizeof(c->authentication_meaning),
		 "%s", meaning);
	pthread_mutex_unlock(&c->lock);
	snprintf(message, sizeof(message), "status=%u meaning=%s", status,
		 meaning);
	pond_control_event(c, "authentication", message);
}
void pond_control_parse_error(struct pond_control *c, const char *msg)
{
	pthread_mutex_lock(&c->lock);
	c->parse_errors++;
	pthread_mutex_unlock(&c->lock);
	pond_control_event(c, "parse-error", msg);
}
static bool carrier(const char *ifname)
{
	char path[256], buf[16];
	int fd, n;
	snprintf(path, sizeof(path), "/sys/class/net/%s/carrier", ifname);
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return false;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return false;
	buf[n] = 0;
	return buf[0] == '1';
}
static int send_all(int fd, const void *buf, size_t len)
{
	const unsigned char *p = buf;
	while (len) {
		ssize_t n = send(fd, p, len, MSG_NOSIGNAL);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (!n)
			return -1;
		p += n;
		len -= (size_t)n;
	}
	return 0;
}
static void write_json(int fd, const char *s)
{
	size_t n = strlen(s);
	if (send_all(fd, s, n))
		return;
	(void)send_all(fd, "\n", 1);
}
static void serve_client(int fd, struct pond_control *c)
{
	char req[256] = {0};
	ssize_t n = read(fd, req, sizeof(req) - 1);
	if (n <= 0)
		return;
	char cmd[24] = {0};
	unsigned version = 0;
	unsigned long long after = 0;
	sscanf(req, "%23s %u %llu", cmd, &version, &after);
	if (version != 1)
		return;
	if (!strcmp(cmd, "EVENTS")) {
		struct pond_event *snap =
		    calloc(POND_EVENT_CAPACITY, sizeof(*snap));
		if (!snap)
			return;
		size_t count = 0;
		pthread_mutex_lock(&c->lock);
		uint64_t latest = c->event_sequence,
			 first = latest > POND_EVENT_CAPACITY
				     ? latest - POND_EVENT_CAPACITY + 1
				     : 1;
		for (uint64_t seq = first; latest && seq <= latest; seq++) {
			struct pond_event e =
			    c->events[(seq - 1) % POND_EVENT_CAPACITY];
			if (e.sequence == seq && e.sequence > after &&
			    count < POND_EVENT_CAPACITY)
				snap[count++] = e;
			if (seq == latest)
				break;
		}
		pthread_mutex_unlock(&c->lock);
		for (size_t i = 0; i < count; i++) {
			char kind[96], msg[1100], json[1400];
			pond_json_string(kind, sizeof(kind), snap[i].kind);
			pond_json_string(msg, sizeof(msg), snap[i].message);
			snprintf(json, sizeof(json),
				 "{\"sequence\":%" PRIu64
				 ",\"timestamp_ms\":%" PRIu64
				 ",\"kind\":%s,\"message\":%s}",
				 snap[i].sequence, snap[i].timestamp_ms, kind,
				 msg);
			write_json(fd, json);
		}
		free(snap);
		return;
	}
	pthread_mutex_lock(&c->lock);
	char iface[160], proto[16], operator[16], state[96], error[600],
	    auth[64], discovery[96];
	snprintf(iface, sizeof(iface), "%s", c->interface);
	snprintf(proto, sizeof(proto), "%s", c->protocol);
	snprintf(operator, sizeof(operator), "%s", c->operator);
	snprintf(state, sizeof(state), "%s", c->backend_state);
	snprintf(error, sizeof(error), "%s", c->backend_error);
	snprintf(auth, sizeof(auth), "%s", c->authentication_meaning);
	snprintf(discovery, sizeof(discovery), "%s", c->discovery_state);
	uint64_t rx = c->rx_messages, tx = c->tx_messages, pe = c->parse_errors,
		 seq = c->event_sequence;
	bool loid = c->loid_configured, ieee = c->ieee_operational,
	     all = c->all_vlans, security = c->enhanced_security,
	     lt_valid = c->last_transaction_valid,
	     ltr_valid = c->last_transaction_result_valid;
	uint16_t lt_tci = c->last_tci, lt_class = c->last_class_id,
		 lt_entity = c->last_entity_id,
		 lt_mask = c->last_attribute_mask;
	uint8_t lt_action = c->last_action, lt_result = c->last_result;
	int as = c->authentication_status, ver = c->selected_version,
	    af = c->authentication_failure, code = c->last_code,
	    vo = c->vlan_object, vm = c->vlan_mode, aa = c->active_alloc_id,
	    ag = c->active_gem_id;
	size_t vn = c->vlan_count;
	uint64_t irx = c->information_rx, erx = c->event_rx,
		 orx = c->organization_rx, cget = c->ctc_get_requests,
		 cset = c->ctc_set_requests, cuns = c->ctc_unsupported_requests;
	uint16_t vids[64];
	memcpy(vids, c->vlan_ids, sizeof(vids));
	pthread_mutex_unlock(&c->lock);
	bool avail = carrier(iface);
	char ji[320], js[700], je[700], ja[100], jo[64], jdiscovery[200],
	    jcode[32], jver[32], jaf[32], jvo[32], jvm[32], jas[32], jaa[32],
	    jag[32], jlt[192] = "null", jresult[16] = "null";
	pond_json_string(ji, sizeof(ji), iface);
	pond_json_string(js, sizeof(js), state);
	pond_json_string(je, sizeof(je), error);
	pond_json_string(ja, sizeof(ja), auth);
	pond_json_string(jo, sizeof(jo), operator);
	pond_json_string(jdiscovery, sizeof(jdiscovery), discovery);
	if (lt_valid) {
		if (ltr_valid)
			snprintf(jresult, sizeof(jresult), "%u", lt_result);
		snprintf(jlt, sizeof(jlt),
			 "{\"tci\":%u,\"action\":%u,\"class_id\":%u,\"entity_"
			 "id\":%u,\"attribute_mask\":%u,\"result\":%s}",
			 lt_tci, lt_action, lt_class, lt_entity, lt_mask,
			 jresult);
	}
	snprintf(jcode, sizeof(jcode), code < 0 ? "null" : "%d", code);
	snprintf(jver, sizeof(jver), ver < 0 ? "null" : "%d", ver);
	snprintf(jaf, sizeof(jaf), af < 0 ? "null" : "%d", af);
	snprintf(jvo, sizeof(jvo), vo < 0 ? "null" : "%d", vo);
	snprintf(jvm, sizeof(jvm), vm < 0 ? "null" : "%d", vm);
	snprintf(jas, sizeof(jas), as < 0 ? "null" : "%d", as);
	snprintf(jaa, sizeof(jaa), aa < 0 ? "null" : "%d", aa);
	snprintf(jag, sizeof(jag), ag < 0 ? "null" : "%d", ag);
	if (!strcmp(cmd, "DATAPATH")) {
		char json[8192];
		if (!strcmp(proto, "oam")) {
			snprintf(json, sizeof(json),
				 "{\"error\":\"unsupported control "
				 "request\",\"protocol_version\":1}");
		} else
			snprintf(json, sizeof(json),
				 "{\"protocol_version\":1,\"backend_state\":%s,"
				 "\"backend_error\":%s,\"data_path_all_vlans\":"
				 "%s,\"candidates\":[],\"entities\":[],"
				 "\"detail_supported\":false,\"unsupported_"
				 "fields\":[\"candidates\",\"entities\"]}",
				 js, error[0] ? je : "null",
				 all ? "true" : "false");
		write_json(fd, json);
		return;
	}
	char vlan[512] = "";
	size_t used = 0;
	for (size_t i = 0; i < vn && used + 10 < sizeof(vlan); i++)
		used += (size_t)snprintf(vlan + used, sizeof(vlan) - used,
					 "%s%u", i ? "," : "", vids[i]);
	char json[4096];
	if (!strcmp(proto, "oam"))
		snprintf(json, sizeof(json),
			 "{\"protocol_version\":1,\"interface\":%s,\"channel_"
			 "available\":%s,\"operator\":%s,\"ieee_discovery_"
			 "completed\":%s,\"loid_configured\":%s,\"rx_"
			 "messages\":%" PRIu64 ",\"tx_messages\":%" PRIu64
			 ",\"parse_errors\":%" PRIu64
			 ",\"information_rx\":%" PRIu64 ",\"event_rx\":%" PRIu64
			 ",\"organization_rx\":%" PRIu64
			 ",\"last_code\":%s,\"ctc_discovery_state\":%s,\"ctc_"
			 "version\":%s,\"authentication_status\":%s,"
			 "\"authentication_failure\":%s,\"ctc_get_requests\":"
			 "%" PRIu64 ",\"ctc_set_requests\":%" PRIu64
			 ",\"ctc_unsupported_requests\":%" PRIu64
			 ",\"vlan_object\":%s,\"vlan_mode\":%s,\"vlan_ids\":[%"
			 "s],\"event_sequence\":%" PRIu64 "}",
			 ji, avail ? "true" : "false", jo,
			 ieee ? "true" : "false", loid ? "true" : "false", rx,
			 tx, pe, irx, erx, orx, jcode, jdiscovery, jver, ja,
			 jaf, cget, cset, cuns, jvo, jvm, vlan, seq);
	else
		snprintf(
		    json, sizeof(json),
		    "{\"protocol_version\":1,\"parity\":\"partial\","
		    "\"unsupported_fields\":[\"olt_vendor_id\",\"olt_equipment_"
		    "id\",\"olt_version\",\"tcont_count\",\"gem_port_count\","
		    "\"gem_iwtp_count\",\"vlan_rule_count\",\"vlan_ids\","
		    "\"multicast_vlan_ids\",\"igmp_upstream_vlan_ids\",\"igmp_"
		    "upstream_tag_controls\",\"broadcast_key_indexes\",\"data_"
		    "path_candidate_count\"],\"interface\":%s,\"channel_"
		    "available\":%s,\"loid_configured\":%s,\"authentication_"
		    "status\":%s,\"authentication_meaning\":%s,\"olt_vendor_"
		    "id\":null,\"olt_equipment_id\":null,\"olt_version\":null,"
		    "\"rx_messages\":%" PRIu64 ",\"tx_messages\":%" PRIu64
		    ",\"parse_errors\":%" PRIu64
		    ",\"tcont_count\":null,\"gem_port_count\":null,\"gem_iwtp_"
		    "count\":null,\"vlan_rule_count\":null,\"vlan_ids\":null,"
		    "\"multicast_vlan_ids\":null,\"igmp_upstream_vlan_ids\":"
		    "null,\"igmp_upstream_tag_controls\":null,\"enhanced_"
		    "security\":%s,\"broadcast_key_indexes\":null,\"data_path_"
		    "candidate_count\":null,\"data_path_all_vlans\":%s,"
		    "\"backend_state\":%s,\"active_alloc_id\":%s,\"active_gem_"
		    "id\":%s,\"backend_error\":%s,\"event_sequence\":%" PRIu64
		    ",\"last_transaction\":%s}",
		    ji, avail ? "true" : "false", loid ? "true" : "false", jas,
		    ja, rx, tx, pe, security ? "true" : "false",
		    all ? "true" : "false", js, jaa, jag,
		    error[0] ? je : "null", seq, jlt);
	write_json(fd, json);
}
struct server_arg {
	struct pond_control *control;
	char path[108];
};
static void *server_main(void *arg)
{
	struct server_arg *a = arg;
	int s = socket(AF_UNIX, SOCK_STREAM, 0);
	if (s < 0)
		return NULL;
	struct sockaddr_un u = {.sun_family = AF_UNIX};
	snprintf(u.sun_path, sizeof(u.sun_path), "%s", a->path);
	unlink(u.sun_path);
	if (bind(s, (struct sockaddr *)&u, sizeof(u)) < 0 ||
	    chmod(u.sun_path, 0600) < 0 || listen(s, 8) < 0) {
		close(s);
		return NULL;
	}
	for (;;) {
		int c = accept(s, NULL, NULL);
		if (c < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		serve_client(c, a->control);
		close(c);
	}
	close(s);
	return NULL;
}
int pond_control_start(struct pond_control *c, const char *path)
{
	pthread_t t;
	struct server_arg *a = calloc(1, sizeof(*a));
	if (!a)
		return -1;
	a->control = c;
	snprintf(a->path, sizeof(a->path), "%s", path);
	int e = pthread_create(&t, NULL, server_main, a);
	if (e) {
		free(a);
		errno = e;
		return -1;
	}
	pthread_detach(t);
	return 0;
}
int pond_run_control(const char *program, int argc, char **argv)
{
	(void)program;
	if (argc < 3 || strcmp(argv[1], "--line")) {
		fprintf(stderr, "usage: pondctl status|datapath|events --line "
				"NAME [--after SEQUENCE]\n");
		return 2;
	}
	const char *cmd = argv[0], *line = argv[2];
	if (strcmp(cmd, "status") && strcmp(cmd, "datapath") &&
	    strcmp(cmd, "events")) {
		fprintf(stderr, "unknown pondctl command\n");
		return 2;
	}
	unsigned long long after = 0;
	if (argc == 5 && !strcmp(cmd, "events") &&
	    !strcmp(argv[3], "--after")) {
		char *end;
		errno = 0;
		after = strtoull(argv[4], &end, 10);
		if (errno || end == argv[4] || *end) {
			fprintf(stderr, "invalid event sequence\n");
			return 2;
		}
	} else if (argc != 3) {
		fprintf(stderr, "invalid pondctl arguments\n");
		return 2;
	}
	char path[108], req[128];
	int pn =
	    snprintf(path, sizeof(path), "/var/run/airoha-pond.%s.sock", line);
	if (pn < 0 || (size_t)pn >= sizeof(path)) {
		fprintf(stderr, "pondctl: line name too long\n");
		return 2;
	}
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) {
		perror("pondctl: socket");
		return 1;
	}
	struct sockaddr_un u = {.sun_family = AF_UNIX};
	memcpy(u.sun_path, path, (size_t)pn + 1);
	if (connect(fd, (struct sockaddr *)&u, sizeof(u)) < 0) {
		perror("pondctl: connect");
		close(fd);
		return 1;
	}
	if (!strcmp(cmd, "events"))
		snprintf(req, sizeof(req), "EVENTS 1 %llu\n", after);
	else
		snprintf(req, sizeof(req), "%s 1\n",
			 !strcmp(cmd, "status") ? "STATUS" : "DATAPATH");
	if (pond_write_all(fd, req, strlen(req))) {
		perror("pondctl: write request");
		close(fd);
		return 1;
	}
	shutdown(fd, SHUT_WR);
	char b[2048];
	ssize_t n;
	while ((n = read(fd, b, sizeof(b))) > 0)
		if (pond_write_all(STDOUT_FILENO, b, (size_t)n)) {
			perror("pondctl: stdout");
			close(fd);
			return 1;
		}
	close(fd);
	return n < 0 ? 1 : 0;
}
