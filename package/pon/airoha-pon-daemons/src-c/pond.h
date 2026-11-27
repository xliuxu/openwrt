/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef AIROHA_POND_H
#define AIROHA_POND_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <pthread.h>
#define POND_CONFIG_SECTIONS 64
#define POND_CONFIG_OPTIONS 64
#define POND_NAME_LEN 64
#define POND_VALUE_LEN 512
#define POND_EVENT_CAPACITY 256
#define POND_MAX_PATHS 1024
#define POND_VLAN_ANY 0xffff
struct pond_option {
	char key[POND_NAME_LEN];
	char value[POND_VALUE_LEN];
};
struct pond_section {
	char kind[POND_NAME_LEN], name[POND_NAME_LEN];
	struct pond_option options[POND_CONFIG_OPTIONS];
	size_t option_count;
};
struct pond_config {
	struct pond_section sections[POND_CONFIG_SECTIONS];
	size_t count;
};
struct pond_event {
	uint64_t sequence, timestamp_ms;
	char kind[32], message[512];
};
struct pond_control {
	pthread_mutex_t lock;
	char line[64], interface[64], protocol[8], operator[8];
	bool loid_configured, ieee_operational, channel_available, all_vlans;
	bool enhanced_security;
	uint64_t rx_messages, tx_messages, parse_errors, information_rx,
	    event_rx, organization_rx;
	uint64_t ctc_get_requests, ctc_set_requests, ctc_unsupported_requests,
	    event_sequence;
	bool last_transaction_valid, last_transaction_result_valid;
	uint16_t last_tci, last_class_id, last_entity_id, last_attribute_mask;
	uint8_t last_action, last_result;
	int authentication_status, selected_version, authentication_failure,
	    last_code;
	int vlan_object, vlan_mode, active_alloc_id, active_gem_id;
	size_t tcont_count, gem_port_count, gem_iwtp_count, vlan_rule_count,
	    candidate_count;
	char authentication_meaning[32], discovery_state[32], backend_state[48],
	    backend_error[256];
	uint16_t vlan_ids[64];
	size_t vlan_count;
	struct pond_event events[POND_EVENT_CAPACITY];
};
int pond_config_load(const char *, struct pond_config *, char *, size_t);
const struct pond_section *pond_config_section(const struct pond_config *,
					       const char *, const char *);
const struct pond_section *pond_config_linked(const struct pond_config *,
					      const char *, const char *);
const char *pond_option(const struct pond_section *, const char *);
int pond_run_daemon(const char *, const char *);
int pond_run_omci(const struct pond_section *, const char *, const char *,
		  struct pond_control *);
int pond_run_oam(const struct pond_section *, const char *, const char *,
		 struct pond_control *);
int pond_run_control(const char *, int, char **);
void pond_control_event(struct pond_control *, const char *, const char *);
void pond_control_rx(struct pond_control *);
void pond_control_tx(struct pond_control *);
void pond_control_omci_started(struct pond_control *);
void pond_control_omci_rx(struct pond_control *, uint16_t, uint8_t, uint16_t,
			  uint16_t, uint16_t, bool);
void pond_control_omci_tx(struct pond_control *, uint16_t, uint8_t, uint16_t,
			  uint16_t, uint16_t, bool, uint8_t, bool);
void pond_control_omci_auth(struct pond_control *, uint8_t, const char *);
void pond_control_parse_error(struct pond_control *, const char *);
int pond_control_start(struct pond_control *, const char *);
uint64_t pond_now_ms(void);
void pond_json_string(char *, size_t, const char *);
int pond_hex_decode(const char *, uint8_t *, size_t);
void pond_fixed_width(uint8_t *, size_t, const char *);
struct packet_socket {
	int fd, ifindex;
	char ifname[64];
};
struct packet_frame {
	size_t length;
	uint8_t type;
};
int pond_packet_open(struct packet_socket *, const char *);
int pond_packet_receive(struct packet_socket *, uint8_t *, size_t,
			struct packet_frame *);
int pond_packet_send(struct packet_socket *, const uint8_t *, size_t);
int pond_parent_mac(const char *, uint8_t mac[6]);
int pond_xpon_path(const char *, const char *, char *, size_t);
int pond_write_all(int, const void *, size_t);
int pond_cmac(const uint8_t key[16], const uint8_t *, size_t, uint8_t out[16]);
int pond_random(uint8_t *, size_t);
void pond_omci_auth_result(const uint8_t *, const uint8_t *, size_t,
			   const uint8_t[8], bool, uint8_t[16]);
void pond_omci_msk(const uint8_t *, const uint8_t *, size_t, const uint8_t *,
		   size_t, uint8_t[16]);
void pond_omci_msk_name(const uint8_t *, const uint8_t *, size_t, uint8_t[16]);
#endif
