/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Include implementation units so the protocol's internal state machines can
 * be exercised without opening packet sockets or touching target sysfs. */
#include "../src-c/config.c"
#include "../src-c/security.c"
#include "../src-c/omci.c"
#include "../src-c/oam.c"
#include "../src-c/control.c"

static size_t control_query(struct pond_control *, const char *, char *,
			    size_t);

static void test_config_and_defaults(void)
{
	char path[] = "/tmp/pond-config-XXXXXX", error[256];
	int fd = mkstemp(path);
	assert(fd >= 0);
	const char uci[] = "config xpon 'line0'\n"
			   " option mode 'xgspon'\n"
			   "config omci 'omci0'\n"
			   " option line 'line0'\n"
			   " option device 'ponctl0'\n"
			   " option empty ''\n"
			   "config oam 'oam0'\n"
			   " option line 'line0'\n"
			   " option device 'ponctl0'\n";
	assert(write(fd, uci, sizeof(uci) - 1) == (ssize_t)(sizeof(uci) - 1));
	close(fd);
	struct pond_config *cfg = calloc(1, sizeof(*cfg));
	assert(cfg && pond_config_load(path, cfg, error, sizeof(error)) == 0);
	unlink(path);
	const struct pond_section *omci =
	    pond_config_linked(cfg, "omci", "line0");
	const struct pond_section *oam =
	    pond_config_linked(cfg, "oam", "line0");
	assert(omci && oam && pond_option(omci, "empty") &&
	       !*pond_option(omci, "empty"));

	struct omci_mib mib = {0};
	mib.entities = calloc(OMCI_MAX_ENTITIES, sizeof(*mib.entities));
	assert(mib.entities);
	mib_init(&mib, omci);
	struct omci_entity *onu = entity_find(&mib, C_ONU_G, 0);
	struct omci_entity *onu2 = entity_find(&mib, C_ONU2_G, 0);
	assert(onu && !memcmp(onu->attrs[1].value, "OWRT", 4));
	assert(onu2 && onu2->attrs[2].value[0] == 0xb0);
	assert(mib.security_enabled && entity_find(&mib, C_SECURITY, 0));
	struct oam_config oc;
	assert(load_oam_config(oam, &oc) == 0);
	assert(!strcmp(oc.operator, "ctc") && oc.nversions == 2);
	assert(oc.versions[0] == 0x21 && oc.versions[1] == 0x30);
	assert(!memcmp(oc.oui, (uint8_t[]){0x11, 0x11, 0x11}, 3));
	mib_free(&mib);
	free(cfg);
}

static void test_config_field_bounds(void)
{
	const char *invalid[] = {
	    "option key value 'extra'",
	    "option key value \"extra\"",
	    "option key value \\x",
	    "option key value ''",
	};
	for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); i++) {
		struct {
			char fields[3][POND_VALUE_LEN];
			unsigned char guard[32];
		} storage;
		memset(&storage, 0xa5, sizeof(storage));
		int count;
		assert(split_line(invalid[i], storage.fields, &count) == -1);
		for (size_t j = 0; j < sizeof(storage.guard); j++)
			assert(storage.guard[j] == 0xa5);
	}
	char fields[3][POND_VALUE_LEN];
	int count;
	assert(
	    !split_line("option key 'quoted value' # comment", fields, &count));
	assert(count == 3 && !strcmp(fields[2], "quoted value"));
	assert(!split_line("option key escaped\\ value", fields, &count));
	assert(count == 3 && !strcmp(fields[2], "escaped value"));
}

static void test_single_gem_reconciliation(void)
{
	struct pond_control control = {0};
	pthread_mutex_init(&control.lock, NULL);
	struct omci_mib m = {.control = &control};
	m.entities = calloc(OMCI_MAX_ENTITIES, sizeof(*m.entities));
	assert(m.entities);
	char path[] = "/tmp/pond-paths-XXXXXX";
	int fd = mkstemp(path);
	assert(fd >= 0);
	close(fd);
	snprintf(m.data_path, sizeof(m.data_path), "%s", path);
	struct omci_entity *tc = entity_new(&m, C_TCONT, 0x8000, false);
	attr_be16(tc, 1, 7, true);
	struct omci_entity *gem = entity_new(&m, C_GEM, 1, true);
	attr_be16(gem, 1, 0x102, true);
	attr_be16(gem, 2, 0x8000, true);
	attr_u8(gem, 3, 3, true);
	struct omci_entity *filter = entity_new(&m, C_VLAN_FILTER, 1, true);
	uint8_t vids[24] = {0, 100, 0, 200};
	attr_set(filter, 1, vids, sizeof(vids), true);
	attr_u8(filter, 2, 3, true);
	attr_u8(filter, 3, 2, true);
	struct omci_entity *mcgem = entity_new(&m, C_GEM, 2, true);
	attr_be16(mcgem, 1, 0x103, true);
	attr_u8(mcgem, 3, 2, true);
	struct omci_entity *mc = entity_new(&m, C_MC_IWTP, 2, true);
	attr_be16(mc, 1, 2, true);
	reconcile_paths(&m);
	char text[256] = {0};
	fd = open(path, O_RDONLY);
	assert(fd >= 0);
	assert(read(fd, text, sizeof(text) - 1) > 0);
	close(fd);
	assert(
	    !strcmp(text, "replace 7:258:65535:ff:0 65535:259:65535:ff:1\n"));
	assert(!strcmp(m.backend_state, "applied") && m.active_alloc == 7 &&
	       m.active_gem == 258 && m.all_vlans);
	unlink(path);
	mib_free(&m);
	pthread_mutex_destroy(&control.lock);
}

static void test_oam_response_bounds(void)
{
	struct oam_config config = {0};
	struct ctc_session ctc = {.version = 0x21};
	struct pond_control control = {0};
	pthread_mutex_init(&control.lock, NULL);
	uint8_t requests[3 * 98];
	for (size_t i = 0; i < 98; i++)
		memcpy(requests + 3 * i, (uint8_t[]){BR_EXT_ATTR, 0, LEAF_SN},
		       3);
	struct obuf org = {0};
	uint8_t mac[6] = {0};
	ctc_variables(&ctc, &config, mac, CTC_GET, requests, 3 * 97, &org,
		      &control);
	assert(!org.failed && org.n == 4079);
	struct {
		uint8_t frame[4096];
		uint8_t guard[32];
	} output;
	memset(&output, 0xa5, sizeof(output));
	assert(build_oam(output.frame, sizeof(output.frame), mac, OAM_ORG,
			 org.b, org.n) == 0);
	for (size_t i = 0; i < sizeof(output); i++)
		assert(((uint8_t *)&output)[i] == 0xa5);
	org = (struct obuf){0};
	ctc_variables(&ctc, &config, mac, CTC_GET, requests, 3 * 98, &org,
		      &control);
	assert(org.failed);
	org = (struct obuf){0};
	ctc_variables(&ctc, &config, mac, CTC_GET, requests, 3 * 96, &org,
		      &control);
	assert(!org.failed);
	assert(build_oam(output.frame, sizeof(output.frame), mac, OAM_ORG,
			 org.b, org.n) == 4055);
	assert(!memcmp(output.frame + 18, org.b, org.n));
	for (size_t i = 0; i < sizeof(output.guard); i++)
		assert(output.guard[i] == 0xa5);
	assert(build_oam(output.frame, 59, mac, OAM_INFORMATION, NULL, 0) == 0);
	assert(build_oam(output.frame, 60, mac, OAM_INFORMATION, NULL, 0) ==
	       60);
	pthread_mutex_destroy(&control.lock);
}

static void test_omci_wire_codec(void)
{
	uint8_t request[OMCI_BASELINE] = {0};
	request[0] = 0x12;
	request[1] = 0x34;
	request[2] = OMCI_GET;
	request[3] = 0x0a;
	request[4] = 0;
	request[5] = C_ONU_DATA;
	request[8] = 0x80;
	request[9] = 0;
	struct omci_request parsed;
	assert(parse_request(request, sizeof(request), &parsed));
	assert(parsed.tci == 0x1234 && parsed.action == OMCI_GET);
	assert(parsed.class_id == C_ONU_DATA && parsed.mask == 0x8000);
	uint8_t value = 0x5a;
	struct omci_response response =
	    response_get(&parsed, 0x8000, &value, 1);
	assert(response.len == OMCI_BASELINE);
	assert(response.bytes[0] == 0x12 && response.bytes[1] == 0x34);
	assert(response.bytes[2] == (OMCI_GET | 0x20) &&
	       response.bytes[3] == 0x0a);
	assert(response.bytes[9] == 0x80 && response.bytes[10] == 0);
	assert(response.bytes[11] == value);

	uint8_t extended[13] = {0};
	extended[2] = OMCI_GET;
	extended[3] = 0x0b;
	extended[8] = 0;
	extended[9] = 3;
	extended[10] = 0x80;
	extended[11] = 0;
	extended[12] = 0xaa;
	assert(parse_request(extended, sizeof(extended), &parsed));
	assert(parsed.extended && parsed.payload_len == 3 &&
	       parsed.content_len == 1);
	response = response_get(&parsed, 0x8000, &value, 1);
	assert(response.len == 18 && response.bytes[8] == 0 &&
	       response.bytes[9] == 8);
}

static void test_declared_omci_schema_and_actions(void)
{
	const struct {
		uint16_t class_id;
		size_t attributes;
		bool olt_created;
	} expected[] = {
	    {5, 9, false},   {6, 14, false},   {24, 16, true},
	    {52, 7, true},   {89, 3, true},    {133, 11, false},
	    {247, 0, false}, {263, 16, false}, {267, 9, true},
	    {272, 1, true},  {273, 7, true},   {274, 7, true},
	    {296, 16, true}, {311, 6, true},   {312, 7, true},
	    {334, 16, true}, {351, 2, true},
	};
	struct omci_mib mib = {0};
	mib.entities = calloc(OMCI_MAX_ENTITIES, sizeof(*mib.entities));
	assert(mib.entities);
	mib_init(&mib, NULL);
	for (size_t i = 0; i < sizeof(expected) / sizeof(expected[0]); i++) {
		size_t count = 0;
		const struct attr_def *defs =
		    defs_for(expected[i].class_id, &count);
		assert(class_declared(expected[i].class_id) &&
		       class_known(expected[i].class_id));
		assert(count == expected[i].attributes);
		assert(class_olt_created(expected[i].class_id) ==
		       expected[i].olt_created);
		assert(class_action_supported(expected[i].class_id, OMCI_GET));
		assert(expected[i].attributes == 0 ? defs == NULL
						   : defs != NULL);
	}
	assert(class_action_supported(C_CARDHOLDER, OMCI_SET));
	assert(!class_action_supported(7, OMCI_SET));
	assert(class_action_supported(C_ETHERNET_PM, OMCI_GET_CURRENT));
	assert(!class_action_supported(C_THRESHOLD_1, OMCI_GET_CURRENT));
	assert(class_action_supported(C_MC_MONITOR, OMCI_GET_NEXT));
	assert(class_action_supported(C_MC_MONITOR, OMCI_SET_TABLE));
	assert(!class_action_supported(C_VENDOR_247, OMCI_SET));
	assert(entity_find(&mib, C_POWER_SHEDDING, 0));

	const uint16_t olt_pm_classes[] = {24,	52,  89,  267, 272, 273,
					   274, 296, 311, 312, 334, 351};
	uint8_t payload[32] = {0};
	for (size_t i = 0;
	     i < sizeof(olt_pm_classes) / sizeof(olt_pm_classes[0]); i++) {
		struct omci_request request = {.class_id = olt_pm_classes[i],
					       .entity_id =
						   (uint16_t)(0x100 + i),
					       .action = OMCI_CREATE,
					       .payload = payload,
					       .payload_len = sizeof(payload)};
		struct omci_response response = mib_dispatch(&mib, &request);
		assert(response.bytes[8] == OMCI_R_OK);
		assert(entity_find(&mib, request.class_id, request.entity_id));
	}
	struct omci_entity *pm = entity_find(&mib, C_ETHERNET_PM, 0x100);
	assert(pm && pm->attrs[2].len == 2 && pm->attrs[3].len == 4);
	assert(!pm->attrs[3].upload && !pm->attrs[3].writable);
	struct omci_entity *monitor = entity_find(&mib, C_MC_MONITOR, 0x108);
	assert(monitor && monitor->attrs[5].table &&
	       monitor->attrs[5].rowlen == 1);
	struct omci_entity *extended_pm =
	    entity_find(&mib, C_ETHERNET_FRAME_EXT_PM, 0x10a);
	assert(extended_pm && extended_pm->attrs[2].len == 16 &&
	       !extended_pm->attrs[16].upload);

	struct omci_request mapper_create = {.class_id = C_MAPPER,
					     .entity_id = 0x2222,
					     .action = OMCI_CREATE,
					     .payload = payload,
					     .payload_len = 20};
	struct omci_response mapper_response =
	    mib_dispatch(&mib, &mapper_create);
	assert(mapper_response.bytes[8] == OMCI_R_OK);
	struct omci_entity *mapper = entity_find(&mib, C_MAPPER, 0x2222);
	assert(mapper && mapper->attrs[13].present &&
	       mapper->attrs[13].value[0] == 0);
	payload[20] = 0x5a;
	mapper_create.entity_id++;
	mapper_create.payload_len = 21;
	mapper_response = mib_dispatch(&mib, &mapper_create);
	assert(mapper_response.bytes[8] == OMCI_R_OK);
	mapper = entity_find(&mib, C_MAPPER, 0x2223);
	assert(mapper && mapper->attrs[13].value[0] == 0x5a);

	struct omci_entity *capability = entity_find(&mib, C_OMCI, 0);
	assert(capability && capability->attrs[1].nrows == 42 &&
	       capability->attrs[2].nrows == 13);
	bool advertises_vendor351 = false;
	for (size_t i = 0; i < capability->attrs[1].nrows; i++)
		if (get_be16(capability->attrs[1].rows[i].data) == C_VENDOR_351)
			advertises_vendor351 = true;
	assert(!advertises_vendor351);

	struct omci_request unknown = {.class_id = 0x7777, .action = OMCI_GET};
	struct omci_response response = mib_dispatch(&mib, &unknown);
	assert(response.bytes[8] == R_UNKNOWN_ME);
	mib_free(&mib);
}

static void test_create_retry_compares_current_entity(void)
{
	struct omci_mib mib = {0};
	mib.entities = calloc(OMCI_MAX_ENTITIES, sizeof(*mib.entities));
	assert(mib.entities);
	mib_init(&mib, NULL);

	uint8_t mapper_payload[21] = {0, 1};
	struct omci_request mapper_create = {.class_id = C_MAPPER,
					     .entity_id = 0x2222,
					     .action = OMCI_CREATE,
					     .payload = mapper_payload,
					     .payload_len = 20};
	assert(mib_dispatch(&mib, &mapper_create).result == OMCI_R_OK);
	assert(mib_dispatch(&mib, &mapper_create).result == OMCI_R_OK);
	mapper_create.payload_len =
	    21; /* Optional attr 13 omitted and explicit zero are equivalent. */
	assert(mib_dispatch(&mib, &mapper_create).result == OMCI_R_OK);

	uint8_t changed_pointer[2] = {0x12, 0x34};
	struct omci_request set_mapper = {.class_id = C_MAPPER,
					  .entity_id = 0x2222,
					  .action = OMCI_SET,
					  .mask = ATTR_BIT(1),
					  .content = changed_pointer,
					  .content_len = 2};
	assert(mib_dispatch(&mib, &set_mapper).result == OMCI_R_OK);
	mapper_create.payload_len = 20;
	assert(mib_dispatch(&mib, &mapper_create).result == R_EXISTS);

	uint8_t pm_payload[2] = {0, 4};
	struct omci_request pm_create = {.class_id = C_ETHERNET_PM,
					 .entity_id = 0x2223,
					 .action = OMCI_CREATE,
					 .payload = pm_payload,
					 .payload_len = sizeof(pm_payload)};
	assert(mib_dispatch(&mib, &pm_create).result == OMCI_R_OK);
	struct omci_entity *pm = entity_find(&mib, C_ETHERNET_PM, 0x2223);
	assert(pm);
	pm->attrs[3].value[0] =
	    1; /* Runtime-only counter state participates in entity equality. */
	assert(mib_dispatch(&mib, &pm_create).result == R_EXISTS);

	uint8_t profile_payload[26] = {0};
	struct omci_request profile_create = {.class_id = C_MC_PROFILE,
					      .entity_id = 0x2224,
					      .action = OMCI_CREATE,
					      .payload = profile_payload,
					      .payload_len =
						  sizeof(profile_payload)};
	assert(mib_dispatch(&mib, &profile_create).result == OMCI_R_OK);
	struct omci_entity *profile = entity_find(&mib, C_MC_PROFILE, 0x2224);
	assert(profile && profile->attrs[7].table);
	row_add(&profile->attrs[7], (uint8_t[8]){1}, 8, (uint8_t[24]){2}, 24);
	assert(mib_dispatch(&mib, &profile_create).result == R_EXISTS);
	mib_free(&mib);
}

static void test_extended_get_next_layout(void)
{
	struct omci_mib mib = {0};
	mib.entities = calloc(OMCI_MAX_ENTITIES, sizeof(*mib.entities));
	assert(mib.entities);
	mib_init(&mib, NULL);
	struct omci_entity *monitor =
	    entity_new(&mib, C_MC_MONITOR, 0x1234, true);
	assert(monitor);
	seed_schema_entity(monitor, C_MC_MONITOR);
	row_add(&monitor->attrs[5], (uint8_t[]){1}, 1, (uint8_t[]){0x5a}, 1);
	struct omci_request get = {.class_id = C_MC_MONITOR,
				   .entity_id = 0x1234,
				   .action = OMCI_GET,
				   .mask = ATTR_BIT(5),
				   .extended = true};
	assert(mib_dispatch(&mib, &get).result == OMCI_R_OK);
	uint8_t sequence[2] = {0, 0};
	struct omci_request next = {.class_id = C_MC_MONITOR,
				    .entity_id = 0x1234,
				    .action = OMCI_GET_NEXT,
				    .mask = ATTR_BIT(5),
				    .extended = true,
				    .content = sequence,
				    .content_len = sizeof(sequence)};
	struct omci_response response = mib_dispatch(&mib, &next);
	assert(response.result == OMCI_R_OK);
	assert(get_be16(response.bytes + 8) == 4);
	assert(response.bytes[10] == OMCI_R_OK);
	assert(get_be16(response.bytes + 11) == ATTR_BIT(5));
	assert(response.bytes[13] == 0x5a);
	mib_free(&mib);
}

static void test_extended_mib_upload_next_layout(void)
{
	struct omci_mib mib = {0};
	mib.entities = calloc(OMCI_MAX_ENTITIES, sizeof(*mib.entities));
	assert(mib.entities);
	mib_init(&mib, NULL);
	mib.upload = calloc(1, sizeof(*mib.upload));
	assert(mib.upload);
	mib.upload_count = 1;
	mib.upload[0] =
	    (struct upload_record){.class_id = C_ONU_G,
				   .entity_id = 0,
				   .mask = ATTR_BIT(1),
				   .len = 4,
				   .values = {0x41, 0x42, 0x43, 0x44}};
	struct omci_request next = {.class_id = C_ONU_DATA,
				    .entity_id = 0,
				    .action = OMCI_UPLOAD_NEXT,
				    .extended = true};
	struct omci_response response = mib_dispatch(&mib, &next);
	assert(response.result == 0);
	assert(get_be16(response.bytes + 8) == 12);
	assert(get_be16(response.bytes + 10) == 4);
	assert(get_be16(response.bytes + 12) == C_ONU_G);
	assert(get_be16(response.bytes + 14) == 0);
	assert(get_be16(response.bytes + 16) == ATTR_BIT(1));
	assert(!memcmp(response.bytes + 18, "ABCD", 4));
	next.mask = 1;
	response = mib_dispatch(&mib, &next);
	assert(response.len == 10 && get_be16(response.bytes + 8) == 0);
	mib_free(&mib);
}

static void test_alarm_empty_wire_responses(void)
{
	struct omci_mib mib = {0};
	mib.entities = calloc(OMCI_MAX_ENTITIES, sizeof(*mib.entities));
	assert(mib.entities);
	mib_init(&mib, NULL);
	struct omci_request alarms = {.class_id = C_ONU_DATA,
				      .entity_id = 0,
				      .action = OMCI_GET_ALL_ALARMS};
	struct omci_response response = mib_dispatch(&mib, &alarms);
	assert(!response.result_valid && response.len == OMCI_BASELINE);
	assert(response.bytes[8] == 0 && response.bytes[9] == 0);
	alarms.extended = true;
	response = mib_dispatch(&mib, &alarms);
	assert(!response.result_valid && response.len == 12);
	assert(get_be16(response.bytes + 8) == 2 && response.bytes[10] == 0 &&
	       response.bytes[11] == 0);

	struct omci_request next = {.class_id = C_ONU_DATA,
				    .entity_id = 0,
				    .action = OMCI_GET_ALL_ALARMS_NEXT};
	response = mib_dispatch(&mib, &next);
	assert(!response.result_valid && response.len == OMCI_BASELINE);
	for (size_t i = 8; i < 42; i++)
		assert(response.bytes[i] == 0);
	next.extended = true;
	response = mib_dispatch(&mib, &next);
	assert(!response.result_valid && response.len == 10 &&
	       get_be16(response.bytes + 8) == 0);
	mib_free(&mib);
}

static void test_table_row_tombstones(void)
{
	const struct {
		uint16_t class_id;
		uint8_t attribute;
		size_t rowlen;
	} cases[] = {
	    {C_MC_IWTP, 9, 12},
	    {171, 6, 16},
	    {C_MC_PROFILE, 7, 24},
	};
	const uint8_t actions[] = {OMCI_SET, OMCI_SET_TABLE};
	for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
		for (size_t a = 0; a < sizeof(actions); a++) {
			struct omci_mib mib = {0};
			mib.entities =
			    calloc(OMCI_MAX_ENTITIES, sizeof(*mib.entities));
			assert(mib.entities);
			struct omci_entity *e = entity_new(
			    &mib, cases[c].class_id, 0x3000 + c, true);
			assert(e);
			seed_schema_entity(e, cases[c].class_id);
			assert(e->attrs[cases[c].attribute].table &&
			       e->attrs[cases[c].attribute].rowlen ==
				   cases[c].rowlen);
			uint8_t row[24] = {0, 0, 0, 0, 0, 0, 0, 0};
			row[7] = (uint8_t)(c + 1);
			memset(row + 8, 0x5a, cases[c].rowlen - 8);
			row[8] = 0xff; /* A mixed suffix is data, even when its
					  first byte is ff. */
			uint16_t mask = ATTR_BIT(cases[c].attribute);
			struct omci_request request = {
			    .class_id = cases[c].class_id,
			    .entity_id = (uint16_t)(0x3000 + c),
			    .action = actions[a],
			    .mask = mask,
			    .content = row,
			    .content_len = cases[c].rowlen};
			assert(mib_dispatch(&mib, &request).result ==
			       OMCI_R_OK);
			struct omci_attr *table = &e->attrs[cases[c].attribute];
			assert(table->nrows == 1 &&
			       table->rows[0].len == cases[c].rowlen);
			assert(
			    !memcmp(table->rows[0].data, row, cases[c].rowlen));

			memset(row + 8, 0xff, cases[c].rowlen - 8);
			assert(mib_dispatch(&mib, &request).result ==
			       OMCI_R_OK);
			assert(table->nrows == 0);
			mib_free(&mib);
		}
	}
}

static void test_all_vlan_summary_requires_unicast(void)
{
	int alloc = 0, gem = 0;
	bool all_vlans = true;
	summarize_paths(NULL, 0, &alloc, &gem, &all_vlans);
	assert(alloc == -1 && gem == -1 && !all_vlans);
	const struct data_path multicast[] = {
	    {0xffff, 0x101, POND_VLAN_ANY, 0xff, true}};
	summarize_paths(multicast, 1, &alloc, &gem, &all_vlans);
	assert(alloc == -1 && gem == -1 && !all_vlans);
	const struct data_path wildcard[] = {
	    {7, 0x102, POND_VLAN_ANY, 0xff, false}};
	summarize_paths(wildcard, 1, &alloc, &gem, &all_vlans);
	assert(alloc == 7 && gem == 0x102 && all_vlans);
	const struct data_path concrete[] = {{8, 0x103, 100, 0x04, false}};
	summarize_paths(concrete, 1, &alloc, &gem, &all_vlans);
	assert(alloc == 8 && gem == 0x103 && !all_vlans);
	const struct data_path mixed[] = {
	    {0xffff, 0x101, POND_VLAN_ANY, 0xff, true},
	    {9, 0x104, POND_VLAN_ANY, 0xff, false},
	};
	summarize_paths(mixed, 2, &alloc, &gem, &all_vlans);
	assert(alloc == 9 && gem == 0x104 && all_vlans);
}

static void test_class332_step_failures_reject_set(void)
{
	struct omci_mib mib = {0};
	mib.entities = calloc(OMCI_MAX_ENTITIES, sizeof(*mib.entities));
	assert(mib.entities);
	mib_init(&mib, NULL);
	struct packet_socket sock = {.fd = -1};
	struct omci_entity *data = entity_find(&mib, C_ONU_DATA, 0);
	assert(data);
	uint8_t initial_sync = data->attrs[1].value[0];
	uint8_t enabled = 1;
	struct omci_request step1 = {.class_id = C_SECURITY,
				     .entity_id = 0,
				     .action = OMCI_SET,
				     .mask = ATTR_BIT(3),
				     .content = &enabled,
				     .content_len = 1};
	struct omci_response response =
	    process_omci_request(&mib, &sock, &step1);
	assert(response.result == R_ATTR && response.bytes[8] == R_ATTR);
	assert(entity_find(&mib, C_SECURITY, 0)->attrs[3].value[0] == 1);
	assert(data->attrs[1].value[0] == initial_sync);
	struct omci_request step2 = {.class_id = C_SECURITY,
				     .entity_id = 0,
				     .action = OMCI_SET,
				     .mask = ATTR_BIT(8),
				     .content = &enabled,
				     .content_len = 1};
	response = process_omci_request(&mib, &sock, &step2);
	assert(response.result == R_ATTR && response.bytes[8] == R_ATTR);
	assert(data->attrs[1].value[0] == initial_sync);

	uint8_t invalid_control[18] = {3};
	struct omci_request invalid_step = {.class_id = C_SECURITY,
					    .entity_id = 0,
					    .action = OMCI_SET,
					    .mask = ATTR_BIT(11),
					    .content = invalid_control,
					    .content_len =
						sizeof(invalid_control)};
	response = mib_dispatch(&mib, &invalid_step);
	assert(response.result == R_ATTR && response.bytes[8] == R_ATTR);
	mib_free(&mib);
}

static void class332_reference_cmac(const uint8_t *olt, const uint8_t *onu,
				    size_t count, bool versioned,
				    bool onu_first, const uint8_t *identity,
				    size_t identity_len, uint8_t out[16])
{
	static const uint8_t test_psk[16] = {1, 2,  3,	4,  5,	6,  7,	8,
					     9, 10, 11, 12, 13, 14, 15, 0};
	uint8_t message[1 + 64 * 32 + 16];
	size_t offset = 0;
	assert(count > 0 && count <= 64 && identity_len <= 16);
	if (versioned)
		message[offset++] = 1;
	const uint8_t *first = onu_first ? onu : olt;
	const uint8_t *second = onu_first ? olt : onu;
	memcpy(message + offset, first, count * 16);
	offset += count * 16;
	memcpy(message + offset, second, count * 16);
	offset += count * 16;
	if (identity_len) {
		memcpy(message + offset, identity, identity_len);
		offset += identity_len;
	}
	assert(pond_cmac(test_psk, message, offset, out) == 0);
}

static void exercise_class332_successful_session(bool key_path_exists)
{
	struct omci_mib mib = {0};
	mib.entities = calloc(OMCI_MAX_ENTITIES, sizeof(*mib.entities));
	assert(mib.entities);
	memcpy(mib.serial,
	       (uint8_t[]){0x41, 0x4e, 0x37, 0x35, 0x38, 0x31, 0x12, 0x34}, 8);
	mib_init(&mib, NULL);
	struct packet_socket sock = {.fd = -1};
	char key_path[] = "/tmp/pond-class332-key-XXXXXX";
	int fd = mkstemp(key_path);
	assert(fd >= 0 && close(fd) == 0);
	if (!key_path_exists)
		assert(unlink(key_path) == 0);
	snprintf(mib.msk_path, sizeof(mib.msk_path), "%s", key_path);

	/* Exercise more than the old eight-row C limit and preserve table
	 * order. */
	for (uint8_t row = 1; row <= 9; row++) {
		uint8_t challenge[17] = {row};
		for (size_t i = 0; i < 16; i++)
			challenge[i + 1] = (uint8_t)(row * 17 + i * 29);
		struct omci_request set_olt = {.class_id = C_SECURITY,
					       .entity_id = 0,
					       .action = OMCI_SET,
					       .mask = ATTR_BIT(2),
					       .content = challenge,
					       .content_len =
						   sizeof(challenge)};
		assert(process_omci_request(&mib, &sock, &set_olt).result ==
		       OMCI_R_OK);
	}

	uint8_t enabled = 1;
	struct omci_request step1 = {.class_id = C_SECURITY,
				     .entity_id = 0,
				     .action = OMCI_SET,
				     .mask = ATTR_BIT(3),
				     .content = &enabled,
				     .content_len = 1};
	struct omci_response response =
	    process_omci_request(&mib, &sock, &step1);
	assert(response.result == OMCI_R_OK);
	struct omci_entity *security = entity_find(&mib, C_SECURITY, 0);
	assert(security && security->attrs[2].nrows == 9 &&
	       security->attrs[5].nrows == 9 && security->attrs[6].nrows == 1);
	uint8_t olt[9 * 16], onu[9 * 16], zero_identity[8] = {0};
	for (size_t i = 0; i < 9; i++) {
		assert(security->attrs[2].rows[i].key[0] == i + 1);
		assert(security->attrs[5].rows[i].key[0] == i + 1);
		assert(security->attrs[2].rows[i].len == 17);
		assert(security->attrs[5].rows[i].len == 16);
		memcpy(olt + i * 16, security->attrs[2].rows[i].data + 1, 16);
		memcpy(onu + i * 16, security->attrs[5].rows[i].data, 16);
	}
	uint8_t step1_expected[16];
	class332_reference_cmac(olt, onu, 9, true, false, zero_identity,
				sizeof(zero_identity), step1_expected);
	assert(security->attrs[6].rows[0].key[0] == 1 &&
	       security->attrs[6].rows[0].len == 16 &&
	       !memcmp(security->attrs[6].rows[0].data, step1_expected, 16));
	assert(mib.avc_count == 2 && mib.avcs[0].index == 5 &&
	       mib.avcs[0].len == 4 && mib.avcs[0].bytes[0] == 0 &&
	       mib.avcs[0].bytes[1] == 0 && mib.avcs[0].bytes[2] == 0 &&
	       mib.avcs[0].bytes[3] == 9 * 16 && mib.avcs[1].index == 6 &&
	       mib.avcs[1].len == 4 && mib.avcs[1].bytes[3] == 16);
	/* The production loop drains queued AVCs after sending the Set
	 * response. */
	mib.avc_count = 0;

	uint8_t olt_result[17] = {1}, step2_expected[16];
	class332_reference_cmac(olt, onu, 9, true, true, mib.serial,
				sizeof(mib.serial), step2_expected);
	memcpy(olt_result + 1, step2_expected, sizeof(step2_expected));
	struct omci_request set_olt_result = {.class_id = C_SECURITY,
					      .entity_id = 0,
					      .action = OMCI_SET,
					      .mask = ATTR_BIT(7),
					      .content = olt_result,
					      .content_len =
						  sizeof(olt_result)};
	assert(process_omci_request(&mib, &sock, &set_olt_result).result ==
	       OMCI_R_OK);

	struct omci_request step2 = {.class_id = C_SECURITY,
				     .entity_id = 0,
				     .action = OMCI_SET,
				     .mask = ATTR_BIT(8),
				     .content = &enabled,
				     .content_len = 1};
	response = process_omci_request(&mib, &sock, &step2);
	assert(response.result == OMCI_R_OK);
	uint8_t expected_msk[16], expected_name[16];
	static const uint8_t name_identity[16] = {
	    0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93,
	    0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93};
	class332_reference_cmac(olt, onu, 9, false, false, NULL, 0,
				expected_msk);
	class332_reference_cmac(olt, onu, 9, false, false, name_identity,
				sizeof(name_identity), expected_name);
	assert(!memcmp(security->attrs[10].value, expected_name, 16));
	assert(!mib.pending_key &&
	       security->attrs[9].value[0] == (key_path_exists ? 3 : 4));
	assert(mib.avc_count == 1 && mib.avcs[0].index == 9 &&
	       mib.avcs[0].len == 1 &&
	       mib.avcs[0].bytes[0] == (key_path_exists ? 3 : 4));

	if (key_path_exists) {
		static const char hex[] = "0123456789abcdef";
		char expected_text[34], actual_text[34];
		for (size_t i = 0; i < 16; i++) {
			expected_text[2 * i] = hex[expected_msk[i] >> 4];
			expected_text[2 * i + 1] = hex[expected_msk[i] & 0x0f];
		}
		expected_text[32] = '\n';
		fd = open(key_path, O_RDONLY);
		assert(fd >= 0);
		ssize_t n = read(fd, actual_text, sizeof(actual_text));
		assert(n == 33 && close(fd) == 0);
		assert(!memcmp(actual_text, expected_text, 33));
		assert(unlink(key_path) == 0);
	} else {
		assert(access(key_path, F_OK) != 0);
	}
	mib_free(&mib);
}

static void test_class332_successful_multiround_and_key_install(void)
{
	exercise_class332_successful_session(true);
	exercise_class332_successful_session(false);
}

static void test_ctc_vlan_tlv(void)
{
	struct oam_config config = {0};
	memcpy(config.oui, (uint8_t[]){0x11, 0x11, 0x11}, 3);
	struct ctc_session ctc = {
	    .version = 0x30, .vlan_object = -1, .vlan_mode = -1};
	struct pond_control control = {0};
	assert(pthread_mutex_init(&control.lock, NULL) == 0);
	const uint8_t request[] = {
	    B1,	  0x00, PORT_LEAF, 0x01, 0x04, BR_EXT_ATTR, 0x00, LEAF_VLAN,
	    0x05, 0x02, 0x00,	   0x00, 0x00, 100,	    0x00,
	};
	struct obuf reply = {0};
	ctc_variables(&ctc, &config, (uint8_t[6]){0}, CTC_SET, request,
		      sizeof(request), &reply, &control);
	assert(ctc.vlan_object == 4 && ctc.vlan_mode == 2);
	assert(ctc.vlan_len == 5 && !memcmp(ctc.raw_vlan, request + 9, 5));
	assert(reply.n == 14 && reply.b[12] == SET_OK && reply.b[13] == 0);
	update_vlan_status(&ctc, &control);
	assert(control.vlan_object == 4 && control.vlan_mode == 2);
	assert(control.vlan_count == 1 && control.vlan_ids[0] == 100);
	pthread_mutex_destroy(&control.lock);
}

static void test_partial_status_reports_unsupported_fields(void)
{
	struct pond_control control = {0};
	snprintf(control.protocol, sizeof(control.protocol), "omci");
	snprintf(control.interface, sizeof(control.interface), "lo");
	snprintf(control.backend_state, sizeof(control.backend_state),
		 "waiting-for-gem");
	assert(pthread_mutex_init(&control.lock, NULL) == 0);
	int sockets[2];
	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
	assert(write(sockets[1], "STATUS 1\n", 9) == 9);
	serve_client(sockets[0], &control);
	char json[4096] = {0};
	ssize_t n = read(sockets[1], json, sizeof(json) - 1);
	assert(n > 0);
	json[n] = 0;
	assert(strstr(json, "\"parity\":\"partial\""));
	assert(strstr(json, "\"tcont_count\":null"));
	assert(strstr(json, "\"last_transaction\":null"));
	assert(strstr(json, "\"unsupported_fields\""));
	close(sockets[0]);
	close(sockets[1]);
	pthread_mutex_destroy(&control.lock);
}

static void test_omci_status_transaction_and_events(void)
{
	struct pond_control control = {0};
	snprintf(control.protocol, sizeof(control.protocol), "omci");
	snprintf(control.interface, sizeof(control.interface), "lo");
	assert(pthread_mutex_init(&control.lock, NULL) == 0);
	pond_control_omci_started(&control);

	struct omci_request request = {.tci = 0x1234,
				       .class_id = C_ONU_DATA,
				       .entity_id = 0,
				       .action = OMCI_UPLOAD_NEXT,
				       .mask = 2};
	pond_control_omci_rx(&control, request.tci, request.action,
			     request.class_id, request.entity_id, request.mask,
			     true);
	char status[4096];
	assert(control_query(&control, "STATUS 1\n", status, sizeof(status)) >
	       0);
	assert(strstr(status, "\"rx_messages\":1"));
	assert(strstr(
	    status,
	    "\"last_transaction\":{\"tci\":4660,\"action\":14,\"class_id\":2,"
	    "\"entity_id\":0,\"attribute_mask\":2,\"result\":null}"));

	struct omci_response response = response_result(&request, R_PARAM);
	assert(response.result_valid && response.result == R_PARAM);
	pond_control_omci_tx(&control, request.tci, request.action,
			     request.class_id, request.entity_id, request.mask,
			     response.result_valid, (uint8_t)response.result,
			     false);
	pond_control_omci_rx(&control, request.tci, request.action,
			     request.class_id, request.entity_id, request.mask,
			     true);
	pond_control_omci_tx(&control, request.tci, request.action,
			     request.class_id, request.entity_id, request.mask,
			     response.result_valid, (uint8_t)response.result,
			     true);
	assert(control_query(&control, "STATUS 1\n", status, sizeof(status)) >
	       0);
	assert(strstr(status, "\"rx_messages\":2"));
	assert(strstr(status, "\"tx_messages\":2"));
	assert(strstr(
	    status,
	    "\"last_transaction\":{\"tci\":4660,\"action\":14,\"class_id\":2,"
	    "\"entity_id\":0,\"attribute_mask\":2,\"result\":3}"));

	uint8_t auth_status = 4;
	struct omci_request auth = {.tci = 0x5678,
				    .class_id = C_CTC_LOID,
				    .entity_id = 0,
				    .action = OMCI_SET,
				    .mask = ATTR_BIT(4),
				    .content = &auth_status,
				    .content_len = 1};
	pond_control_omci_rx(&control, auth.tci, auth.action, auth.class_id,
			     auth.entity_id, auth.mask, false);
	pond_control_omci_auth(&control, auth_status,
			       ctc_authentication_status_name(auth_status));
	struct omci_response auth_response = response_result(&auth, OMCI_R_OK);
	pond_control_omci_tx(&control, auth.tci, auth.action, auth.class_id,
			     auth.entity_id, auth.mask,
			     auth_response.result_valid,
			     (uint8_t)auth_response.result, false);
	auth_status = 9;
	pond_control_omci_rx(&control, auth.tci, auth.action, auth.class_id,
			     auth.entity_id, auth.mask, false);
	pond_control_omci_auth(&control, auth_status,
			       ctc_authentication_status_name(auth_status));
	auth_response = response_result(&auth, OMCI_R_OK);
	pond_control_omci_tx(&control, auth.tci, auth.action, auth.class_id,
			     auth.entity_id, auth.mask,
			     auth_response.result_valid,
			     (uint8_t)auth_response.result, false);
	assert(control_query(&control, "STATUS 1\n", status, sizeof(status)) >
	       0);
	assert(strstr(status, "\"rx_messages\":4"));
	assert(strstr(status, "\"tx_messages\":4"));
	assert(strstr(
	    status,
	    "\"last_transaction\":{\"tci\":22136,\"action\":8,\"class_id\":"
	    "65530,\"entity_id\":0,\"attribute_mask\":4096,\"result\":0}"));
	assert(strstr(status, "\"authentication_status\":9"));
	assert(
	    strstr(status, "\"authentication_meaning\":\"reserved-status\""));
	assert(!strstr(status, "\"last_transaction\":null"));

	char events[8192];
	assert(control_query(&control, "EVENTS 1 0\n", events, sizeof(events)) >
	       0);
	assert(strstr(events, "\"sequence\":1,") &&
	       strstr(events, "\"kind\":\"lifecycle\""));
	assert(
	    strstr(events, "\"kind\":\"rx\",\"message\":\"tci=0x1234 "
			   "action=0x0e class=2 entity=0 sequence=0x0002\""));
	assert(strstr(events,
		      "\"kind\":\"tx\",\"message\":\"tci=0x1234 action=0x0e "
		      "class=2 entity=0 result=0x03 retransmission=false\""));
	assert(strstr(events,
		      "\"kind\":\"tx\",\"message\":\"tci=0x1234 action=0x0e "
		      "class=2 entity=0 result=0x03 retransmission=true\""));
	assert(strstr(events, "\"kind\":\"authentication\",\"message\":"
			      "\"status=4 meaning=loid-conflict\""));
	assert(strstr(events, "\"kind\":\"authentication\",\"message\":"
			      "\"status=9 meaning=reserved-status\""));
	char replay[4096];
	assert(control_query(&control, "EVENTS 1 3\n", replay, sizeof(replay)) >
	       0);
	assert(!strncmp(replay, "{\"sequence\":4,", 14));
	assert(strstr(replay, "\"sequence\":5,"));

	struct omci_response no_result = response_no_result(&request, NULL, 0);
	assert(!no_result.result_valid);
	pthread_mutex_destroy(&control.lock);
}

struct control_query_server {
	int fd;
	struct pond_control *control;
};

static void *control_query_serve(void *arg)
{
	struct control_query_server *server = arg;
	serve_client(server->fd, server->control);
	shutdown(server->fd, SHUT_WR);
	close(server->fd);
	return NULL;
}

static size_t control_query(struct pond_control *control, const char *request,
			    char *response, size_t capacity)
{
	int sockets[2];
	assert(capacity > 1 &&
	       socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
	size_t request_len = strlen(request);
	assert(write(sockets[1], request, request_len) == (ssize_t)request_len);
	assert(shutdown(sockets[1], SHUT_WR) == 0);
	struct control_query_server server = {.fd = sockets[0],
					      .control = control};
	pthread_t thread;
	assert(pthread_create(&thread, NULL, control_query_serve, &server) ==
	       0);
	size_t used = 0;
	for (;;) {
		ssize_t n =
		    read(sockets[1], response + used, capacity - used - 1);
		if (n == 0)
			break;
		assert(n > 0 && used + (size_t)n < capacity);
		used += (size_t)n;
	}
	response[used] = 0;
	assert(pthread_join(thread, NULL) == 0);
	close(sockets[1]);
	return used;
}

static void test_oam_status_escapes_discovery_state(void)
{
	struct pond_control control = {0};
	snprintf(control.protocol, sizeof(control.protocol), "oam");
	snprintf(control.interface, sizeof(control.interface), "lo");
	snprintf(control.operator, sizeof(control.operator), "ctc");
	snprintf(control.discovery_state, sizeof(control.discovery_state),
		 "ready\"now");
	assert(pthread_mutex_init(&control.lock, NULL) == 0);
	char json[4096];
	assert(control_query(&control, "STATUS 1\n", json, sizeof(json)) > 0);
	assert(strstr(json, "\"ctc_discovery_state\":\"ready\\\"now\""));
	pthread_mutex_destroy(&control.lock);
}

static void test_event_replay_is_chronological_after_rollover(void)
{
	struct pond_control control = {0};
	snprintf(control.protocol, sizeof(control.protocol), "omci");
	assert(pthread_mutex_init(&control.lock, NULL) == 0);
	for (unsigned i = 1; i <= POND_EVENT_CAPACITY + 1; i++) {
		char message[32];
		snprintf(message, sizeof(message), "event-%u", i);
		pond_control_event(&control, "test", message);
	}
	char events[65536];
	size_t length =
	    control_query(&control, "EVENTS 1 1\n", events, sizeof(events));
	assert(length > 0 && !strncmp(events, "{\"sequence\":2,", 14));
	size_t lines = 0;
	for (size_t i = 0; i < length; i++)
		if (events[i] == '\n')
			lines++;
	assert(lines == POND_EVENT_CAPACITY);
	char *last = strrchr(events, '\n');
	assert(last);
	char *last_line = last == events ? last : last - 1;
	while (last_line > events && last_line[-1] != '\n')
		last_line--;
	assert(strstr(last_line, "\"sequence\":257,"));
	pthread_mutex_destroy(&control.lock);
}

static void test_cmac_vector(void)
{
	const uint8_t key[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae,
				 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88,
				 0x09, 0xcf, 0x4f, 0x3c};
	const uint8_t expected[16] = {0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59,
				      0x37, 0x28, 0x7f, 0xa3, 0x7d, 0x12,
				      0x9b, 0x75, 0x67, 0x46};
	uint8_t result[16];
	assert(pond_cmac(key, NULL, 0, result) == 0);
	assert(!memcmp(result, expected, sizeof(expected)));
}

static void test_oam_service_without_authentication(void)
{
	struct oam_config config = {.operator= "ctc" };
	struct ctc_session ctc = {.state = 2, .auth = 0};
	/* The live OLT completes discovery but never requests LOID auth. */
	assert(!oam_service_ready(&config, &ctc, false));
	assert(oam_service_ready(&config, &ctc, true));
	/* OLT need not repeat CTC discovery after an agent-only restart. */
	ctc.state = 0;
	assert(oam_service_ready(&config, &ctc, true));
	ctc.state = 1;
	assert(!oam_service_ready(&config, &ctc, false));
	ctc.state = 2;
	strcpy(config.loid, "configured-loid");
	assert(!oam_service_ready(&config, &ctc, false));
	assert(!oam_service_ready(&config, &ctc, true));
	ctc.auth = 1;
	assert(!oam_service_ready(&config, &ctc, false));
	assert(!oam_service_ready(&config, &ctc, true));
	ctc.auth = 2;
	assert(oam_service_ready(&config, &ctc, false));
	ctc.state = 0;
	assert(!oam_service_ready(&config, &ctc, false));
	ctc.state = 2;
	ctc.auth = 3;
	config.loid[0] = '\0';
	assert(!oam_service_ready(&config, &ctc, false));
	assert(!oam_service_ready(&config, &ctc, true));
	strcpy(config.operator, "ieee");
	assert(!oam_service_ready(&config, &ctc, false));
	assert(oam_service_ready(&config, &ctc, true));
}

int main(void)
{
	test_oam_service_without_authentication();
	test_config_and_defaults();
	test_config_field_bounds();
	test_single_gem_reconciliation();
	test_oam_response_bounds();
	test_omci_wire_codec();
	test_declared_omci_schema_and_actions();
	test_create_retry_compares_current_entity();
	test_extended_get_next_layout();
	test_extended_mib_upload_next_layout();
	test_alarm_empty_wire_responses();
	test_table_row_tombstones();
	test_all_vlan_summary_requires_unicast();
	test_class332_step_failures_reject_set();
	test_class332_successful_multiround_and_key_install();
	test_ctc_vlan_tlv();
	test_partial_status_reports_unsupported_fields();
	test_omci_status_transaction_and_events();
	test_oam_status_escapes_discovery_state();
	test_event_replay_is_chronological_after_rollover();
	test_cmac_vector();
	puts("host smoke tests: OAM readiness without LOID and authentication "
	     "gates, UCI field bounds, OAM response bounds, single-GEM "
	     "reconciliation, config/defaults, OMCI codec/schema/actions, "
	     "Create retries, extended Get-Next/Upload-Next, empty alarm "
	     "responses, mixed table rows, all-VLAN summary, Class 332 errors "
	     "and nine-row authentication/key-install success/failure, CTC "
	     "VLAN TLV, OMCI transaction/events, OAM JSON, event rollover, "
	     "partial status, AES-CMAC passed");
	return 0;
}
