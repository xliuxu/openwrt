/* SPDX-License-Identifier: GPL-2.0-only */
#include "pond.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int pond_run_daemon(const char *line, const char *override_mode)
{
	struct pond_config *cfg = calloc(1, sizeof(*cfg));
	if (!cfg) {
		perror("airoha-pond: calloc");
		return 1;
	}
	char err[256];
	const char *path = getenv("POND_CONFIG_PATH");
	if (!path || !*path)
		path = "/etc/config/pon";
	if (pond_config_load(path, cfg, err, sizeof(err))) {
		fprintf(stderr, "airoha-pond: %s\n", err);
		free(cfg);
		return 1;
	}
	const struct pond_section *xpon =
	    pond_config_section(cfg, "xpon", line);
	if (!xpon) {
		fprintf(stderr,
			"airoha-pond: xpon section '%s' was not found\n", line);
		free(cfg);
		return 1;
	}
	const char *mode = override_mode && *override_mode
			       ? override_mode
			       : pond_option(xpon, "mode");
	if (!mode)
		mode = "";
	const char *kind = !strncmp(mode, "epon-", 5) ? "oam" : "omci";
	const struct pond_section *section =
	    pond_config_linked(cfg, kind, line);
	if (!section) {
		fprintf(
		    stderr,
		    "airoha-pond: UCI %s section for line '%s' was not found\n",
		    kind, line);
		free(cfg);
		return 1;
	}
	const char *iface = pond_option(section, "device");
	if (!iface || !*iface) {
		fprintf(stderr,
			"airoha-pond: %s section has no device option\n", kind);
		free(cfg);
		return 1;
	}
	struct pond_control control;
	memset(&control, 0, sizeof(control));
	pthread_mutex_init(&control.lock, NULL);
	snprintf(control.line, sizeof(control.line), "%s", line);
	snprintf(control.interface, sizeof(control.interface), "%s", iface);
	snprintf(control.protocol, sizeof(control.protocol), "%s", kind);
	snprintf(control.operator, sizeof(control.operator), "%s",
		 !strcmp(kind, "oam") ? (pond_option(section, "operator")
					     ? pond_option(section, "operator")
					     : "ctc")
				      : "");
	control.enhanced_security =
	    !strcmp(kind, "omci") &&
	    !(pond_option(section, "disable_enhanced_security") &&
	      !strcmp(pond_option(section, "disable_enhanced_security"), "1"));
	const char *loid = pond_option(section, "loid");
	control.loid_configured = loid && *loid;
	control.authentication_status = -1;
	control.selected_version = -1;
	control.authentication_failure = -1;
	control.last_code = -1;
	control.vlan_object = -1;
	control.vlan_mode = -1;
	control.active_alloc_id = -1;
	control.active_gem_id = -1;
	snprintf(control.backend_state, sizeof(control.backend_state),
		 "waiting-for-gem");
	snprintf(control.authentication_meaning,
		 sizeof(control.authentication_meaning), "not-authenticated");
	snprintf(control.discovery_state, sizeof(control.discovery_state),
		 "passive-wait");
	char sock[108];
	int n =
	    snprintf(sock, sizeof(sock), "/var/run/airoha-pond.%s.sock", line);
	if (n < 0 || (size_t)n >= sizeof(sock)) {
		fprintf(
		    stderr,
		    "airoha-pond: line name is too long for control socket\n");
		free(cfg);
		return 1;
	}
	int result = !strcmp(kind, "omci")
			 ? pond_run_omci(section, iface, sock, &control)
			 : pond_run_oam(section, iface, sock, &control);
	free(cfg);
	return result ? 1 : 0;
}
