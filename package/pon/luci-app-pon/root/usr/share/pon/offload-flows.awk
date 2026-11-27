# SPDX-License-Identifier: GPL-2.0-only
# One debugfs snapshot supplies both totals and at most 100 flow rows.
function quote(value, result, i, ch) {
	result = "\""
	for (i = 1; i <= length(value); i++) {
		ch = substr(value, i, 1)
		if (ch == "\\" || ch == "\"") result = result "\\" ch
		else if (ch == "\t") result = result "\\t"
		else if (ch == "\r") result = result "\\r"
		else result = result ch
	}
	return result "\""
}
function hexval(str, val, i, ch, pos) {
	val = 0
	str = tolower(str)
	for (i = 1; i <= length(str); i++) {
		ch = substr(str, i, 1)
		pos = index("0123456789abcdef", ch)
		if (!pos) return -1
		val = val * 16 + (pos - 1)
	}
	return val
}
$1 ~ /^[0-9a-fA-F]+$/ && ($2 == "BND" || $2 == "UNB" || $2 == "FIN") {
	state[$2]++
	total++
	idx = hexval($1)
	ppe = (idx >= 0 && idx < 8192) ? "PPE1" : "PPE2"
	if ($2 == "BND") {
		ppe_bound[ppe]++
		if ($3 == "IPv4") bound_family["IPv4"]++
		else if ($3 == "IPv6") bound_family["IPv6"]++
	}
	delete field
	for (i = 3; i <= NF; i++) {
		pos = index($i, "=")
		if (pos) field[substr($i, 1, pos - 1)] = substr($i, pos + 1)
	}
	packets += field["packets"] + 0
	bytes += field["bytes"] + 0
	# Keep bound rows first without retaining the entire hardware table.
	group = $2 == "BND" ? 0 : 1
	if (count[group] >= 100) next
	type = $3
	if ($3 == "IPv4" || $3 == "IPv6") type = type " " $4
	row = "{\"index\":" quote($1) ",\"ppe\":" quote(ppe) ",\"state\":" quote($2) ",\"type\":" quote(type)
	row = row ",\"original\":" quote(field["orig"]) ",\"translated\":" quote(field["new"])
	row = row ",\"ethernet\":" quote(field["eth"]) ",\"vlan\":" quote(field["vlan"])
	row = row ",\"packets\":" quote(field["packets"]) ",\"bytes\":" quote(field["bytes"]) "}"
	rows[group, ++count[group]] = row
}
END {
	printf "{\"ppe_bound_entries\":\"%.0f\",\"ppe_unbound_entries\":\"%.0f\",\"ppe_fin_entries\":\"%.0f\",", state["BND"], state["UNB"], state["FIN"]
	printf "\"ppe1_bound_entries\":\"%.0f\",\"ppe2_bound_entries\":\"%.0f\",", ppe_bound["PPE1"], ppe_bound["PPE2"]
	printf "\"ppe_bound_ipv4\":\"%.0f\",\"ppe_bound_ipv6\":\"%.0f\",", bound_family["IPv4"], bound_family["IPv6"]
	printf "\"ppe_packets\":\"%.0f\",\"ppe_bytes\":\"%.0f\",\"ppe_total_entries\":%.0f,\"flows\":[", packets, bytes, total
	shown = 0
	for (group = 0; group < 2; group++) {
		for (i = 1; i <= count[group] && shown < 100; i++) {
			printf "%s%s", shown ? "," : "", rows[group, i]
			shown++
		}
	}
	printf "],\"ppe_truncated\":%s}\n", (total > shown ? "true" : "false")
}
