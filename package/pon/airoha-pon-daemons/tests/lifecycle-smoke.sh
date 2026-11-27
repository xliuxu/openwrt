#!/bin/sh
set -eu

SOURCE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SOURCE_DIR/../../.." && pwd)
ROOT=$(mktemp -d "${TMPDIR:-/tmp}/pond-lifecycle.XXXXXX")
RUNNER_PID=
cleanup() {
	if [ -n "$RUNNER_PID" ]; then
		kill -TERM "$RUNNER_PID" 2>/dev/null || :
		wait "$RUNNER_PID" 2>/dev/null || :
	fi
	rm -rf "$ROOT"
}
trap cleanup EXIT HUP INT TERM

mkdir -p "$ROOT/bin" "$ROOT/run" "$ROOT/sys/class/net/pon0/xpon" \
	"$ROOT/sys/class/net/pon1/xpon"
TRACE="$ROOT/trace"
PROCD_TRACE="$ROOT/procd-trace"
export ROOT TRACE PROCD_TRACE
: >"$TRACE"
: >"$PROCD_TRACE"

cat >"$ROOT/functions.sh" <<'EOF'
config_load() { :; }

config_get() {
	variable=$1
	section=$2
	option=$3
	fixture_value=
	case "$section.$option" in
		line0.enabled) fixture_value=${LINE0_ENABLED:-1} ;;
		line1.enabled) fixture_value=${LINE1_ENABLED:-1} ;;
		line0.device) fixture_value=pon0 ;;
		line0.mode) fixture_value=${LINE0_MODE:-} ;;
		line0.serial_number) fixture_value=${LINE0_SERIAL:-} ;;
		line0.registration_id) fixture_value=${LINE0_REGISTRATION:-} ;;
		line1.device) fixture_value=pon1 ;;
		line1.mode) fixture_value=${LINE1_MODE-epon-10g-1g} ;;
		line1.serial_number) fixture_value=${LINE1_SERIAL:-} ;;
		line1.registration_id) fixture_value=${LINE1_REGISTRATION:-} ;;
		omci0.line) fixture_value=line0 ;;
		omci0.device) fixture_value=omci0 ;;
		oam0.line) fixture_value=line0 ;;
		oam0.device) fixture_value=oam0 ;;
		omci1.line) fixture_value=line1 ;;
		omci1.device) fixture_value=omci1 ;;
		oam1.line) fixture_value=line1 ;;
		oam1.device) fixture_value=oam1 ;;
	esac
	eval "$variable=\$fixture_value"
}

config_get_bool() { config_get "$@"; }

config_foreach() {
	callback=$1
	type=$2
	case "$type" in
		xpon) sections="${PON_XPON_SECTIONS:-line0 line1}" ;;
		omci) sections="${PON_OMCI_SECTIONS:-omci0 omci1}" ;;
		oam) sections="${PON_OAM_SECTIONS:-oam0 oam1}" ;;
		*) return 1 ;;
	esac
	for section in $sections; do
		"$callback" "$section"
	done
}
EOF

cat >"$ROOT/bin/ponctl" <<'EOF'
#!/bin/sh
{
	printf 'ponctl'
	for argument do printf ' <%s>' "$argument"; done
	printf '\n'
} >>"$TRACE"
device=$2
case "$3:$4" in
	mode:show)
		mode_output=$(printf 'configured=%s\nactive=none' "$(cat "$ROOT/$device-mode")")
		printf 'ponctl-output:%s\n' "$mode_output" >>"$TRACE"
		printf '%s\n' "$mode_output"
		;;
	mode:set)
		printf '%s\n' "$5" >"$ROOT/$device-mode"
		;;
esac
EOF

cat >"$ROOT/bin/ip" <<'EOF'
#!/bin/sh
if [ "$1" = link ] && [ "$2" = show ]; then
	device=$4
	if [ "$device" = "$EXPECTED_CONTROL" ]; then
		count_file="$ROOT/show-count"
		count=0
		[ ! -f "$count_file" ] || count=$(cat "$count_file")
		count=$((count + 1))
		printf '%s\n' "$count" >"$count_file"
		printf 'ip-show:%s:%s\n' "$device" "$count" >>"$TRACE"
		[ "$count" -gt "$FAIL_SHOWS" ]
	else
		printf 'ip-show:%s:other\n' "$device" >>"$TRACE"
	fi
	exit $?
fi
if [ "$1" = link ] && [ "$2" = set ]; then
	printf 'ip-set:%s:%s\n' "$3" "$4" >>"$TRACE"
	exit 0
fi
exit 2
EOF

cat >"$ROOT/bin/airoha-pond" <<'EOF'
#!/bin/sh
{
	printf 'daemon'
	for argument do printf ' <%s>' "$argument"; done
	printf '\n'
} >>"$TRACE"
trap 'exit 0' TERM INT
while :; do /bin/sleep 0.1; done
EOF

cat >"$ROOT/bin/sleep" <<'EOF'
#!/bin/sh
printf 'sleep:%s\n' "$1" >>"$TRACE"
[ "$1" != 5 ] || /bin/sleep 0.01
EOF

cat >"$ROOT/bin/logger" <<'EOF'
#!/bin/sh
printf 'logger:%s\n' "$*" >>"$TRACE"
EOF
chmod +x "$ROOT/bin/ponctl" "$ROOT/bin/ip" "$ROOT/bin/airoha-pond" \
	"$ROOT/bin/sleep" "$ROOT/bin/logger"
PATH="$ROOT/bin:$PATH"
export PATH

for device in pon0 pon1; do
	: >"$ROOT/sys/class/net/$device/xpon/serial_number"
	printf 'gpon\n' >"$ROOT/$device-mode"
done

materialize() {
	sed \
		-e "s|/lib/functions.sh|$ROOT/functions.sh|g" \
		-e "s|/usr/sbin/ponctl|$ROOT/bin/ponctl|g" \
		-e "s|/usr/sbin/airoha-pond|$ROOT/bin/airoha-pond|g" \
		-e "s|/sys/class/net|$ROOT/sys/class/net|g" \
		-e "s|/var/run|$ROOT/run|g" \
		"$1" >"$2"
	chmod +x "$2"
}

contains() {
	grep -F -- "$2" "$1" >/dev/null || {
		echo "missing '$2' in $1" >&2
		cat "$1" >&2
		exit 1
	}
}

not_contains() {
	if grep -F -- "$2" "$1" >/dev/null; then
		echo "unexpected '$2' in $1" >&2
		cat "$1" >&2
		exit 1
	fi
}

assert_before() {
	file=$1
	first=$2
	second=$3
	first_line=$(grep -nF -- "$first" "$file" | sed -n '1s/:.*//p')
	second_line=$(grep -nF -- "$second" "$file" | sed -n '1s/:.*//p')
	[ -n "$first_line" ] && [ -n "$second_line" ] && [ "$first_line" -lt "$second_line" ] || {
		echo "expected '$first' before '$second' in $file" >&2
		cat "$file" >&2
		exit 1
	}
}

start_runner() {
	line=$1
	expected_control=$2
	mode=$3
	effective=$4
	fail_shows=$5
	: >"$TRACE"
	: >"$ROOT/show-count"
	case "$line" in
		line0) device=pon0 ;;
		line1) device=pon1 ;;
		*) echo "unsupported fixture line: $line" >&2; exit 1 ;;
	esac
	printf '%s\n' "$effective" >"$ROOT/$device-mode"
	export EXPECTED_CONTROL=$expected_control FAIL_SHOWS=$fail_shows
	export LINE0_MODE=$mode LINE1_MODE=epon-10g-1g
	export PON_OMCI_SECTIONS='omci1 omci0' PON_OAM_SECTIONS='oam1 oam0'
	"$ROOT/runner" "$line" &
	RUNNER_PID=$!
}

stop_runner() {
	kill -TERM "$RUNNER_PID" 2>/dev/null || :
	wait "$RUNNER_PID" 2>/dev/null || :
	RUNNER_PID=
}

wait_for_trace() {
	needle=$1
	attempt=0
	while [ "$attempt" -lt 200 ]; do
		if grep -F "$needle" "$TRACE" >/dev/null 2>&1; then return 0; fi
		attempt=$((attempt + 1))
		/bin/sleep 0.01
	done
	cat "$TRACE" >&2
	return 1
}

materialize "$SOURCE_DIR/files/airoha-pond-run" "$ROOT/runner"

# The line controller preserves an empty mode and supplies identity defaults.
materialize "$REPO_ROOT/package/pon/airoha-ponctl/files/pon.init" "$ROOT/pon-init"
. "$ROOT/functions.sh"
procd_open_instance() { :; }
procd_set_param() { :; }
procd_close_instance() { :; }
procd_add_reload_trigger() { :; }
LINE0_MODE=
LINE1_MODE=
export LINE0_MODE LINE1_MODE
. "$ROOT/pon-init"
start_service
not_contains "$TRACE" 'mode> <set>'
contains "$TRACE" '<identity> <set> <--serial> <default>'
contains "$TRACE" '<default> <--registration-id> <default>'

# The daemon service declares one supervised, config-watched instance per line.
materialize "$SOURCE_DIR/files/airoha-pond.init" "$ROOT/pond-init"
procd_open_instance() { printf 'open:%s\n' "$1" >>"$PROCD_TRACE"; }
procd_set_param() {
	{
		printf 'param'
		for argument do printf ' <%s>' "$argument"; done
		printf '\n'
	} >>"$PROCD_TRACE"
}
procd_close_instance() { printf 'close\n' >>"$PROCD_TRACE"; }
procd_add_reload_trigger() { printf 'reload-trigger:%s\n' "$1" >>"$PROCD_TRACE"; }
. "$ROOT/pond-init"
service_triggers
contains "$PROCD_TRACE" 'reload-trigger:pon'
start_service
contains "$PROCD_TRACE" 'open:line0'
contains "$PROCD_TRACE" 'open:line1'
contains "$PROCD_TRACE" '<command> </usr/libexec/airoha-pond-run> <line0>'
contains "$PROCD_TRACE" '<respawn> <3600> <5> <5>'
contains "$PROCD_TRACE" '<file> </etc/config/pon>'

# A disabled lab line creates no process or control-interface side effects.
: >"$PROCD_TRACE"
LINE0_ENABLED=0
export LINE0_ENABLED
start_service
not_contains "$PROCD_TRACE" 'open:line0'
contains "$PROCD_TRACE" 'open:line1'
unset LINE0_ENABLED

# All supported effective modes select the matching protocol/control interface.
for mode in gpon xgpon xgspon; do
	start_runner line0 omci0 "$mode" "$mode" 2
	wait_for_trace 'daemon <--line> <line0> <--mode>'
	stop_runner
	contains "$TRACE" 'ip-show:omci0:3'
	contains "$TRACE" 'ip-set:omci0:up'
	not_contains "$TRACE" 'ip-set:oam0:up'
done
for mode in epon-1g epon-10g-1g epon-10g-10g; do
	start_runner line0 oam0 "$mode" "$mode" 1
	wait_for_trace 'daemon <--line> <line0> <--mode>'
	stop_runner
	contains "$TRACE" 'ip-show:oam0:2'
	contains "$TRACE" 'ip-set:oam0:up'
	not_contains "$TRACE" 'ip-set:omci0:up'
done

# Empty mode follows the configured driver default; explicit mode changes are reread.
start_runner line0 oam0 '' epon-10g-1g 0
wait_for_trace 'daemon <--line> <line0> <--mode> <epon-10g-1g>'
stop_runner
not_contains "$TRACE" 'mode> <set>'
contains "$TRACE" 'ip-set:oam0:up'

start_runner line0 omci0 '' gpon 0
wait_for_trace 'daemon <--line> <line0> <--mode> <gpon>'
stop_runner
not_contains "$TRACE" 'mode> <set>'
contains "$TRACE" 'ip-set:omci0:up'

start_runner line0 omci0 xgspon gpon 0
wait_for_trace 'daemon <--line> <line0> <--mode> <xgspon>'
stop_runner
contains "$TRACE" 'mode> <set> <xgspon>'
contains "$TRACE" 'configured=xgspon'
contains "$TRACE" 'ip-set:omci0:up'
assert_before "$TRACE" 'mode> <set> <xgspon>' 'ponctl-output:configured=xgspon'
assert_before "$TRACE" 'ponctl-output:configured=xgspon' 'daemon <--line> <line0> <--mode> <xgspon>'

# A permanently missing control device exhausts readiness probes and starts no agent.
start_runner line0 omci0 gpon gpon 1000
wait_for_trace 'control device omci0 is unavailable; retrying'
stop_runner
shows=$(cat "$ROOT/show-count")
[ "$shows" -ge 30 ] && [ "$shows" -le 60 ] || {
	echo "expected a bounded 30-attempt readiness probe, observed $shows" >&2
	exit 1
}
not_contains "$TRACE" 'daemon'

# A second line uses only its own protocol and control device mapping.
start_runner line1 oam1 epon-10g-1g epon-10g-1g 0
wait_for_trace 'daemon <--line> <line1> <--mode>'
stop_runner
contains "$TRACE" 'ip-set:oam1:up'
not_contains "$TRACE" 'ip-set:oam0:up'
not_contains "$TRACE" 'ip-set:omci0:up'

echo 'lifecycle smoke tests: identity defaults, six effective modes, mode update, per-line mapping, procd declarations/reload trigger, bounded readiness passed'
