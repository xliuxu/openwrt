// SPDX-License-Identifier: GPL-2.0-only
import * as fs from 'fs';

// A filesystem root is accepted only by this internal collector for fixtures.
// The RPC helper always invokes it without arguments.
let root = ARGV[0] || '';
function read(path) { return fs.readfile(root + path); }
function number(value) {
	return value != null && match(trim(value), /^[0-9]+$/) ? int(trim(value)) : null;
}
function command(cmd, fixture) {
	if (root) return read(fixture);
	let pipe = fs.popen(cmd, 'r');
	if (!pipe) return null;
	let value = pipe.read('all');
	return pipe.close() == 0 ? value : null;
}

let npu = { attached: null, bound: false, device: null, firmware: null,
	firmware_source: null, clock_hz: number(read('/sys/kernel/debug/clk/npu/clk_rate')),
	watchdog_irqs: null, boot_mask: null, mib31: null, mbox_ok: null, mbox_err: null,
	cores: [] };
let interrupts = read('/proc/interrupts');
if (interrupts != null) {
	let wdt = 0;
	for (let line in split(interrupts, '\n')) {
		if (index(line, 'airoha-npu-wdt') >= 0) wdt++;
	}
	if (wdt > 0) npu.watchdog_irqs = wdt;
}
let config = read('/sys/kernel/debug/ppe/config');
let attached = config != null ? match(config, /npu_attached: ([01])/): null;
if (attached) npu.attached = attached[1] == '1';
let driver = '/sys/bus/platform/drivers/airoha-npu';
for (let name in (fs.lsdir(root + driver) || [])) {
	if (!match(name, /^[0-9a-f]+\.npu$/)) continue;
	npu.bound = true;
	npu.device = name;
	let version = read(driver + '/' + name + '/firmware_version');
	if (version != null && match(trim(version), /^[0-9]+\.[0-9]+$/)) {
		npu.firmware = trim(version);
		npu.firmware_source = 'driver';
	}
	let status_raw = read(driver + '/' + name + '/status');
	if (status_raw != null) {
		for (let line in split(trim(status_raw), '\n')) {
			let f = split(trim(line), /\s+/);
			if (f[0] == 'boot_mask' && length(f) == 2) npu.boot_mask = f[1];
			else if (f[0] == 'mib31' && length(f) == 2) npu.mib31 = f[1];
			else if (f[0] == 'mbox_ok' && length(f) == 2) npu.mbox_ok = f[1];
			else if (f[0] == 'mbox_err' && length(f) == 2) npu.mbox_err = f[1];
			else if (f[0] == 'core' && length(f) == 12) {
				push(npu.cores, {
					id: number(f[1]),
					pc: f[3],
					sp: f[5],
					lr: f[7],
					wdt_en: f[9] == '1',
					wdt_faults: number(f[11])
				});
			}
		}
	}
	break;
}
if (npu.device && !npu.firmware) {
	let log = command('dmesg 2>/dev/null', '/fixture-dmesg.txt');
	for (let line in split(log || '', '\n')) {
		if (index(line, 'airoha-npu ' + npu.device + ':') < 0) continue;
		let version = match(line, /NPU fw version: ([0-9]+\.[0-9]+)/);
		if (version) {
			npu.firmware = version[1];
			npu.firmware_source = 'boot-log';
		}
	}
}

let frame = { available: false, buffer_used: null, buffer_free: null, cdm: [], pse: [] };
let raw = read('/sys/kernel/debug/ppe/metrics');
if (raw) {
	let lines = split(trim(raw), '\n');
	let valid = lines[0] == 'version 1' && lines[1] == 'soc 7581';
	let cdm_seen = {}, pse_seen = {}, buffer_seen = false;
	for (let line in slice(lines, 2)) {
		let f = split(trim(line), /\s+/);
		if (f[0] == 'buffer' && length(f) == 3 && !buffer_seen &&
			number(f[1]) != null && number(f[2]) != null &&
			number(f[1]) <= 65535 && number(f[2]) <= 32767) {
			frame.buffer_used = number(f[1]);
			frame.buffer_free = number(f[2]);
			buffer_seen = true;
		}
		else if (f[0] == 'cdm' && length(f) == 7 && match(f[1], /^[12]$/) && !cdm_seen[f[1]]) {
			let row = { name: 'CDM' + f[1] };
			for (let i, key in ['tx', 'rx_cpu', 'rx_hwf', 'cpu_drops', 'hwf_drops']) {
				let value = number(f[i + 2]);
				if (value == null || value > 4294967295) valid = false;
				row[key] = f[i + 2];
			}
			cdm_seen[f[1]] = true;
			push(frame.cdm, row);
		}
		else if (f[0] == 'pse' && length(f) == 6 && match(f[1], /^[0-9]$/) && !pse_seen[f[1]]) {
			let names = ['CDM1', 'GDM1', 'GDM2', 'GDM3', 'PPE1', 'CDM2', 'CDM3', 'CDM4', 'PPE2', 'GDM4'];
			if (f[2] != names[int(f[1])] || number(f[3]) == null || number(f[3]) > 65535 ||
				number(f[4]) == null || number(f[4]) > 65535 || number(f[5]) == null || number(f[5]) > 4294967295)
				valid = false;
			pse_seen[f[1]] = true;
			push(frame.pse, { port: int(f[1]), name: f[2], input: number(f[3]), output: number(f[4]), drops: f[5] });
		}
		else valid = false;
	}
	frame.available = valid && buffer_seen && length(frame.cdm) == 2 && length(frame.pse) == 10;
	if (!frame.available) frame = { available: false, buffer_used: null, buffer_free: null, cdm: [], pse: [] };
}

let conntrack = {
	count: number(read('/proc/sys/net/netfilter/nf_conntrack_count')),
	max: number(read('/proc/sys/net/netfilter/nf_conntrack_max')),
	hw_offload: null,
	sw_offload: null
};
let ct_file = fs.open(root + '/proc/net/nf_conntrack', 'r');
if (ct_file) {
	let hw = 0, sw = 0, total = 0;
	let line;
	while ((line = ct_file.read('line')) != null && length(line) > 0) {
		total++;
		if (index(line, '[HW_OFFLOAD]') >= 0) hw++;
		else if (index(line, '[OFFLOAD]') >= 0) sw++;
	}
	ct_file.close();
	conntrack.hw_offload = hw;
	conntrack.sw_offload = sw;
	if (conntrack.count == null) conntrack.count = total;
}

print(sprintf('%J\n', { npu, board_name: trim(read('/tmp/sysinfo/board_name') || ''), frame_engine: frame, conntrack }));
