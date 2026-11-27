'use strict';
'require baseclass';
'require fs';

function show(value, unit) {
	if (value == null || value === '' || value === 'not-applicable') return '—';
	if (typeof value === 'boolean') return value ? _('Yes') : _('No');
	if (unit && typeof value === 'number' && Number.isFinite(value))
		return value.toFixed(unit === 'V' ? 3 : 2) + ' ' + unit;
	return String(value) + (unit ? ' ' + unit : '');
}

function badge(text, tone) {
	const colors = {
		ok: 'background:#e6f4ea;color:#137333;border:1px solid #a8dab5',
		warn: 'background:#fef7e0;color:#b06000;border:1px solid #fdd663',
		err: 'background:#fce8e6;color:#c5221f;border:1px solid #f6aea9'
	};
	return E('span', {
		'style': 'display:inline-block;padding:1px 7px;border-radius:10px;font-weight:600;font-size:90%;' + (colors[tone] || '')
	}, String(text));
}

function formatBytes(raw) {
	if (raw == null || raw === '') return '—';
	const n = Number(raw);
	if (!Number.isFinite(n) || n < 0) return String(raw);
	const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
	let val = n, i = 0;
	while (val >= 1024 && i < units.length - 1) { val /= 1024; i++; }
	const text = (i === 0 ? String(Math.round(val)) : val.toFixed(2)) + ' ' + units[i];
	return E('span', { 'title': String(raw) + ' B' }, text);
}

function formatCount(raw) {
	if (raw == null || raw === '') return '—';
	const n = Number(raw);
	if (!Number.isFinite(n) || n > Number.MAX_SAFE_INTEGER) return String(raw);
	return n.toLocaleString();
}

function formatDurationMs(raw) {
	if (raw == null || raw === '') return '—';
	const ms = Number(raw);
	if (!Number.isFinite(ms) || ms <= 0) return '—';
	let sec = Math.floor(ms / 1000);
	const days = Math.floor(sec / 86400); sec %= 86400;
	const hours = Math.floor(sec / 3600); sec %= 3600;
	const mins = Math.floor(sec / 60); sec %= 60;
	const parts = [];
	if (days) parts.push(days + 'd');
	if (hours || days) parts.push(hours + 'h');
	if (mins || hours || days) parts.push(mins + 'm');
	if (!days) parts.push(sec + 's');
	return parts.join(' ');
}

function rxPowerCell(dbm) {
	if (typeof dbm !== 'number' || !Number.isFinite(dbm)) return '—';
	const tone = dbm >= -24 && dbm <= -8 ? 'ok' : (dbm >= -27 && dbm <= -5 ? 'warn' : 'err');
	return badge(dbm.toFixed(2) + ' dBm', tone);
}

function tempCell(temp) {
	if (typeof temp !== 'number' || !Number.isFinite(temp)) return '—';
	const tone = temp < 65 ? 'ok' : (temp <= 75 ? 'warn' : 'err');
	return badge(temp.toFixed(2) + ' °C', tone);
}

function boolBadge(val, goodWhenTrue) {
	if (typeof val !== 'boolean') return '—';
	const ok = goodWhenTrue === false ? !val : val;
	return badge(val ? _('Yes') : _('No'), ok ? 'ok' : 'err');
}

function statusTable(status) {
	if (!status || !status.available)
		return E('p', {}, status && status.error || _('PON status is unavailable.'));
	const line = status.line || {}, frontend = status.frontend || {};
	const registration = status.registration || {}, datapath = status.datapath || {};
	const counters = status.counters || {}, traffic = status.traffic || {};
	const software = status.software || {}, fiber = status.fiber || {};
	const mode = line.active_mode && line.active_mode !== 'none' ? line.active_mode : line.configured_mode || '';
	const epon = mode.indexOf('epon') === 0;
	const llidText = registration.llid_valid
		? (registration.llid != null ? String(registration.llid) + ' (' + _('valid') + ')' : _('Yes'))
		: _('No');
	const onuIdText = registration.onu_id_valid
		? (registration.onu_id != null ? String(registration.onu_id) + ' (' + _('valid') + ')' : _('Yes'))
		: _('No');
	const lifecycleCell = line.lifecycle
		? badge(line.lifecycle, line.lifecycle === 'operational' ? 'ok' : (line.lifecycle === 'stopped' ? 'warn' : 'err'))
		: '—';
	const groups = [
		[_('Line'), [
			[_('Configured mode'), line.configured_mode], [_('Active mode'), line.active_mode],
			[_('Lifecycle'), lifecycleCell], [_('Startup error'), line.last_start_error],
			[_('Optical signal'), boolBadge(line.optical_signal, true)], [_('PCS profile'), line.pcs_profile],
			[_('PCS synchronized'), boolBadge(line.pcs_sync, true)],
			[_('RX active'), boolBadge(line.rx_active, true)]
		]],
		[_('Registration'), (epon ? [
			[_('MPCP state'), registration.mpcp_state ? badge(registration.mpcp_state, registration.mpcp_state === 'registered' ? 'ok' : 'warn') : '—'],
			[_('LLID'), llidText]
		] : [
			[_('ONU state'), registration.onu_state], [_('ONU ID'), onuIdText]
		]).concat([
			[_('Upstream TX armed'), boolBadge(registration.upstream_tx_armed, true)],
			[_('Service ready'), boolBadge(datapath.service_ready, true)],
			[_('Registration uptime'), formatDurationMs(fiber.registered_lifetime_ms)]
		])],
		[_('Optics & Fiber'), [
			[_('Calibration'), frontend.calibration], [_('Frontend error'), frontend.error],
			[_('TX gate enabled'), boolBadge(frontend.tx_gate_enabled, true)],
			[_('Receive power'), rxPowerCell(frontend.rx_power_dbm)],
			[_('Transmit power'), show(frontend.tx_power_dbm, 'dBm')],
			[_('Temperature'), tempCell(frontend.temperature_celsius)],
			[_('Supply voltage'), show(frontend.voltage_volts, 'V')],
			[_('TX bias'), show(frontend.tx_bias_ma, 'mA')],
			[_('FEC corrected / uncorrected'), (fiber.corrected_codewords != null || fiber.uncorrected_codewords != null)
				? formatCount(fiber.corrected_codewords) + ' / ' + formatCount(fiber.uncorrected_codewords) : '—'],
			[_('FEC error seconds'), formatCount(fiber.fec_error_seconds)],
			[_('SerDes eye FOM'), fiber.eo_fom]
		]],
		[_('Driver and protocol agent'), [
			[_('PON interface'), software.interface], [_('PON MAC address'), software.mac_address],
			[_('Protocol agent running'), boolBadge(software.agent_running, true)],
			[_('PON controller loaded'), software.airoha_xpon],
			[_('Optical frontend loaded'), software.airoha_en7572],
			[_('Frontend core loaded'), software.airoha_pon_frontend_core]
		]],
		[_('Traffic and events'), [
			[_('pon0 RX bytes (hardware MIB)'), formatBytes(traffic.rx_bytes)],
			[_('pon0 TX bytes (hardware MIB)'), formatBytes(traffic.tx_bytes)],
			[_('Received packets'), formatCount(traffic.rx_packets)],
			[_('Transmitted packets'), formatCount(traffic.tx_packets)],
			[_('Receive errors / dropped'), formatCount(traffic.rx_errors) + ' / ' + formatCount(traffic.rx_dropped)],
			[_('Transmit errors / dropped'), formatCount(traffic.tx_errors) + ' / ' + formatCount(traffic.tx_dropped)],
			[_('Discovery gates'), formatCount(counters.discovery_gates)],
			[_('Registration requests / acknowledgments'), show(counters.register_requests) + ' / ' + show(counters.register_acks)],
			[_('MPCP timeouts'), counters.mpcp_timeouts], [_('MAC errors'), counters.mac_errors],
			[_('RX starts / recoveries'), show(counters.rx_start_count) + ' / ' + show(counters.recoveries)],
			[_('Sync losses'), counters.sync_losses]
		]]
	];
	if (!epon)
		groups.push([_('ITU-T counters'), [
			[_('XGTC sync state'), line.xgtc_sync],
			[_('XGTC frames received'), formatCount(counters.xgtc_rx)],
			[_('XGEM frames received / transmitted'), formatCount(counters.xgem_rx) + ' / ' + formatCount(counters.xgem_tx)],
			[_('PLOAM received / transmitted'), formatCount(counters.ploamd_rx) + ' / ' + formatCount(counters.ploamu_tx)],
			[_('Upstream bursts transmitted'), formatCount(counters.upstream_bursts_tx)]
		]]);
	const sections = groups.map(function(group) {
		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, group[0]),
			E('table', { 'class': 'table cbi-section-table' }, group[1].map(function(row) {
				const cell = (row[1] && typeof row[1] === 'object') ? row[1] : show(row[1], row[2]);
				return E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td left', 'width': '40%' }, row[0]),
					E('td', { 'class': 'td left' }, cell)
				]);
			}))
		]);
	});
	sections.push(E('p', { 'class': 'cbi-value-description' }, [
		_('pon0 counters are backed by hardware GDM MIBs and include hardware-offloaded traffic as well as downstream PON multicast/broadcast; they are not per-subscriber usage totals. '),
		E('a', { 'href': L.url('admin/status/offload') }, _('View Offload status'))
	]));
	return E('div', {}, sections);
}

return baseclass.extend({
	load: function() {
		return fs.exec('/usr/libexec/luci-pon-status', []).then(function(result) {
			if (result.code !== 0) throw new Error(_('Could not read PON status.'));
			return JSON.parse(result.stdout);
		}).catch(function(error) {
			return { available: false, error: error.message || _('PON status is unavailable.') };
		});
	},
	render: function(status) {
		return statusTable(status);
	}
});
