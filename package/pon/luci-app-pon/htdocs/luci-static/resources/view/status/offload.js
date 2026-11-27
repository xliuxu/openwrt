'use strict';
'require view';
'require fs';
'require dom';
'require poll';

function show(value) {
	if (value == null || value === '') return '—';
	if (typeof value === 'boolean') return value ? _('Yes') : _('No');
	return String(value);
}

function toBigInt(value) {
	if (value == null || value === '' || !/^[0-9]+$/.test(String(value))) return null;
	if (typeof BigInt === 'function') return BigInt(String(value));
	const n = Number(value);
	return Number.isFinite(n) ? n : null;
}

function deltaSuffix(cur, prev) {
	const a = toBigInt(cur), b = toBigInt(prev);
	if (a == null || b == null || a <= b) return '';
	return ' (+' + String(a - b) + ')';
}

function formatBytes(raw, prevRaw) {
	if (raw == null || raw === '') return '—';
	const str = String(raw);
	const n = Number(str);
	const delta = deltaSuffix(raw, prevRaw);
	if (!Number.isFinite(n) || n < 0 || n > Number.MAX_SAFE_INTEGER)
		return str + delta;
	const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
	let val = n, i = 0;
	while (val >= 1024 && i < units.length - 1) { val /= 1024; i++; }
	const text = (i === 0 ? String(Math.round(val)) : val.toFixed(1)) + ' ' + units[i] + delta;
	return E('span', { 'title': str + ' B' }, text);
}

function formatEthernet(flow) {
	const eth = flow.ethernet;
	if (!eth) return '—';
	if (flow.type && flow.type.indexOf('IPv6') === 0) {
		const m = /^00:([0-9a-fA-F]{2}):([0-9a-fA-F]{2}):([0-9a-fA-F]{2}):00:00->(.+)$/.exec(eth);
		if (m) {
			const smacId = parseInt(m[1], 16);
			const pppoe = (m[2] + m[3]).toLowerCase();
			const label = 'SMAC#' + smacId + (pppoe !== '0000' ? ' (0x' + pppoe + ')' : '') + ' → ' + m[4];
			return E('span', { 'title': eth }, label);
		}
	}
	return eth;
}

function table(title, rows) {
	return E('div', { 'class': 'cbi-section' }, [
		E('h3', {}, title),
		E('table', { 'class': 'table' }, rows.map(function(row) {
			const cell = (row[1] && typeof row[1] === 'object') ? row[1] : show(row[1]);
			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left', 'width': '40%' }, row[0]),
				E('td', { 'class': 'td left' }, cell)
			]);
		}))
	]);
}

function grid(title, headers, rows) {
	return E('div', { 'class': 'cbi-section' }, [
		E('h3', {}, title),
		E('div', { 'style': 'overflow-x: auto' }, E('table', { 'class': 'table' }, [
			E('thead', {}, E('tr', { 'class': 'tr' }, headers.map(function(label) {
				return E('th', { 'class': 'th' }, label);
			}))),
			E('tbody', {}, rows.length ? rows.map(function(row) {
				return E('tr', { 'class': 'tr' }, row.map(function(value) {
					const cell = (value && typeof value === 'object') ? value : show(value);
					return E('td', { 'class': 'td', 'style': 'white-space: nowrap' }, cell);
				}));
			}) : E('tr', { 'class': 'tr' }, E('td', { 'class': 'td', 'colspan': headers.length }, _('Unavailable'))))
		]))
	]);
}

function warningBanner(status) {
	const warnings = [];
	const devices = String(status.flowtable_devices || '').split(/,\s*/);
	if (status.hardware_enabled && status.flowtable_active && devices.indexOf('pon0') === -1)
		warnings.push(_('Hardware offload is enabled, but pon0 is missing from flowtable devices (upstream PON flows may not offload).'));
	if (status.ppe_available && status.ppe1_bound_entries === '0' && Number(status.ppe2_bound_entries) > 0)
		warnings.push(_('PPE1 (upstream) has 0 bound flows while PPE2 (downstream) has active bound flows.'));
	if (status.frame_engine && status.frame_engine.available && status.frame_engine.buffer_used > 0)
		warnings.push(_('PSE shared buffer reports %s used entries.').format(status.frame_engine.buffer_used));
	if (!warnings.length)
		return null;
	return E('div', {
		'class': 'alert-message warning',
		'style': 'margin-bottom:12px;padding:8px 12px;border-left:4px solid #e37400;background:#fef7e0;color:#6c3b00'
	}, warnings.map(function(msg) { return E('p', { 'style': 'margin:2px 0' }, msg); }));
}

function metricsContent(status, prev) {
	const npu = status.npu || {};
	const frame = status.frame_engine || {};
	const prevFrame = (prev && prev.frame_engine && prev.frame_engine.available) ? prev.frame_engine : null;
	const prevCdm = {};
	const prevPse = {};
	if (prevFrame) {
		(prevFrame.cdm || []).forEach(function(r) { prevCdm[r.name] = r; });
		(prevFrame.pse || []).forEach(function(r) { prevPse[r.port] = r; });
	}
	const connections = ['nokia,xg-040g-md', 'nokia,xg-040g-md-ubi'].includes(status.board_name) ? {
		GDM1: _('LAN2 / LAN3 / LAN4 (switch via eth0)'),
		GDM2: _('PON (pon0)'),
		GDM3: _('Not connected'),
		GDM4: _('LAN1 (lan1)')
	} : {};
	const prevNpu = (prev && prev.npu) ? prev.npu : {};
	const prevCores = {};
	(prevNpu.cores || []).forEach(function(c) { prevCores[c.id] = c; });
	let bootSummary = npu.boot_mask;
	if (npu.boot_mask && /^0x[0-9a-fA-F]+$/.test(npu.boot_mask)) {
		let m = parseInt(npu.boot_mask, 16), cnt = 0;
		for (let b = 0; b < 8; b++) if (m & (1 << b)) cnt++;
		bootSummary = cnt + '/8 (' + npu.boot_mask + ')';
	}
	const mboxSummary = npu.mbox_ok != null
		? (show(npu.mbox_ok) + deltaSuffix(npu.mbox_ok, prevNpu.mbox_ok) +
		   ' / ' + show(npu.mbox_err) + deltaSuffix(npu.mbox_err, prevNpu.mbox_err))
		: null;
	const sections = [
		table(_('NPU'), [
			[_('Device'), npu.device], [_('Attached'), npu.attached],
			[_('Firmware'), npu.firmware], [_('Firmware source'), npu.firmware_source],
			[_('Clock'), npu.clock_hz > 0 ? (npu.clock_hz / 1000000) + ' MHz' : null],
			[_('Cores booted'), bootSummary],
			[_('Mailbox RPCs (OK / Error)'), mboxSummary],
			[_('Watchdog IRQs'), npu.watchdog_irqs]
		])
	];
	if (Array.isArray(npu.cores) && npu.cores.length) {
		sections.push(grid(_('NPU Harts (RV32IMC)'), [
			_('Hart'), _('Role'), _('PC'), _('SP'), _('LR'), _('Watchdog'), _('WDT faults')
		], npu.cores.map(function(c) {
			const pcPrev = prevCores[c.id] ? prevCores[c.id].pc : null;
			const pcText = c.pc + (pcPrev && pcPrev !== c.pc ? ' *' : '');
			const roleMap = [
				_('PPE / Host Mailbox'),
				_('Platform / Wi-Fi Worker'),
				_('Platform / IRQ 18 Worker'),
				_('Platform / Wi-Fi Worker'),
				_('Wi-Fi / CDM3 Worker'),
				_('Wi-Fi / CDM3 Worker'),
				_('Wi-Fi / CDM3 Worker'),
				_('Tunnel Offload')
			];
			return [
				'Hart ' + c.id,
				roleMap[c.id] || _('Worker'),
				pcText,
				c.sp,
				c.lr,
				c.wdt_en ? _('Enabled') : _('Disabled'),
				c.wdt_faults
			];
		})));
	}
	if (frame.available) {
		sections.push(table(_('Shared buffer'), [
			[_('Used count'), frame.buffer_used], [_('Free count'), frame.buffer_free]
		]));
		sections.push(grid(_('CPU and hardware forwarding'), [
			_('Path'), _('TX packets'), _('CPU RX packets'), _('Hardware RX packets'),
			_('CPU drops'), _('Hardware drops')
		], frame.cdm.map(function(row) {
			const p = prevCdm[row.name] || {};
			return [
				row.name,
				show(row.tx) + deltaSuffix(row.tx, p.tx),
				show(row.rx_cpu) + deltaSuffix(row.rx_cpu, p.rx_cpu),
				show(row.rx_hwf) + deltaSuffix(row.rx_hwf, p.rx_hwf),
				show(row.cpu_drops) + deltaSuffix(row.cpu_drops, p.cpu_drops),
				show(row.hwf_drops) + deltaSuffix(row.hwf_drops, p.hwf_drops)
			];
		})));
		sections.push(grid(_('Port queues'), [
			_('Port'), _('Connection'), _('Input queue'), _('Output queue'), _('Drops')
		], frame.pse.map(function(row) {
			const p = prevPse[row.port] || {};
			return [
				'P' + row.port + ' (' + row.name + ')', connections[row.name],
				row.input, row.output,
				show(row.drops) + deltaSuffix(row.drops, p.drops)
			];
		})));
		sections.push(E('p', { 'class': 'cbi-value-description' }, _('Buffer and queue values are raw counts. Packet and drop counters may wrap or reset. Deltas (+Δ) compare against the previous poll snapshot.')));
	}
	else {
		sections.push(E('p', {}, _('Frame Engine queue and forwarding counters are unavailable on this kernel.')));
	}
	return E('div', {}, sections);
}

function flowTable(status, prev, filters) {
	const flows = Array.isArray(status.flows) ? status.flows.slice() : [];
	const prevFlows = {};
	if (prev && Array.isArray(prev.flows)) {
		prev.flows.forEach(function(f) {
			prevFlows[f.index + '|' + f.original] = f;
		});
	}
	const zero = typeof BigInt === 'function' ? BigInt(0) : 0;
	flows.sort(function(a, b) {
		const ga = a.state === 'BND' ? 0 : 1;
		const gb = b.state === 'BND' ? 0 : 1;
		if (ga !== gb) return ga - gb;
		const ba = toBigInt(a.bytes);
		const bb = toBigInt(b.bytes);
		const va = ba != null ? ba : zero;
		const vb = bb != null ? bb : zero;
		if (va !== vb) return vb > va ? 1 : -1;
		return String(a.index || '').localeCompare(String(b.index || ''));
	});
	const body = E('tbody');
	const search = E('input', {
		'class': 'cbi-input-text', 'type': 'search',
		'placeholder': _('Filter flows'), 'aria-label': _('Filter flows'),
		'value': filters.query || ''
	});
	const state = E('select', { 'class': 'cbi-input-select', 'aria-label': _('Flow state') }, [
		E('option', { 'value': '' }, _('All states')),
		E('option', { 'value': 'BND' }, _('Bound (BND)')),
		E('option', { 'value': 'UNB' }, _('Unbound (UNB)')),
		E('option', { 'value': 'FIN' }, _('Finished (FIN)'))
	]);
	state.value = filters.state || '';
	const ppeFilter = E('select', { 'class': 'cbi-input-select', 'aria-label': _('PPE') }, [
		E('option', { 'value': '' }, _('All PPEs')),
		E('option', { 'value': 'PPE1' }, _('PPE1 (Upstream)')),
		E('option', { 'value': 'PPE2' }, _('PPE2 (Downstream)'))
	]);
	ppeFilter.value = filters.ppe || '';
	const familyFilter = E('select', { 'class': 'cbi-input-select', 'aria-label': _('IP family') }, [
		E('option', { 'value': '' }, _('All families')),
		E('option', { 'value': 'IPv4' }, _('IPv4')),
		E('option', { 'value': 'IPv6' }, _('IPv6'))
	]);
	familyFilter.value = filters.family || '';
	const redraw = function() {
		filters.query = search.value;
		filters.state = state.value;
		filters.ppe = ppeFilter.value;
		filters.family = familyFilter.value;
		const query = search.value.toLowerCase();
		const rows = flows.filter(function(flow) {
			return (!state.value || flow.state === state.value) &&
				(!ppeFilter.value || flow.ppe === ppeFilter.value) &&
				(!familyFilter.value || String(flow.type || '').indexOf(familyFilter.value) === 0) &&
				Object.keys(flow).some(function(key) {
					return String(flow[key]).toLowerCase().indexOf(query) !== -1;
				});
		}).map(function(flow) {
			const pf = prevFlows[flow.index + '|' + flow.original] || {};
			const pkts = status.ppe_stats_available
				? (flow.packets != null && flow.packets !== '' ? String(flow.packets) + deltaSuffix(flow.packets, pf.packets) : null)
				: null;
			const byts = status.ppe_stats_available ? formatBytes(flow.bytes, pf.bytes) : null;
			return E('tr', { 'class': 'tr' }, [
				flow.index, flow.ppe, flow.state, flow.type, flow.original, flow.translated,
				formatEthernet(flow), flow.vlan, pkts, byts
			].map(function(value) {
				const cell = (value && typeof value === 'object') ? value : show(value);
				return E('td', { 'class': 'td', 'style': 'white-space: nowrap' }, cell);
			}));
		});
		if (!rows.length)
			rows.push(E('tr', { 'class': 'tr' }, E('td', { 'class': 'td', 'colspan': '10' }, _('No matching flows.'))));
		dom.content(body, rows);
	};
	search.addEventListener('input', redraw);
	state.addEventListener('change', redraw);
	ppeFilter.addEventListener('change', redraw);
	familyFilter.addEventListener('change', redraw);
	redraw();
	return E('div', { 'class': 'cbi-section' }, [
		E('h3', {}, _('Flow table')),
		E('p', {}, status.ppe_available
			? _('Loaded %s of %s entries (bound flows sorted by bytes).').format(flows.length, status.ppe_total_entries)
			: _('Flow table unavailable.')),
		E('p', {}, [search, ' ', state, ' ', ppeFilter, ' ', familyFilter]),
		E('div', { 'style': 'overflow-x: auto' }, E('table', { 'class': 'table' }, [
			E('thead', {}, E('tr', { 'class': 'tr' }, [
				_('Index'), _('PPE'), _('State'), _('Type'), _('Original'), _('Translated'),
				_('MAC / L2'), _('VLAN'), _('Packets'), _('Bytes')
			].map(function(title) { return E('th', { 'class': 'th' }, title); }))),
			body
		])),
		E('p', { 'class': 'cbi-value-description' },
			_('Each row shows one direction. BND: installed in hardware. UNB: not offloaded. FIN: closing.'))
	]);
}

function statusContent(status, prev, filters) {
	if (status.error)
		return E('p', {}, status.error);
	const ppe = function(value) { return status.ppe_available ? value : null; };
	const counter = function(value) { return status.ppe_available && status.ppe_stats_available ? value : null; };
	const ct = status.conntrack || {};
	const banner = warningBanner(status);
	const items = [];
	if (banner) items.push(banner);
	items.push(
		table(_('Configuration'), [
			[_('Software offload enabled'), status.software_enabled],
			[_('Hardware offload enabled'), status.hardware_enabled],
			[_('Flowtable active'), status.flowtable_active],
			[_('Flowtable hardware offload'), status.hardware_flowtable_active],
			[_('Flowtable devices'), status.flowtable_devices]
		]),
		E('p', {}, [
			E('a', { 'href': L.url('admin/network/firewall') }, _('Firewall settings')),
			' | ',
			E('a', { 'href': L.url('admin/network/pon') }, _('PON status and configuration'))
		]),
		metricsContent(status, prev),
		table(_('Hardware flows'), [
			[_('Flow table available'), status.ppe_available],
			[_('Bound flows'), ppe(status.ppe_bound_entries)],
			[_('Bound flows (PPE1 / PPE2)'), status.ppe_available && status.ppe1_bound_entries != null && status.ppe2_bound_entries != null
				? status.ppe1_bound_entries + ' / ' + status.ppe2_bound_entries : null],
			[_('Bound flows (IPv4 / IPv6)'), status.ppe_available && status.ppe_bound_ipv4 != null && status.ppe_bound_ipv6 != null
				? status.ppe_bound_ipv4 + ' / ' + status.ppe_bound_ipv6 : null],
			[_('Unbound flows'), ppe(status.ppe_unbound_entries)],
			[_('Finished flows'), ppe(status.ppe_fin_entries)],
			[_('Conntrack entries (HW / SW offload)'), ct.count != null
				? ct.count + (ct.max != null ? ' / ' + ct.max : '') +
				  (ct.hw_offload != null && ct.sw_offload != null
					? ' (' + ct.hw_offload + ' / ' + ct.sw_offload + ')' : '')
				: null],
			[_('Counters available'), status.ppe_stats_available === true],
			[_('Packets'), counter(status.ppe_packets)],
			[_('Bytes'), status.ppe_available && status.ppe_stats_available ? formatBytes(status.ppe_bytes) : null]
		]),
		E('p', { 'class': 'cbi-value-description' },
			_('Totals cover current entries and may decrease as entries expire.')),
		flowTable(status, prev, filters)
	);
	return E('div', {}, items);
}

return view.extend({
	load: function() {
		return fs.exec('/usr/libexec/luci-offload-status', []).then(function(result) {
			if (result.code !== 0) throw new Error(_('Could not read flow offload status.'));
			return JSON.parse(result.stdout);
		}).catch(function(error) {
			return { error: error.message || _('Flow offload status is unavailable.') };
		});
	},
	render: function(status) {
		let prevSnapshot = status && !status.error ? status : null;
		const filters = { query: '', state: '', ppe: '', family: '' };
		const content = E('div', {}, statusContent(status, null, filters));
		poll.add(L.bind(function() {
			return this.load().then(function(snapshot) {
				dom.content(content, statusContent(snapshot, prevSnapshot, filters));
				if (snapshot && !snapshot.error) prevSnapshot = snapshot;
			});
		}, this));
		return E('div', {}, [
			E('h2', {}, _('Offload')),
			content
		]);
	},
	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
