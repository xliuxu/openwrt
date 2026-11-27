'use strict';
'require baseclass';
'require fs';
'require pon.status as ponStatus';

function show(value, unit) {
	if (value == null || value === '') return '—';
	if (typeof value === 'boolean') return value ? _('Yes') : _('No');
	if (unit && typeof value === 'number' && Number.isFinite(value))
		return value.toFixed(2) + ' ' + unit;
	return String(value) + (unit ? ' ' + unit : '');
}

return baseclass.extend({
	title: _('PON'),
	load: function() {
		const offload = fs.exec('/usr/libexec/luci-offload-status', []).then(function(res) {
			return res.code === 0 ? JSON.parse(res.stdout) : null;
		}).catch(function() { return null; });
		return Promise.all([ponStatus.load(), offload]);
	},
	render: function(results) {
		const status = Array.isArray(results) ? results[0] : results;
		const offload = Array.isArray(results) ? results[1] : null;
		if (!status || !status.available)
			return E('p', {}, status && status.error || _('PON status is unavailable.'));
		const line = status.line || {}, frontend = status.frontend || {};
		const registration = status.registration || {}, datapath = status.datapath || {};
		const mode = line.active_mode && line.active_mode !== 'none' ? line.active_mode : line.configured_mode;
		const epon = (mode || '').indexOf('epon') === 0;
		const regState = epon
			? (registration.mpcp_state || '—') + (registration.llid_valid && registration.llid != null ? ' (LLID ' + registration.llid + ')' : '')
			: (registration.onu_state || '—') + (registration.onu_id_valid && registration.onu_id != null ? ' (ONU ' + registration.onu_id + ')' : '');
		const rows = [
			[_('Line mode'), mode],
			[_('Optical signal'), line.optical_signal],
			[_('Registration'), regState],
			[_('Service ready'), datapath.service_ready],
			[_('Receive / Transmit power'), show(frontend.rx_power_dbm, 'dBm') + ' / ' + show(frontend.tx_power_dbm, 'dBm')]
		];
		if (offload && offload.ppe_available) {
			const ppeSummary = offload.ppe1_bound_entries != null && offload.ppe2_bound_entries != null
				? _('Active') + ' (PPE1: ' + offload.ppe1_bound_entries + ' / PPE2: ' + offload.ppe2_bound_entries + ')'
				: _('Active') + ' (' + show(offload.ppe_bound_entries) + ' BND)';
			rows.push([_('Hardware offload'), offload.hardware_flowtable_active ? ppeSummary : _('Inactive')]);
		}
		return E('table', { 'class': 'table' }, rows.map(function(row) {
			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left', 'width': '40%' }, row[0]),
				E('td', { 'class': 'td left' }, show(row[1], row[2]))
			]);
		}));
	}
});
