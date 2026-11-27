'use strict';
'require view';
'require form';
'require uci';
'require fs';
'require ui';
'require poll';
'require dom';
'require pon.status as ponStatus';

return view.extend({
	load: function() {
		return Promise.all([uci.load('pon'), ponStatus.load()]);
	},
	action: function(action, event) {
		if (action === 'stop' && !window.confirm(_('Stop the PON line now? This will disconnect WAN immediately.')))
			return;
		const button = event.currentTarget;
		button.disabled = true;
		return fs.exec('/usr/libexec/luci-pon-action', [action]).then(function(result) {
			if (result.code !== 0)
				throw new Error(result.stderr || _('PON action failed.'));
			ui.addNotification(null, E('p', {}, action === 'start'
				? _('Startup requested. Check the Status tab for lifecycle and startup errors.')
				: _('PON line stopped.')));
		}).catch(function(error) {
			ui.addNotification(null, E('p', {}, error.message), 'error');
		}).finally(function() { button.disabled = false; });
	},
	render: function(data) {
		const m = new form.Map('pon', _('PON'),
			_('For EPON MAC authentication, select the line mode and set the PON MAC address. Keep other settings at their defaults unless your operator requires them. Registration and service readiness are reported separately.'));
		const ituDepends = function(option) {
			option.retain = true;
			option.depends('pon.line0.mode', 'xgpon');
			option.depends('pon.line0.mode', 'xgspon');
		};
		const eponDepends = function(option) { option.retain = true; option.depends('pon.line0.mode', /^epon-/); };
		let s = m.section(form.NamedSection, 'line0', 'xpon', _('Line configuration'));
		s.addremove = false;
		let o = s.option(form.Flag, 'enabled', _('Enable protocol agent'),
			_('Runs the OMCI or OAM agent. Use Start below to activate the line.'));
		o.default = '1'; o.rmempty = false;
		o = s.option(form.ListValue, 'mode', _('Line mode'));
		o.value('xgpon', _('XG-PON (10G / 2.5G)'));
		o.value('xgspon', _('XGS-PON (10G / 10G)'));
		o.value('epon-1g', _('EPON (1G / 1G)'));
		o.value('epon-10g-1g', _('10G EPON (10G / 1G)'));
		o.value('epon-10g-10g', _('10G EPON (10G / 10G)'));
		o.rmempty = false;
		o = s.option(form.Value, 'macaddr', _('PON MAC address'),
			_('Leave empty to use the factory MAC. Stop the line before changing it; the address is applied before the next start.'));
		o.validate = function(section, value) {
			if (!value) return true;
			if (!/^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/.test(value) ||
			    /^00:00:00:00:00:00$/.test(value) || (parseInt(value.slice(0, 2), 16) & 1))
				return _('Enter a nonzero unicast MAC address.');
			return true;
		};
		o = s.option(form.Value, 'serial_number', _('PON serial number'),
			_('Leave empty to use the factory identity. Accepts 16 hexadecimal digits or a four-letter vendor followed by eight hexadecimal digits.'));
		ituDepends(o);
		o.validate = function(section, value) {
			return !value || /^(?:[0-9a-fA-F]{16}|[A-Za-z]{4}[0-9a-fA-F]{8})$/.test(value)
				? true : _('Enter a valid PON serial number.');
		};
		o = s.option(form.Value, 'registration_id', _('Registration ID'),
			_('Leave empty for the default. Use text:VALUE (up to 36 bytes) or hex: followed by 72 hexadecimal digits.'));
		o.password = true; ituDepends(o);
		o.validate = function(section, value) {
			return !value || /^hex:[0-9a-fA-F]{72}$/.test(value) ||
				(value.indexOf('text:') === 0 && new TextEncoder().encode(value.slice(5)).length <= 36)
				? true : _('Enter a valid registration ID.');
		};

		s = m.section(form.NamedSection, 'line0_oam', 'oam', _('EPON OAM'),
			_('Operator-specific settings. Keep the defaults unless the working ONU or operator confirms different values. LOID is needed only when the operator uses LOID authentication.'));
		s.addremove = false;
		o = s.option(form.ListValue, 'operator', _('OAM profile'));
		o.value('ieee', _('IEEE 802.3ah')); o.value('ctc', _('CTC extensions')); eponDepends(o);
		o = s.option(form.Value, 'ctc_oui', _('CTC OUI'));
		o.retain = true; o.depends({ 'pon.line0.mode': /^epon-/, operator: 'ctc' }); o.placeholder = '111111';
		o.validate = function(section, value) {
			return !value || /^[0-9a-fA-F]{6}$/.test(value) ? true : _('Enter six hexadecimal digits.');
		};
		o = s.option(form.Value, 'ctc_versions', _('CTC versions'));
		o.retain = true; o.depends({ 'pon.line0.mode': /^epon-/, operator: 'ctc' }); o.placeholder = '21 30';
		o.validate = function(section, value) {
			return !value || /^[0-9a-fA-F]{2}(?: [0-9a-fA-F]{2})*$/.test(value)
				? true : _('Enter hexadecimal bytes separated by spaces.');
		};
		o = s.option(form.Value, 'loid', _('LOID')); eponDepends(o);
		o = s.option(form.Value, 'loid_password', _('LOID password')); o.password = true; eponDepends(o);

		s = m.section(form.NamedSection, 'line0_omci', 'omci', _('ITU-T OMCI'));
		s.addremove = false;
		o = s.option(form.Value, 'loid', _('LOID')); ituDepends(o);
		o = s.option(form.Value, 'loid_password', _('LOID password')); o.password = true; ituDepends(o);
		o = s.option(form.Value, 'omcc_version', _('OMCC version'));
		ituDepends(o); o.placeholder = '0xb0';
		o.validate = function(section, value) {
			return !value || /^0x[0-9a-fA-F]{2}$/.test(value) ? true : _('Enter a byte such as 0xb0.');
		};

		return m.render().then(L.bind(function(config) {
			const status = E('div', {}, ponStatus.render(data[1]));
			const canWrite = L.hasViewPermission();
			const startBtn = E('button', { 'class': 'cbi-button cbi-button-action', 'click': ui.createHandlerFn(this, 'action', 'start'), 'disabled': !canWrite || null }, _('Start'));
			const stopBtn = E('button', { 'class': 'cbi-button cbi-button-negative', 'click': ui.createHandlerFn(this, 'action', 'stop'), 'disabled': !canWrite || null }, _('Stop'));
			const syncButtons = function(st) {
				if (!canWrite) return;
				const lc = st && st.line && st.line.lifecycle;
				startBtn.disabled = (lc === 'operational');
				stopBtn.disabled = (lc === 'stopped' || lc === 'idle');
			};
			syncButtons(data[1]);
			const configuration = E('div', {}, [
				config,
				E('h3', {}, _('Live controls')),
				E('p', {}, _('Save and apply configuration before starting. Stop the line before changing its mode.')),
				E('div', { 'class': 'cbi-page-actions' }, [startBtn, ' ', stopBtn])
			]);
			const tabs = E('div', {}, [
				E('div', { 'data-tab': 'status', 'data-tab-title': _('Status') }, status),
				E('div', { 'data-tab': 'configuration', 'data-tab-title': _('Configuration') }, configuration)
			]);
			const page = E('div', {}, [E('h2', {}, _('PON')), tabs]);
			ui.tabs.initTabGroup(tabs.childNodes);
			poll.add(function() {
				return ponStatus.load().then(function(st) {
					dom.content(status, ponStatus.render(st));
					syncButtons(st);
				});
			}, 5);
			return page;
		}, this));
	}
});
