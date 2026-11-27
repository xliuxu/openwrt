# airoha-pond

`airoha-pond` provides OMCI for GPON-family modes and OAM for EPON-family modes.

## Configuration

Configuration is stored in `/etc/config/pon`.

```uci
config xpon 'line0'
	option device 'pon0'
	option enabled '1'
	option mode 'xgpon'
	option macaddr ''
	option serial_number 'ABCD12345678'
	option registration_id ''

config omci 'line0_omci'
	option line 'line0'
	option device 'omci0'
	option omcc_version '0xb0'
	option disable_enhanced_security '0'
	option alloc_id_timeout '30'
	option vendor_id 'ABCD'
	option equipment_id ''
	option hardware_version ''
	option software_version ''
	option operator_id 'CTC'
	option loid ''
	option loid_password ''

config oam 'line0_oam'
	option line 'line0'
	option device 'oam0'
	option operator 'ctc'
	option ctc_oui '111111'
	option ctc_versions '21 30'
	option vendor_id ''
	option model ''
	option equipment_id ''
	option hardware_version ''
	option software_version ''
	option firmware_version ''
	option chipset_id ''
	option loid ''
	option loid_password ''
	option ge_ports '1'
```

`mode` accepts `xgpon`, `xgspon`, `epon-1g`, `epon-10g-1g` and `epon-10g-10g`. An empty value keeps the current driver mode. `omcc_version` accepts `0xb0` and `0x86`.

`alloc_id_timeout` controls when the daemon reports `alloc-id-timeout` while PLOAM has not assigned an Alloc-ID (default: 30 seconds). This is a status timeout: the daemon continues reconciling, and the kernel retains the request so a later assignment can still apply it. `0` disables the status timeout.

## CLI

```sh
/etc/init.d/airoha-pond restart

pondctl status --line line0
pondctl datapath --line line0
pondctl events --line line0
pondctl events --line line0 --after 42
```

Run one line in the foreground:

```sh
airoha-pond --line line0 [--mode MODE]
```
