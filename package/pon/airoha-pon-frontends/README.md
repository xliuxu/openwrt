# Airoha PON optical frontends

This is a self-contained in-tree C-source package under `package/pon/`
(originating from `pbs05/openwrt-pon-drivers` commit
`e5194d2dfd169eef8f4a944fdc3f929e0287b680`). No external PON feed is required
to build this tree.

The local source includes the feed's common frontend core, EN7572 driver, and
GN28L95/UX3363 paged-BOSA drivers. The EN7572 path requires a non-erased BOB
calibration table for the selected mode before prepare succeeds or TX is
released. This is an erased-data interlock; the feed's validity screening does
not provide a checksum or prove calibration provenance. It rejects uniformly
zeroed or `0xff` regions, but cannot detect partial corruption or establish
that a non-erased table contains valid per-device calibration. Optical TX
qualification still requires trusted calibration data and hardware checks.

| Provider | Devices | Calibration source |
| --- | --- | --- |
| `airoha-en7572` | EN7572 | 512-byte BOB NVMEM cell |
| `airoha-paged-bosa` | GN28L95, UX3363 | `APONCAL` NVMEM cell or board firmware |

## Firmware boundary

The pinned feed contains `firmware/A60993.elf.pm` and
`firmware/A60993.elf.dm`. The EN7572 driver requests them from
`airoha/en7572/A60993.elf.pm` and `airoha/en7572/A60993.elf.dm`. Their
redistribution rights and provenance are unresolved, so this local package
does not copy the blobs, install them, or include a firmware directory.

An operator with an authorized copy may provision the files outside this
package under `/lib/firmware/airoha/en7572/` and reboot or reload the frontend
driver. Before a configuration-preserving sysupgrade, confirm both files appear
in `sysupgrade -l`; `/etc/sysupgrade.conf` entries do not preserve files that
are absent when the backup is made. `sysupgrade -n` requires provisioning again.
Firmware redistribution remains disabled until rights are documented.

## First boot requirement

The image includes the EN7572 driver but does not include its PM/DM firmware.
Without both authorized files at the requested paths, EN7572 probe fails and
the image has no usable PON line. Provision the files before the frontend
driver probes:

```text
/lib/firmware/airoha/en7572/A60993.elf.pm
/lib/firmware/airoha/en7572/A60993.elf.dm
```

This is an image limitation, not a mode or configuration setting. Keep the
firmware outside distributable images until redistribution rights are
documented.
