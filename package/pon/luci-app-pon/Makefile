# SPDX-License-Identifier: GPL-2.0-only

include $(TOPDIR)/rules.mk

PKG_VERSION:=0.1.0
PKG_RELEASE:=17
PKG_LICENSE:=GPL-2.0-only

LUCI_TITLE:=LuCI PON configuration and status
LUCI_DEPENDS:=+luci-base +airoha-ponctl +airoha-pond +jshn +ucode +ucode-mod-fs

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
