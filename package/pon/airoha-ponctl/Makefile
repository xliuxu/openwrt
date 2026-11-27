# SPDX-License-Identifier: GPL-2.0-only

include $(TOPDIR)/rules.mk

PKG_NAME:=airoha-ponctl
PKG_VERSION:=0.2.0
PKG_RELEASE:=4
PKG_URL:=https://github.com/pbs05/openwrt-pon-userspace/tree/main/airoha-ponctl

PKG_LICENSE:=GPL-2.0-only
PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk

define Package/airoha-ponctl
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=PON
  TITLE:=Airoha PON control utility
  DEPENDS:=+kmod-airoha-xpon
endef

define Package/airoha-ponctl/description
 Configures PON mode, identity, status and data paths.
endef

define Package/airoha-ponctl/conffiles
/etc/config/pon
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/ponctl.c $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) \
		-DPONCTL_VERSION=\"$(PKG_VERSION)\" \
		-o $(PKG_BUILD_DIR)/ponctl $(PKG_BUILD_DIR)/ponctl.c \
		$(TARGET_LDFLAGS) -lm
endef

define Package/airoha-ponctl/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/ponctl $(1)/usr/sbin/
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/pon.config $(1)/etc/config/pon
	chmod 0600 $(1)/etc/config/pon
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/pon.init $(1)/etc/init.d/pon
endef

$(eval $(call BuildPackage,airoha-ponctl))
