# SPDX-License-Identifier: GPL-2.0-only

include $(TOPDIR)/rules.mk

PKG_NAME:=airoha-pon-daemons
PKG_VERSION:=0.3.0
PKG_RELEASE:=9
PKG_URL:=https://github.com/pbs05/openwrt-pon-userspace/tree/main/airoha-pon-daemons

PKG_LICENSE:=GPL-2.0-only
PKG_LICENSE_FILES:=LICENSE
PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk

define Package/airoha-pond
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=PON
  TITLE:=Airoha OMCI and OAM agent
  DEPENDS:=+kmod-airoha-xpon +ip-full +airoha-ponctl +libmbedtls
endef

define Package/airoha-pond/description
 OMCI and OAM protocol agent for Airoha PON interfaces.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src-c $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) -I$(PKG_BUILD_DIR)/src-c \
		$(PKG_BUILD_DIR)/src-c/main.c $(PKG_BUILD_DIR)/src-c/config.c \
		$(PKG_BUILD_DIR)/src-c/control.c $(PKG_BUILD_DIR)/src-c/runtime.c \
		$(PKG_BUILD_DIR)/src-c/transport.c $(PKG_BUILD_DIR)/src-c/security.c \
		$(PKG_BUILD_DIR)/src-c/omci.c $(PKG_BUILD_DIR)/src-c/oam.c \
		$(PKG_BUILD_DIR)/src-c/daemon.c $(TARGET_LDFLAGS) -lmbedcrypto -pthread \
		-o $(PKG_BUILD_DIR)/airoha-pond
endef

define Package/airoha-pond/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/airoha-pond $(1)/usr/sbin/
	$(INSTALL_DIR) $(1)/usr/bin
	$(LN) /usr/sbin/airoha-pond $(1)/usr/bin/pondctl
	$(INSTALL_DIR) $(1)/usr/libexec
	$(INSTALL_BIN) ./files/airoha-pond-run $(1)/usr/libexec/
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/airoha-pond.init $(1)/etc/init.d/airoha-pond
endef

$(eval $(call BuildPackage,airoha-pond))
