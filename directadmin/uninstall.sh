#!/bin/bash
# ==============================================================================
# ZeroTrustSSL AutoSSL — DirectAdmin Plugin Uninstaller
# ==============================================================================
echo "[*] Uninstalling ZeroTrustSSL AutoSSL Plugin..."

rm -f /etc/cron.d/zerotrustssl
rm -f /usr/local/directadmin/scripts/custom/domain_create_post.sh

echo "[+] Uninstalled successfully."
exit 0
