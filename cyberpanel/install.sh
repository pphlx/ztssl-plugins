#!/bin/bash
# ==============================================================================
# ZeroTrustSSL AutoSSL — CyberPanel Extension Installer (zerotrustssl.org)
# ==============================================================================
set -e

CYBERCP_DIR="/usr/local/CyberCP"
EXTENSIONS_DIR="$CYBERCP_DIR/extensions"

echo "[*] Installing ZeroTrustSSL for CyberPanel..."

mkdir -p "$EXTENSIONS_DIR/zerotrustssl"
cp autossl.py "$EXTENSIONS_DIR/zerotrustssl/autossl.py"
cp plugin.json "$EXTENSIONS_DIR/zerotrustssl/plugin.json"

# Install zero-dependency Go IP2 bridge binary as universal fallback alongside Python cryptography
if [ ! -x /usr/local/bin/zerotrustssl ]; then
    curl -fsSL "https://github.com/pphlx/ztssl-plugins/releases/latest/download/zerotrustssl-linux" -o /usr/local/bin/zerotrustssl \
        || curl -fsSL "https://acme.zerotrustssl.org/zerotrustssl-linux" -o /usr/local/bin/zerotrustssl \
        || true
    [ -f /usr/local/bin/zerotrustssl ] && chmod 755 /usr/local/bin/zerotrustssl || true
fi

# Register cron for CyberPanel LiteSpeed reload (auto-upgrades legacy solo certs)
CRON_FILE="/etc/cron.d/cyberpanel_zerotrustssl"
cat << 'EOF' > "$CRON_FILE"
*/15 * * * * root /usr/bin/python3 /usr/local/CyberCP/extensions/zerotrustssl/autossl.py >/dev/null 2>&1
EOF
chmod 644 "$CRON_FILE"

echo "[+] ZeroTrustSSL installed in CyberPanel!"
exit 0
