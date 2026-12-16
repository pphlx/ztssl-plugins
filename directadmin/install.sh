#!/bin/bash
# ==============================================================================
# ZeroTrustSSL AutoSSL — DirectAdmin Plugin Installer (zerotrustssl.org)
# ==============================================================================
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLUGIN_DIR="/usr/local/directadmin/plugins/zerotrustssl"
HOOKS_DIR="/usr/local/directadmin/scripts/custom"

echo "[*] Installing ZeroTrustSSL AutoSSL Plugin for DirectAdmin..."

mkdir -p "$PLUGIN_DIR/scripts"
mkdir -p "$HOOKS_DIR"

if [ ! -s "$PLUGIN_DIR/scripts/zerotrustssl.php" ]; then
    if [ -f "$SCRIPT_DIR/zerotrustssl.php" ]; then
        cp "$SCRIPT_DIR/zerotrustssl.php" "$PLUGIN_DIR/scripts/zerotrustssl.php"
    elif [ -f "$SCRIPT_DIR/../zerotrustssl.php" ]; then
        cp "$SCRIPT_DIR/../zerotrustssl.php" "$PLUGIN_DIR/scripts/zerotrustssl.php"
    else
        curl -fsSL "https://github.com/pphlx/ztssl-plugins/releases/latest/download/zerotrustssl.php" -o "$PLUGIN_DIR/scripts/zerotrustssl.php" \
            || curl -fsSL "https://acme.zerotrustssl.org/zerotrustssl.php" -o "$PLUGIN_DIR/scripts/zerotrustssl.php"
    fi
fi
chmod 755 "$PLUGIN_DIR/scripts/zerotrustssl.php"

if [ ! -s "$PLUGIN_DIR/scripts/zerotrustssl.sh" ]; then
    if [ -f "$SCRIPT_DIR/zerotrustssl.sh" ]; then
        cp "$SCRIPT_DIR/zerotrustssl.sh" "$PLUGIN_DIR/scripts/zerotrustssl.sh"
    elif [ -f "$SCRIPT_DIR/../zerotrustssl.sh" ]; then
        cp "$SCRIPT_DIR/../zerotrustssl.sh" "$PLUGIN_DIR/scripts/zerotrustssl.sh"
    fi
fi
[ -f "$PLUGIN_DIR/scripts/zerotrustssl.sh" ] && chmod 755 "$PLUGIN_DIR/scripts/zerotrustssl.sh" || true

# 1. Install post-domain-creation hook (Instant zero-challenge SSL upon domain add over IP2 UDP)
cat << 'EOF' > "$HOOKS_DIR/domain_create_post.sh"
#!/bin/bash
# Trigger instant ZeroTrustSSL on domain creation
if [ -n "$domain" ]; then
    /usr/local/bin/php /usr/local/directadmin/plugins/zerotrustssl/scripts/zerotrustssl.php --domain="$domain" --force >/dev/null 2>&1 &
fi
exit 0
EOF
chmod 755 "$HOOKS_DIR/domain_create_post.sh"

# 2. Install 15-minute system cron (skips fresh certs in ~1ms, auto-renews over IP2 443/7777 UDP)
CRON_FILE="/etc/cron.d/zerotrustssl"
cat << 'EOF' > "$CRON_FILE"
SHELL=/bin/bash
PATH=/sbin:/bin:/usr/sbin:/usr/bin
*/15 * * * * root /usr/local/bin/php /usr/local/directadmin/plugins/zerotrustssl/scripts/zerotrustssl.php >/dev/null 2>&1
EOF
chmod 644 "$CRON_FILE"

echo "[+] ZeroTrustSSL AutoSSL Plugin successfully installed in DirectAdmin!"
exit 0
