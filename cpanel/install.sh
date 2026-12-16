#!/bin/bash
# ==============================================================================
# ZeroTrustSSL — cPanel AutoSSL Provider Installer (zerotrustssl.org)
# ==============================================================================
set -e

echo "[*] Installing ZeroTrustSSL provider in cPanel..."

PROVIDERS_DIR="/var/cpanel/autossl/providers"
PERL_LIB="/usr/local/cpanel/Cpanel/SSL/Auto/Provider"

mkdir -p "$PROVIDERS_DIR"
mkdir -p "$PERL_LIB"

# Install zero-dependency Go IP2 0-RTT UDP client bridge binary
curl -fsSL "https://github.com/pphlx/ztssl-plugins/releases/latest/download/zerotrustssl-linux" -o /usr/local/bin/zerotrustssl \
    || curl -fsSL "https://acme.zerotrustssl.org/zerotrustssl-linux" -o /usr/local/bin/zerotrustssl
chmod 755 /usr/local/bin/zerotrustssl

# Copy provider definition
cp provider.json "$PROVIDERS_DIR/ZeroTrustSSL.json"
cp ZeroTrustSSL.pm "$PERL_LIB/ZeroTrustSSL.pm"

# Register with cPanel AutoSSL system
if [ -x /usr/local/cpanel/bin/autossl_check_provider ]; then
    /usr/local/cpanel/bin/autossl_check_provider --provider=ZeroTrustSSL || true
fi

echo "[+] ZeroTrustSSL is now available in cPanel 'Manage AutoSSL' dropdown!"
exit 0
