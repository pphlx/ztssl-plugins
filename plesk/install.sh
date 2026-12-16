#!/bin/bash
# ==============================================================================
# ZeroTrustSSL AutoSSL — Plesk Extension Installer (zerotrustssl.org)
# ==============================================================================
set -e

echo "[*] Registering ZeroTrustSSL extension in Plesk..."

# Optional fallback IP2 transport CLI if host PHP lacks ext-sodium
if [ ! -x /usr/local/bin/zerotrustssl ]; then
    curl -fsSL "https://github.com/pphlx/ztssl-plugins/releases/latest/download/zerotrustssl-linux" -o /usr/local/bin/zerotrustssl \
        || curl -fsSL "https://acme.zerotrustssl.org/zerotrustssl-linux" -o /usr/local/bin/zerotrustssl \
        || true
    [ -f /usr/local/bin/zerotrustssl ] && chmod 755 /usr/local/bin/zerotrustssl || true
fi

# Plesk extension registration CLI
if command -v plesk >/dev/null 2>&1; then
    plesk bin extension --register zerotrustssl || true
fi

echo "[+] ZeroTrustSSL extension registered in Plesk!"
exit 0
