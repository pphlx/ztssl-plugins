#!/bin/bash
# ==============================================================================
# ZeroTrustSSL AutoSSL Shell Wrapper for Shared Hosting & DirectAdmin
# ==============================================================================
set -e

# Resolve absolute directory where this script and zerotrustssl.php reside
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

PHP_SCRIPT="$SCRIPT_DIR/zerotrustssl.php"

if [ ! -f "$PHP_SCRIPT" ]; then
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [ERROR] zerotrustssl.php not found in $SCRIPT_DIR" >&2
    exit 1
fi

# 1. Auto-detect PHP CLI binary across common Shared Hosting paths
PHP_BIN=""

if [ -n "$PHP_CLI" ] && [ -x "$PHP_CLI" ]; then
    PHP_BIN="$PHP_CLI"
elif command -v php >/dev/null 2>&1; then
    PHP_BIN="$(command -v php)"
elif [ -x "/usr/local/bin/php" ]; then
    PHP_BIN="/usr/local/bin/php"
elif [ -x "/usr/bin/php" ]; then
    PHP_BIN="/usr/bin/php"
elif [ -x "/usr/local/php83/bin/php" ]; then
    PHP_BIN="/usr/local/php83/bin/php"
elif [ -x "/usr/local/php82/bin/php" ]; then
    PHP_BIN="/usr/local/php82/bin/php"
elif [ -x "/usr/local/php81/bin/php" ]; then
    PHP_BIN="/usr/local/php81/bin/php"
fi

if [ -z "$PHP_BIN" ]; then
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [ERROR] No working PHP CLI binary detected. Please specify PHP_CLI in your .env" >&2
    exit 1
fi

# 2. Execute zerotrustssl.php passing all arguments ($@)
exec "$PHP_BIN" "$PHP_SCRIPT" "$@"

