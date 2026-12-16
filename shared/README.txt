================================================================================
  ZeroTrustSSL — Shared Hosting Client (Non-Root / No Admin Access Required)
  https://zerotrustssl.org
================================================================================

Use this bundle when your hosting provider has not installed the ZeroTrustSSL
server plugin and you do NOT have root access.

Requirements:
  - PHP CLI (>= 7.4) with `openssl` and `curl` extensions enabled
  - DirectAdmin User account (or manual cert upload if on another panel)
  - Publicly reachable server IP matching your domain's authoritative DNS

--------------------------------------------------------------------------------
1. Upload & Prepare Directory (OUTSIDE public_html)
--------------------------------------------------------------------------------
Never put zerotrustssl.php, .env, keys/, or certs/ inside public_html or any
web-accessible folder. Keep everything inside a private home directory:

    mkdir -p ~/.zerotrustssl
    unzip zerotrustssl-shared.zip -d ~/.zerotrustssl
    cd ~/.zerotrustssl
    chmod +x zerotrustssl.sh
    cp .env.example .env
    chmod 600 .env

(Optional) To restrict which domains are managed instead of auto-discovering all
domains on your hosting account:

    cp domains.json.example domains.json

--------------------------------------------------------------------------------
2. Create a Restricted DirectAdmin Login Key (One-Time)
--------------------------------------------------------------------------------
If you are on DirectAdmin shared hosting:
  1. Log into DirectAdmin -> Account Manager -> Login Keys -> Create Login Key.
  2. Restrict allowed commands to ONLY:
       - CMD_API_SSL
       - CMD_API_SHOW_DOMAINS
       - CMD_API_DOMAIN
  3. Allow localhost IP (127.0.0.1) and leave expiration blank (or set rotation).
  4. Put your username and Login Key into ~/.zerotrustssl/.env:
       DA_USER=your_username
       DA_LOGIN_KEY=your_login_key

(If you use another shared panel without API support, leave DA_LOGIN_KEY unset;
zerotrustssl.php will save ./certs/<domain>_fullchain.pem, _privkey.pem, and
.ztcrt so you can paste or upload them in your panel's SSL/TLS manager.)

--------------------------------------------------------------------------------
3. First Run & RFC 9460 DNS Anchor (key65280)
--------------------------------------------------------------------------------
Run once manually to generate your persistent Sovereign Domain Key (Q_Domain)
and co-mint your first 72-hour Dual-Signed certificate:

    php ~/.zerotrustssl/zerotrustssl.php

On first run for a domain, a DNS guide file is created at:
    ~/.zerotrustssl/DNS_SETUP_<domain>.txt

Copy the printed HTTPS (Type 65 / RFC 9460) record into Cloudflare or your
authoritative DNS provider (for example: alpn="h2,h3" key65280="<64-hex>").
Note: Q_Domain stays fixed across daily renewals, so you only add this DNS
record once.

Force an immediate test renewal anytime with:
    php ~/.zerotrustssl/zerotrustssl.php --force

--------------------------------------------------------------------------------
4. Enable Zero-Touch Auto-Renewal (User Cron Job)
--------------------------------------------------------------------------------
In DirectAdmin -> Advanced Features -> Cron Jobs -> Create Cron Job:
  Minute: */15   Hour: *   Day: *   Month: *   Day of Week: *
  Command:
    /bin/bash "$HOME/.zerotrustssl/zerotrustssl.sh" >/dev/null 2>&1
  (or directly: php -q "$HOME/.zerotrustssl/zerotrustssl.php" >/dev/null 2>&1)

Every run checks local port 443 / DirectAdmin SNI in ~2ms, verifies OID
1.3.6.1.4.1.99999.2 is present, skips fresh certs (>48h remaining) with zero
network calls, and renews 72h certs every 24h automatically.

--------------------------------------------------------------------------------
5. Trusting Root CA & Active Enforcement
--------------------------------------------------------------------------------
  - Root CA download: https://acme.zerotrustssl.org/ca.crt
  - End-user browser verification & sovereign sTLD resolver:
    https://github.com/pphlx/sTLD-Anycast
================================================================================
