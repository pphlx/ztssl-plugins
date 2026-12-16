# ZeroTrustSSL Plugins & Sovereign MuSig2 CLI (`ztssl-plugins`)

Official open-source client plugins, shared hosting scripts, and native zero-dependency Go MuSig2 CLI for **[ZeroTrustSSL](https://zerotrustssl.org/)** (`https://acme.zerotrustssl.org`).

All certificates are co-minted live between the domain owner key (`Q_Domain`, pinned in RFC 9460 HTTPS `key65280`) and the ephemeral 12-hour ZeroTrustSSL issuing CA (`ZE1` / `ZE2`) over **IP2 0-RTT AEAD (UDP `443` / `7777`)**, producing Dual-Signed **`.ztcrt` + X.509** certificates with **24h rotation / 72h expiry** and zero static CA HSM keys.

## Release Distributions (Tracks A, B, C)

Download verified artifacts (with `SHA256SUMS.txt` & GitHub SLSA build provenance) from **[Releases](https://github.com/pphlx/ztssl-plugins/releases/latest)**:

| Track | Artifact | Platform / Panel | Download |
| :--- | :--- | :--- | :--- |
| **Track A** | `zerotrustssl-shared.zip` | Shared Hosting / Non-Root DirectAdmin (`zerotrustssl.php`, `.sh`, `.env.example`) | [Download](https://github.com/pphlx/ztssl-plugins/releases/latest/download/zerotrustssl-shared.zip) |
| **Track A** | `zerotrustssl.php` | Standalone single-file PHP 7.4+ AutoSSL client (`*/15` user cron) | [Download](https://github.com/pphlx/ztssl-plugins/releases/latest/download/zerotrustssl.php) |
| **Track B** | `zerotrustssl-directadmin.tar.gz` | DirectAdmin Admin Plugin (`Plugin Manager → Add Plugin → URL`) | [Download](https://github.com/pphlx/ztssl-plugins/releases/latest/download/zerotrustssl-directadmin.tar.gz) |
| **Track B** | `zerotrustssl-cpanel.tar.gz` | cPanel / WHM `ZeroTrustSSL.pm` AutoSSL provider | [Download](https://github.com/pphlx/ztssl-plugins/releases/latest/download/zerotrustssl-cpanel.tar.gz) |
| **Track B** | `zerotrustssl-cyberpanel.tar.gz` | CyberPanel / OpenLiteSpeed `autossl.py` hook | [Download](https://github.com/pphlx/ztssl-plugins/releases/latest/download/zerotrustssl-cyberpanel.tar.gz) |
| **Track B** | `zerotrustssl-plesk.zip` | Plesk `CustomCertificateProvider.php` extension | [Download](https://github.com/pphlx/ztssl-plugins/releases/latest/download/zerotrustssl-plesk.zip) |
| **Track C** | `zerotrustssl-linux` | Native Go CLI (Linux x64, 2-of-2 Schnorr MuSig2 P-384 + `verify`) | [Download](https://github.com/pphlx/ztssl-plugins/releases/latest/download/zerotrustssl-linux) |
| **Track C** | `zerotrustssl.exe` | Native Go CLI (Windows x64, 2-of-2 Schnorr MuSig2 P-384 + `verify`) | [Download](https://github.com/pphlx/ztssl-plugins/releases/latest/download/zerotrustssl.exe) |

## Quick Start

### Track C — Native Go MuSig2 CLI (Linux)
```bash
curl -fsSL https://github.com/pphlx/ztssl-plugins/releases/latest/download/zerotrustssl-linux -o /usr/local/bin/zerotrustssl
chmod +x /usr/local/bin/zerotrustssl
zerotrustssl -domain yourdomain.com
```

### Track A — Shared Hosting (No Root)
```bash
mkdir -p ~/.zerotrustssl
curl -fsSLO https://github.com/pphlx/ztssl-plugins/releases/latest/download/zerotrustssl-shared.zip
unzip zerotrustssl-shared.zip -d ~/.zerotrustssl
cd ~/.zerotrustssl && chmod +x zerotrustssl.sh && cp .env.example .env && chmod 600 .env
php zerotrustssl.php
```

### Root CA & End-User Browser Verification
- **Root CA (`ZeroTrustSSL Root G2`)**: `https://acme.zerotrustssl.org/ca.crt`
- **Desktop Companion & Sovereign sTLD Resolver**: [`pphlx/sTLD-Anycast`](https://github.com/pphlx/sTLD-Anycast)

## License

Apache License 2.0 — see [LICENSE](LICENSE).
