#!/usr/bin/env python3
"""
ZeroTrustSSL AutoSSL — CyberPanel & OpenLiteSpeed Engine (zerotrustssl.org)
- Persistent Sovereign Domain Key (Q_Domain for RFC 9460 HTTPS key65280)
- Ephemeral Node Key + CSR in temporary memory/files (shredded after mount)
- 2-Phase Simultaneous Dual-Signature Co-Minting (/api/comint/init -> /api/comint/finalize)
- Native IP2 0-RTT AEAD UDP Transport (443/7777) via cryptography or /usr/local/bin/zerotrustssl -ip2-rpc
- Auto-upgrades legacy solo-signed certificates missing OID 1.3.6.1.4.1.99999.2
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request

ACME_URL = os.environ.get("ZEROTRUST_ACME_URL", "https://acme.zerotrustssl.org").rstrip("/")
KEYS_DIR = os.environ.get("ZEROTRUST_KEYS_DIR", "/etc/zerotrustssl/keys")
TRANSPORT = os.environ.get("ZEROTRUST_TRANSPORT", "auto").strip().lower() or "auto"
IP2_CLI = os.environ.get("ZEROTRUST_IP2_CLI", "/usr/local/bin/zerotrustssl")
BUFFER_HOURS = 48
DUAL_SIG_OID = "1.3.6.1.4.1.99999.2"

IP2_MAGIC = 0x49503201
IP2_PROTO = 0x0001
IP2_MAX_HOPS = 33
IP2_HKDF_INFO = b"IP2-0RTT-AEAD-V1"


def get_installed_domains():
    vhosts_dir = "/usr/local/lsws/conf/vhosts"
    if not os.path.exists(vhosts_dir):
        return []
    return [d for d in os.listdir(vhosts_dir) if os.path.isdir(os.path.join(vhosts_dir, d))]


def check_cert_hours(domain):
    cert_path = f"/etc/letsencrypt/live/{domain}/fullchain.pem"
    if not os.path.exists(cert_path):
        return 0
    try:
        proc = subprocess.run(
            ["openssl", "x509", "-in", cert_path, "-noout", "-enddate", "-text"],
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        )
        if DUAL_SIG_OID not in proc.stdout:
            return 0  # Legacy solo-signed cert: upgrade immediately

        match = re.search(r"notAfter=(.+)", proc.stdout)
        if not match:
            return 0
        end_str = match.group(1).strip()
        not_after = time.strptime(end_str, "%b %d %H:%M:%S %Y %Z")
        return int((time.mktime(not_after) - time.time()) / 3600)
    except Exception:
        return 0


def spki_sha256_from_pub_pem(pub_pem_str):
    clean = re.sub(r"-----(BEGIN|END) PUBLIC KEY-----|\s+", "", pub_pem_str)
    der = base64.b64decode(clean)
    return hashlib.sha256(der).hexdigest()


def ensure_owner_key(domain):
    os.makedirs(KEYS_DIR, mode=0o700, exist_ok=True)
    os.chmod(KEYS_DIR, 0o700)
    clean_domain = re.sub(r"[^a-zA-Z0-9.-]", "_", domain)
    key_path = os.path.join(KEYS_DIR, f"{clean_domain}_sovereign.key")
    doc_path = os.path.join(os.path.dirname(KEYS_DIR), f"DNS_SETUP_{clean_domain}.txt")

    is_new = False
    if not os.path.exists(key_path):
        is_new = True
        subprocess.run(
            ["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", key_path],
            check=True,
            capture_output=True,
            timeout=10,
        )
        os.chmod(key_path, 0o600)

    pub_proc = subprocess.run(
        ["openssl", "pkey", "-in", key_path, "-pubout"],
        capture_output=True,
        text=True,
        check=True,
        timeout=5,
    )
    owner_pub_pem = pub_proc.stdout
    owner_q_hex = spki_sha256_from_pub_pem(owner_pub_pem)

    if is_new or not os.path.exists(doc_path):
        with open(doc_path, "w", encoding="utf-8") as f:
            f.write(
                "======================================================================\n"
                f"  SOVEREIGN IDENTITY & CLOUDFLARE DNS SETUP: [{domain}]\n"
                "======================================================================\n"
                f"Domain:            {domain}\n"
                f"Private Key File:  {key_path}\n"
                f"Sovereign Key (Q): {owner_q_hex}\n"
                "Record Type:       HTTPS (Type 65 / RFC 9460)\n"
                f"Name:              {domain}  (or {domain}.com for sovereign sTLDs)\n"
                f"Value:             alpn=\"h2,h3\" ipv4hint=\"<YOUR_SERVER_IP>\" key65280=\"{owner_q_hex}\"\n"
                "======================================================================\n"
            )
    return key_path, owner_pub_pem, owner_q_hex


def hkdf_sha256_ip2(shared_secret):
    prk = hmac.new(b"\x00" * 32, shared_secret, hashlib.sha256).digest()
    return hmac.new(prk, IP2_HKDF_INFO + b"\x01", hashlib.sha256).digest()


def resolve_ip2_target():
    req = urllib.request.Request(f"{ACME_URL}/api/engine", method="GET")
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, context=ctx, timeout=8) as resp:
        info = json.loads(resp.read().decode("utf-8"))
    if not info.get("ip2Enabled") or not info.get("ip2PubKeyHex"):
        return None
    host = urllib.parse.urlparse(ACME_URL).hostname
    if not host:
        return None
    ports = info.get("ip2UdpPorts") or [info.get("ip2UdpPort", 443)]
    addrs = [(host, int(p)) for p in ports if int(p) > 0]
    return addrs, info["ip2PubKeyHex"].strip().lower(), bool(info.get("ip2OnlyMint"))


def ip2_round_trip_py(host_port, dst_pub_hex, action, payload):
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    dst_pub_bytes = bytes.fromhex(dst_pub_hex)
    dst_pub = X25519PublicKey.from_public_bytes(dst_pub_bytes)
    eph_priv = X25519PrivateKey.generate()
    eph_pub_bytes = eph_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    sym_key = hkdf_sha256_ip2(eph_priv.exchange(dst_pub))
    aesgcm = AESGCM(sym_key)

    b64_req = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
    chunks = [b64_req[i : i + 800] for i in range(0, len(b64_req), 800)] or [""]
    req_id = secrets.token_hex(8)
    total = len(chunks)

    addr_info = socket.getaddrinfo(host_port[0], host_port[1], type=socket.SOCK_DGRAM)
    if not addr_info:
        return None
    af, socktype, proto, _, sa = addr_info[0]
    sock = socket.socket(af, socktype, proto)
    sock.settimeout(4.5)
    try:
        for idx, chunk in enumerate(chunks):
            env = json.dumps(
                {"id": req_id, "idx": idx, "total": total, "action": action, "chunk": chunk}
            ).encode("utf-8")
            nonce = secrets.token_bytes(12)
            hdr = struct.pack("!IHBB", IP2_MAGIC, IP2_PROTO, IP2_MAX_HOPS, 0) + eph_pub_bytes + dst_pub_bytes + nonce
            ct = aesgcm.encrypt(nonce, env, hdr)
            sock.sendto(hdr + ct, sa)

        parts = {}
        expected_total = -1
        deadline = time.time() + 4.5
        while time.time() < deadline:
            try:
                pkt, _ = sock.recvfrom(4096)
            except socket.timeout:
                break
            if len(pkt) < 100:
                continue
            magic, proto_id, _, _ = struct.unpack("!IHBB", pkt[:8])
            if magic != IP2_MAGIC or proto_id != IP2_PROTO:
                continue
            sender_pub = pkt[8:40]
            dest_pub = pkt[40:72]
            if not hmac.compare_digest(dest_pub, eph_pub_bytes):
                continue
            r_nonce = pkt[72:84]
            r_hdr = pkt[:84]
            r_sym = hkdf_sha256_ip2(eph_priv.exchange(X25519PublicKey.from_public_bytes(sender_pub)))
            try:
                plain = AESGCM(r_sym).decrypt(r_nonce, pkt[84:], r_hdr)
            except Exception:
                continue
            env = json.loads(plain.decode("utf-8"))
            if env.get("id") != req_id or "total" not in env:
                continue
            expected_total = int(env["total"])
            parts[int(env["idx"])] = env.get("chunk", "")
            if expected_total > 0 and len(parts) == expected_total:
                break

        if expected_total <= 0 or len(parts) != expected_total:
            return None
        combined = "".join(parts[i] for i in range(expected_total))
        rpc_resp = json.loads(base64.b64decode(combined).decode("utf-8"))
        return int(rpc_resp["statusCode"]), rpc_resp.get("body", {})
    finally:
        sock.close()


def post_json_https(url, payload):
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, context=ctx, timeout=15) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def post_authority_rpc(action, payload):
    if TRANSPORT != "https":
        try:
            target = resolve_ip2_target()
            if target is not None:
                addrs, pub_hex, ip2_only = target
                try:
                    for hp in addrs:
                        res = ip2_round_trip_py(hp, pub_hex, action, payload)
                        if res is not None:
                            return res
                except ImportError:
                    pass
                if os.path.exists(IP2_CLI) and os.access(IP2_CLI, os.X_OK):
                    proc = subprocess.run(
                        [IP2_CLI, "-ip2-rpc", "-acme-url", ACME_URL, "-transport", TRANSPORT, "-action", action],
                        input=json.dumps(payload),
                        capture_output=True,
                        text=True,
                        timeout=20,
                    )
                    if proc.stdout.strip():
                        bridge = json.loads(proc.stdout.strip())
                        return int(bridge.get("statusCode", 0)), bridge.get("body", {})
                if TRANSPORT == "ip2" or ip2_only:
                    raise RuntimeError("IP2 UDP transport failed and server mandates IP2-only minting")
        except Exception as exc:
            if TRANSPORT == "ip2":
                raise RuntimeError(f"IP2 transport failed: {exc}") from exc

    return post_json_https(f"{ACME_URL}/api/{action}", payload)


def co_mint_domain(domain):
    owner_key_path, owner_pub_pem, owner_q_hex = ensure_owner_key(domain)

    tmpdir = tempfile.mkdtemp(prefix="ztssl_")
    try:
        node_key_path = os.path.join(tmpdir, "node.key")
        node_csr_path = os.path.join(tmpdir, "node.csr")

        subprocess.run(
            ["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", node_key_path],
            check=True,
            capture_output=True,
            timeout=5,
        )
        os.chmod(node_key_path, 0o600)

        ext_cfg = os.path.join(tmpdir, "san.cnf")
        with open(ext_cfg, "w", encoding="utf-8") as f:
            f.write(
                "[req]\n"
                "prompt = no\n"
                "distinguished_name = dn\n"
                "req_extensions = req_ext\n"
                "[dn]\n"
                f"CN = {domain}\n"
                "[req_ext]\n"
                f"subjectAltName = DNS:{domain},DNS:*.{domain}\n"
            )

        subprocess.run(
            ["openssl", "req", "-new", "-key", node_key_path, "-out", node_csr_path, "-config", ext_cfg],
            check=True,
            capture_output=True,
            timeout=5,
        )

        node_pub_proc = subprocess.run(
            ["openssl", "ec", "-in", node_key_path, "-pubout"],
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        )
        node_q_hex = spki_sha256_from_pub_pem(node_pub_proc.stdout)

        with open(node_csr_path, "r", encoding="utf-8") as f:
            csr_pem = f.read()
        with open(node_key_path, "r", encoding="utf-8") as f:
            node_priv_pem = f.read()

        reveal_bytes = secrets.token_bytes(32)
        owner_commit = hashlib.sha256(reveal_bytes).hexdigest()
        reveal_hex = reveal_bytes.hex()

        status, init_data = post_authority_rpc(
            "comint/init",
            {
                "domain": domain,
                "csr": csr_pem,
                "ownerPubPem": owner_pub_pem,
                "ownerCommit": owner_commit,
                "days": 3,
                "capabilities": ["*"],
            },
        )
        if status != 200 or "sessionId" not in init_data or "moldBase64" not in init_data:
            raise RuntimeError(f"comint/init failed: {init_data}")

        mold_raw = base64.b64decode(init_data["moldBase64"])
        expected_hash = hashlib.sha256(b"ZTCRT-MOLD-v2|" + mold_raw).hexdigest()
        if not hmac.compare_digest(expected_hash, init_data["moldHash"].lower()):
            raise RuntimeError("moldHash integrity mismatch")

        mold = json.loads(mold_raw.decode("utf-8"))
        if (
            mold.get("domain", "").lower() != domain.lower()
            or mold.get("ownerSpkiSha256", "").lower() != owner_q_hex.lower()
            or mold.get("nodeSpkiSha256", "").lower() != node_q_hex.lower()
        ):
            raise RuntimeError("frozen mold verification mismatch")

        sig_proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", owner_key_path],
            input=b"ZTCRT-MOLD-v2|" + mold_raw,
            capture_output=True,
            check=True,
            timeout=5,
        )
        owner_sig_b64 = base64.b64encode(sig_proc.stdout).decode("ascii")

        fin_status, fin_data = post_authority_rpc(
            "comint/finalize",
            {
                "sessionId": init_data["sessionId"],
                "ownerSig": owner_sig_b64,
                "ownerCommitReveal": reveal_hex,
            },
        )
        if fin_status != 200 or "fullchain" not in fin_data:
            raise RuntimeError(f"comint/finalize failed: {fin_data}")

        target_dir = f"/etc/letsencrypt/live/{domain}"
        os.makedirs(target_dir, mode=0o755, exist_ok=True)
        with open(f"{target_dir}/fullchain.pem", "w", encoding="utf-8") as f:
            f.write(fin_data["fullchain"])
        priv_out = f"{target_dir}/privkey.pem"
        with open(priv_out, "w", encoding="utf-8") as f:
            f.write(node_priv_pem)
        os.chmod(priv_out, 0o600)
        if fin_data.get("ztcrtJson"):
            with open(f"{target_dir}/{domain}.ztcrt", "w", encoding="utf-8") as f:
                f.write(fin_data["ztcrtJson"])

        subprocess.run(["/usr/local/lsws/bin/lswsctrl", "graceful"], capture_output=True, timeout=10)
        print(f"[+] Co-Minted Dual-Signed SSL for {domain} (Serial: {fin_data.get('serialNumber')})")
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def main():
    domains = get_installed_domains()
    for domain in domains:
        hours_left = check_cert_hours(domain)
        if hours_left <= BUFFER_HOURS:
            try:
                co_mint_domain(domain)
            except Exception as exc:
                print(f"[-] Failed to co-mint {domain}: {exc}")


if __name__ == "__main__":
    main()
