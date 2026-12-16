<?php
/**
 * ZeroTrustSSL Dual-Signed Certificate Provider Hook for Plesk (zerotrustssl.org)
 * Uses 2-Phase Simultaneous Co-Minting (/api/comint/init -> /api/comint/finalize)
 * over native IP2 0-RTT AEAD UDP (443/7777) anchored to RFC 9460 HTTPS key65280.
 */
class Modules_Zerotrustssl_CustomCertificateProvider
{
    private string $acmeUrl;
    private string $keysDir;
    private string $transport;

    public function __construct()
    {
        $this->acmeUrl   = rtrim(getenv('ZEROTRUST_ACME_URL') ?: 'https://acme.zerotrustssl.org', '/');
        $this->keysDir   = getenv('ZEROTRUST_KEYS_DIR') ?: '/usr/local/psa/var/modules/zerotrustssl/keys';
        $this->transport = strtolower(trim(getenv('ZEROTRUST_TRANSPORT') ?: 'auto'));
    }

    public function issueCertificate(string $domain): array
    {
        $ownerData = $this->getOrCreateOwnerKey($domain);
        if (!$ownerData['resource']) {
            throw new RuntimeException('Failed to initialize Sovereign Owner Key');
        }

        // Ephemeral ECDSA P-384 node keypair in volatile RAM
        $nodeKey = openssl_pkey_new([
            'curve_name'       => 'secp384r1',
            'private_key_type' => OPENSSL_KEYTYPE_EC,
        ]);
        if (!$nodeKey) {
            throw new RuntimeException('Failed to generate ephemeral node key: ' . openssl_error_string());
        }
        openssl_pkey_export($nodeKey, $nodePrivKeyPEM);
        $nodeDetails = openssl_pkey_get_details($nodeKey);
        $nodeQHex    = $this->computeSpkiSha256($nodeDetails['key'] ?? '');

        $csrResource = openssl_csr_new(['commonName' => $domain], $nodeKey, ['digest_alg' => 'sha256']);
        if (!$csrResource) {
            throw new RuntimeException('Failed to generate CSR: ' . openssl_error_string());
        }
        openssl_csr_export($csrResource, $csrPEM);

        $revealBin   = random_bytes(32);
        $ownerCommit = hash('sha256', $revealBin);
        $revealHex   = bin2hex($revealBin);

        $transportUsed = null;
        $initData = $this->postAuthorityRpc('comint/init', [
            'domain'       => $domain,
            'csr'          => $csrPEM,
            'ownerPubPem'  => $ownerData['pub_pem'],
            'ownerCommit'  => $ownerCommit,
            'days'         => 3,
            'capabilities' => ['*'],
        ], $transportUsed);
        if (empty($initData['sessionId']) || empty($initData['moldBase64']) || empty($initData['moldHash'])) {
            throw new RuntimeException('Invalid Co-Mint Init response from ZeroTrustSSL');
        }

        $moldRaw = base64_decode($initData['moldBase64'], true);
        if ($moldRaw === false || !hash_equals(strtolower($initData['moldHash']), hash('sha256', 'ZTCRT-MOLD-v2|' . $moldRaw))) {
            throw new RuntimeException('Mold integrity verification failed');
        }

        $mold = json_decode($moldRaw, true);
        if (!is_array($mold) ||
            strtolower($mold['domain'] ?? '') !== strtolower($domain) ||
            strtolower($mold['ownerSpkiSha256'] ?? '') !== strtolower($ownerData['q_hex']) ||
            strtolower($mold['nodeSpkiSha256'] ?? '') !== strtolower($nodeQHex)
        ) {
            throw new RuntimeException('Frozen Mold mismatch against requested domain/keys');
        }

        if (!openssl_sign('ZTCRT-MOLD-v2|' . $moldRaw, $ownerSigRaw, $ownerData['resource'], OPENSSL_ALGO_SHA256)) {
            throw new RuntimeException('Owner signature failed: ' . openssl_error_string());
        }

        $finTransport = $transportUsed;
        $finData = $this->postAuthorityRpc('comint/finalize', [
            'sessionId'         => $initData['sessionId'],
            'ownerSig'          => base64_encode($ownerSigRaw),
            'ownerCommitReveal' => $revealHex,
        ], $finTransport);

        return [
            'certificate' => $finData['certificate'] ?? '',
            'chain'       => $finData['chain'] ?? '',
            'fullchain'   => $finData['fullchain'] ?? '',
            'privateKey'  => $nodePrivKeyPEM,
            'ztcrt'       => $finData['ztcrtJson'] ?? '',
        ];
    }

    private function getOrCreateOwnerKey(string $domain): array
    {
        if (!is_dir($this->keysDir)) {
            @mkdir($this->keysDir, 0700, true);
            @chmod($this->keysDir, 0700);
        }
        $clean   = preg_replace('/[^a-zA-Z0-9.-]/', '_', $domain);
        $keyPath = "{$this->keysDir}/{$clean}_sovereign.key";
        $docPath = dirname($this->keysDir) . "/DNS_SETUP_{$clean}.txt";

        $isNew = false;
        if (file_exists($keyPath) && is_readable($keyPath)) {
            $privPEM = file_get_contents($keyPath);
            $res     = openssl_pkey_get_private($privPEM);
        } else {
            $isNew = true;
            $res   = openssl_pkey_new([
                'curve_name'       => 'secp384r1',
                'private_key_type' => OPENSSL_KEYTYPE_EC,
            ]);
            if ($res) {
                openssl_pkey_export($res, $privPEM);
                file_put_contents($keyPath, $privPEM);
                @chmod($keyPath, 0600);
            }
        }

        if (empty($res)) {
            return ['resource' => null, 'pub_pem' => '', 'q_hex' => ''];
        }
        $details = openssl_pkey_get_details($res);
        $pubPEM  = $details['key'] ?? '';
        $qHex    = $this->computeSpkiSha256($pubPEM);

        if ($isNew || !file_exists($docPath)) {
            file_put_contents($docPath,
                "Domain: {$domain}\nSovereign Key (Q): {$qHex}\n" .
                "RFC 9460 HTTPS Record (if sTLD, use {$domain}.com): alpn=\"h2,h3\" ipv4hint=\"<YOUR_SERVER_IP>\" key65280=\"{$qHex}\"\n"
            );
        }

        return ['resource' => $res, 'pub_pem' => $pubPEM, 'q_hex' => $qHex];
    }

    private function computeSpkiSha256(string $pubKeyPEM): string
    {
        $clean = preg_replace('/-----(BEGIN|END) PUBLIC KEY-----|\s+/', '', $pubKeyPEM);
        return hash('sha256', base64_decode($clean) ?: '');
    }

    private function resolveIp2Endpoint(): ?array
    {
        if (!function_exists('sodium_crypto_scalarmult') || !function_exists('sodium_crypto_scalarmult_base')) {
            return null;
        }
        $ch = curl_init("{$this->acmeUrl}/api/engine");
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 8,
        ]);
        $raw  = curl_exec($ch);
        $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($code !== 200 || empty($raw)) {
            return null;
        }
        $info = json_decode($raw, true);
        if (!is_array($info) || empty($info['ip2Enabled']) || empty($info['ip2PubKeyHex'])) {
            return null;
        }
        $host = parse_url($this->acmeUrl, PHP_URL_HOST);
        if (empty($host)) {
            return null;
        }
        $ports = (!empty($info['ip2UdpPorts']) && is_array($info['ip2UdpPorts'])) ? $info['ip2UdpPorts'] : [(int)($info['ip2UdpPort'] ?? 443)];
        $addrs = [];
        foreach ($ports as $p) {
            if ((int)$p > 0) {
                $addrs[] = $host . ':' . (int)$p;
            }
        }
        if (empty($addrs)) {
            return null;
        }
        return [
            'addrs'   => $addrs,
            'pubHex'  => strtolower(trim($info['ip2PubKeyHex'])),
            'ip2Only' => !empty($info['ip2OnlyMint']),
        ];
    }

    private function ip2RoundTrip(string $udpAddr, string $dstPubHex, string $action, array $payload): ?array
    {
        $dstPub = @hex2bin($dstPubHex);
        if ($dstPub === false || strlen($dstPub) !== 32) {
            return null;
        }
        $ephPriv = random_bytes(32);
        $ephPub  = sodium_crypto_scalarmult_base($ephPriv);
        $shared  = sodium_crypto_scalarmult($ephPriv, $dstPub);
        $prk     = hash_hmac('sha256', $shared, str_repeat("\0", 32), true);
        $symKey  = hash_hmac('sha256', "IP2-0RTT-AEAD-V1\x01", $prk, true);

        $sock = @stream_socket_client("udp://{$udpAddr}", $errno, $errstr, 5);
        if (!$sock) {
            return null;
        }
        stream_set_timeout($sock, 4);

        $b64Req = base64_encode(json_encode($payload));
        $chunks = str_split($b64Req, 800) ?: [''];
        $total  = count($chunks);
        $reqId  = bin2hex(random_bytes(8));

        for ($i = 0; $i < $total; $i++) {
            $envJson = json_encode([
                'id'     => $reqId,
                'idx'    => $i,
                'total'  => $total,
                'action' => $action,
                'chunk'  => $chunks[$i],
            ]);
            $nonce = random_bytes(12);
            $hdr   = pack('NnCC', 0x49503201, 0x0001, 33, 0) . $ephPub . $dstPub . $nonce;
            $tag   = '';
            $ct    = openssl_encrypt($envJson, 'aes-256-gcm', $symKey, OPENSSL_RAW_DATA, $nonce, $tag, $hdr, 16);
            if ($ct === false || strlen($tag) !== 16) {
                fclose($sock);
                return null;
            }
            @fwrite($sock, $hdr . $ct . $tag);
        }

        $parts         = [];
        $expectedTotal = -1;
        $deadline      = microtime(true) + 4.5;
        while (microtime(true) < $deadline) {
            $pkt = @fread($sock, 4096);
            if ($pkt === false || strlen($pkt) < 100) {
                break;
            }
            $meta = @unpack('Nmagic/nproto/ChopLimit/ChopCount', substr($pkt, 0, 8));
            if (!$meta || $meta['magic'] !== 0x49503201 || $meta['proto'] !== 0x0001) {
                continue;
            }
            $senderPub = substr($pkt, 8, 32);
            $destPub   = substr($pkt, 40, 32);
            if (!hash_equals($ephPub, $destPub)) {
                continue;
            }
            $rNonce   = substr($pkt, 72, 12);
            $ctWithTg = substr($pkt, 84);
            if (strlen($ctWithTg) < 16) {
                continue;
            }
            $rShared = sodium_crypto_scalarmult($ephPriv, $senderPub);
            $rPrk    = hash_hmac('sha256', $rShared, str_repeat("\0", 32), true);
            $rSymKey = hash_hmac('sha256', "IP2-0RTT-AEAD-V1\x01", $rPrk, true);
            $plain   = openssl_decrypt(substr($ctWithTg, 0, -16), 'aes-256-gcm', $rSymKey, OPENSSL_RAW_DATA, $rNonce, substr($ctWithTg, -16), substr($pkt, 0, 84));
            if ($plain === false) {
                continue;
            }
            $env = json_decode($plain, true);
            if (!is_array($env) || ($env['id'] ?? '') !== $reqId || !isset($env['total'])) {
                continue;
            }
            $expectedTotal = (int)$env['total'];
            $parts[(int)$env['idx']] = $env['chunk'] ?? '';
            if ($expectedTotal > 0 && count($parts) === $expectedTotal) {
                break;
            }
        }
        fclose($sock);

        if ($expectedTotal <= 0 || count($parts) !== $expectedTotal) {
            return null;
        }
        $combined = '';
        for ($i = 0; $i < $expectedTotal; $i++) {
            if (!isset($parts[$i])) {
                return null;
            }
            $combined .= $parts[$i];
        }
        $wireJson = base64_decode($combined, true);
        $rpcResp  = $wireJson !== false ? json_decode($wireJson, true) : null;
        if (!is_array($rpcResp) || !isset($rpcResp['statusCode'])) {
            return null;
        }
        return [
            'code' => (int)$rpcResp['statusCode'],
            'body' => $rpcResp['body'] ?? [],
        ];
    }

    private function postAuthorityRpc(string $action, array $payload, ?string &$transportUsed = null): array
    {
        if ($this->transport !== 'https') {
            if ($transportUsed !== null && strpos($transportUsed, 'ip2|') === 0) {
                $addr = substr($transportUsed, 4);
                $ip2  = $this->resolveIp2Endpoint();
                if ($ip2 !== null) {
                    $res = $this->ip2RoundTrip($addr, $ip2['pubHex'], $action, $payload);
                    if ($res !== null) {
                        if ($res['code'] !== 200) {
                            throw new RuntimeException("ZeroTrustSSL IP2 HTTP {$res['code']}: " . json_encode($res['body']));
                        }
                        return $res['body'];
                    }
                }
            } else {
                $ip2 = $this->resolveIp2Endpoint();
                if ($ip2 !== null) {
                    foreach ($ip2['addrs'] as $addr) {
                        $res = $this->ip2RoundTrip($addr, $ip2['pubHex'], $action, $payload);
                        if ($res !== null) {
                            $transportUsed = "ip2|{$addr}";
                            if ($res['code'] !== 200) {
                                throw new RuntimeException("ZeroTrustSSL IP2 HTTP {$res['code']}: " . json_encode($res['body']));
                            }
                            return $res['body'];
                        }
                    }
                    if ($this->transport === 'ip2' || !empty($ip2['ip2Only'])) {
                        throw new RuntimeException('ZeroTrustSSL IP2 UDP transport failed (ensure outbound UDP 443/7777 is permitted)');
                    }
                } elseif (is_executable('/usr/local/bin/zerotrustssl')) {
                    $res = $this->ip2BridgeCli($action, $payload);
                    if ($res !== null) {
                        $transportUsed = 'ip2-cli';
                        return $res;
                    }
                }
            }
        }
        $transportUsed = 'https';
        return $this->postJson("{$this->acmeUrl}/api/{$action}", $payload);
    }

    private function ip2BridgeCli(string $action, array $payload): ?array
    {
        $descriptors = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
        $cmd  = sprintf('/usr/local/bin/zerotrustssl -ip2-rpc -acme-url %s -action %s', escapeshellarg($this->acmeUrl), escapeshellarg($action));
        $proc = @proc_open($cmd, $descriptors, $pipes);
        if (!is_resource($proc)) {
            return null;
        }
        fwrite($pipes[0], json_encode($payload));
        fclose($pipes[0]);
        $out = stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        proc_close($proc);
        $decoded = json_decode((string)$out, true);
        if (!is_array($decoded) || ($decoded['statusCode'] ?? 0) !== 200) {
            return null;
        }
        return is_array($decoded['body'] ?? null) ? $decoded['body'] : [];
    }

    private function postJson(string $url, array $payload): array
    {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_POST           => true,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 15,
            CURLOPT_HTTPHEADER     => ['Content-Type: application/json'],
            CURLOPT_POSTFIELDS     => json_encode($payload),
        ]);
        $response = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if ($httpCode !== 200 || !$response) {
            throw new RuntimeException("ZeroTrustSSL API HTTP {$httpCode}: {$response}");
        }
        return json_decode($response, true) ?: [];
    }
}
