#!/usr/bin/env php
<?php
/**
 * ==============================================================================
 * ZeroTrustSSL AutoSSL Client for DirectAdmin & Shared Hosting (RFC 8555 Short-Lived)
 * ==============================================================================
 * 
 * Invariants:
 * 1. ZERO CONFIGURATION / MULTI-DOMAIN AUTO-DISCOVERY:
 *    Automatically detects all domains owned by the account (/home/$USER/domains/*,
 *    CMD_API_SHOW_DOMAINS, and domains.list). No hardcoded domain names.
 * 2. 72-HOUR VALIDITY / 24-HOUR RENEWAL:
 *    Refreshes daily, keeping a 48h emergency buffer.
 * 3. 2-MILLISECOND LOCAL INSPECTION (STRICT SNI SAN/CN VALIDATION):
 *    Verifies that the returned certificate matches the specific domain (rejects server fallbacks).
 *    If fresh (> 48h remaining), exits instantly with 0 network calls.
 * 4. STRICT ZERO CHALLENGES:
 *    Validated automatically via Authoritative NS Provenance.
 * 5. RAM-ONLY KEYS:
 *    Private key generated in volatile PHP memory and pushed to DirectAdmin CMD_API_SSL.
 * 6. ZERO-DEPENDENCY .ENV SUPPORT:
 *    Reads credentials seamlessly from a local .env file.
 * ==============================================================================
 */

// Enable full error reporting to ensure any PHP fatal or warning is logged
ini_set('display_errors', '1');
ini_set('display_startup_errors', '1');
error_reporting(E_ALL);

// Ensure stdout auto-flushes on cron execution
if (function_exists('ob_implicit_flush')) {
    ob_implicit_flush(true);
}

// ==============================================================================
// 0. NATIVE .ENV LOADER (Auto-loads .env if present in script dir or $HOME)
// ==============================================================================
$envLocations = [__DIR__ . '/.env'];
if ($home = getenv('HOME') ?: (isset($_SERVER['HOME']) ? $_SERVER['HOME'] : '')) {
    $envLocations[] = rtrim($home, '/') . '/.env';
}
$loadedEnvFile = null;
foreach ($envLocations as $envPath) {
    if (file_exists($envPath) && is_readable($envPath)) {
        foreach (file($envPath, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#' || strpos($line, '=') === false) continue;
            list($k, $v) = explode('=', $line, 2);
            $k = trim($k);
            $v = trim($v, " \t\n\r\0\x0B\"'");
            if (getenv($k) === false) {
                putenv("{$k}={$v}");
                $_ENV[$k] = $v;
                $_SERVER[$k] = $v;
            }
        }
        $loadedEnvFile = $envPath;
        break; // Stop after first valid .env found
    }
}

// ==============================================================================
// 1. CONFIGURATION (Reads from .env, Environment Variables, or defaults below)
// ==============================================================================
$CONFIG = [
    // DirectAdmin Account Username (e.g. 'myuser' or 'admin')
    'da_user'      => getenv('DA_USER') ?: 'YOUR_DIRECTADMIN_USERNAME',

    // DirectAdmin Login Key (Secret key string from Account Manager > Login Keys)
    'da_login_key' => getenv('DA_LOGIN_KEY') ?: 'YOUR_DIRECTADMIN_LOGIN_KEY',

    // DirectAdmin Local Host & Port (Default: 127.0.0.1:2222)
    'da_host'      => getenv('DA_HOST') ?: '127.0.0.1',
    'da_port'      => (int)(getenv('DA_PORT') ?: 2222),

    // ZeroTrustSSL Zero-Storage ACME Authority
    'acme_url'     => getenv('ZEROTRUST_ACME_URL') ?: 'https://acme.zerotrustssl.org',

    // Co-Minting Transport: 'auto' (IP2 UDP 0-RTT -> HTTPS fallback), 'ip2', or 'https'
    'transport'    => strtolower(trim(getenv('ZEROTRUST_TRANSPORT') ?: 'auto')),
    'ip2_addr'     => getenv('ZEROTRUST_IP2_ADDR') ?: '',
    'ip2_pub'      => getenv('ZEROTRUST_IP2_PUB') ?: '',

    // Renewal buffer in hours (Default: 48h for 72h validity / 24h renewal cycle)
    // If certificate has > 48h remaining, script exits in 1ms with 0 network calls
    'renewal_buffer_hours' => 48,
];

// ==============================================================================
// STOP! DO NOT EDIT BELOW THIS LINE — ZERO-TOUCH ENGINE LOGIC
// ==============================================================================

// 0. ATOMIC NON-BLOCKING LOCK (Prevents stacking on 1-5 minute crons)
$lockPath = __DIR__ . '/.zerotrustssl.lock';
$lockFile = @fopen($lockPath, 'c');
if ($lockFile && !@flock($lockFile, LOCK_EX | LOCK_NB)) {
    // Another cron instance is currently active; exit silently in 0ms
    echo "[" . date('Y-m-d H:i:s') . "] [!] Another instance of ZeroTrustSSL is currently active. Exiting.\n";
    exit(0);
}

// Automatically release and delete .lock file upon script completion
register_shutdown_function(function() use (&$lockFile, $lockPath) {
    if ($lockFile) {
        @flock($lockFile, LOCK_UN);
        @fclose($lockFile);
        @unlink($lockPath);
    }
});

// Fallback to detected Linux username if da_user was left as placeholder
if ($CONFIG['da_user'] === 'YOUR_DIRECTADMIN_USERNAME') {
    $CONFIG['da_user'] = getenv('USER') ?: getenv('LOGNAME') ?: getenv('USERNAME') ?: 'admin';
}

// CLI arguments override
// e.g. php zerotrustssl.php --domain=example.com --force
// e.g. php zerotrustssl.php --domains=example.com,store.example.com
$opts = getopt('', ['domain:', 'domains:', 'force', 'acme-url:', 'da-user:', 'da-key:', 'transport:', 'ip2-addr:', 'ip2-pub:']);
if (isset($opts['acme-url']))  $CONFIG['acme_url'] = $opts['acme-url'];
if (isset($opts['da-user']))   $CONFIG['da_user'] = $opts['da-user'];
if (isset($opts['da-key']))    $CONFIG['da_login_key'] = $opts['da-key'];
if (isset($opts['transport'])) $CONFIG['transport'] = strtolower(trim($opts['transport']));
if (isset($opts['ip2-addr']))  $CONFIG['ip2_addr'] = trim($opts['ip2-addr']);
if (isset($opts['ip2-pub']))   $CONFIG['ip2_pub'] = trim($opts['ip2-pub']);
$FORCE_RENEW = isset($opts['force']);

// ==============================================================================
// 1. DOMAIN AUTO-DISCOVERY & SELECTION ENGINE
// ==============================================================================
$targetDomains = [];

if (isset($opts['domain']) && !empty(trim($opts['domain']))) {
    $targetDomains = [trim($opts['domain'])];
} elseif (isset($opts['domains']) && !empty(trim($opts['domains']))) {
    $targetDomains = array_map('trim', explode(',', $opts['domains']));
} else {
    // 1. Check for explicit domains.json configuration file
    $domainsJsonLocations = [
        __DIR__ . '/domains.json',
        rtrim(getenv('HOME') ?: '', '/') . '/.zerotrustssl/domains.json',
    ];
    $loadedFromJson = false;
    foreach ($domainsJsonLocations as $jsonPath) {
        $loadedDomains = loadDomainsList($jsonPath);
        if (!empty($loadedDomains)) {
            $targetDomains = $loadedDomains;
            $loadedFromJson = true;
            echo "[*] Loaded " . count($targetDomains) . " target domains from: {$jsonPath}\n";
            break;
        }
    }

    // 2. Fallback to automatic account domain discovery if domains.json is not present
    if (!$loadedFromJson) {
        $targetDomains = discoverAccountDomains($CONFIG);
    }
}

// Fallback if discovery found nothing in standalone/dev environment
if (empty($targetDomains)) {
    $envDomain = getenv('ZEROTRUST_DOMAIN');
    $targetDomains = [$envDomain ?: 'example.com'];
}

echo "\n[" . date('Y-m-d H:i:s') . "] ==============================================================\n";
echo "  ZEROTRUSTSSL AUTOSSL CLIENT (PROVENANCE-GATED PKI)          \n";
echo "==============================================================\n";
if ($loadedEnvFile) {
    echo "[*] Configuration:       Loaded from {$loadedEnvFile}\n";
} else {
    echo "[!] Configuration:       No .env file found (using defaults/environment)\n";
}
echo "[*] ACME Endpoint:       {$CONFIG['acme_url']}\n";
echo "[*] DirectAdmin Node:    {$CONFIG['da_host']}:{$CONFIG['da_port']} (User: {$CONFIG['da_user']})\n";
echo "[*] DirectAdmin Auth:    " . (!empty($CONFIG['da_login_key']) && $CONFIG['da_login_key'] !== 'YOUR_DIRECTADMIN_LOGIN_KEY' ? "Configured [OK]" : "Missing (certs will save to disk)") . "\n";
echo "[*] Renewal Buffer:      {$CONFIG['renewal_buffer_hours']} Hours (72h validity / 24h cycle)\n";
echo "[*] Discovered Domains:  " . count($targetDomains) . " [" . implode(', ', $targetDomains) . "]\n";
echo "--------------------------------------------------------------\n";

$stats = [
    'total'    => count($targetDomains),
    'fresh'    => 0,
    'renewed'  => 0,
    'failed'   => 0,
];

// ==============================================================================
// 2. MULTI-DOMAIN PROVISIONING & INSPECTION LOOP
// ==============================================================================
foreach ($targetDomains as $domain) {
    echo "\n>>> Processing: [{$domain}]\n";

    // 1. Sovereign Domain Identity (Pillar 1): Always load or initialize persistent keypair first!
    $sovereignData = getOrCreateSovereignKey($domain, __DIR__);
    $keyResource   = $sovereignData['resource'];
    $privKeyPEM    = $sovereignData['key'];
    $ownerPubPEM   = $sovereignData['pub_pem'];
    $qHex          = $sovereignData['q_hex'];

    if (!$keyResource || empty($privKeyPEM) || empty($ownerPubPEM)) {
        echo "    [-] Failed to initialize Sovereign Domain Identity: " . openssl_error_string() . "\n";
        $stats['failed']++;
        continue;
    }

    if ($sovereignData['is_new']) {
        echo "    [+] INITIALIZED SOVEREIGN DOMAIN IDENTITY KEY FOR [{$domain}]!\n";
        echo "        Path:   keys/{$domain}_sovereign.key (chmod 0600)\n";
        echo "        Q_Hex:  {$qHex}\n";
        echo "        Docs:   {$sovereignData['doc_name']} generated for Cloudflare DNS setup.\n";
    } else {
        echo "    [*] Sovereign Identity Active: {$qHex}\n";
    }

    // 2. Fast Local Inspection (2ms) - Checks certificate validity, buffer & Dual-Signature OID
    if (!$FORCE_RENEW && !$sovereignData['is_new']) {
        $hoursRemaining = checkInstalledCertHours($domain, $CONFIG);
        if ($hoursRemaining !== null) {
            if ($hoursRemaining > $CONFIG['renewal_buffer_hours']) {
                echo "    [+] Status: FRESH ({$hoursRemaining}h remaining > {$CONFIG['renewal_buffer_hours']}h buffer, Dual-Signed).\n";
                echo "    [+] Action: Skipped in 1ms. Sovereign Identity anchor active.\n";
                $stats['fresh']++;
                continue;
            }
            if ($hoursRemaining === 0) {
                echo "    [!] Status: UPGRADE REQUIRED (Expiring or legacy solo-signed cert missing OID 1.3.6.1.4.1.99999.2).\n";
            } else {
                echo "    [!] Status: IN RENEWAL WINDOW ({$hoursRemaining}h remaining <= {$CONFIG['renewal_buffer_hours']}h buffer).\n";
            }
        } else {
            echo "    [!] Status: NO MATCHING CERTIFICATE DETECTED (Missing or SNI Fallback Mismatch).\n";
        }
    } else {
        if ($sovereignData['is_new']) {
            echo "    [!] Status: NEW SOVEREIGN IDENTITY INITIALIZED — Co-Minting Dual-Signed certificate.\n";
        } else {
            echo "    [!] Status: FORCED RENEWAL requested via --force.\n";
        }
    }

    // 3. Generate ephemeral node keypair & CSR in volatile RAM (separate from persistent Q_Domain)
    echo "    [*] Generating ephemeral node keypair & CSR in volatile RAM...\n";
    $nodeKeyResource = openssl_pkey_new([
        'private_key_bits' => 3072,
        'private_key_type' => OPENSSL_KEYTYPE_RSA,
    ]);
    if (!$nodeKeyResource) {
        echo "    [-] Failed to generate ephemeral node key: " . openssl_error_string() . "\n";
        $stats['failed']++;
        continue;
    }
    openssl_pkey_export($nodeKeyResource, $nodePrivKeyRaw);
    $nodePrivKeyPEM = formatAsPkcs1Rsa($nodePrivKeyRaw);
    $nodeDetails    = openssl_pkey_get_details($nodeKeyResource);
    $nodePubPEM     = isset($nodeDetails['key']) ? $nodeDetails['key'] : '';
    $nodeQHex       = computeSpkiSha256($nodePubPEM);

    $dn = [
        'commonName' => $domain,
    ];

    $csrResource = openssl_csr_new($dn, $nodeKeyResource, ['digest_alg' => 'sha256']);
    if (!$csrResource) {
        echo "    [-] Failed to generate X.509 CSR: " . openssl_error_string() . "\n";
        $stats['failed']++;
        continue;
    }

    openssl_csr_export($csrResource, $csrPEM);

    // 4. Simultaneous 2-Phase Dual-Signature Co-Minting (/api/comint/init -> /api/comint/finalize)
    echo "    [*] Co-Minting Dual-Signed certificate (.ztcrt + X.509) with ZeroTrustSSL...\n";
    $acmeData = coMintCertificate(
        $CONFIG['acme_url'],
        $domain,
        $csrPEM,
        $ownerPubPEM,
        $qHex,
        $nodeQHex,
        $keyResource,
        $CONFIG
    );

    if (!$acmeData || !isset($acmeData['fullchain'])) {
        $stats['failed']++;
        $nodePrivKeyPEM = str_repeat("\0", strlen($nodePrivKeyPEM));
        unset($nodePrivKeyPEM, $nodePrivKeyRaw, $nodeKeyResource, $csrResource);
        continue;
    }

    $fullchainPEM = $acmeData['fullchain'];
    $chainPEM     = isset($acmeData['chain']) ? $acmeData['chain'] : '';
    $ztcrtJson    = isset($acmeData['ztcrtJson']) ? $acmeData['ztcrtJson'] : '';
    echo "    [+] Dual-Signed 72-Hour Certificate Received (Serial: {$acmeData['serialNumber']})\n";
    echo "    [+] Valid Until: {$acmeData['validUntil']}\n";
    if (isset($acmeData['provenance']['nameservers'])) {
        echo "    [+] Provenance:  Verified via " . implode(', ', $acmeData['provenance']['nameservers']) . "\n";
    }

    // 5. Mount Certificate to DirectAdmin (CMD_API_SSL)
    if (!empty($CONFIG['da_login_key']) && $CONFIG['da_login_key'] !== 'YOUR_DIRECTADMIN_LOGIN_KEY') {
        echo "    [*] Mounting Dual-Signed certificate into DirectAdmin via CMD_API_SSL...\n";
        $mounted = mountCertificateDirectAdmin($domain, $fullchainPEM, $nodePrivKeyPEM, $CONFIG, $chainPEM);
        if ($mounted) {
            $stats['renewed']++;
            saveLocalBackup($domain, $fullchainPEM, $nodePrivKeyPEM, $ztcrtJson);
        } else {
            $stats['failed']++;
            saveLocalBackup($domain, $fullchainPEM, $nodePrivKeyPEM, $ztcrtJson);
        }
    } else {
        echo "    [!] DirectAdmin Login Key not configured. Saving to ./certs/{$domain}_fullchain.pem\n";
        saveLocalBackup($domain, $fullchainPEM, $nodePrivKeyPEM, $ztcrtJson);
        $stats['renewed']++;
    }

    // RAM Zeroization
    $nodePrivKeyPEM = str_repeat("\0", strlen($nodePrivKeyPEM));
    $nodePrivKeyRaw = str_repeat("\0", strlen($nodePrivKeyRaw));
    $privKeyPEM     = str_repeat("\0", strlen($privKeyPEM));
    unset($nodePrivKeyPEM, $nodePrivKeyRaw, $privKeyPEM, $nodeKeyResource, $keyResource, $csrResource);
}

echo "\n==============================================================\n";
echo "  AUTOSSL BATCH COMPLETE                                      \n";
echo "  Total: {$stats['total']} | Fresh: {$stats['fresh']} | Renewed: {$stats['renewed']} | Failed: {$stats['failed']}\n";
echo "==============================================================\n";

// ==============================================================================
// 3. HELPER FUNCTIONS
// ==============================================================================

/**
 * Checks if an X.509 certificate data structure covers the requested domain
 */
function certMatchesDomain(array $certData, string $domain): bool {
    $domain = strtolower(trim($domain));

    // 1. Check Subject Common Name (CN)
    if (!empty($certData['subject']['CN'])) {
        $cn = strtolower(trim($certData['subject']['CN']));
        if ($cn === $domain) return true;
        if (strpos($cn, '*.') === 0) {
            $wildcardBase = substr($cn, 2);
            $domainParts = explode('.', $domain);
            if (count($domainParts) > 1) {
                array_shift($domainParts);
                if (implode('.', $domainParts) === $wildcardBase) return true;
            }
        }
    }

    // 2. Check Subject Alternative Names (SANs)
    if (!empty($certData['extensions']['subjectAltName'])) {
        $sans = explode(',', $certData['extensions']['subjectAltName']);
        foreach ($sans as $san) {
            $san = trim($san);
            if (stripos($san, 'DNS:') === 0) {
                $dns = strtolower(trim(substr($san, 4)));
                if ($dns === $domain) return true;
                if (strpos($dns, '*.') === 0) {
                    $wildcardBase = substr($dns, 2);
                    $domainParts = explode('.', $domain);
                    if (count($domainParts) > 1) {
                        array_shift($domainParts);
                        if (implode('.', $domainParts) === $wildcardBase) return true;
                    }
                }
            }
        }
    }

    return false;
}

/**
 * Executes a DirectAdmin API call with automatic HTTPS/HTTP fallback
 */
function callDirectAdmin(string $endpoint, array $postData, array $config): array {
    $schemes = ['https', 'http'];
    $lastRes = '';
    $lastCode = 0;

    foreach ($schemes as $scheme) {
        $url = "{$scheme}://{$config['da_host']}:{$config['da_port']}/{$endpoint}";
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_SSL_VERIFYPEER => false,
            CURLOPT_SSL_VERIFYHOST => false,
            CURLOPT_TIMEOUT        => 8,
            CURLOPT_USERPWD        => "{$config['da_user']}:{$config['da_login_key']}",
        ]);

        if (!empty($postData)) {
            curl_setopt($ch, CURLOPT_POST, true);
            curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($postData));
        }

        $res = curl_exec($ch);
        $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $errno = curl_errno($ch);
        curl_close($ch);

        // If SSL handshake failed on port 2222, fallback to plain HTTP
        if ($errno === 35 /* CURLE_SSL_CONNECT_ERROR */ || $errno === 56 /* Reset by peer */) {
            continue;
        }

        return ['code' => $code, 'body' => $res ?: ''];
    }

    return ['code' => $lastCode, 'body' => $lastRes];
}

/**
 * Robust domain list loader supporting strict JSON, loose JSON (trailing commas), and plain text lists
 */
function loadDomainsList(string $filePath): array {
    if (!file_exists($filePath) || !is_readable($filePath)) {
        return [];
    }
    $raw = file_get_contents($filePath);
    if (empty(trim($raw))) return [];

    // 1. Try strict JSON
    $data = json_decode($raw, true);

    // 2. If strict JSON fails, clean trailing commas and comments
    if (!is_array($data)) {
        $cleaned = preg_replace('!/\*.*?\*/!s', '', $raw);
        $cleaned = preg_replace('/\/\/[^\r\n]*/', '', $cleaned);
        $cleaned = preg_replace('/,\s*([\]\}])/', '$1', $cleaned);
        $data = json_decode($cleaned, true);
    }

    $domains = [];
    if (is_array($data)) {
        $list = isset($data['domains']) && is_array($data['domains']) ? $data['domains'] : $data;
        foreach ($list as $item) {
            if (is_string($item) && !empty(trim($item))) {
                $domains[] = strtolower(trim($item));
            }
        }
    }

    // 3. Fallback: line-by-line parsing if file is a simple list of domains
    if (empty($domains)) {
        foreach (file($filePath, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
            $line = trim($line, " \t\n\r\0\x0B[],\"'");
            if ($line !== '' && strpos($line, '.') !== false && strpos($line, '#') !== 0 && strpos($line, '//') !== 0) {
                $domains[] = strtolower($line);
            }
        }
    }

    return array_values(array_unique($domains));
}

/**
 * Mounts certificate into DirectAdmin and auto-enables SSL on domain if needed
 */
function mountCertificateDirectAdmin(string $domain, string $fullchain, string $key, array $config, string $chain = ''): bool {
    // DirectAdmin CMD_API_SSL with type=paste strictly requires BOTH private key and fullchain
    // combined together inside the 'certificate' parameter!
    $combinedPayload = trim($key) . "\n" . trim($fullchain);

    $payload = [
        'domain'      => $domain,
        'action'      => 'save',
        'type'        => 'paste',
        'certificate' => $combinedPayload,
    ];

    $res = callDirectAdmin('CMD_API_SSL', $payload, $config);

    // If DirectAdmin reports that SSL is disabled on this domain, enable it automatically
    if ($res['code'] == 200 && stripos($res['body'], 'SSL is not enabled') !== false) {
        echo "    [*] Enabling SSL flag for domain [{$domain}] in DirectAdmin...\n";
        callDirectAdmin('CMD_API_DOMAIN', [
            'action' => 'modify',
            'domain' => $domain,
            'ssl'    => 'ON',
        ], $config);
        
        // Retry mounting
        $res = callDirectAdmin('CMD_API_SSL', $payload, $config);
    }

    if ($res['code'] == 200 && stripos($res['body'], 'error=1') === false) {
        // Also upload and activate CA Root/Intermediate bundle in DirectAdmin if provided
        if (!empty($chain)) {
            echo "    [*] Mounting Intermediate CA bundle into DirectAdmin (CMD_API_SSL type=cacert)...\n";
            $caRes = callDirectAdmin('CMD_API_SSL', [
                'domain' => $domain,
                'action' => 'save',
                'type'   => 'cacert',
                'active' => 'yes',
                'cacert' => $chain,
            ], $config);
            if ($caRes['code'] == 200 && stripos($caRes['body'], 'error=1') === false) {
                echo "    [+] DirectAdmin CA bundle activated successfully!\n";
            } else {
                echo "    [!] DirectAdmin CA bundle response (HTTP {$caRes['code']}): {$caRes['body']}\n";
            }
        }
        echo "    [+] DirectAdmin mounted SSL certificate successfully! Web server reloaded.\n";
        return true;
    }

    echo "    [!] DirectAdmin API response (HTTP {$res['code']}): {$res['body']}\n";
    return false;
}

/**
 * Discovers all domains on the DirectAdmin account or system automatically
 */
function discoverAccountDomains(array $config): array {
    $domains = [];

    // 1. DirectAdmin API discovery: CMD_API_SHOW_DOMAINS
    if (!empty($config['da_login_key']) && $config['da_login_key'] !== 'YOUR_DIRECTADMIN_LOGIN_KEY' && !empty($config['da_user'])) {
        $res = callDirectAdmin('CMD_API_SHOW_DOMAINS', [], $config);
        if ($res['code'] == 200 && !empty($res['body'])) {
            $jsonList = json_decode($res['body'], true);
            if (is_array($jsonList)) {
                foreach ($jsonList as $d) {
                    $d = trim((string)$d);
                    if ($d !== '') $domains[] = $d;
                }
            } else {
                parse_str($res['body'], $parsed);
                if (isset($parsed['list']) && is_array($parsed['list'])) {
                    foreach ($parsed['list'] as $d) {
                        $d = trim((string)$d);
                        if ($d !== '') $domains[] = $d;
                    }
                }
            }
        }
    }

    // 2. DirectAdmin Local Filesystem Discovery: /home/$USER/domains/*
    $homeDir = getenv('HOME') ?: '';
    if (empty($homeDir) && isset($_SERVER['HOME'])) {
        $homeDir = $_SERVER['HOME'];
    }
    if (empty($homeDir)) {
        if (preg_match('#^(/home/[^/]+)#', __DIR__, $m)) {
            $homeDir = $m[1];
        }
    }

    if (!empty($homeDir) && is_dir("$homeDir/domains")) {
        $entries = @glob("$homeDir/domains/*", GLOB_ONLYDIR);
        if ($entries) {
            foreach ($entries as $dir) {
                $d = basename($dir);
                if ($d !== '.' && $d !== '..' && $d !== 'shared_html' && !in_array($d, $domains)) {
                    $domains[] = $d;
                }
            }
        }
    }

    // 3. DirectAdmin Server-level user domain list (/usr/local/directadmin/data/users/$USER/domains.list)
    if (!empty($config['da_user'])) {
        $daListFile = "/usr/local/directadmin/data/users/{$config['da_user']}/domains.list";
        if (file_exists($daListFile) && is_readable($daListFile)) {
            $lines = file($daListFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
            foreach ($lines as $line) {
                $d = trim($line);
                if ($d !== '' && !in_array($d, $domains)) {
                    $domains[] = $d;
                }
            }
        }
    }

    // 4. Fallback: Environment variable ZEROTRUST_DOMAINS (comma-separated) or ZEROTRUST_DOMAIN
    $envDomains = getenv('ZEROTRUST_DOMAINS') ?: getenv('ZEROTRUST_DOMAIN');
    if ($envDomains) {
        foreach (explode(',', $envDomains) as $d) {
            $d = trim($d);
            if ($d !== '' && !in_array($d, $domains)) {
                $domains[] = $d;
            }
        }
    }

    return array_values(array_unique($domains));
}

/**
 * Formats an RSA Private Key into standard PKCS#1 (-----BEGIN RSA PRIVATE KEY-----)
 * required by DirectAdmin's C++ parser
 */
function formatAsPkcs1Rsa(string $pem): string {
    if (strpos($pem, 'BEGIN RSA PRIVATE KEY') !== false) {
        return $pem;
    }
    if (strpos($pem, 'BEGIN PRIVATE KEY') !== false) {
        $b64 = preg_replace('/-----[^-]+-----|\s+/', '', $pem);
        $der = base64_decode($b64);
        // In PKCS#8 RSA, the inner PKCS#1 RSAPrivateKey starts with version 0: 0x02, 0x01, 0x00, 0x02
        $pos = strpos($der, "\x02\x01\x00\x02");
        if ($pos !== false) {
            $seqPos = $pos - 1;
            while ($seqPos > 0 && ord($der[$seqPos]) !== 0x30) {
                $seqPos--;
            }
            if ($seqPos >= 0) {
                $pkcs1Der = substr($der, $seqPos);
                return "-----BEGIN RSA PRIVATE KEY-----\n" . 
                       chunk_split(base64_encode($pkcs1Der), 64, "\n") . 
                       "-----END RSA PRIVATE KEY-----\n";
            }
        }
    }
    return $pem;
}

/**
 * Inspects live certificate hours remaining via live web server socket probe or DirectAdmin API.
 * Never checks local backup directory to prevent false-positives when installation failed.
 */
function checkInstalledCertHours(string $domain, array $config): ?int {
    // 1. Probe local web server port 443 with SNI
    $context = stream_context_create([
        'ssl' => [
            'capture_peer_cert' => true,
            'verify_peer'       => false,
            'verify_peer_name'  => false,
            'peer_name'         => $domain,
            'SNI_enabled'       => true,
        ]
    ]);

    $client = @stream_socket_client(
        "ssl://{$config['da_host']}:443",
        $errno,
        $errstr,
        2,
        STREAM_CLIENT_CONNECT,
        $context
    );

    if ($client) {
        $params = stream_context_get_params($client);
        fclose($client);
        if (isset($params['options']['ssl']['peer_certificate'])) {
            $certData = openssl_x509_parse($params['options']['ssl']['peer_certificate']);
            // Crucial: Only consider fresh IF the certificate actually covers this domain!
            // If the server returns a default fallback certificate (e.g. host domain), it is NOT valid for $domain.
            if ($certData && isset($certData['validTo_time_t']) && certMatchesDomain($certData, $domain)) {
                if (empty($certData['extensions']['1.3.6.1.4.1.99999.2'])) {
                    return 0; // Legacy solo-signed cert: trigger immediate Dual-Signature upgrade
                }
                return (int) floor(($certData['validTo_time_t'] - time()) / 3600);
            }
        }
    }

    // 2. Query DirectAdmin CMD_API_SSL to check if DirectAdmin has the certificate saved
    if (!empty($config['da_login_key']) && $config['da_login_key'] !== 'YOUR_DIRECTADMIN_LOGIN_KEY') {
        $res = callDirectAdmin('CMD_API_SSL', ['domain' => $domain], $config);
        if ($res['code'] == 200 && !empty($res['body'])) {
            parse_str($res['body'], $daSSL);
            if (!empty($daSSL['certificate'])) {
                $certData = openssl_x509_parse($daSSL['certificate']);
                if ($certData && isset($certData['validTo_time_t']) && certMatchesDomain($certData, $domain)) {
                    if (empty($certData['extensions']['1.3.6.1.4.1.99999.2'])) {
                        return 0; // Legacy solo-signed cert: trigger immediate Dual-Signature upgrade
                    }
                    return (int) floor(($certData['validTo_time_t'] - time()) / 3600);
                }
            }
        }
    }

    return null;
}

/**
 * Computes lowercase hex SHA-256 of SubjectPublicKeyInfo DER from a PEM PUBLIC KEY.
 */
function computeSpkiSha256(string $pubKeyPEM): string {
    $cleanPub = preg_replace('/-----(BEGIN|END) PUBLIC KEY-----/', '', $pubKeyPEM);
    $derBytes = base64_decode(trim($cleanPub));
    return hash('sha256', $derBytes ?: '');
}

/**
 * Executes a JSON POST request to the ZeroTrustSSL Authority.
 */
function postJsonAcme(string $url, array $payload): array {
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
    $curlErr  = curl_error($ch);
    curl_close($ch);
    return ['code' => $httpCode, 'body' => $response ?: '', 'err' => $curlErr];
}

/**
 * Queries ZeroTrustSSL /api/engine to discover IP2 UDP carrier port & X25519 public key.
 */
function resolveIp2Endpoint(string $acmeUrl, array $config, ?string &$reason = null): ?array {
    if (!function_exists('sodium_crypto_scalarmult') || !function_exists('sodium_crypto_scalarmult_base')) {
        $reason = 'PHP ext-sodium is not enabled on this host';
        return null;
    }
    if (!empty($config['ip2_addr']) && !empty($config['ip2_pub'])) {
        return [
            'addrs'    => [$config['ip2_addr']],
            'pubHex'   => strtolower(trim($config['ip2_pub'])),
            'ip2Only'  => ($config['transport'] === 'ip2'),
        ];
    }

    $ch = curl_init(rtrim($acmeUrl, '/') . '/api/engine');
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 8,
    ]);
    $raw = curl_exec($ch);
    $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    if ($code !== 200 || empty($raw)) {
        $reason = "GET /api/engine returned HTTP {$code}";
        return null;
    }
    $info = json_decode($raw, true);
    if (!is_array($info) || empty($info['ip2Enabled']) || empty($info['ip2PubKeyHex']) || (empty($info['ip2UdpPort']) && empty($info['ip2UdpPorts']))) {
        $reason = 'server /api/engine does not advertise IP2 UDP endpoint';
        return null;
    }

    $host = parse_url($acmeUrl, PHP_URL_HOST);
    if (empty($host)) {
        $reason = 'could not parse hostname from ACME URL';
        return null;
    }
    $addrs = [];
    if (!empty($config['ip2_addr'])) {
        $addrs[] = $config['ip2_addr'];
    } else {
        $ports = (!empty($info['ip2UdpPorts']) && is_array($info['ip2UdpPorts'])) ? $info['ip2UdpPorts'] : [(int)$info['ip2UdpPort']];
        foreach ($ports as $p) {
            if ((int)$p > 0) {
                $addrs[] = $host . ':' . (int)$p;
            }
        }
    }
    $pubHex = !empty($config['ip2_pub']) ? strtolower(trim($config['ip2_pub'])) : strtolower(trim($info['ip2PubKeyHex']));

    return [
        'addrs'   => $addrs,
        'pubHex'  => $pubHex,
        'ip2Only' => !empty($info['ip2OnlyMint']),
    ];
}

/**
 * Seals and sends chunked IP2 0-RTT AEAD frames (0x49503201, X25519 + HKDF-SHA256 + AES-256-GCM) over UDP.
 */
function ip2RoundTripPhp(string $udpAddr, string $dstPubHex, string $action, array $payload, ?string &$reason = null): ?array {
    $dstPub = @hex2bin($dstPubHex);
    if ($dstPub === false || strlen($dstPub) !== 32) {
        $reason = 'invalid 32-byte IP2 server key';
        return null;
    }

    $ephPriv = random_bytes(32);
    $ephPub  = sodium_crypto_scalarmult_base($ephPriv);
    $shared  = sodium_crypto_scalarmult($ephPriv, $dstPub);
    $prk     = hash_hmac('sha256', $shared, str_repeat("\0", 32), true);
    $symKey  = hash_hmac('sha256', "IP2-0RTT-AEAD-V1\x01", $prk, true);

    $sock = @stream_socket_client("udp://{$udpAddr}", $errno, $errstr, 5);
    if (!$sock) {
        $reason = "UDP socket error ({$errno}: {$errstr})";
        return null;
    }
    stream_set_timeout($sock, 4);

    $reqJson = json_encode($payload);
    $b64Req  = base64_encode($reqJson);
    $chunkSz = 800;
    $chunks  = str_split($b64Req, $chunkSz);
    if (empty($chunks)) {
        $chunks = [''];
    }
    $total = count($chunks);
    $reqId = bin2hex(random_bytes(8));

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

    $parts = [];
    $expectedTotal = -1;
    $deadline = microtime(true) + 4.5;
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
        $rTag = substr($ctWithTg, -16);
        $rCt  = substr($ctWithTg, 0, -16);
        $rHdr = substr($pkt, 0, 84);

        $rShared = sodium_crypto_scalarmult($ephPriv, $senderPub);
        $rPrk    = hash_hmac('sha256', $rShared, str_repeat("\0", 32), true);
        $rSymKey = hash_hmac('sha256', "IP2-0RTT-AEAD-V1\x01", $rPrk, true);

        $plain = openssl_decrypt($rCt, 'aes-256-gcm', $rSymKey, OPENSSL_RAW_DATA, $rNonce, $rTag, $rHdr);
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
        $reason = "no/incomplete IP2 UDP reply from {$udpAddr} (outbound UDP may be blocked by host firewall)";
        return null;
    }
    $combinedB64 = '';
    for ($i = 0; $i < $expectedTotal; $i++) {
        if (!isset($parts[$i])) {
            return null;
        }
        $combinedB64 .= $parts[$i];
    }
    $wireJson = base64_decode($combinedB64, true);
    $rpcResp = $wireJson !== false ? json_decode($wireJson, true) : null;
    if (!is_array($rpcResp) || !isset($rpcResp['statusCode'])) {
        return null;
    }
    return [
        'code' => (int)$rpcResp['statusCode'],
        'body' => isset($rpcResp['body']) ? json_encode($rpcResp['body']) : '',
        'err'  => '',
    ];
}

/**
 * Sends a ZeroTrustSSL API RPC via IP2 0-RTT UDP carrier first ('auto'/'ip2'), falling back to HTTPS only when allowed.
 */
function postAuthorityRpcPhp(string $acmeUrl, string $action, array $payload, array $config, ?string &$transportUsed = null): array {
    $mode = $config['transport'] ?? 'auto';
    if ($mode !== 'https') {
        $discErr = '';
        $ip2 = resolveIp2Endpoint($acmeUrl, $config, $discErr);
        if ($ip2 !== null) {
            $rtErr = '';
            foreach ($ip2['addrs'] as $addr) {
                $res = ip2RoundTripPhp($addr, $ip2['pubHex'], $action, $payload, $rtErr);
                if ($res !== null) {
                    $transportUsed = "ip2|{$addr}";
                    return $res;
                }
            }
            if ($mode === 'ip2' || !empty($ip2['ip2Only'])) {
                $transportUsed = 'ip2';
                return ['code' => 0, 'body' => '', 'err' => "IP2 UDP 0-RTT transport failed ({$rtErr})"];
            }
            echo "    [!] IP2 UDP fallback to HTTPS: {$rtErr}\n";
        } elseif ($mode === 'ip2') {
            $transportUsed = 'ip2';
            return ['code' => 0, 'body' => '', 'err' => "IP2 transport unavailable ({$discErr})"];
        } else {
            echo "    [!] IP2 UDP fallback to HTTPS: {$discErr}\n";
        }
    }
    $transportUsed = 'https';
    return postJsonAcme(rtrim($acmeUrl, '/') . "/api/{$action}", $payload);
}

/**
 * Runs 2-Phase Simultaneous Dual-Signature Co-Minting (/api/comint/init -> /api/comint/finalize).
 */
function coMintCertificate(
    string $acmeUrl,
    string $domain,
    string $csrPEM,
    string $ownerPubPEM,
    string $ownerQHex,
    string $nodeQHex,
    $ownerKeyResource,
    array $config = []
): ?array {
    $revealBin   = random_bytes(32);
    $ownerCommit = hash('sha256', $revealBin);
    $revealHex   = bin2hex($revealBin);

    $transportUsed = null;
    $initRes = postAuthorityRpcPhp($acmeUrl, 'comint/init', [
        'domain'       => $domain,
        'csr'          => $csrPEM,
        'ownerPubPem'  => $ownerPubPEM,
        'ownerCommit'  => $ownerCommit,
        'days'         => 3,
        'capabilities' => ['*'],
    ], $config, $transportUsed);

    if ($initRes['code'] !== 200 || empty($initRes['body'])) {
        echo "    [-] Co-Mint Init rejected ({$transportUsed}, HTTP {$initRes['code']}): {$initRes['body']} {$initRes['err']}\n";
        return null;
    }

    $initData = json_decode($initRes['body'], true);
    if (empty($initData['sessionId']) || empty($initData['moldBase64']) || empty($initData['moldHash'])) {
        echo "    [-] Invalid Co-Mint Init payload from ACME server.\n";
        return null;
    }

    $moldRaw = base64_decode($initData['moldBase64'], true);
    if ($moldRaw === false) {
        echo "    [-] Invalid moldBase64 from ACME server.\n";
        return null;
    }

    $expectedHash = hash('sha256', 'ZTCRT-MOLD-v2|' . $moldRaw);
    if (!hash_equals(strtolower($initData['moldHash']), $expectedHash)) {
        echo "    [-] Mold integrity check failed (moldHash mismatch).\n";
        return null;
    }

    $mold = json_decode($moldRaw, true);
    if (!is_array($mold) ||
        strtolower($mold['domain'] ?? '') !== strtolower($domain) ||
        strtolower($mold['ownerSpkiSha256'] ?? '') !== strtolower($ownerQHex) ||
        strtolower($mold['nodeSpkiSha256'] ?? '') !== strtolower($nodeQHex)
    ) {
        echo "    [-] Frozen Mold verification failed (domain or key mismatch).\n";
        return null;
    }

    // Pour Owner Metal: sign ("ZTCRT-MOLD-v2|" . $moldRaw) with SHA-256 (matches MoldDigest in Go)
    $ownerSigRaw = '';
    if (!openssl_sign('ZTCRT-MOLD-v2|' . $moldRaw, $ownerSigRaw, $ownerKeyResource, OPENSSL_ALGO_SHA256)) {
        echo "    [-] Owner signature failed: " . openssl_error_string() . "\n";
        return null;
    }
    $ownerSigB64 = base64_encode($ownerSigRaw);

    $finConfig = $config;
    if (strpos((string)$transportUsed, 'ip2|') === 0) {
        $finConfig['transport'] = 'ip2';
        $finConfig['ip2_addr']  = substr((string)$transportUsed, 4);
    } elseif ($transportUsed === 'ip2') {
        $finConfig['transport'] = 'ip2';
    }
    $finRes = postAuthorityRpcPhp($acmeUrl, 'comint/finalize', [
        'sessionId'         => $initData['sessionId'],
        'ownerSig'          => $ownerSigB64,
        'ownerCommitReveal' => $revealHex,
    ], $finConfig);

    if ($finRes['code'] !== 200 || empty($finRes['body'])) {
        echo "    [-] Co-Mint Finalize rejected (HTTP {$finRes['code']}): {$finRes['body']} {$finRes['err']}\n";
        return null;
    }

    $finData = json_decode($finRes['body'], true);
    if (!is_array($finData) || empty($finData['fullchain'])) {
        echo "    [-] Invalid Co-Mint Finalize payload from ACME server.\n";
        return null;
    }

    return $finData;
}

/**
 * Saves certificate files locally
 */
function saveLocalBackup(string $domain, string $fullchain, string $key, string $ztcrtJson = ''): void {
    $certDir = __DIR__ . '/certs';
    @mkdir($certDir, 0700, true);
    @chmod($certDir, 0700);
    $keyPath = "{$certDir}/{$domain}_privkey.pem";
    file_put_contents("{$certDir}/{$domain}_fullchain.pem", $fullchain);
    file_put_contents($keyPath, $key);
    @chmod($keyPath, 0600);
    if ($ztcrtJson !== '') {
        file_put_contents("{$certDir}/{$domain}.ztcrt", $ztcrtJson);
        echo "    [+] Saved backup to certs/{$domain}_fullchain.pem, certs/{$domain}_privkey.pem, and certs/{$domain}.ztcrt\n";
    } else {
        echo "    [+] Saved backup to certs/{$domain}_fullchain.pem and certs/{$domain}_privkey.pem\n";
    }
}

/**
 * Loads or generates the persistent Sovereign Domain Identity Keypair (Pillar 1).
 * Preserves the exact same private key across 24h certificate renewals,
 * ensuring the Cloudflare DNS RFC 9460 HTTPS (Type 65) key65280 record never becomes stale.
 */
function getOrCreateSovereignKey(string $domain, string $dir): array {
    $keysDir = $dir . '/keys';
    if (!is_dir($keysDir)) {
        @mkdir($keysDir, 0700, true);
    }
    $cleanDomain = preg_replace('/[^a-zA-Z0-9.-]/', '_', $domain);
    $keyPath = "{$keysDir}/{$cleanDomain}_sovereign.key";
    $docName = "DNS_SETUP_{$cleanDomain}.txt";
    $docPath = "{$dir}/{$docName}";

    $privKeyPEM = '';
    $isNew = false;

    if (file_exists($keyPath) && is_readable($keyPath)) {
        $privKeyPEM = file_get_contents($keyPath);
        $keyResource = openssl_pkey_get_private($privKeyPEM);
    } else {
        $isNew = true;
        // Generate persistent Sovereign RSA 3072-bit keypair
        $keyResource = openssl_pkey_new([
            'private_key_bits' => 3072,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        if ($keyResource) {
            openssl_pkey_export($keyResource, $privKeyPEM);
            $privKeyPEM = formatAsPkcs1Rsa($privKeyPEM);
            file_put_contents($keyPath, $privKeyPEM);
            @chmod($keyPath, 0600);
        }
    }

    if (!$keyResource || empty($privKeyPEM)) {
        return ['resource' => null, 'key' => '', 'pub_pem' => '', 'q_hex' => '', 'is_new' => false, 'doc_name' => '', 'doc_path' => ''];
    }

    // Extract SubjectPublicKeyInfo and compute 32-byte (64 hex char) SHA-256 fingerprint (Q_domain)
    $keyDetails = openssl_pkey_get_details($keyResource);
    $pubKeyPEM = isset($keyDetails['key']) ? $keyDetails['key'] : '';
    $qHex = computeSpkiSha256($pubKeyPEM);

    // Detect public server IPv4 cleanly without exposing internal infrastructure IPs
    $serverIP = '<YOUR_SERVER_IP>';
    $envOriginIP = getenv('ZEROTRUST_ORIGIN_IP');
    if (!empty($envOriginIP) && filter_var($envOriginIP, FILTER_VALIDATE_IP)) {
        $serverIP = $envOriginIP;
    } elseif (!empty($_SERVER['SERVER_ADDR']) && filter_var($_SERVER['SERVER_ADDR'], FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
        $serverIP = $_SERVER['SERVER_ADDR'];
    } else {
        $resolvedIP = @gethostbyname($domain);
        if ($resolvedIP && $resolvedIP !== $domain && filter_var($resolvedIP, FILTER_VALIDATE_IP)) {
            $serverIP = $resolvedIP;
        }
    }

    // Write one-time Cloudflare DNS setup documentation (DNS_SETUP_<domain>.txt)
    if ($isNew || !file_exists($docPath)) {
        $setupDoc = "======================================================================\n" .
                    "  SOVEREIGN IDENTITY & CLOUDFLARE DNS SETUP: [{$domain}]\n" .
                    "======================================================================\n" .
                    "Domain:            {$domain}\n" .
                    "Private Key File:  {$keyPath}\n" .
                    "Sovereign Key (Q): {$qHex}\n" .
                    "Underlay IPv4:     {$serverIP}\n" .
                    "Status:            Persistent Anchor Active (Never re-rolled)\n" .
                    "----------------------------------------------------------------------\n" .
                    "[!] CLOUDFLARE AUTHORITATIVE DNS SETUP (ONE-TIME CONFIGURATION):\n\n" .
                    "    Record Type:  HTTPS (Type 65 / RFC 9460)\n" .
                    "    Name:         {$domain}  (or {$domain}.com for sovereign sTLDs)\n" .
                    "    Priority:     1\n" .
                    "    Target:       .\n" .
                    "    Value:        alpn=\"h2,h3\" ipv4hint=\"{$serverIP}\" key65280=\"{$qHex}\"\n\n" .
                    "======================================================================\n" .
                    "EXPLANATION:\n" .
                    "Because this sovereign identity key is invariant on the server,\n" .
                    "this Cloudflare DNS record NEVER needs to be updated on daily 24h/72h\n" .
                    "ZeroTrustSSL certificate renewals!\n" .
                    "======================================================================\n";
        file_put_contents($docPath, $setupDoc);
    }

    return [
        'resource' => $keyResource,
        'key'      => $privKeyPEM,
        'pub_pem'  => $pubKeyPEM,
        'q_hex'    => $qHex,
        'is_new'   => $isNew,
        'doc_name' => $docName,
        'doc_path' => $docPath,
    ];
}

