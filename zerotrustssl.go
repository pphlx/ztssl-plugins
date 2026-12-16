package main

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

var (
	domainFlag   = flag.String("domain", "", "Specific domain to provision or verify")
	domainsFlag  = flag.String("domains", "", "Comma-separated list of domains to provision")
	acmeURLFlag  = flag.String("acme-url", "https://acme.zerotrustssl.org", "ZeroTrustSSL ACME Server URL")
	outDirFlag   = flag.String("out", "./certs", "Directory to save PEM files")
	keysDirFlag  = flag.String("keys-dir", "./keys", "Directory to store persistent Sovereign Owner keys")
	forceFlag    = flag.Bool("force", false, "Force immediate renewal ignoring local validity")
	bufferFlag   = flag.Int("buffer-hours", 48, "Renewal buffer window in hours (default: 48h)")
	daHostFlag   = flag.String("da-host", "127.0.0.1", "DirectAdmin host")
	daPortFlag   = flag.Int("da-port", 2222, "DirectAdmin port")
	daUserFlag   = flag.String("da-user", "", "DirectAdmin username")
	daKeyFlag    = flag.String("da-key", "", "DirectAdmin login key or password")
	verifyFlag    = flag.Bool("verify", false, "Verify a local Dual-Signed .crt/.ztcrt or probe a live domain via /api/verify")
	certPathFlag  = flag.String("cert", "", "Path to Dual-Signed X.509 fullchain (.pem/.crt) or .ztcrt file for -verify")
	rootPathFlag  = flag.String("root", "", "Optional Root CA PEM path (ca.crt) for -verify")
	keyPinFlag    = flag.String("key65280", "", "Optional expected RFC 9460 HTTPS key65280 SHA-256 hex digest for -verify")
	transportFlag = flag.String("transport", "auto", "Co-Minting transport: auto (IP2 UDP 0-RTT -> HTTPS fallback), ip2, or https")
	ip2AddrFlag   = flag.String("ip2-addr", "", "Optional IP2 UDP endpoint override (host:port, default from /api/engine)")
	ip2PubFlag    = flag.String("ip2-pub", "", "Optional IP2 server X25519 public key hex override (64 hex chars)")
	ip2RPCFlag    = flag.Bool("ip2-rpc", false, "Bridge mode: read JSON from stdin, send over IP2 UDP carrier, write JSON result to stdout")
	actionFlag    = flag.String("action", "comint/init", "API action for -ip2-rpc (comint/init, comint/finalize, autossl, verify, engine)")
	pqcFlag       = flag.Bool("pqc", true, "Enable hybrid Post-Quantum cryptography (IP2 X25519+ML-KEM-768 and .ztcrt ML-DSA-65)")

	oidDualSignatureZTCRT = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 2}
	oidCAPQPublicKey      = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 4}
)

type autoSSLResponse struct {
	Status       string `json:"status"`
	SigMode      string `json:"sigMode,omitempty"`
	Domain       string `json:"domain"`
	SerialNumber string `json:"serialNumber"`
	ValidFrom    string `json:"validFrom"`
	ValidUntil   string `json:"validUntil"`
	Certificate  string `json:"certificate"`
	Chain        string `json:"chain"`
	Fullchain    string `json:"fullchain"`
	ZTCRTJson    string `json:"ztcrtJson,omitempty"`
	Error        string `json:"error,omitempty"`
	Provenance   struct {
		Verified    bool     `json:"verified"`
		CallerIP    string   `json:"callerIp"`
		Nameservers []string `json:"nameservers"`
	} `json:"provenance"`
}

type coMintInitResponse struct {
	Status     string   `json:"status"`
	SigMode    string   `json:"sigMode,omitempty"`
	SessionID  string   `json:"sessionId"`
	MoldBase64 string   `json:"moldBase64"`
	MoldHash   string   `json:"moldHash"`
	CANonces   []string `json:"caNonces,omitempty"`
	Error      string   `json:"error,omitempty"`
}

func loadEnv() {
	locations := []string{".env"}
	if home := os.Getenv("HOME"); home != "" {
		locations = append(locations, filepath.Join(home, ".env"))
	}
	for _, p := range locations {
		data, err := os.ReadFile(p)
		if err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "=") {
					continue
				}
				parts := strings.SplitN(line, "=", 2)
				k := strings.TrimSpace(parts[0])
				v := strings.Trim(strings.TrimSpace(parts[1]), "\"'")
				if os.Getenv(k) == "" {
					os.Setenv(k, v)
				}
			}
			break
		}
	}
}

func main() {
	loadEnv()
	if len(os.Args) > 1 && os.Args[1] == "verify" {
		*verifyFlag = true
		_ = flag.CommandLine.Parse(os.Args[2:])
	} else {
		flag.Parse()
	}

	if *ip2RPCFlag {
		acmeURL := strings.TrimRight(*acmeURLFlag, "/")
		payload, _ := io.ReadAll(os.Stdin)
		code, respJSON, err := executeIP2RPCBridge(acmeURL, *actionFlag, bytes.TrimSpace(payload))
		_, _ = os.Stdout.Write(respJSON)
		_, _ = os.Stdout.Write([]byte("\n"))
		if err != nil || code != http.StatusOK {
			os.Exit(1)
		}
		return
	}

	if *verifyFlag {
		acmeURL := strings.TrimRight(*acmeURLFlag, "/")
		if err := runClientVerify(*certPathFlag, *rootPathFlag, *domainFlag, *keyPinFlag, acmeURL); err != nil {
			fmt.Printf("[-] VERIFICATION FAILED: %v\n", err)
			os.Exit(1)
		}
		return
	}

	daUser := *daUserFlag
	if daUser == "" {
		daUser = os.Getenv("DA_USER")
	}
	if daUser == "" {
		daUser = os.Getenv("USER")
	}

	daKey := *daKeyFlag
	if daKey == "" {
		daKey = os.Getenv("DA_LOGIN_KEY")
	}

	acmeURL := strings.TrimRight(*acmeURLFlag, "/")

	// 1. Resolve Target Domains (CLI flag > domains.json > Multi-Domain Discovery > Fallback)
	var targetDomains []string
	if *domainFlag != "" {
		targetDomains = []string{strings.TrimSpace(*domainFlag)}
	} else if *domainsFlag != "" {
		for _, d := range strings.Split(*domainsFlag, ",") {
			d = strings.TrimSpace(d)
			if d != "" {
				targetDomains = append(targetDomains, d)
			}
		}
	} else {
		jsonPaths := []string{
			"domains.json",
			filepath.Join(os.Getenv("HOME"), ".zerotrustssl", "domains.json"),
		}
		for _, jp := range jsonPaths {
			if data, err := os.ReadFile(jp); err == nil {
				var list []string
				if err := json.Unmarshal(data, &list); err == nil && len(list) > 0 {
					targetDomains = list
					fmt.Printf("[*] Loaded %d target domains from: %s\n", len(targetDomains), jp)
					break
				}
				var obj struct {
					Domains []string `json:"domains"`
				}
				if err := json.Unmarshal(data, &obj); err == nil && len(obj.Domains) > 0 {
					targetDomains = obj.Domains
					fmt.Printf("[*] Loaded %d target domains from: %s\n", len(targetDomains), jp)
					break
				}
			}
		}

		if len(targetDomains) == 0 {
			targetDomains = discoverDomains(*daHostFlag, *daPortFlag, daUser, daKey)
		}
	}

	if len(targetDomains) == 0 {
		targetDomains = []string{"example.com"}
	}

	fmt.Println("==============================================================")
	fmt.Println("  ZEROTRUSTSSL AUTOSSL CLIENT (DUAL-SIGNED CO-MINTING PKI)   ")
	fmt.Println("==============================================================")
	fmt.Printf("[*] ACME Endpoint:       %s\n", acmeURL)
	fmt.Printf("[*] DirectAdmin Node:    %s:%d (User: %s)\n", *daHostFlag, *daPortFlag, daUser)
	if daKey != "" {
		fmt.Println("[*] DirectAdmin Auth:    Configured [OK]")
	} else {
		fmt.Println("[*] DirectAdmin Auth:    Missing (certs will save to disk)")
	}
	fmt.Printf("[*] Renewal Buffer:      %d Hours (72h validity / 24h cycle)\n", *bufferFlag)
	fmt.Printf("[*] Discovered Domains:  %d [%s]\n", len(targetDomains), strings.Join(targetDomains, ", "))
	fmt.Println("--------------------------------------------------------------")

	freshCount := 0
	renewedCount := 0
	failedCount := 0

	for _, domain := range targetDomains {
		fmt.Printf("\n>>> Processing: [%s]\n", domain)

		// 1. Load or initialize persistent Sovereign Owner Key (Q_Domain for RFC 9460 key65280)
		ownerSigner, ownerPubPEM, ownerQHex, isNewOwner, docName, err := getOrCreateSovereignKey(domain, *keysDirFlag)
		if err != nil {
			fmt.Printf("    [-] Failed to initialize Sovereign Owner Key: %v\n", err)
			failedCount++
			continue
		}
		var (
			ownerPQKey    *mldsa.PrivateKey
			ownerPQPubB64 string
			ownerPQHash   string
		)
		if *pqcFlag {
			var pqErr error
			ownerPQKey, ownerPQPubB64, ownerPQHash, pqErr = getOrCreateSovereignPQKey(domain, *keysDirFlag)
			if pqErr != nil {
				fmt.Printf("    [-] Failed to initialize Sovereign ML-DSA-65 Key: %v\n", pqErr)
				failedCount++
				continue
			}
		}
		if isNewOwner {
			fmt.Printf("    [+] INITIALIZED SOVEREIGN DOMAIN IDENTITY KEY FOR [%s]!\n", domain)
			fmt.Printf("        Q_Hex:  %s\n", ownerQHex)
			if ownerPQHash != "" {
				fmt.Printf("        PQ_Hex: %s (ML-DSA-65)\n", ownerPQHash)
			}
			fmt.Printf("        Docs:   %s generated for Cloudflare DNS HTTPS setup.\n", docName)
		} else {
			fmt.Printf("    [*] Sovereign Identity Active: %s\n", ownerQHex)
			if ownerPQHash != "" {
				fmt.Printf("    [*] Hybrid PQC Key Active:   %s (ML-DSA-65)\n", ownerPQHash)
			}
		}

		// 2. Fast local certificate age + Dual-Signature OID check (2ms)
		if !*forceFlag && !isNewOwner {
			hoursRemaining := inspectCertHours(domain, *outDirFlag, *daHostFlag)
			if hoursRemaining > 0 {
				if hoursRemaining > *bufferFlag {
					fmt.Printf("    [+] Status: FRESH (%dh remaining > %dh buffer window, Dual-Signed).\n", hoursRemaining, *bufferFlag)
					fmt.Println("    [+] Action: Skipped in 1ms. Zero network roundtrips.")
					freshCount++
					continue
				}
				fmt.Printf("    [!] Status: IN RENEWAL WINDOW (%dh remaining <= %dh buffer window).\n", hoursRemaining, *bufferFlag)
			} else {
				fmt.Println("    [!] Status: NO DUAL-SIGNED CERTIFICATE DETECTED. Initializing Co-Minting...")
			}
		} else if isNewOwner {
			fmt.Println("    [!] Status: NEW SOVEREIGN IDENTITY INITIALIZED — Co-Minting Dual-Signed certificate.")
		} else {
			fmt.Println("    [!] Status: FORCED RENEWAL requested via -force.")
		}

		// 3. Ephemeral ECDSA P-384 node keypair in volatile RAM
		fmt.Println("    [*] Generating ephemeral ECDSA P-384 node keypair in volatile RAM...")
		leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			fmt.Printf("    [-] Failed to generate ephemeral key: %v\n", err)
			failedCount++
			continue
		}

		csrTemplate := &x509.CertificateRequest{
			Subject: pkix.Name{
				CommonName: domain,
			},
			DNSNames: []string{domain},
		}
		if !strings.HasPrefix(domain, "*.") {
			csrTemplate.DNSNames = append(csrTemplate.DNSNames, "*."+domain)
		}

		csrDer, err := x509.CreateCertificateRequest(rand.Reader, csrTemplate, leafKey)
		if err != nil {
			fmt.Printf("    [-] Failed to generate CSR: %v\n", err)
			failedCount++
			continue
		}

		csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDer})
		keyBytes, _ := x509.MarshalECPrivateKey(leafKey)
		privKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
		nodePubDER, _ := x509.MarshalPKIXPublicKey(&leafKey.PublicKey)
		nodeSum := sha256.Sum256(nodePubDER)
		nodeQHex := hex.EncodeToString(nodeSum[:])

		// 4. Simultaneous 2-Phase Co-Minting (/api/comint/init -> /api/comint/finalize)
		fmt.Println("    [*] Co-Minting Dual-Signed certificate (.ztcrt + X.509) with ZeroTrustSSL...")
		autoResp, err := coMintCertificate(acmeURL, domain, string(csrPEM), ownerPubPEM, ownerQHex, nodeQHex, ownerSigner, ownerPQKey, ownerPQPubB64, ownerPQHash)
		if err != nil {
			fmt.Printf("    [-] Co-Minting failed: %v\n", err)
			failedCount++
			wipeBytes(keyBytes)
			wipeBytes(privKeyPEM)
			continue
		}

		fmt.Printf("    [+] Dual-Signed 72-Hour Certificate Received (Mode: %s, Serial: %s)\n", autoResp.SigMode, autoResp.SerialNumber)
		fmt.Printf("    [+] Valid Until: %s\n", autoResp.ValidUntil)
		if len(autoResp.Provenance.Nameservers) > 0 {
			fmt.Printf("    [+] Provenance:  Verified via %s\n", strings.Join(autoResp.Provenance.Nameservers, ", "))
		}

		// 5. Mount into DirectAdmin or save to local output directory
		if daUser != "" && daKey != "" {
			fmt.Println("    [*] Mounting Dual-Signed certificate into DirectAdmin via CMD_API_SSL...")
			mountDirectAdmin(domain, *daHostFlag, *daPortFlag, daUser, daKey, autoResp.Fullchain, string(privKeyPEM), autoResp.Chain)
		} else {
			_ = os.MkdirAll(*outDirFlag, 0700)
			fullchainFile := filepath.Join(*outDirFlag, fmt.Sprintf("%s_fullchain.pem", domain))
			privkeyFile := filepath.Join(*outDirFlag, fmt.Sprintf("%s_privkey.pem", domain))
			_ = os.WriteFile(fullchainFile, []byte(autoResp.Fullchain), 0644)
			_ = os.WriteFile(privkeyFile, privKeyPEM, 0600)
			if autoResp.ZTCRTJson != "" {
				ztcrtFile := filepath.Join(*outDirFlag, fmt.Sprintf("%s.ztcrt", domain))
				_ = os.WriteFile(ztcrtFile, []byte(autoResp.ZTCRTJson), 0644)
				fmt.Printf("    [+] Saved output to %s, %s, and %s\n", fullchainFile, privkeyFile, ztcrtFile)
			} else {
				fmt.Printf("    [+] Saved output to %s and %s\n", fullchainFile, privkeyFile)
			}
		}

		// 6. Memory Zeroization
		wipeBytes(keyBytes)
		wipeBytes(privKeyPEM)
		renewedCount++
	}

	fmt.Println("\n==============================================================")
	fmt.Printf("  AUTOSSL BATCH COMPLETE: Total: %d | Fresh: %d | Renewed: %d | Failed: %d\n",
		len(targetDomains), freshCount, renewedCount, failedCount)
	fmt.Println("==============================================================")
}

func coMintCertificate(
	acmeURL, domain, csrPEM, ownerPubPEM, ownerQHex, nodeQHex string,
	ownerSigner crypto.Signer,
	ownerPQKey *mldsa.PrivateKey,
	ownerPQPubB64, ownerPQHash string,
) (*autoSSLResponse, error) {
	reveal := make([]byte, 32)
	_, _ = rand.Read(reveal)
	commitSum := sha256.Sum256(reveal)
	commitHex := hex.EncodeToString(commitSum[:])
	revealHex := hex.EncodeToString(reveal)

	initReqMap := map[string]interface{}{
		"domain":       domain,
		"csr":          csrPEM,
		"ownerPubPem":  ownerPubPEM,
		"ownerCommit":  commitHex,
		"days":         3,
		"capabilities": []string{"*"},
	}
	if ownerPQKey != nil && ownerPQPubB64 != "" {
		initReqMap["ownerPqPubB64"] = ownerPQPubB64
	}

	var msNonces *clientMuSig2Nonces
	ecOwner, isP384 := ownerSigner.(*ecdsa.PrivateKey)
	if isP384 && ecOwner.Curve == elliptic.P384() {
		var err error
		msNonces, err = generateClientMuSig2Nonces()
		if err != nil {
			return nil, fmt.Errorf("failed to generate MuSig2 nonces: %w", err)
		}
		defer msNonces.wipe()
		rD1Bytes := elliptic.MarshalCompressed(elliptic.P384(), msNonces.r1x, msNonces.r1y)
		rD2Bytes := elliptic.MarshalCompressed(elliptic.P384(), msNonces.r2x, msNonces.r2y)
		initReqMap["ownerNonces"] = []string{
			base64.StdEncoding.EncodeToString(rD1Bytes),
			base64.StdEncoding.EncodeToString(rD2Bytes),
		}
	}

	initPayload, _ := json.Marshal(initReqMap)

	initStatus, initBody, transportUsed, err := postAuthorityRPC(acmeURL, "comint/init", initPayload)
	if err != nil {
		return nil, fmt.Errorf("network error on /api/comint/init: %w", err)
	}
	if initStatus != http.StatusOK {
		return nil, fmt.Errorf("init rejected (HTTP %d): %s", initStatus, string(initBody))
	}

	var initData coMintInitResponse
	if err := json.Unmarshal(initBody, &initData); err != nil {
		return nil, fmt.Errorf("failed to decode init response: %w", err)
	}
	moldRaw, err := base64.StdEncoding.DecodeString(initData.MoldBase64)
	if err != nil {
		return nil, fmt.Errorf("invalid moldBase64: %w", err)
	}

	h := sha256.New()
	h.Write([]byte("ZTCRT-MOLD-v2|"))
	h.Write(moldRaw)
	digest := h.Sum(nil)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(digest)), []byte(strings.ToLower(initData.MoldHash))) != 1 {
		return nil, fmt.Errorf("mold integrity check failed (moldHash mismatch)")
	}

	var mold struct {
		Domain          string `json:"domain"`
		OwnerSPKISHA256 string `json:"ownerSpkiSha256"`
		NodeSPKISHA256  string `json:"nodeSpkiSha256"`
		CASPKIPEM       string `json:"caSpkiPem"`
		OwnerPQSHA256   string `json:"ownerPqSha256"`
		PQAlg           string `json:"pqAlg"`
	}
	if err := json.Unmarshal(moldRaw, &mold); err != nil {
		return nil, fmt.Errorf("invalid mold JSON: %w", err)
	}
	if !strings.EqualFold(mold.Domain, domain) ||
		!strings.EqualFold(mold.OwnerSPKISHA256, ownerQHex) ||
		!strings.EqualFold(mold.NodeSPKISHA256, nodeQHex) {
		return nil, fmt.Errorf("frozen mold mismatch (domain/keys differ from request)")
	}

	finMap := map[string]string{
		"sessionId":         initData.SessionID,
		"ownerCommitReveal": revealHex,
	}

	if strings.HasPrefix(initData.SigMode, "musig2-p384") {
		if msNonces == nil || len(initData.CANonces) != 2 {
			return nil, fmt.Errorf("server initiated MuSig2 without valid CA nonces")
		}
		caBlk, _ := pem.Decode([]byte(mold.CASPKIPEM))
		if caBlk == nil {
			return nil, fmt.Errorf("invalid caSpkiPem in mold")
		}
		caPubAny, err := x509.ParsePKIXPublicKey(caBlk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse CA public key: %w", err)
		}
		caPub, ok := caPubAny.(*ecdsa.PublicKey)
		if !ok || caPub.Curve != elliptic.P384() {
			return nil, fmt.Errorf("CA public key is not NIST P-384")
		}
		rCA1Raw, err := base64.StdEncoding.DecodeString(initData.CANonces[0])
		if err != nil {
			return nil, fmt.Errorf("invalid caNonces[0]: %w", err)
		}
		rCA2Raw, err := base64.StdEncoding.DecodeString(initData.CANonces[1])
		if err != nil {
			return nil, fmt.Errorf("invalid caNonces[1]: %w", err)
		}
		sD, err := clientMuSig2PartialSign(ecOwner, caPub, msNonces, rCA1Raw, rCA2Raw, digest)
		if err != nil {
			return nil, fmt.Errorf("MuSig2 partial signing failed: %w", err)
		}
		finMap["ownerPartialSig"] = base64.StdEncoding.EncodeToString(sD.Bytes())
	} else {
		ownerSigB64, err := signMoldDigest(ownerSigner, digest)
		if err != nil {
			return nil, fmt.Errorf("failed to sign mold: %w", err)
		}
		finMap["ownerSig"] = ownerSigB64
	}

	if strings.Contains(initData.SigMode, "+mldsa65") || mold.PQAlg == "ML-DSA-65" {
		if ownerPQKey == nil || !strings.EqualFold(mold.OwnerPQSHA256, ownerPQHash) {
			return nil, fmt.Errorf("frozen mold ML-DSA-65 owner key mismatch")
		}
		pqMsg := append([]byte("ZTCRT-PQC-MLDSA65-v1|"), digest...)
		pqSig, err := ownerPQKey.SignDeterministic(pqMsg, nil)
		if err != nil {
			return nil, fmt.Errorf("failed to sign mold with ML-DSA-65: %w", err)
		}
		finMap["ownerPqSig"] = base64.StdEncoding.EncodeToString(pqSig)
	}

	finPayload, _ := json.Marshal(finMap)
	finStatus, finBody, err := postAuthorityWithPreference(acmeURL, "comint/finalize", finPayload, transportUsed)
	if err != nil {
		return nil, fmt.Errorf("network error on /api/comint/finalize: %w", err)
	}
	if finStatus != http.StatusOK {
		return nil, fmt.Errorf("finalize rejected (HTTP %d): %s", finStatus, string(finBody))
	}

	var autoResp autoSSLResponse
	if err := json.Unmarshal(finBody, &autoResp); err != nil {
		return nil, fmt.Errorf("failed to decode finalize response: %w", err)
	}
	return &autoResp, nil
}

const (
	clientIP2Magic          uint32 = 0x49503201
	clientIP2Proto          uint16 = 0x0001
	clientIP2ProtoHybridPQC uint16 = 0x0002
	clientIP2MaxHops        uint8  = 33
	clientIP2HdrSize               = 84
	clientIP2HybridHdrSize         = clientIP2HdrSize + mlkem.CiphertextSize768
	clientIP2KeySize               = 32
	clientIP2NonceSize             = 12
	clientIP2HKDFInfo              = "IP2-0RTT-AEAD-V1"
	clientIP2HybridHKDFInfo        = "IP2-0RTT-HYBRID-X25519-MLKEM768-V2"
	clientIP2ChunkMax              = 800
)

type clientIP2Envelope struct {
	ID         string `json:"id"`
	Idx        int    `json:"idx"`
	Total      int    `json:"total"`
	Action     string `json:"action,omitempty"`
	ReplyPQPub string `json:"replyPqPub,omitempty"`
	Chunk      string `json:"chunk"`
}

func activeClientTransport() string {
	t := strings.ToLower(strings.TrimSpace(*transportFlag))
	if t == "" || (t == "auto" && os.Getenv("ZEROTRUST_TRANSPORT") != "") {
		if env := strings.ToLower(strings.TrimSpace(os.Getenv("ZEROTRUST_TRANSPORT"))); env != "" {
			t = env
		}
	}
	if t == "" {
		return "auto"
	}
	return t
}

func resolveClientIP2Targets(acmeURL string) (udpAddrs []string, pubHex string, pqPubHex string, ip2Only bool, err error) {
	explicitAddr := strings.TrimSpace(*ip2AddrFlag)
	if explicitAddr == "" {
		explicitAddr = strings.TrimSpace(os.Getenv("ZEROTRUST_IP2_ADDR"))
	}
	explicitPub := strings.TrimSpace(*ip2PubFlag)
	if explicitPub == "" {
		explicitPub = strings.TrimSpace(os.Getenv("ZEROTRUST_IP2_PUB"))
	}
	if explicitAddr != "" && explicitPub != "" {
		return []string{explicitAddr}, explicitPub, "", activeClientTransport() == "ip2", nil
	}

	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Get(strings.TrimRight(acmeURL, "/") + "/api/engine")
	if err != nil {
		return nil, "", "", false, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	var info struct {
		IP2Enabled     bool   `json:"ip2Enabled"`
		IP2UDPPort     int    `json:"ip2UdpPort"`
		IP2UDPPorts    []int  `json:"ip2UdpPorts"`
		IP2PubKeyHex   string `json:"ip2PubKeyHex"`
		IP2PQEnabled   bool   `json:"ip2PqEnabled"`
		IP2PQPubKeyHex string `json:"ip2PqPubKeyHex"`
		IP2OnlyMint    bool   `json:"ip2OnlyMint"`
	}
	if err := json.Unmarshal(body, &info); err != nil {
		return nil, "", "", false, err
	}
	if !info.IP2Enabled || info.IP2PubKeyHex == "" || (info.IP2UDPPort <= 0 && len(info.IP2UDPPorts) == 0) {
		return nil, "", "", info.IP2OnlyMint, errors.New("server IP2 UDP transport not advertised")
	}

	u, err := url.Parse(acmeURL)
	if err != nil || u.Hostname() == "" {
		return nil, "", "", info.IP2OnlyMint, fmt.Errorf("invalid acme URL %q", acmeURL)
	}
	if explicitAddr != "" {
		udpAddrs = []string{explicitAddr}
	} else {
		ports := info.IP2UDPPorts
		if len(ports) == 0 {
			ports = []int{info.IP2UDPPort}
		}
		for _, p := range ports {
			if p > 0 {
				udpAddrs = append(udpAddrs, net.JoinHostPort(u.Hostname(), fmt.Sprintf("%d", p)))
			}
		}
	}
	if explicitPub == "" {
		explicitPub = info.IP2PubKeyHex
	}
	if *pqcFlag && info.IP2PQEnabled && strings.TrimSpace(info.IP2PQPubKeyHex) != "" {
		pqPubHex = strings.TrimSpace(info.IP2PQPubKeyHex)
	}
	return udpAddrs, explicitPub, pqPubHex, info.IP2OnlyMint, nil
}

func postAuthorityRPC(acmeURL, action string, payload []byte) (int, []byte, string, error) {
	mode := activeClientTransport()
	if mode != "https" {
		udpAddrs, pubHex, pqPubHex, ip2Only, err := resolveClientIP2Targets(acmeURL)
		if err == nil {
			var lastErr error
			for _, addr := range udpAddrs {
				code, body, ip2Err := clientIP2RoundTrip(addr, pubHex, pqPubHex, action, payload)
				if ip2Err == nil {
					tLabel := "ip2|" + addr
					if pqPubHex != "" {
						tLabel += "|pqc"
					}
					return code, body, tLabel, nil
				}
				lastErr = ip2Err
			}
			if mode == "ip2" || ip2Only {
				return 0, nil, "ip2", fmt.Errorf("IP2 0-RTT UDP failed: %w", lastErr)
			}
		} else if mode == "ip2" {
			return 0, nil, "ip2", fmt.Errorf("IP2 discovery failed: %w", err)
		}
	}

	code, body, err := postHTTPSRPC(acmeURL+"/api/"+action, payload)
	return code, body, "https", err
}

func postAuthorityWithPreference(acmeURL, action string, payload []byte, pref string) (int, []byte, error) {
	if strings.HasPrefix(pref, "ip2|") {
		addr := strings.TrimSuffix(strings.TrimPrefix(pref, "ip2|"), "|pqc")
		_, pubHex, pqPubHex, _, err := resolveClientIP2Targets(acmeURL)
		if err != nil {
			return 0, nil, err
		}
		return clientIP2RoundTrip(addr, pubHex, pqPubHex, action, payload)
	}
	if pref == "ip2" {
		udpAddrs, pubHex, pqPubHex, _, err := resolveClientIP2Targets(acmeURL)
		if err != nil {
			return 0, nil, err
		}
		var lastErr error
		for _, addr := range udpAddrs {
			code, body, ip2Err := clientIP2RoundTrip(addr, pubHex, pqPubHex, action, payload)
			if ip2Err == nil {
				return code, body, nil
			}
			lastErr = ip2Err
		}
		return 0, nil, lastErr
	}
	return postHTTPSRPC(acmeURL+"/api/"+action, payload)
}

func postHTTPSRPC(endpoint string, payload []byte) (int, []byte, error) {
	client := &http.Client{Timeout: 15 * time.Second}
	req, _ := http.NewRequest("POST", endpoint, bytes.NewBuffer(payload))
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, body, nil
}

func executeIP2RPCBridge(acmeURL, action string, payload []byte) (int, []byte, error) {
	cleanAction := strings.TrimPrefix(strings.TrimSpace(action), "/api/")
	cleanAction = strings.TrimPrefix(cleanAction, "/")
	if cleanAction == "" {
		cleanAction = "comint/init"
	}
	if len(payload) == 0 {
		payload = []byte("{}")
	}
	code, body, transport, err := postAuthorityRPC(acmeURL, cleanAction, payload)
	out := map[string]interface{}{
		"statusCode": code,
		"transport":  transport,
	}
	if err != nil {
		out["error"] = err.Error()
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && json.Valid(trimmed) {
		out["body"] = json.RawMessage(trimmed)
	} else if len(trimmed) > 0 {
		out["rawBody"] = string(trimmed)
	}
	encoded, _ := json.Marshal(out)
	return code, encoded, err
}

func clientHKDFSHA256Info(ikm []byte, info string) []byte {
	salt := make([]byte, sha256.Size)
	ext := hmac.New(sha256.New, salt)
	ext.Write(ikm)
	prk := ext.Sum(nil)

	exp := hmac.New(sha256.New, prk)
	exp.Write([]byte(info))
	exp.Write([]byte{0x01})
	return exp.Sum(nil)
}

func clientHKDFSHA256(ikm []byte) []byte {
	return clientHKDFSHA256Info(ikm, clientIP2HKDFInfo)
}

func sealClientIP2Wire(proto uint16, ephPubBytes, dstPubBytes, pqCt, symKey, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(symKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	var nonce [clientIP2NonceSize]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, err
	}

	hdrLen := clientIP2HdrSize
	if proto == clientIP2ProtoHybridPQC {
		hdrLen += len(pqCt)
	}
	hdr := make([]byte, hdrLen)
	binary.BigEndian.PutUint32(hdr[0:4], clientIP2Magic)
	binary.BigEndian.PutUint16(hdr[4:6], proto)
	hdr[6] = clientIP2MaxHops
	hdr[7] = 0
	copy(hdr[8:40], ephPubBytes)
	copy(hdr[40:72], dstPubBytes)
	copy(hdr[72:84], nonce[:])
	if proto == clientIP2ProtoHybridPQC && len(pqCt) > 0 {
		copy(hdr[84:], pqCt)
	}

	ct := aead.Seal(nil, nonce[:], plaintext, hdr)
	return append(hdr, ct...), nil
}

func sealClientIP2Packet(ephPriv *ecdh.PrivateKey, dstPub *ecdh.PublicKey, dstPubBytes, plaintext []byte) ([]byte, error) {
	sharedSecret, err := ephPriv.ECDH(dstPub)
	if err != nil {
		return nil, err
	}
	symKey := clientHKDFSHA256(sharedSecret)
	defer wipeBytes(symKey)
	wipeBytes(sharedSecret)
	return sealClientIP2Wire(clientIP2Proto, ephPriv.PublicKey().Bytes(), dstPubBytes, nil, symKey, plaintext)
}

func sealClientIP2HybridPacket(ephPriv *ecdh.PrivateKey, dstXPub *ecdh.PublicKey, dstXPubBytes []byte, dstPQPub *mlkem.EncapsulationKey768, plaintext []byte) ([]byte, error) {
	ssECC, err := ephPriv.ECDH(dstXPub)
	if err != nil {
		return nil, err
	}
	ssPQ, pqCt := dstPQPub.Encapsulate()
	combinedIKM := make([]byte, len(ssECC)+len(ssPQ))
	copy(combinedIKM, ssECC)
	copy(combinedIKM[len(ssECC):], ssPQ)
	symKey := clientHKDFSHA256Info(combinedIKM, clientIP2HybridHKDFInfo)
	wipeBytes(combinedIKM)
	wipeBytes(ssECC)
	wipeBytes(ssPQ)
	defer wipeBytes(symKey)
	return sealClientIP2Wire(clientIP2ProtoHybridPQC, ephPriv.PublicKey().Bytes(), dstXPubBytes, pqCt, symKey, plaintext)
}

func openClientIP2Packet(priv *ecdh.PrivateKey, raw []byte) ([]byte, error) {
	return openClientIP2HybridPacket(priv, nil, raw)
}

func openClientIP2HybridPacket(priv *ecdh.PrivateKey, pqDecap *mlkem.DecapsulationKey768, raw []byte) ([]byte, error) {
	if len(raw) < clientIP2HdrSize+16 {
		return nil, errors.New("ip2: short packet")
	}
	if binary.BigEndian.Uint32(raw[0:4]) != clientIP2Magic {
		return nil, errors.New("ip2: invalid magic")
	}
	proto := binary.BigEndian.Uint16(raw[4:6])
	if proto != clientIP2Proto && proto != clientIP2ProtoHybridPQC {
		return nil, errors.New("ip2: unsupported protocol")
	}
	if subtle.ConstantTimeCompare(raw[40:72], priv.PublicKey().Bytes()) != 1 {
		return nil, errors.New("ip2: wrong recipient key")
	}
	senderPub, err := ecdh.X25519().NewPublicKey(raw[8:40])
	if err != nil {
		return nil, err
	}
	ssECC, err := priv.ECDH(senderPub)
	if err != nil {
		return nil, err
	}

	var (
		symKey   []byte
		hdrEnd   = clientIP2HdrSize
	)
	if proto == clientIP2ProtoHybridPQC {
		if pqDecap == nil {
			wipeBytes(ssECC)
			return nil, errors.New("ip2: missing client ML-KEM-768 decapsulation key")
		}
		if len(raw) < clientIP2HybridHdrSize+16 {
			wipeBytes(ssECC)
			return nil, errors.New("ip2: short hybrid PQC packet")
		}
		ssPQ, err := pqDecap.Decapsulate(raw[clientIP2HdrSize:clientIP2HybridHdrSize])
		if err != nil {
			wipeBytes(ssECC)
			return nil, fmt.Errorf("ip2: ML-KEM-768 decapsulation failed: %w", err)
		}
		combinedIKM := make([]byte, len(ssECC)+len(ssPQ))
		copy(combinedIKM, ssECC)
		copy(combinedIKM[len(ssECC):], ssPQ)
		symKey = clientHKDFSHA256Info(combinedIKM, clientIP2HybridHKDFInfo)
		wipeBytes(combinedIKM)
		wipeBytes(ssPQ)
		hdrEnd = clientIP2HybridHdrSize
	} else {
		symKey = clientHKDFSHA256(ssECC)
	}
	wipeBytes(ssECC)
	defer wipeBytes(symKey)

	block, err := aes.NewCipher(symKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, raw[72:84], raw[hdrEnd:], raw[:hdrEnd])
}

func clientIP2RoundTrip(udpAddr, dstPubHex, dstPQPubHex, action string, reqPayload []byte) (int, []byte, error) {
	dstPubBytes, err := hex.DecodeString(strings.TrimSpace(dstPubHex))
	if err != nil || len(dstPubBytes) != clientIP2KeySize {
		return 0, nil, fmt.Errorf("invalid IP2 server key")
	}
	dstPub, err := ecdh.X25519().NewPublicKey(dstPubBytes)
	if err != nil {
		return 0, nil, err
	}

	var (
		dstPQPub     *mlkem.EncapsulationKey768
		replyPQDecap *mlkem.DecapsulationKey768
		replyPQB64   string
	)
	if strings.TrimSpace(dstPQPubHex) != "" {
		pqBytes, pqErr := hex.DecodeString(strings.TrimSpace(dstPQPubHex))
		if pqErr != nil {
			return 0, nil, fmt.Errorf("invalid IP2 ML-KEM-768 server key: %w", pqErr)
		}
		dstPQPub, err = mlkem.NewEncapsulationKey768(pqBytes)
		if err != nil {
			return 0, nil, fmt.Errorf("invalid IP2 ML-KEM-768 server key: %w", err)
		}
		replyPQDecap, err = mlkem.GenerateKey768()
		if err != nil {
			return 0, nil, err
		}
		replyPQB64 = base64.StdEncoding.EncodeToString(replyPQDecap.EncapsulationKey().Bytes())
	}

	raddr, err := net.ResolveUDPAddr("udp", udpAddr)
	if err != nil {
		return 0, nil, err
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return 0, nil, err
	}
	defer conn.Close()

	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return 0, nil, err
	}

	idBytes := make([]byte, 8)
	_, _ = rand.Read(idBytes)
	reqID := hex.EncodeToString(idBytes)

	b64Req := base64.StdEncoding.EncodeToString(reqPayload)
	totalReq := (len(b64Req) + clientIP2ChunkMax - 1) / clientIP2ChunkMax
	if totalReq == 0 {
		totalReq = 1
	}
	for i := 0; i < totalReq; i++ {
		start := i * clientIP2ChunkMax
		end := start + clientIP2ChunkMax
		if end > len(b64Req) {
			end = len(b64Req)
		}
		env := clientIP2Envelope{
			ID:     reqID,
			Idx:    i,
			Total:  totalReq,
			Action: action,
			Chunk:  b64Req[start:end],
		}
		if i == 0 && replyPQB64 != "" {
			env.ReplyPQPub = replyPQB64
		}
		envBytes, _ := json.Marshal(env)
		var wirePkt []byte
		if dstPQPub != nil {
			wirePkt, err = sealClientIP2HybridPacket(ephPriv, dstPub, dstPubBytes, dstPQPub, envBytes)
		} else {
			wirePkt, err = sealClientIP2Packet(ephPriv, dstPub, dstPubBytes, envBytes)
		}
		if err != nil {
			return 0, nil, err
		}
		if _, err := conn.Write(wirePkt); err != nil {
			return 0, nil, err
		}
	}

	parts := make(map[int]string)
	totalResp := -1
	buf := make([]byte, 8192)
	_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return 0, nil, err
		}
		if dstPQPub != nil && (n < 6 || binary.BigEndian.Uint16(buf[4:6]) != clientIP2ProtoHybridPQC) {
			// Enforce no silent PQ-to-classical downgrade when PQC was negotiated
			continue
		}
		plain, err := openClientIP2HybridPacket(ephPriv, replyPQDecap, buf[:n])
		if err != nil {
			continue
		}
		var env clientIP2Envelope
		if err := json.Unmarshal(plain, &env); err != nil || env.ID != reqID || env.Total < 1 {
			continue
		}
		totalResp = env.Total
		parts[env.Idx] = env.Chunk
		if len(parts) == totalResp {
			break
		}
	}

	var combinedB64 strings.Builder
	for i := 0; i < totalResp; i++ {
		p, ok := parts[i]
		if !ok {
			return 0, nil, fmt.Errorf("missing IP2 response chunk %d", i)
		}
		combinedB64.WriteString(p)
	}
	wireBytes, err := base64.StdEncoding.DecodeString(combinedB64.String())
	if err != nil {
		return 0, nil, err
	}
	var rpcResp struct {
		StatusCode int             `json:"statusCode"`
		Body       json.RawMessage `json:"body"`
	}
	if err := json.Unmarshal(wireBytes, &rpcResp); err != nil {
		return 0, nil, err
	}
	return rpcResp.StatusCode, rpcResp.Body, nil
}

type clientMuSig2Nonces struct {
	r1Sec, r2Sec *big.Int
	r1x, r1y     *big.Int
	r2x, r2y     *big.Int
}

func (n *clientMuSig2Nonces) wipe() {
	if n == nil {
		return
	}
	if n.r1Sec != nil {
		n.r1Sec.SetInt64(0)
	}
	if n.r2Sec != nil {
		n.r2Sec.SetInt64(0)
	}
}

func generateClientMuSig2Nonces() (*clientMuSig2Nonces, error) {
	curve := elliptic.P384()
	n := curve.Params().N
	limit := new(big.Int).Sub(n, big.NewInt(1))
	r1, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	r1.Add(r1, big.NewInt(1))
	r2, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	r2.Add(r2, big.NewInt(1))

	r1x, r1y := curve.ScalarBaseMult(r1.Bytes())
	r2x, r2y := curve.ScalarBaseMult(r2.Bytes())
	return &clientMuSig2Nonces{r1Sec: r1, r2Sec: r2, r1x: r1x, r1y: r1y, r2x: r2x, r2y: r2y}, nil
}

func sha384Tagged(tag string, chunks ...[]byte) []byte {
	h := sha512.New384()
	h.Write([]byte(tag))
	for _, c := range chunks {
		h.Write(c)
	}
	return h.Sum(nil)
}

func hashToP384Scalar(n *big.Int, tag string, chunks ...[]byte) *big.Int {
	d := sha384Tagged(tag, chunks...)
	s := new(big.Int).SetBytes(d)
	s.Mod(s, new(big.Int).Sub(n, big.NewInt(1)))
	s.Add(s, big.NewInt(1))
	return s
}

func clientMuSig2PartialSign(
	ownerPriv *ecdsa.PrivateKey,
	caPub *ecdsa.PublicKey,
	nonces *clientMuSig2Nonces,
	rCA1Raw, rCA2Raw, msgDigest []byte,
) (*big.Int, error) {
	curve := elliptic.P384()
	n := curve.Params().N

	rCA1x, rCA1y := elliptic.UnmarshalCompressed(curve, rCA1Raw)
	rCA2x, rCA2y := elliptic.UnmarshalCompressed(curve, rCA2Raw)
	if rCA1x == nil || rCA2x == nil || !curve.IsOnCurve(rCA1x, rCA1y) || !curve.IsOnCurve(rCA2x, rCA2y) {
		return nil, fmt.Errorf("invalid CA compressed P-384 nonce point")
	}

	pk1 := elliptic.MarshalCompressed(curve, ownerPriv.PublicKey.X, ownerPriv.PublicKey.Y)
	pk2 := elliptic.MarshalCompressed(curve, caPub.X, caPub.Y)
	lHash := sha384Tagged("MuSig2-KeyAggList|", pk1, pk2)
	a1 := hashToP384Scalar(n, "MuSig2-KeyAggCoeff|", lHash, pk1)
	a2 := hashToP384Scalar(n, "MuSig2-KeyAggCoeff|", lHash, pk2)

	ax1, ay1 := curve.ScalarMult(ownerPriv.PublicKey.X, ownerPriv.PublicKey.Y, a1.Bytes())
	ax2, ay2 := curve.ScalarMult(caPub.X, caPub.Y, a2.Bytes())
	jx, jy := curve.Add(ax1, ay1, ax2, ay2)
	qBytes := elliptic.MarshalCompressed(curve, jx, jy)

	r1x, r1y := curve.Add(nonces.r1x, nonces.r1y, rCA1x, rCA1y)
	r2x, r2y := curve.Add(nonces.r2x, nonces.r2y, rCA2x, rCA2y)
	r1Bytes := elliptic.MarshalCompressed(curve, r1x, r1y)
	r2Bytes := elliptic.MarshalCompressed(curve, r2x, r2y)

	b := hashToP384Scalar(n, "MuSig2-NonceBind|", qBytes, r1Bytes, r2Bytes, msgDigest)
	bx2, by2 := curve.ScalarMult(r2x, r2y, b.Bytes())
	rx, ry := curve.Add(r1x, r1y, bx2, by2)
	rBytes := elliptic.MarshalCompressed(curve, rx, ry)
	e := hashToP384Scalar(n, "MuSig2-Challenge|", rBytes, qBytes, msgDigest)

	k := new(big.Int).Mul(b, nonces.r2Sec)
	k.Add(k, nonces.r1Sec)
	k.Mod(k, n)

	s := new(big.Int).Mul(e, a1)
	s.Mod(s, n)
	s.Mul(s, ownerPriv.D)
	s.Add(s, k)
	s.Mod(s, n)
	k.SetInt64(0)
	return s, nil
}

func signMoldDigest(priv crypto.Signer, digest []byte) (string, error) {
	switch k := priv.(type) {
	case *ecdsa.PrivateKey:
		sig, err := ecdsa.SignASN1(rand.Reader, k, digest)
		if err != nil {
			return "", err
		}
		return base64.StdEncoding.EncodeToString(sig), nil
	case *rsa.PrivateKey:
		sig, err := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, digest)
		if err != nil {
			return "", err
		}
		return base64.StdEncoding.EncodeToString(sig), nil
	case ed25519.PrivateKey:
		return base64.StdEncoding.EncodeToString(ed25519.Sign(k, digest)), nil
	default:
		sig, err := priv.Sign(rand.Reader, digest, crypto.SHA256)
		if err != nil {
			return "", err
		}
		return base64.StdEncoding.EncodeToString(sig), nil
	}
}

func getOrCreateSovereignKey(domain, keysDir string) (crypto.Signer, string, string, bool, string, error) {
	_ = os.MkdirAll(keysDir, 0700)
	re := regexp.MustCompile(`[^a-zA-Z0-9.-]`)
	cleanDomain := re.ReplaceAllString(domain, "_")
	keyPath := filepath.Join(keysDir, cleanDomain+"_sovereign.key")
	docName := fmt.Sprintf("DNS_SETUP_%s.txt", cleanDomain)

	var signer crypto.Signer
	isNew := false

	if data, err := os.ReadFile(keyPath); err == nil {
		blk, _ := pem.Decode(data)
		if blk != nil {
			if k, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
				signer = k
			} else if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
				signer = k
			} else if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
				if s, ok := k.(crypto.Signer); ok {
					signer = s
				}
			}
		}
	}

	if signer == nil {
		isNew = true
		ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, "", "", false, "", err
		}
		pkcs8, err := x509.MarshalPKCS8PrivateKey(ecKey)
		if err != nil {
			return nil, "", "", false, "", err
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
		if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
			return nil, "", "", false, "", err
		}
		wipeBytes(pkcs8)
		signer = ecKey
	}

	pubDER, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return nil, "", "", false, "", err
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	sum := sha256.Sum256(pubDER)
	qHex := hex.EncodeToString(sum[:])

	if _, err := os.Stat(docName); isNew || os.IsNotExist(err) {
		doc := fmt.Sprintf(
			"======================================================================\n"+
				"  SOVEREIGN IDENTITY & CLOUDFLARE DNS SETUP: [%s]\n"+
				"======================================================================\n"+
				"Domain:            %s\n"+
				"Private Key File:  %s\n"+
				"Sovereign Key (Q): %s\n"+
				"Record Type:       HTTPS (Type 65 / RFC 9460)\n"+
				"Value:             alpn=\"h2,h3\" ipv4hint=\"<YOUR_SERVER_IP>\" key65280=\"%s\"\n"+
				"======================================================================\n",
			domain, domain, keyPath, qHex, qHex,
		)
		_ = os.WriteFile(docName, []byte(doc), 0644)
	}

	return signer, pubPEM, qHex, isNew, docName, nil
}

func getOrCreateSovereignPQKey(domain, keysDir string) (*mldsa.PrivateKey, string, string, error) {
	_ = os.MkdirAll(keysDir, 0700)
	re := regexp.MustCompile(`[^a-zA-Z0-9.-]`)
	cleanDomain := re.ReplaceAllString(domain, "_")
	seedPath := filepath.Join(keysDir, cleanDomain+"_sovereign.mldsa65.seed")

	var sk *mldsa.PrivateKey
	if data, err := os.ReadFile(seedPath); err == nil {
		rawSeed, decErr := hex.DecodeString(strings.TrimSpace(string(data)))
		if decErr == nil && len(rawSeed) == mldsa.PrivateKeySize {
			sk, _ = mldsa.NewPrivateKey(mldsa.MLDSA65(), rawSeed)
			wipeBytes(rawSeed)
		}
	}
	if sk == nil {
		var err error
		sk, err = mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			return nil, "", "", err
		}
		seedHex := hex.EncodeToString(sk.Bytes()) + "\n"
		if err := os.WriteFile(seedPath, []byte(seedHex), 0600); err != nil {
			return nil, "", "", err
		}
	}
	pubBytes := sk.PublicKey().Bytes()
	sum := sha256.Sum256(pubBytes)
	return sk, base64.StdEncoding.EncodeToString(pubBytes), hex.EncodeToString(sum[:]), nil
}

func discoverDomains(daHost string, daPort int, daUser, daKey string) []string {
	seen := make(map[string]bool)
	var list []string

	add := func(d string) {
		d = strings.TrimSpace(d)
		if d != "" && !seen[d] && d != "shared_html" {
			seen[d] = true
			list = append(list, d)
		}
	}

	if daUser != "" && daKey != "" {
		daURL := fmt.Sprintf("https://%s:%d/CMD_API_SHOW_DOMAINS", daHost, daPort)
		req, _ := http.NewRequest("GET", daURL, nil)
		req.SetBasicAuth(daUser, daKey)

		tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
		client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		resp, err := client.Do(req)
		if err == nil && resp.StatusCode == http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()

			var jsonArr []string
			if err := json.Unmarshal(body, &jsonArr); err == nil {
				for _, d := range jsonArr {
					add(d)
				}
			} else {
				values, err := url.ParseQuery(string(body))
				if err == nil {
					for _, d := range values["list[]"] {
						add(d)
					}
				}
			}
		}
	}

	homeDir := os.Getenv("HOME")
	if homeDir != "" {
		domainsGlob := filepath.Join(homeDir, "domains", "*")
		matches, _ := filepath.Glob(domainsGlob)
		for _, m := range matches {
			if fi, err := os.Stat(m); err == nil && fi.IsDir() {
				add(filepath.Base(m))
			}
		}
	}

	if env := os.Getenv("ZEROTRUST_DOMAINS"); env != "" {
		for _, d := range strings.Split(env, ",") {
			add(d)
		}
	}
	if env := os.Getenv("ZEROTRUST_DOMAIN"); env != "" {
		add(env)
	}

	return list
}

func hasDualSigExtension(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oidDualSignatureZTCRT) {
			return true
		}
	}
	return false
}

func inspectCertHours(domain, outDir, daHost string) int {
	certPath := filepath.Join(outDir, fmt.Sprintf("%s_fullchain.pem", domain))
	data, err := os.ReadFile(certPath)
	if err == nil {
		block, _ := pem.Decode(data)
		if block != nil {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err == nil && cert.VerifyHostname(domain) == nil && hasDualSigExtension(cert) {
				return int(time.Until(cert.NotAfter).Hours())
			}
		}
	}

	conf := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         domain,
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", daHost+":443", conf)
	if err == nil {
		defer conn.Close()
		certs := conn.ConnectionState().PeerCertificates
		if len(certs) > 0 {
			cert := certs[0]
			if cert.VerifyHostname(domain) == nil && hasDualSigExtension(cert) {
				return int(time.Until(cert.NotAfter).Hours())
			}
		}
	}

	return 0
}

func mountDirectAdmin(domain, host string, port int, user, key, fullchain, privkey, chain string) {
	schemes := []string{"https", "http"}
	for _, scheme := range schemes {
		daURL := fmt.Sprintf("%s://%s:%d/CMD_API_SSL", scheme, host, port)
		form := url.Values{}
		form.Set("domain", domain)
		form.Set("action", "save")
		form.Set("type", "paste")
		form.Set("certificate", strings.TrimSpace(privkey)+"\n"+strings.TrimSpace(fullchain))

		req, _ := http.NewRequest("POST", daURL, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(user, key)

		tr := &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		}
		client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}

		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		if resp.StatusCode == http.StatusOK {
			if chain != "" {
				caForm := url.Values{}
				caForm.Set("domain", domain)
				caForm.Set("action", "save")
				caForm.Set("type", "cacert")
				caForm.Set("active", "yes")
				caForm.Set("cacert", chain)

				caReq, _ := http.NewRequest("POST", daURL, strings.NewReader(caForm.Encode()))
				caReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				caReq.SetBasicAuth(user, key)
				caResp, caErr := client.Do(caReq)
				if caErr == nil {
					caResp.Body.Close()
				}
			}
			fmt.Println("    [+] DirectAdmin mounted Dual-Signed SSL certificate successfully! Web server reloaded.")
			return
		} else {
			fmt.Printf("    [!] DirectAdmin returned HTTP %d: %s\n", resp.StatusCode, string(body))
			return
		}
	}
}

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

type clientZTCRTMold struct {
	Version             int      `json:"version"`
	Domain              string   `json:"domain"`
	DNSNames            []string `json:"dnsNames"`
	NodeSPKISHA256      string   `json:"nodeSpkiSha256"`
	OwnerSPKIPEM        string   `json:"ownerSpkiPem"`
	OwnerSPKISHA256     string   `json:"ownerSpkiSha256"`
	CASPKIPEM           string   `json:"caSpkiPem"`
	CASPKISHA256        string   `json:"caSpkiSha256"`
	OwnerCommit         string   `json:"ownerCommit,omitempty"`
	CANonce             string   `json:"caNonce"`
	MintTimestampUnixMs int64    `json:"mintTimestampUnixMs"`
	NotBefore           string   `json:"notBefore"`
	NotAfter            string   `json:"notAfter"`
	Capabilities        []string `json:"capabilities"`
	OwnerPQPubB64       string   `json:"ownerPqPubB64,omitempty"`
	OwnerPQSHA256       string   `json:"ownerPqSha256,omitempty"`
	CAPQPubB64          string   `json:"caPqPubB64,omitempty"`
	CAPQSHA256          string   `json:"caPqSha256,omitempty"`
	PQAlg               string   `json:"pqAlg,omitempty"`
}

type clientZTCRTPayload struct {
	Mold              clientZTCRTMold `json:"mold"`
	MoldHash          string          `json:"moldHash"`
	SigMode           string          `json:"sigMode,omitempty"`
	OwnerCommitReveal string          `json:"ownerCommitReveal,omitempty"`
	OwnerSig          string          `json:"ownerSig,omitempty"`
	CASig             string          `json:"caSig,omitempty"`
	JointSig          string          `json:"jointSig,omitempty"`
	OwnerPQSig        string          `json:"ownerPqSig,omitempty"`
	CAPQSig           string          `json:"caPqSig,omitempty"`
}

func runClientVerify(certPath, rootPath, domain, key65280, acmeURL string) error {
	cleanDomain := strings.ToLower(strings.TrimSpace(domain))
	if cleanDomain == "" {
		return fmt.Errorf("-domain is required with -verify / verify")
	}

	// Online remote inspection mode when no local -cert file is given
	if strings.TrimSpace(certPath) == "" {
		return runRemoteDomainVerify(acmeURL, cleanDomain, key65280)
	}

	raw, err := os.ReadFile(certPath)
	if err != nil {
		return fmt.Errorf("failed to read %s: %w", certPath, err)
	}

	var rootCert *x509.Certificate
	if strings.TrimSpace(rootPath) != "" {
		rootBytes, err := os.ReadFile(rootPath)
		if err != nil {
			return fmt.Errorf("failed to read root CA %s: %w", rootPath, err)
		}
		blk, _ := pem.Decode(rootBytes)
		if blk == nil {
			return fmt.Errorf("invalid PEM in root CA %s", rootPath)
		}
		rootCert, err = x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return fmt.Errorf("failed to parse root CA: %w", err)
		}
	}

	now := time.Now().UTC()
	var ztcrt clientZTCRTPayload
	var intermCert *x509.Certificate

	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "{") {
		if err := json.Unmarshal(raw, &ztcrt); err != nil {
			return fmt.Errorf("failed to parse .ztcrt JSON: %w", err)
		}
	} else {
		var certs []*x509.Certificate
		rest := raw
		for len(rest) > 0 {
			var blk *pem.Block
			blk, rest = pem.Decode(rest)
			if blk == nil {
				break
			}
			if blk.Type == "CERTIFICATE" {
				c, err := x509.ParseCertificate(blk.Bytes)
				if err != nil {
					return fmt.Errorf("failed parsing certificate PEM: %w", err)
				}
				certs = append(certs, c)
			}
		}
		if len(certs) == 0 {
			return fmt.Errorf("no X.509 certificates found in %s", certPath)
		}
		leaf := certs[0]
		if len(certs) > 1 {
			intermCert = certs[1]
		}
		if rootCert != nil {
			rootPool := x509.NewCertPool()
			rootPool.AddCert(rootCert)
			intermPool := x509.NewCertPool()
			for _, c := range certs[1:] {
				intermPool.AddCert(c)
			}
			if _, err := leaf.Verify(x509.VerifyOptions{
				DNSName:       strings.TrimPrefix(cleanDomain, "*."),
				Roots:         rootPool,
				Intermediates: intermPool,
				CurrentTime:   now,
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}); err != nil {
				return fmt.Errorf("X.509 chain verification failed: %w", err)
			}
		}

		var rawZTCRT []byte
		for _, ext := range leaf.Extensions {
			if ext.Id.Equal(oidDualSignatureZTCRT) {
				rawZTCRT = ext.Value
				break
			}
		}
		if len(rawZTCRT) == 0 {
			return fmt.Errorf("solo-signed X.509 rejected: missing Dual-Signature OID %s", oidDualSignatureZTCRT.String())
		}
		if err := json.Unmarshal(rawZTCRT, &ztcrt); err != nil {
			return fmt.Errorf("failed to parse embedded .ztcrt payload: %w", err)
		}

		nodePubDER, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
		if err != nil {
			return err
		}
		nodeSum := sha256.Sum256(nodePubDER)
		if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(nodeSum[:])), []byte(strings.ToLower(ztcrt.Mold.NodeSPKISHA256))) != 1 {
			return fmt.Errorf("leaf certificate public key does not match ZTCRT nodeSpkiSha256")
		}
	}

	if !strings.EqualFold(ztcrt.Mold.Domain, cleanDomain) {
		return fmt.Errorf("ZTCRT domain mismatch: got %q, want %q", ztcrt.Mold.Domain, cleanDomain)
	}
	nb, errNB := time.Parse(time.RFC3339Nano, ztcrt.Mold.NotBefore)
	na, errNA := time.Parse(time.RFC3339Nano, ztcrt.Mold.NotAfter)
	if errNB != nil || errNA != nil || now.Before(nb) || now.After(na) {
		return fmt.Errorf("ZTCRT micro-epoch invalid or expired (%s -> %s)", ztcrt.Mold.NotBefore, ztcrt.Mold.NotAfter)
	}

	moldJSON, err := json.Marshal(ztcrt.Mold)
	if err != nil {
		return err
	}
	h := sha256.New()
	h.Write([]byte("ZTCRT-MOLD-v2|"))
	h.Write(moldJSON)
	digest := h.Sum(nil)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(digest)), []byte(strings.ToLower(ztcrt.MoldHash))) != 1 {
		return fmt.Errorf("moldHash integrity check failed")
	}

	if ztcrt.Mold.OwnerCommit != "" {
		revealBytes, err := hex.DecodeString(strings.TrimSpace(ztcrt.OwnerCommitReveal))
		if err != nil || len(revealBytes) == 0 {
			return fmt.Errorf("missing or invalid ownerCommitReveal")
		}
		rSum := sha256.Sum256(revealBytes)
		if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(rSum[:])), []byte(strings.ToLower(ztcrt.Mold.OwnerCommit))) != 1 {
			return fmt.Errorf("ownerCommitReveal verification failed")
		}
	}

	ownerBlk, _ := pem.Decode([]byte(ztcrt.Mold.OwnerSPKIPEM))
	if ownerBlk == nil {
		return fmt.Errorf("invalid ownerSpkiPem")
	}
	ownerPub, err := x509.ParsePKIXPublicKey(ownerBlk.Bytes)
	if err != nil {
		return fmt.Errorf("invalid owner public key: %w", err)
	}
	ownerSum := sha256.Sum256(ownerBlk.Bytes)
	ownerHash := hex.EncodeToString(ownerSum[:])
	if subtle.ConstantTimeCompare([]byte(ownerHash), []byte(strings.ToLower(ztcrt.Mold.OwnerSPKISHA256))) != 1 {
		return fmt.Errorf("ownerSpkiSha256 mismatch")
	}
	if strings.TrimSpace(key65280) != "" {
		normPin := strings.ToLower(strings.TrimSpace(key65280))
		if subtle.ConstantTimeCompare([]byte(ownerHash), []byte(normPin)) != 1 {
			return fmt.Errorf("owner key %s does not match key65280 %s", ownerHash, normPin)
		}
	}

	caBlk, _ := pem.Decode([]byte(ztcrt.Mold.CASPKIPEM))
	if caBlk == nil {
		return fmt.Errorf("invalid caSpkiPem")
	}
	caPub, err := x509.ParsePKIXPublicKey(caBlk.Bytes)
	if err != nil {
		return fmt.Errorf("invalid CA public key: %w", err)
	}
	caSum := sha256.Sum256(caBlk.Bytes)
	caHash := hex.EncodeToString(caSum[:])
	if subtle.ConstantTimeCompare([]byte(caHash), []byte(strings.ToLower(ztcrt.Mold.CASPKISHA256))) != 1 {
		return fmt.Errorf("caSpkiSha256 mismatch")
	}
	if intermCert != nil {
		iDER, _ := x509.MarshalPKIXPublicKey(intermCert.PublicKey)
		iSum := sha256.Sum256(iDER)
		if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(iSum[:])), []byte(caHash)) != 1 {
			return fmt.Errorf("ZTCRT CA key does not match Intermediate CA certificate")
		}
	}

	sigMode := ztcrt.SigMode
	hasPQC := ztcrt.Mold.Version >= 4 || ztcrt.Mold.PQAlg != "" || strings.Contains(sigMode, "+mldsa65") || ztcrt.OwnerPQSig != "" || ztcrt.CAPQSig != ""
	if strings.HasPrefix(sigMode, "musig2-p384") || ztcrt.Mold.Version == 3 || ztcrt.JointSig != "" {
		sigMode = "musig2-p384"
		if hasPQC {
			sigMode = "musig2-p384+mldsa65"
		}
		ownerEC, ok1 := ownerPub.(*ecdsa.PublicKey)
		caEC, ok2 := caPub.(*ecdsa.PublicKey)
		if !ok1 || !ok2 {
			return fmt.Errorf("MuSig2 requires ECDSA P-384 public keys")
		}
		if err := verifyClientMuSig2P384(ownerEC, caEC, digest, ztcrt.JointSig); err != nil {
			return fmt.Errorf("MuSig2 verification failed: %w", err)
		}
	} else {
		sigMode = "dual-sig-v2"
		if hasPQC {
			sigMode = "dual-sig-v2+mldsa65"
		}
		if err := verifyClientDigestSig(ownerPub, digest, ztcrt.OwnerSig); err != nil {
			return fmt.Errorf("owner signature invalid: %w", err)
		}
		if err := verifyClientDigestSig(caPub, digest, ztcrt.CASig); err != nil {
			return fmt.Errorf("CA signature invalid: %w", err)
		}
	}

	if hasPQC {
		ownerPQRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(ztcrt.Mold.OwnerPQPubB64))
		if err != nil {
			return fmt.Errorf("invalid ownerPqPubB64: %w", err)
		}
		ownerPQPub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), ownerPQRaw)
		if err != nil {
			return fmt.Errorf("invalid owner ML-DSA-65 public key: %w", err)
		}
		caPQRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(ztcrt.Mold.CAPQPubB64))
		if err != nil {
			return fmt.Errorf("invalid caPqPubB64: %w", err)
		}
		caPQPub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), caPQRaw)
		if err != nil {
			return fmt.Errorf("invalid CA ML-DSA-65 public key: %w", err)
		}
		if intermCert != nil {
			for _, ext := range intermCert.Extensions {
				if ext.Id.Equal(oidCAPQPublicKey) {
					if subtle.ConstantTimeCompare(ext.Value, caPQPub.Bytes()) != 1 {
						return fmt.Errorf("ZTCRT CA ML-DSA-65 key does not match Intermediate CA certificate extension")
					}
					break
				}
			}
		}
		pqMsg := append([]byte("ZTCRT-PQC-MLDSA65-v1|"), digest...)
		ownerPQSig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(ztcrt.OwnerPQSig))
		if err != nil || mldsa.Verify(ownerPQPub, pqMsg, ownerPQSig, nil) != nil {
			return fmt.Errorf("owner ML-DSA-65 signature invalid")
		}
		caPQSig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(ztcrt.CAPQSig))
		if err != nil || mldsa.Verify(caPQPub, pqMsg, caPQSig, nil) != nil {
			return fmt.Errorf("CA ML-DSA-65 signature invalid")
		}
	}

	fmt.Println("==============================================================")
	fmt.Printf("  ZEROTRUSTSSL DUAL-SIGNATURE VERIFIED (%s)\n", sigMode)
	fmt.Println("==============================================================")
	fmt.Printf("[+] Domain:           %s\n", ztcrt.Mold.Domain)
	fmt.Printf("[+] Owner key65280:   %s\n", ztcrt.Mold.OwnerSPKISHA256)
	if hasPQC {
		fmt.Printf("[+] Owner ML-DSA-65:  %s\n", ztcrt.Mold.OwnerPQSHA256)
		fmt.Printf("[+] CA ML-DSA-65:     %s\n", ztcrt.Mold.CAPQSHA256)
	}
	fmt.Printf("[+] Node SPKI:        %s\n", ztcrt.Mold.NodeSPKISHA256)
	fmt.Printf("[+] CA SPKI:          %s\n", ztcrt.Mold.CASPKISHA256)
	fmt.Printf("[+] Mint Timestamp:   %d ms\n", ztcrt.Mold.MintTimestampUnixMs)
	fmt.Printf("[+] Valid Until:      %s\n", ztcrt.Mold.NotAfter)
	fmt.Println("==============================================================")
	return nil
}

func runRemoteDomainVerify(acmeURL, domain, expectedKey65280 string) error {
	endpoint := fmt.Sprintf("%s/api/verify?domain=%s", acmeURL, url.QueryEscape(domain))
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Get(endpoint)
	if err != nil {
		return fmt.Errorf("failed contacting %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	var res struct {
		Protected     bool     `json:"protected"`
		TrustLevel    string   `json:"trustLevel"`
		SignatureMode string   `json:"signatureMode"`
		OwnerKey65280 string   `json:"ownerKey65280"`
		IsSovereign   bool     `json:"isSovereign"`
		Anchor        string   `json:"anchor"`
		OriginIPs     []string `json:"originIps"`
		Message       string   `json:"message"`
		Error         string   `json:"error"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		return fmt.Errorf("invalid API response (HTTP %d): %s", resp.StatusCode, string(body))
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("API returned HTTP %d: %s", resp.StatusCode, res.Error)
	}
	if expectedKey65280 != "" && !strings.EqualFold(res.OwnerKey65280, strings.TrimSpace(expectedKey65280)) {
		return fmt.Errorf("live ownerKey65280 %q does not match expected %q", res.OwnerKey65280, expectedKey65280)
	}
	if !res.Protected {
		return fmt.Errorf("[%s] %s", res.TrustLevel, res.Message)
	}
	fmt.Println("==============================================================")
	fmt.Printf("  LIVE DOMAIN PROTECTED BY ZEROTRUSTSSL (%s)\n", res.SignatureMode)
	fmt.Println("==============================================================")
	fmt.Printf("[+] Domain:           %s\n", domain)
	if res.IsSovereign {
		fmt.Printf("[+] Sovereign Anchor: %s\n", res.Anchor)
	}
	fmt.Printf("[+] Origin IPs:       %s\n", strings.Join(res.OriginIPs, ", "))
	fmt.Printf("[+] Owner key65280:   %s\n", res.OwnerKey65280)
	fmt.Printf("[+] Verdict:          %s\n", res.Message)
	fmt.Println("==============================================================")
	return nil
}

func verifyClientDigestSig(pub crypto.PublicKey, digest []byte, sigB64 string) error {
	sigBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil {
		return fmt.Errorf("invalid base64 signature")
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(k, digest, sigBytes) {
			return fmt.Errorf("ECDSA verification failed")
		}
		return nil
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, digest, sigBytes)
	case ed25519.PublicKey:
		if !ed25519.Verify(k, digest, sigBytes) {
			return fmt.Errorf("Ed25519 verification failed")
		}
		return nil
	default:
		return fmt.Errorf("unsupported public key type %T", pub)
	}
}

func verifyClientMuSig2P384(qDomain, qCA *ecdsa.PublicKey, msgDigest []byte, jointSigB64 string) error {
	curve := elliptic.P384()
	if qDomain == nil || qCA == nil || qDomain.Curve != curve || qCA.Curve != curve {
		return fmt.Errorf("MuSig2 requires NIST P-384 Owner and CA keys")
	}
	if !curve.IsOnCurve(qDomain.X, qDomain.Y) || !curve.IsOnCurve(qCA.X, qCA.Y) {
		return fmt.Errorf("public key point not on P-384")
	}
	raw, err := base64.StdEncoding.DecodeString(jointSigB64)
	if err != nil {
		return fmt.Errorf("invalid base64 jointSig: %w", err)
	}
	if len(raw) != 49+48 {
		return fmt.Errorf("invalid MuSig2 jointSig length: got %d, want 97", len(raw))
	}
	rx, ry := elliptic.UnmarshalCompressed(curve, raw[:49])
	if rx == nil || ry == nil || !curve.IsOnCurve(rx, ry) {
		return fmt.Errorf("invalid MuSig2 aggregate nonce point")
	}
	n := curve.Params().N
	s := new(big.Int).SetBytes(raw[49:])
	if s.Sign() <= 0 || s.Cmp(n) >= 0 {
		return fmt.Errorf("MuSig2 signature scalar out of range")
	}

	pk1 := elliptic.MarshalCompressed(curve, qDomain.X, qDomain.Y)
	pk2 := elliptic.MarshalCompressed(curve, qCA.X, qCA.Y)
	lHash := sha384Tagged("MuSig2-KeyAggList|", pk1, pk2)
	a1 := hashToP384Scalar(n, "MuSig2-KeyAggCoeff|", lHash, pk1)
	a2 := hashToP384Scalar(n, "MuSig2-KeyAggCoeff|", lHash, pk2)

	ax1, ay1 := curve.ScalarMult(qDomain.X, qDomain.Y, a1.Bytes())
	ax2, ay2 := curve.ScalarMult(qCA.X, qCA.Y, a2.Bytes())
	jx, jy := curve.Add(ax1, ay1, ax2, ay2)
	if jx.Sign() == 0 && jy.Sign() == 0 {
		return fmt.Errorf("degenerate joint public key")
	}

	rBytes := elliptic.MarshalCompressed(curve, rx, ry)
	qBytes := elliptic.MarshalCompressed(curve, jx, jy)
	e := hashToP384Scalar(n, "MuSig2-Challenge|", rBytes, qBytes, msgDigest)

	lhsX, lhsY := curve.ScalarBaseMult(s.Bytes())
	eqX, eqY := curve.ScalarMult(jx, jy, e.Bytes())
	rhsX, rhsY := curve.Add(rx, ry, eqX, eqY)
	if lhsX.Cmp(rhsX) != 0 || lhsY.Cmp(rhsY) != 0 {
		return fmt.Errorf("MuSig2 fused verification failed (S*G != R_Joint + e*Q_Joint)")
	}
	return nil
}
