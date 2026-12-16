package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestIP2AEADSealAndOpenRoundTrip(t *testing.T) {
	srvPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate server X25519 key: %v", err)
	}
	cliPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate client X25519 key: %v", err)
	}

	plaintext := []byte(`{"action":"comint_init","domain":"store.pphlx"}`)
	pkt, err := sealClientIP2Packet(cliPriv, srvPriv.PublicKey(), srvPriv.PublicKey().Bytes(), plaintext)
	if err != nil {
		t.Fatalf("sealClientIP2Packet failed: %v", err)
	}

	got, err := openClientIP2Packet(srvPriv, pkt)
	if err != nil {
		t.Fatalf("openClientIP2Packet failed: %v", err)
	}
	if string(got) != string(plaintext) {
		t.Fatalf("plaintext mismatch: got %q want %q", got, plaintext)
	}
}

func TestGetOrCreateSovereignKeyPersistent(t *testing.T) {
	tmp := t.TempDir()
	origWD, _ := os.Getwd()
	_ = os.Chdir(tmp)
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	keysDir := filepath.Join(tmp, "keys")
	s1, pub1, q1, isNew1, docPath, err := getOrCreateSovereignKey("store.pphlx", keysDir)
	if err != nil || !isNew1 || s1 == nil || pub1 == "" || len(q1) != 64 {
		t.Fatalf("first key creation failed: err=%v isNew=%v qLen=%d", err, isNew1, len(q1))
	}
	if _, err := os.Stat(docPath); err != nil {
		t.Fatalf("expected DNS setup guide at %s: %v", docPath, err)
	}

	_, pub2, q2, isNew2, _, err := getOrCreateSovereignKey("store.pphlx", keysDir)
	if err != nil || isNew2 {
		t.Fatalf("expected persistent reload on second call: err=%v isNew=%v", err, isNew2)
	}
	if pub1 != pub2 || q1 != q2 {
		t.Fatalf("sovereign key drifted across reload: %s != %s", q1, q2)
	}
}

func TestClientMuSig2NoncesAndPartialSign(t *testing.T) {
	curve := elliptic.P384()
	ownerPriv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate owner P-384 key: %v", err)
	}
	caPriv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate mock CA P-384 key: %v", err)
	}
	nonces, err := generateClientMuSig2Nonces()
	if err != nil {
		t.Fatalf("generateClientMuSig2Nonces failed: %v", err)
	}
	defer nonces.wipe()

	caNonces, err := generateClientMuSig2Nonces()
	if err != nil {
		t.Fatalf("generateClientMuSig2Nonces (CA) failed: %v", err)
	}
	defer caNonces.wipe()

	rCA1 := elliptic.MarshalCompressed(curve, caNonces.r1x, caNonces.r1y)
	rCA2 := elliptic.MarshalCompressed(curve, caNonces.r2x, caNonces.r2y)
	digest := sha384Tagged("Test-Mold-Digest|", []byte("store.pphlx"))

	partial, err := clientMuSig2PartialSign(ownerPriv, &caPriv.PublicKey, nonces, rCA1, rCA2, digest)
	if err != nil {
		t.Fatalf("clientMuSig2PartialSign failed: %v", err)
	}
	if partial.Sign() <= 0 || partial.Cmp(curve.Params().N) >= 0 {
		t.Fatalf("partial signature out of curve scalar range: %v", partial)
	}
}

func TestIP2HybridPQCClientRoundTripAndPQKeyPersistence(t *testing.T) {
	srvXPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("srv X25519: %v", err)
	}
	srvPQDecap, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatalf("srv ML-KEM-768: %v", err)
	}
	cliEphPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("cli X25519: %v", err)
	}

	plaintext := []byte(`{"action":"comint/init","domain":"pqc.pphlx","pqc":true}`)
	pkt, err := sealClientIP2HybridPacket(
		cliEphPriv,
		srvXPriv.PublicKey(),
		srvXPriv.PublicKey().Bytes(),
		srvPQDecap.EncapsulationKey(),
		plaintext,
	)
	if err != nil {
		t.Fatalf("sealClientIP2HybridPacket failed: %v", err)
	}
	if binary.BigEndian.Uint16(pkt[4:6]) != clientIP2ProtoHybridPQC {
		t.Fatalf("expected protocol 0x%04x, got 0x%04x", clientIP2ProtoHybridPQC, binary.BigEndian.Uint16(pkt[4:6]))
	}

	got, err := openClientIP2HybridPacket(srvXPriv, srvPQDecap, pkt)
	if err != nil {
		t.Fatalf("openClientIP2HybridPacket failed: %v", err)
	}
	if string(got) != string(plaintext) {
		t.Fatalf("plaintext mismatch: got %q want %q", got, plaintext)
	}

	// Tamper ML-KEM ciphertext inside hybrid packet -> must fail
	tampered := append([]byte(nil), pkt...)
	tampered[clientIP2HdrSize+32] ^= 0x01
	if _, err := openClientIP2HybridPacket(srvXPriv, srvPQDecap, tampered); err == nil {
		t.Fatalf("expected tampered hybrid packet to fail authentication")
	}

	// Persistent ML-DSA-65 owner key seed check
	keysDir := filepath.Join(t.TempDir(), "keys")
	sk1, b64_1, h1, err := getOrCreateSovereignPQKey("pqc.pphlx", keysDir)
	if err != nil || sk1 == nil || b64_1 == "" || len(h1) != 64 {
		t.Fatalf("first ML-DSA-65 key creation failed: err=%v hLen=%d", err, len(h1))
	}
	sk2, b64_2, h2, err := getOrCreateSovereignPQKey("pqc.pphlx", keysDir)
	if err != nil || b64_1 != b64_2 || h1 != h2 || !sk1.Equal(sk2) {
		t.Fatalf("ML-DSA-65 seed reload mismatch: %s != %s", h1, h2)
	}
	msg := []byte("ZTCRT-PQC-MLDSA65-v1|testdigest")
	sig, err := sk1.SignDeterministic(msg, nil)
	if err != nil || mldsa.Verify(sk2.PublicKey(), msg, sig, nil) != nil {
		t.Fatalf("ML-DSA-65 sign/verify failed: %v", err)
	}
}
