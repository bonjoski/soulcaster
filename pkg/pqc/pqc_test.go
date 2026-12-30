package pqc

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

// RFC 8032 Section 7.1 Test Vector 1 (empty message) for read-only legacy Ed25519 transition tests.
const (
	rfc8032PubHex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
	rfc8032SigHex = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
		"5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
	rfc8032Ed25519PKCS8PEM = "-----BEGIN PRIVATE KEY-----\n" +
		"MC4CAQAwBQYDK2VwBCIEIJ1hsZ3vrp4e3L5R0X3O0r9w7gM9z2s8y7x6w5v4u3t2\n" +
		"-----END PRIVATE KEY-----\n"
)

func TestMLDSA87_SignVerifyAndPEMRoundTrip(t *testing.T) {
	priv, err := GenerateMLDSA87()
	if err != nil {
		t.Fatalf("GenerateMLDSA87: %v", err)
	}
	pubPEM, err := EncodeMLDSA87PublicKeyPEM(priv.PublicKey())
	if err != nil {
		t.Fatalf("EncodeMLDSA87PublicKeyPEM: %v", err)
	}
	privPEM, err := EncodeMLDSA87PrivateKeyPEM(priv)
	if err != nil {
		t.Fatalf("EncodeMLDSA87PrivateKeyPEM: %v", err)
	}

	tmpDir := t.TempDir()
	privPath := filepath.Join(tmpDir, "mldsa87.key")
	pubPath := filepath.Join(tmpDir, "mldsa87.pub")
	if err := os.WriteFile(privPath, privPEM, 0600); err != nil {
		t.Fatalf("write priv key: %v", err)
	}
	if err := os.WriteFile(pubPath, pubPEM, 0644); err != nil {
		t.Fatalf("write pub key: %v", err)
	}

	loadedPriv, err := ParseMLDSA87PrivateKey(privPath)
	if err != nil {
		t.Fatalf("ParseMLDSA87PrivateKey: %v", err)
	}
	vk, err := ParseVerifyingKey(pubPath)
	if err != nil {
		t.Fatalf("ParseVerifyingKey: %v", err)
	}
	if vk.Algorithm() != AlgMLDSA87 {
		t.Fatalf("expected %s, got %s", AlgMLDSA87, vk.Algorithm())
	}

	msg := []byte("DSSEv1 28 application/vnd.in-toto+json 2 {}")
	sig, err := SignMLDSA87(loadedPriv, msg)
	if err != nil {
		t.Fatalf("SignMLDSA87: %v", err)
	}
	if err := vk.Verify(msg, sig, true); err != nil {
		t.Fatalf("Verify (strict) failed: %v", err)
	}

	badSig := append([]byte(nil), sig...)
	badSig[0] ^= 0xff
	if err := vk.Verify(msg, badSig, true); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for tampered sig, got %v", err)
	}

	// Raw 32-byte seed parsing roundtrip.
	seedHex := hex.EncodeToString(priv.Bytes())
	fromSeed, err := ParseMLDSA87PrivateKey(seedHex)
	if err != nil {
		t.Fatalf("ParseMLDSA87PrivateKey(seed): %v", err)
	}
	sig2, err := SignMLDSA87(fromSeed, msg)
	if err != nil {
		t.Fatalf("SignMLDSA87(seed): %v", err)
	}
	if err := vk.Verify(msg, sig2, true); err != nil {
		t.Fatalf("Verify(seed sig) failed: %v", err)
	}
}

func TestLegacyEd25519TransitionAndStrictRejection(t *testing.T) {
	pubBytes, _ := hex.DecodeString(rfc8032PubHex)
	sigBytes, _ := hex.DecodeString(rfc8032SigHex)

	vk, err := ParseVerifyingKey(rfc8032PubHex)
	if err != nil {
		t.Fatalf("ParseVerifyingKey: %v", err)
	}
	if vk.Algorithm() != AlgEd25519 {
		t.Fatalf("expected %s, got %s", AlgEd25519, vk.Algorithm())
	}

	t.Setenv(CNSA2StrictEnv, "")
	if err := vk.Verify([]byte{}, sigBytes, false); err != nil {
		t.Fatalf("expected non-strict legacy Ed25519 verify to pass, got: %v", err)
	}
	if err := vk.Verify([]byte{}, sigBytes, true); !errors.Is(err, ErrLegacyRejectedStrict) {
		t.Fatalf("expected ErrLegacyRejectedStrict under strict=true, got: %v", err)
	}
	t.Setenv(CNSA2StrictEnv, "1")
	if err := vk.Verify([]byte{}, sigBytes, false); !errors.Is(err, ErrLegacyRejectedStrict) {
		t.Fatalf("expected ErrLegacyRejectedStrict under env strict, got: %v", err)
	}

	if _, err := ParseMLDSA87PrivateKey(rfc8032Ed25519PKCS8PEM); !errors.Is(err, ErrLegacyRejectedStrict) {
		t.Fatalf("expected ErrLegacyRejectedStrict for Ed25519 PKCS#8 private key, got: %v", err)
	}

	priv, _ := GenerateMLDSA87()
	ambig := VerifyingKey{MLDSA87: priv.PublicKey(), Ed25519: ed25519.PublicKey(pubBytes)}
	if err := ambig.Verify([]byte{}, sigBytes, false); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for ambiguous key, got: %v", err)
	}
}

func TestKeyFilePermissionsSymlinkAndMissingPathRejection(t *testing.T) {
	priv, err := GenerateMLDSA87()
	if err != nil {
		t.Fatalf("GenerateMLDSA87: %v", err)
	}
	privPEM, _ := EncodeMLDSA87PrivateKeyPEM(priv)
	tmpDir := t.TempDir()

	realKey := filepath.Join(tmpDir, "real.key")
	if err := os.WriteFile(realKey, privPEM, 0600); err != nil {
		t.Fatalf("write real key: %v", err)
	}
	linkKey := filepath.Join(tmpDir, "link.key")
	if err := os.Symlink(realKey, linkKey); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := ParseMLDSA87PrivateKey(linkKey); !errors.Is(err, ErrSymlinkViolation) {
		t.Fatalf("expected ErrSymlinkViolation for symlink private key, got: %v", err)
	}

	if runtime.GOOS != "windows" {
		worldKey := filepath.Join(tmpDir, "world.key")
		if err := os.WriteFile(worldKey, privPEM, 0644); err != nil {
			t.Fatalf("write world key: %v", err)
		}
		if _, err := ParseMLDSA87PrivateKeyFile(worldKey); !errors.Is(err, ErrInsecureKeyPerms) {
			t.Fatalf("expected ErrInsecureKeyPerms for 0644 key, got: %v", err)
		}
	}

	// Missing file-like path fails closed with os.ErrNotExist without echoing raw secret.
	if _, err := ParseMLDSA87PrivateKey(filepath.Join(tmpDir, "missing.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected os.ErrNotExist for missing .key path, got: %v", err)
	}
	if _, err := ParseMLDSA87PrivateKeyFile("release_signing_key_production_2026_mldsa87"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected os.ErrNotExist for missing 43-char filename, got: %v", err)
	}
	// Bare 43-char unpadded filename MUST ALSO fail closed in ParseMLDSA87PrivateKey (never decoded as 32-byte seed).
	if _, err := ParseMLDSA87PrivateKey("release_signing_key_production_2026_mldsa87"); err == nil {
		t.Fatal("expected bare 43-char missing filename to fail closed in ParseMLDSA87PrivateKey")
	}
	// Directory path MUST fail closed immediately instead of falling through to inline decoding.
	if _, err := ParseMLDSA87PrivateKey(tmpDir); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Fatalf("expected directory path error, got: %v", err)
	}
	if _, err := ParseVerifyingKey(tmpDir); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Fatalf("expected directory path error for public key, got: %v", err)
	}
}

func TestStandardBase64WithSlashesAndNoSecretLeakInErrors(t *testing.T) {
	// Deterministic 32-byte seed whose Standard Base64 encoding contains '/' (0xff -> "//8...").
	var slashSeed [MLDSA87SeedSize]byte
	for i := range slashSeed {
		slashSeed[i] = 0xff
	}
	seedB64 := base64.StdEncoding.EncodeToString(slashSeed[:])
	if !strings.Contains(seedB64, "/") {
		t.Fatalf("expected test seed base64 to contain '/', got %q", seedB64)
	}

	priv, err := ParseMLDSA87PrivateKey(seedB64)
	if err != nil {
		t.Fatalf("ParseMLDSA87PrivateKey(Standard Base64 with '/') failed: %v", err)
	}

	// Standard Base64 of 2,592-byte ML-DSA-87 public key (virtually always contains '/').
	pubB64 := base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
	if !strings.Contains(pubB64, "/") {
		t.Fatalf("expected ML-DSA-87 public key Standard Base64 to contain '/'")
	}
	vk, err := ParseVerifyingKey(pubB64)
	if err != nil {
		t.Fatalf("ParseVerifyingKey(Standard Base64 with '/') failed: %v", err)
	}

	msg := []byte("base64-slash-roundtrip")
	sig, err := SignMLDSA87(priv, msg)
	if err != nil {
		t.Fatalf("SignMLDSA87: %v", err)
	}
	if err := vk.Verify(msg, sig, true); err != nil {
		t.Fatalf("Verify failed: %v", err)
	}

	// Malformed secret containing '/' MUST NOT leak raw secret text in the returned error string.
	leakedCanary := "SUPER_SECRET_SEED_CANARY/1234567890"
	_, err = ParseMLDSA87PrivateKey(leakedCanary)
	if err == nil {
		t.Fatal("expected malformed inline seed to fail")
	}
	if strings.Contains(err.Error(), leakedCanary) || strings.Contains(err.Error(), "SUPER_SECRET_SEED_CANARY") {
		t.Fatalf("error message leaked raw private key material: %v", err)
	}
}

func TestVerifyDigestSet_FailClosedANDSemantics(t *testing.T) {
	t.Setenv(CNSA2StrictEnv, "")
	d := DualBytesDigests([]byte("hermetic-slsa-binary"))
	bad512 := strings.Repeat("a", 128)
	bad256 := strings.Repeat("b", 64)

	if err := VerifyDigestSet(map[string]string{"sha512": d.SHA512, "sha256": d.SHA256}, d, true); err != nil {
		t.Fatalf("dual valid strict failed: %v", err)
	}
	if err := VerifyDigestSet(map[string]string{"sha512": d.SHA512}, d, true); err != nil {
		t.Fatalf("sha512-only strict failed: %v", err)
	}
	if err := VerifyDigestSet(map[string]string{"sha256": d.SHA256}, d, false); err != nil {
		t.Fatalf("sha256-only normal failed: %v", err)
	}
	if err := VerifyDigestSet(map[string]string{"sha256": d.SHA256}, d, true); !errors.Is(err, ErrLegacyRejectedStrict) {
		t.Fatalf("expected ErrLegacyRejectedStrict for sha256-only in strict mode, got: %v", err)
	}
	if err := VerifyDigestSet(map[string]string{"sha512": d.SHA512, "sha256": bad256}, d, true); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch for split sha256 mismatch, got: %v", err)
	}
	if err := VerifyDigestSet(map[string]string{"sha512": bad512, "sha256": d.SHA256}, d, false); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch for split sha512 mismatch, got: %v", err)
	}
	if err := VerifyDigestSet(map[string]string{"sha512": d.SHA512, "SHA512": bad512}, d, true); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch for conflicting duplicate case keys, got: %v", err)
	}
}

func TestParseMLDSA87PrivateKeyInline_Ed25519TrailingData(t *testing.T) {
	if _, err := ParseMLDSA87PrivateKeyInline(rfc8032Ed25519PKCS8PEM + "\nTRAILING_GARBAGE"); err == nil || errors.Is(err, ErrLegacyRejectedStrict) {
		t.Fatalf("expected trailing-data PEM error (not ErrLegacyRejectedStrict bypass), got: %v", err)
	}
	if err := mapFSConfineErr(syscall.ELOOP); !errors.Is(err, ErrSymlinkViolation) {
		t.Fatalf("expected ELOOP to map to ErrSymlinkViolation, got: %v", err)
	}
}

func TestHashReaderDual_MaxBytesContract(t *testing.T) {
	d, n, err := HashReaderDual(bytes.NewReader([]byte("abc")), 0)
	if err != nil || n != 3 || d.SHA512 == "" || d.SHA256 == "" {
		t.Fatalf("HashReaderDual(0) unexpected result: d=%+v n=%d err=%v", d, n, err)
	}
	if _, _, err := HashReaderDual(bytes.NewReader([]byte("abc")), -1); err == nil {
		t.Fatal("expected HashReaderDual(-1) to fail closed")
	}
}
