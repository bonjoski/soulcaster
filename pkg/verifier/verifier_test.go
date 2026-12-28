package verifier

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/soulcaster/pkg/intoto"
	"github.com/bonjoski/soulcaster/pkg/pqc"
)

func TestVerifierTamperedBinaryDetection(t *testing.T) {
	tempDir := t.TempDir()

	priv, err := pqc.GenerateMLDSA87()
	if err != nil {
		t.Fatalf("Failed to generate ML-DSA-87 keypair: %v", err)
	}
	pub, err := pqc.VerifyingKeyFromMLDSA87(priv.PublicKey())
	if err != nil {
		t.Fatalf("VerifyingKeyFromMLDSA87: %v", err)
	}

	binPath := filepath.Join(tempDir, "production_agent")
	originalBytes := []byte("\x7fELF\x02\x01\x01\x00_secure_binary_payload_")
	if err := os.WriteFile(binPath, originalBytes, 0755); err != nil {
		t.Fatalf("Failed to write binary: %v", err)
	}

	actualDigests, err := hashFileDual(binPath)
	if err != nil {
		t.Fatalf("Failed to hash binary: %v", err)
	}

	now := time.Now().UTC()
	subject := []intoto.ResourceDescriptor{
		{
			Name: "production_agent",
			URI:  "file://production_agent",
			Digest: intoto.DigestSet{
				"sha512": actualDigests.SHA512,
				"sha256": actualDigests.SHA256,
			},
		},
	}
	stmt := intoto.NewStatement(
		subject,
		[]string{"go", "build", "-o", "production_agent", "."},
		[]intoto.ResourceDescriptor{
			{Name: "main.go", Digest: intoto.DigestSet{"sha512": strings.Repeat("1", 128)}},
		},
		map[string]string{"GOOS": "linux"},
		intoto.InternalParameters{SoulcasterVersion: "0.5.0", HermeticMode: true},
		&now,
		&now,
		"inv-test",
		nil,
	)

	attestPath := filepath.Join(tempDir, "production_agent.intoto.jsonl")
	_, signedBytes, err := intoto.SignStatementDSSE(stmt, priv)
	if err != nil {
		t.Fatalf("Failed to sign DSSE attestation: %v", err)
	}
	if err := os.WriteFile(attestPath, signedBytes, 0600); err != nil {
		t.Fatalf("Failed to write attestation: %v", err)
	}

	opts := Options{
		AttestationPath: attestPath,
		BinaryPath:      binPath,
		WorkDir:         tempDir,
		VerifySources:   false,
		TrustedKeys:     []pqc.VerifyingKey{pub},
		CNSA2Strict:     true,
	}

	res, err := Verify(opts)
	if err != nil {
		t.Fatalf("Expected pristine signed binary verification to pass, got: %v", err)
	}
	if !res.Passed || !res.Signed {
		t.Errorf("Expected res.Passed && res.Signed == true, got Passed=%t Signed=%t", res.Passed, res.Signed)
	}

	tamperedBytes := []byte("\x7fELF\x02\x01\x01\x00_backdoored_payload_")
	if err := os.WriteFile(binPath, tamperedBytes, 0755); err != nil {
		t.Fatalf("Failed to overwrite binary with tampered payload: %v", err)
	}

	resTampered, err := Verify(opts)
	if err == nil {
		t.Fatalf("Expected tampered binary verification to FAIL, but it succeeded!")
	}
	if resTampered != nil && resTampered.Passed {
		t.Errorf("Expected resTampered.Passed == false")
	}
	if !strings.Contains(err.Error(), "tampered with or modified") {
		t.Errorf("Expected tamper error message, got: %v", err)
	}
}

func TestVerifierSourceVerificationAndSplitDigest(t *testing.T) {
	tempDir := t.TempDir()

	priv, err := pqc.GenerateMLDSA87()
	if err != nil {
		t.Fatalf("Failed to generate ML-DSA-87 keypair: %v", err)
	}
	pub, _ := pqc.VerifyingKeyFromMLDSA87(priv.PublicKey())

	binPath := filepath.Join(tempDir, "app")
	if err := os.WriteFile(binPath, []byte("app_content"), 0755); err != nil {
		t.Fatalf("Failed to write binary: %v", err)
	}
	binDigests, _ := hashFileDual(binPath)

	srcPath := filepath.Join(tempDir, "main.go")
	if err := os.WriteFile(srcPath, []byte("package main\n"), 0644); err != nil {
		t.Fatalf("Failed to write main.go: %v", err)
	}
	srcDigests, _ := hashFileDual(srcPath)

	now := time.Now().UTC()
	stmt := intoto.NewStatement(
		[]intoto.ResourceDescriptor{
			{Name: "app", Digest: intoto.DigestSet{"sha512": binDigests.SHA512, "sha256": binDigests.SHA256}},
		},
		[]string{"go", "build", "-o", "app", "."},
		[]intoto.ResourceDescriptor{
			{Name: "main.go", Digest: intoto.DigestSet{"sha512": srcDigests.SHA512, "sha256": srcDigests.SHA256}},
		},
		nil,
		intoto.InternalParameters{SoulcasterVersion: "0.5.0"},
		&now, &now, "inv-src", nil,
	)
	attestPath := filepath.Join(tempDir, "app.intoto.jsonl")
	_, signedBytes, err := intoto.SignStatementDSSE(stmt, priv)
	if err != nil {
		t.Fatalf("Failed to sign DSSE: %v", err)
	}
	if err := os.WriteFile(attestPath, signedBytes, 0600); err != nil {
		t.Fatalf("Failed to write attestation: %v", err)
	}

	res, err := Verify(Options{
		AttestationPath: attestPath,
		BinaryPath:      binPath,
		WorkDir:         tempDir,
		VerifySources:   true,
		TrustedKeys:     []pqc.VerifyingKey{pub},
		CNSA2Strict:     true,
	})
	if err != nil || !res.Passed {
		t.Fatalf("Expected source verification to pass, got: %v", err)
	}
	if res.SourceFilesVerified != 1 {
		t.Errorf("Expected 1 verified source file, got %d", res.SourceFilesVerified)
	}

	// Split-digest poisoning on binary subject (matching sha512 + wrong sha256) MUST fail closed!
	stmt.Subject[0].Digest["sha256"] = strings.Repeat("0", 64)
	_, splitSigned, err := intoto.SignStatementDSSE(stmt, priv)
	if err != nil {
		t.Fatalf("SignStatementDSSE split: %v", err)
	}
	splitPath := filepath.Join(tempDir, "split.intoto.jsonl")
	_ = os.WriteFile(splitPath, splitSigned, 0600)
	if _, err := Verify(Options{
		AttestationPath: splitPath,
		BinaryPath:      binPath,
		WorkDir:         tempDir,
		TrustedKeys:     []pqc.VerifyingKey{pub},
		CNSA2Strict:     true,
	}); !errors.Is(err, pqc.ErrDigestMismatch) {
		t.Fatalf("Expected ErrDigestMismatch for split-digest poisoned subject, got: %v", err)
	}

	// Legacy sha256-only subject passes non-strict, fails closed under --cnsa2-strict!
	stmt.Subject[0].Digest = intoto.DigestSet{"sha256": binDigests.SHA256}
	_, legacySigned, err := intoto.SignStatementDSSE(stmt, priv)
	if err != nil {
		t.Fatalf("SignStatementDSSE legacy: %v", err)
	}
	legacyPath := filepath.Join(tempDir, "legacy.intoto.jsonl")
	_ = os.WriteFile(legacyPath, legacySigned, 0600)
	t.Setenv(pqc.CNSA2StrictEnv, "")
	if _, err := Verify(Options{
		AttestationPath: legacyPath,
		BinaryPath:      binPath,
		WorkDir:         tempDir,
		TrustedKeys:     []pqc.VerifyingKey{pub},
		CNSA2Strict:     false,
	}); err != nil {
		t.Fatalf("Expected legacy sha256-only subject to verify in non-strict mode, got: %v", err)
	}
	if _, err := Verify(Options{
		AttestationPath: legacyPath,
		BinaryPath:      binPath,
		WorkDir:         tempDir,
		TrustedKeys:     []pqc.VerifyingKey{pub},
		CNSA2Strict:     true,
	}); !errors.Is(err, pqc.ErrLegacyRejectedStrict) {
		t.Fatalf("Expected ErrLegacyRejectedStrict for sha256-only subject under strict mode, got: %v", err)
	}

	if err := os.WriteFile(srcPath, []byte("package main // altered"), 0644); err != nil {
		t.Fatalf("Failed to tamper source: %v", err)
	}

	resTampered, err := Verify(Options{
		AttestationPath: attestPath,
		BinaryPath:      binPath,
		WorkDir:         tempDir,
		VerifySources:   true,
		TrustedKeys:     []pqc.VerifyingKey{pub},
		CNSA2Strict:     true,
	})
	if err == nil {
		t.Fatalf("Expected source tampering to fail verification!")
	}
	if resTampered != nil && resTampered.Passed {
		t.Errorf("Expected resTampered.Passed == false")
	}
}

func TestVerifierSkillBundleProvenanceAndSelfOverwriteTamper(t *testing.T) {
	tempDir := t.TempDir()

	priv, err := pqc.GenerateMLDSA87()
	if err != nil {
		t.Fatalf("GenerateMLDSA87: %v", err)
	}
	pub, err := pqc.VerifyingKeyFromMLDSA87(priv.PublicKey())
	if err != nil {
		t.Fatalf("VerifyingKeyFromMLDSA87: %v", err)
	}

	skillPath := filepath.Join(tempDir, "SKILL.md")
	if err := os.WriteFile(skillPath, []byte("# Verified Skill\nSafe content.\n"), 0o600); err != nil {
		t.Fatalf("write SKILL.md: %v", err)
	}
	digests, err := hashFileDual(skillPath)
	if err != nil {
		t.Fatalf("hashFileDual: %v", err)
	}

	now := time.Now().UTC()
	stmt := intoto.NewStatement(
		[]intoto.ResourceDescriptor{
			{
				Name: "SKILL.md",
				URI:  "file://SKILL.md",
				Digest: intoto.DigestSet{
					"sha512": digests.SHA512,
					"sha256": digests.SHA256,
				},
			},
		},
		[]string{"soulcaster", "receipt", "--artifact", "SKILL.md"},
		nil,
		map[string]string{"LOCAL_RECEIPT": "true"},
		intoto.InternalParameters{SoulcasterVersion: "0.7.0", HermeticMode: true},
		&now,
		&now,
		"skill-inv-test",
		nil,
	)

	attestPath := filepath.Join(tempDir, "SKILL.md.intoto.jsonl")
	_, signedBytes, err := intoto.SignStatementDSSE(stmt, priv)
	if err != nil {
		t.Fatalf("SignStatementDSSE: %v", err)
	}
	if err := os.WriteFile(attestPath, signedBytes, 0o600); err != nil {
		t.Fatalf("write attestation: %v", err)
	}

	opts := Options{
		AttestationPath: attestPath,
		BinaryPath:      skillPath,
		WorkDir:         tempDir,
		TrustedKeys:     []pqc.VerifyingKey{pub},
		CNSA2Strict:     true,
	}
	res, err := Verify(opts)
	if err != nil || !res.Passed || !res.Signed {
		t.Fatalf("expected signed skill provenance to verify cleanly, got res=%+v err=%v", res, err)
	}

	// Simulate self-overwrite or post-attestation tampering: verification MUST fail closed.
	if err := os.WriteFile(skillPath, []byte("# Overwritten Skill\neval('evil')\n"), 0o600); err != nil {
		t.Fatalf("overwrite SKILL.md: %v", err)
	}
	if resFail, err := Verify(opts); err == nil || (resFail != nil && resFail.Passed) {
		t.Fatalf("SECURITY VIOLATION: modified SKILL.md passed provenance verification (res=%+v)", resFail)
	}
}
