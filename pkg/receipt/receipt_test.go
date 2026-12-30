package receipt

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/bonjoski/soulcaster/pkg/intoto"
	"github.com/bonjoski/soulcaster/pkg/pqc"
)

func TestGenerateAndVerifyReceipt_LocalSLSACompatibility(t *testing.T) {
	tmp := t.TempDir()
	artifactPath := filepath.Join(tmp, "myapp")
	payload := []byte("deterministic-binary-contents-v1")
	if err := os.WriteFile(artifactPath, payload, 0755); err != nil {
		t.Fatalf("write artifact: %v", err)
	}

	expectedDigests := pqc.DualBytesDigests(payload)

	outPath := filepath.Join(tmp, "receipts", "provenance.intoto.jsonl")
	res, err := Generate(Options{
		ArtifactPath: artifactPath,
		OutputPath:   outPath,
		WorkDir:      tmp,
		Version:      "0.5.0-test",
	})
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	if res.SHA512 != expectedDigests.SHA512 {
		t.Fatalf("SHA512 mismatch: got %s, want %s", res.SHA512, expectedDigests.SHA512)
	}
	if res.SHA256 != expectedDigests.SHA256 {
		t.Fatalf("SHA256 mismatch: got %s, want %s", res.SHA256, expectedDigests.SHA256)
	}

	// Verify file on disk is single-line JSONL compatible with verify-local-receipts.yml
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read receipt file: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected single-line JSONL receipt for CI workflow compatibility, got %d lines", len(lines))
	}

	var doc map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &doc); err != nil {
		t.Fatalf("invalid JSON in receipt: %v", err)
	}
	if got := doc["_type"]; got != intoto.StatementTypeV1 {
		t.Fatalf("unexpected _type: %v", got)
	}
	if got := doc["predicateType"]; got != intoto.SLSAPredicateTypeV1 {
		t.Fatalf("unexpected predicateType: %v", got)
	}

	// Verify ParseStatement and VerifyReceipt both succeed (including CNSA 2.0 strict mode)
	stmt, err := VerifyReceiptWithOptions(outPath, artifactPath, true)
	if err != nil {
		t.Fatalf("VerifyReceiptWithOptions (strict) failed on untampered artifact: %v", err)
	}
	if len(stmt.Subject) != 1 || stmt.Subject[0].Digest["sha512"] != expectedDigests.SHA512 || stmt.Subject[0].Digest["sha256"] != expectedDigests.SHA256 {
		t.Fatalf("unexpected subject in verified receipt: %+v", stmt.Subject)
	}
	if stmt.Predicate.RunDetails.Builder.ID != intoto.SoulcasterBuilderID {
		t.Fatalf("unexpected builder ID: %q", stmt.Predicate.RunDetails.Builder.ID)
	}
	if stmt.Predicate.RunDetails.Metadata.FinishedOn == nil {
		t.Fatalf("expected build timestamp in receipt metadata")
	}
}

func TestVerifyReceipt_DetectsTamperDigestMismatch(t *testing.T) {
	tmp := t.TempDir()
	artifactPath := filepath.Join(tmp, "service")
	if err := os.WriteFile(artifactPath, []byte("original-build-v1"), 0755); err != nil {
		t.Fatalf("write artifact: %v", err)
	}

	outPath := filepath.Join(tmp, "provenance.intoto.jsonl")
	if _, err := Generate(Options{
		ArtifactPath: artifactPath,
		OutputPath:   outPath,
		WorkDir:      tmp,
		Version:      "0.4.0-test",
	}); err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	// Tamper with the artifact post-receipt
	if err := os.WriteFile(artifactPath, []byte("tampered-build-v1"), 0755); err != nil {
		t.Fatalf("tamper artifact: %v", err)
	}

	_, err := VerifyReceipt(outPath, artifactPath)
	if err == nil {
		t.Fatalf("expected VerifyReceipt to fail on tampered artifact, got nil")
	}
	if !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch, got: %v", err)
	}
}

func TestGenerateReceipt_RejectsSymlinkArtifactAndOutput(t *testing.T) {
	tmp := t.TempDir()
	realFile := filepath.Join(tmp, "real-secret.txt")
	if err := os.WriteFile(realFile, []byte("sensitive-host-file"), 0600); err != nil {
		t.Fatalf("write real file: %v", err)
	}

	symlinkArtifact := filepath.Join(tmp, "app-link")
	if err := os.Symlink(realFile, symlinkArtifact); err != nil {
		t.Fatalf("create symlink: %v", err)
	}

	// 1. Symlink artifact must be rejected fail-closed
	_, err := Generate(Options{
		ArtifactPath: symlinkArtifact,
		WorkDir:      tmp,
		Version:      "0.4.0-test",
	})
	if err == nil {
		t.Fatalf("expected symlink artifact to be rejected, got nil")
	}
	if !errors.Is(err, ErrSymlinkArtifact) {
		t.Fatalf("expected ErrSymlinkArtifact, got: %v", err)
	}

	// 2. Symlink output path must also be rejected fail-closed
	regularArtifact := filepath.Join(tmp, "real-app")
	if err := os.WriteFile(regularArtifact, []byte("binary"), 0755); err != nil {
		t.Fatalf("write regular artifact: %v", err)
	}
	symlinkOut := filepath.Join(tmp, "out-link.intoto.jsonl")
	if err := os.Symlink(realFile, symlinkOut); err != nil {
		t.Fatalf("create output symlink: %v", err)
	}

	_, err = Generate(Options{
		ArtifactPath: regularArtifact,
		OutputPath:   symlinkOut,
		WorkDir:      tmp,
		Version:      "0.4.0-test",
	})
	if err == nil {
		t.Fatalf("expected symlink output path to be rejected, got nil")
	}
	if !errors.Is(err, ErrSymlinkArtifact) {
		t.Fatalf("expected ErrSymlinkArtifact for output symlink, got: %v", err)
	}
	// Ensure symlink target was untouched
	gotTarget, _ := os.ReadFile(realFile)
	if !bytes.Equal(gotTarget, []byte("sensitive-host-file")) {
		t.Fatalf("symlink output target was clobbered!")
	}
}

func TestGenerateReceipt_RejectsDirectoryArtifact(t *testing.T) {
	tmp := t.TempDir()
	_, err := Generate(Options{
		ArtifactPath: tmp,
		WorkDir:      tmp,
	})
	if err == nil {
		t.Fatalf("expected directory artifact to be rejected")
	}
	if !errors.Is(err, ErrNonRegularArtifact) {
		t.Fatalf("expected ErrNonRegularArtifact, got: %v", err)
	}
}

func TestGenerateReceipt_ZeroRawANSIEscapes(t *testing.T) {
	tmp := t.TempDir()
	// Hostile filename containing ESC sequence
	weirdName := "app-\x1b[31mred\x1b[0m-bin"
	artifactPath := filepath.Join(tmp, weirdName)
	if err := os.WriteFile(artifactPath, []byte("binary"), 0755); err != nil {
		t.Skipf("filesystem rejected ESC in filename: %v", err)
	}

	res, err := Generate(Options{
		ArtifactPath: artifactPath,
		WorkDir:      tmp,
	})
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	if bytes.ContainsRune(res.JSONL, 0x1b) {
		t.Fatalf("generated receipt JSONL contains raw ESC byte: %q", string(res.JSONL))
	}
	if strings.Contains(string(res.JSONL), "[31m") {
		t.Fatalf("generated receipt JSONL contains CSI fragment: %q", string(res.JSONL))
	}
}

func TestVerifyReceipt_SplitDigestPoisoningAndStrictLegacyRejection(t *testing.T) {
	tmp := t.TempDir()
	art := filepath.Join(tmp, "app")
	payload := []byte("dual-digest-verified-app")
	if err := os.WriteFile(art, payload, 0755); err != nil {
		t.Fatalf("write artifact: %v", err)
	}
	d := pqc.DualBytesDigests(payload)

	// 1. Split-digest poisoning: matching sha512 + tampered sha256 MUST fail closed.
	res, err := Generate(Options{ArtifactPath: art, WorkDir: tmp})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	res.Statement.Subject[0].Digest["sha256"] = strings.Repeat("0", 64)
	poisonJSONL, _ := res.Statement.ToJSONL()
	poisonPath := filepath.Join(tmp, "poison.intoto.jsonl")
	_ = os.WriteFile(poisonPath, poisonJSONL, 0600)
	if _, err := VerifyReceiptWithOptions(poisonPath, art, true); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch for split-digest poisoned receipt, got: %v", err)
	}

	// 2. Legacy sha256-only receipt passes non-strict, fails closed under strict mode.
	delete(res.Statement.Subject[0].Digest, "sha512")
	res.Statement.Subject[0].Digest["sha256"] = d.SHA256
	legacyJSONL, _ := res.Statement.ToJSONL()
	legacyPath := filepath.Join(tmp, "legacy.intoto.jsonl")
	_ = os.WriteFile(legacyPath, legacyJSONL, 0600)

	t.Setenv(pqc.CNSA2StrictEnv, "")
	if _, err := VerifyReceiptWithOptions(legacyPath, art, false); err != nil {
		t.Fatalf("expected legacy sha256-only receipt to pass non-strict, got: %v", err)
	}
	if _, err := VerifyReceiptWithOptions(legacyPath, art, true); !errors.Is(err, pqc.ErrLegacyRejectedStrict) {
		t.Fatalf("expected ErrLegacyRejectedStrict for sha256-only receipt in strict mode, got: %v", err)
	}

	// 3. Multi-line JSONL smuggling MUST fail closed.
	smuggledPath := filepath.Join(tmp, "smuggled.intoto.jsonl")
	_ = os.WriteFile(smuggledPath, append(legacyJSONL, []byte(`{"extra":"line"}`+"\n")...), 0600)
	if _, err := VerifyReceiptWithOptions(smuggledPath, art, false); err == nil {
		t.Fatal("expected multi-line JSONL receipt to fail closed")
	}
}

func TestCollectLocalGitMetadata_StatusOverflowMarksDirty(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script mock")
	}

	// Verify git status --porcelain overflow marks Dirty=true when >1 MiB of untracked entries exist.
	binDir := t.TempDir()
	fakeGit := filepath.Join(binDir, "git")
	script := "#!/bin/sh\n" +
		"case \"$1\" in\n" +
		"  rev-parse) if [ \"$2\" = \"HEAD\" ]; then echo 0123456789abcdef0123456789abcdef01234567; else echo main; fi ;;\n" +
		"  status) dd if=/dev/zero bs=1024 count=1200 2>/dev/null | tr '\\0' 'M' ;;\n" +
		"esac\n"
	if err := os.WriteFile(fakeGit, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	meta := collectLocalGitMetadata(binDir)
	if !meta.Dirty {
		t.Fatalf("expected git status output overflow to fail closed as Dirty=true, got %+v", meta)
	}
}

func TestMapReceiptFSConfineErr_MapsELOOPToSymlinkErr(t *testing.T) {
	if err := mapReceiptFSConfineErr(syscall.ELOOP); !errors.Is(err, ErrSymlinkArtifact) {
		t.Fatalf("expected ErrSymlinkArtifact for syscall.ELOOP, got %v", err)
	}
}
