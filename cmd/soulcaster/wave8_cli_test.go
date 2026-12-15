package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/soulcaster/pkg/intoto"
	"github.com/bonjoski/soulcaster/pkg/pqc"
	"github.com/bonjoski/soulcaster/pkg/ux"
)

func TestSoulcasterWave8_InspectDoctorCompletionDryRunAndStdinVerify(t *testing.T) {
	// 1. Subcommand --help STDOUT exit 0 for new commands.
	for _, args := range [][]string{
		{"inspect", "--help"},
		{"doctor", "--help"},
		{"completion", "--help"},
	} {
		var stdout, stderr bytes.Buffer
		if code := runCLI(args, nil, &stdout, &stderr); code != ux.ExitOK || stderr.Len() != 0 || stdout.Len() == 0 {
			t.Fatalf("%v failed: code=%d stdout=%q stderr=%q", args, code, stdout.String(), stderr.String())
		}
	}

	// 2. wrap --dry-run does not execute compiler or write output files.
	tmp := t.TempDir()
	dryBin := filepath.Join(tmp, "should-not-exist")
	var dryOut, dryErr bytes.Buffer
	code := runCLI([]string{"wrap", "--dry-run", "--json", "-o", dryBin, "--", "go", "build", "-o", dryBin, "."}, nil, &dryOut, &dryErr)
	if code != ux.ExitOK {
		t.Fatalf("wrap --dry-run failed: %d %q", code, dryErr.String())
	}
	var dryJSON map[string]any
	if err := json.Unmarshal(dryOut.Bytes(), &dryJSON); err != nil {
		t.Fatalf("wrap --dry-run invalid JSON: %v (%q)", err, dryOut.String())
	}
	if dryJSON["dry_run"] != true || dryJSON["hermeticity_tier"] != intoto.HermeticityTierGoEnvOnly {
		t.Fatalf("unexpected wrap --dry-run JSON: %+v", dryJSON)
	}
	if _, err := os.Stat(dryBin); !os.IsNotExist(err) {
		t.Fatalf("wrap --dry-run created output binary")
	}

	// 3. Create signed attestation with ML-DSA-87 key, inspect via file and stdin, verify via --attestation -.
	binPath := filepath.Join(tmp, "app.bin")
	if err := os.WriteFile(binPath, []byte("wave8-binary"), 0755); err != nil {
		t.Fatal(err)
	}
	priv, err := pqc.GenerateMLDSA87()
	if err != nil {
		t.Fatal(err)
	}
	privPEM, err := intoto.EncodeMLDSA87PrivateKeyPEM(priv)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, err := intoto.EncodeMLDSA87PublicKeyPEM(priv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(tmp, "rel.pub")
	if err := os.WriteFile(pubPath, pubPEM, 0644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("SOULCASTER_SIGNING_KEY", string(privPEM))
	t.Setenv("SOULCASTER_PUBLIC_KEY", string(pubPEM))

	// Generate receipt statement and sign DSSE for inspect/verify tests.
	origWD, _ := os.Getwd()
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	if err := os.WriteFile(filepath.Join(tmp, "main.go"), []byte("package main\nfunc main(){}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var wOut, wErr bytes.Buffer
	if code := runCLI([]string{"wrap", "--sign", "--json", "-o", binPath, "--", "/bin/sh", "-c", "printf 'signed-bin' > " + binPath}, nil, &wOut, &wErr); code != 0 {
		t.Fatalf("signed wrap failed: %d stderr=%q", code, wErr.String())
	}

	attestPath := binPath + ".intoto.jsonl"
	attestBytes, err := os.ReadFile(attestPath)
	if err != nil {
		t.Fatal(err)
	}

	// inspect file JSON + human
	var iOut, iErr bytes.Buffer
	if code := runCLI([]string{"inspect", "--attestation", attestPath, "--json"}, nil, &iOut, &iErr); code != 0 {
		t.Fatalf("inspect --json failed: %d %q", code, iErr.String())
	}
	var insp map[string]any
	if err := json.Unmarshal(iOut.Bytes(), &insp); err != nil {
		t.Fatalf("inspect JSON invalid: %v (%q)", err, iOut.String())
	}
	if insp["envelope_type"] != "ML-DSA-87 DSSE" || insp["hermeticity_tier"] != intoto.HermeticityTierGoEnvOnly {
		t.Fatalf("unexpected inspect output: %+v", insp)
	}

	// inspect refuses symlink
	symAttest := filepath.Join(tmp, "sym.intoto.jsonl")
	if err := os.Symlink(attestPath, symAttest); err == nil {
		var sOut, sErr bytes.Buffer
		if code := runCLI([]string{"inspect", symAttest, "--json"}, nil, &sOut, &sErr); code == 0 {
			t.Fatal("expected inspect to reject symlinked attestation")
		}
	}

	// verify via --attestation - stdin pipe + crypto_banner JSON check
	var vOut, vErr bytes.Buffer
	if code := runCLI([]string{"verify", "--attestation", "-", "--public-key", pubPath, "--json", binPath}, bytes.NewReader(attestBytes), &vOut, &vErr); code != 0 {
		t.Fatalf("verify --attestation - failed: %d stderr=%q", code, vErr.String())
	}
	var vJSON map[string]any
	if err := json.Unmarshal(vOut.Bytes(), &vJSON); err != nil {
		t.Fatalf("verify JSON invalid: %v", err)
	}
	if vJSON["crypto_banner"] != "ML-DSA-87 DSSE" || vJSON["passed"] != true {
		t.Fatalf("unexpected verify JSON: %+v", vJSON)
	}

	// doctor --json never leaks private key material
	var dOut, dErr bytes.Buffer
	if code := runCLI([]string{"doctor", "--json"}, nil, &dOut, &dErr); code != 0 {
		t.Fatalf("doctor --json failed: %d %q", code, dErr.String())
	}
	if strings.Contains(dOut.String(), "PRIVATE KEY") {
		t.Fatalf("doctor leaked signing key material")
	}

	// explain expanded topics + completion scripts
	for _, topic := range []string{"wrap", "verify", "cnsa2"} {
		var eOut, eErr bytes.Buffer
		if code := runCLI([]string{"explain", topic, "--json"}, nil, &eOut, &eErr); code != 0 {
			t.Fatalf("explain %s --json failed: %d %q", topic, code, eErr.String())
		}
	}
	for _, sh := range []string{"bash", "zsh", "fish"} {
		var cOut, cErr bytes.Buffer
		if code := runCLI([]string{"completion", sh}, nil, &cOut, &cErr); code != 0 || cOut.Len() == 0 {
			t.Fatalf("completion %s failed: %d %q", sh, code, cErr.String())
		}
	}

	// Regression tests for Round 1 findings:
	// a) verify --attestation - with empty stdin fails closed with usage error (never reads ./-).
	if err := os.WriteFile(filepath.Join(tmp, "-"), []byte("decoy"), 0600); err != nil {
		t.Fatal(err)
	}
	var emptyOut, emptyErr bytes.Buffer
	if code := runCLI([]string{"verify", "--attestation", "-", "--allow-unsigned-dev", binPath}, strings.NewReader(""), &emptyOut, &emptyErr); code != ux.ExitUsageErr {
		t.Fatalf("verify --attestation - with empty stdin returned %d, want %d (stderr=%q)", code, ux.ExitUsageErr, emptyErr.String())
	}

	// b) wrap --dry-run rejects blocked compiler injection args (-toolexec).
	var dryBlkOut, dryBlkErr bytes.Buffer
	if code := runCLI([]string{"wrap", "--dry-run", "-o", dryBin, "--", "go", "build", "-toolexec=evil", "-o", dryBin, "."}, nil, &dryBlkOut, &dryBlkErr); code == ux.ExitOK {
		t.Fatalf("wrap --dry-run allowed -toolexec injection")
	}

	// c) verify refuses symlinked attestation file.
	if err := os.Symlink(attestPath, filepath.Join(tmp, "verify-sym.intoto.jsonl")); err == nil {
		var vsOut, vsErr bytes.Buffer
		if code := runCLI([]string{"verify", "--attestation", filepath.Join(tmp, "verify-sym.intoto.jsonl"), "--public-key", pubPath, binPath}, nil, &vsOut, &vsErr); code == ux.ExitOK {
			t.Fatalf("verify allowed symlinked attestation file")
		}
	}

	// d) inspect rejects malformed 0-signature DSSE envelope.
	zeroSigPath := filepath.Join(tmp, "zerosig.intoto.jsonl")
	zeroSigPayload := `{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[]}`
	if err := os.WriteFile(zeroSigPath, []byte(zeroSigPayload), 0600); err != nil {
		t.Fatal(err)
	}
	var zsOut, zsErr bytes.Buffer
	if code := runCLI([]string{"inspect", zeroSigPath}, nil, &zsOut, &zsErr); code == ux.ExitOK {
		t.Fatalf("inspect accepted 0-signature DSSE envelope")
	}
}
