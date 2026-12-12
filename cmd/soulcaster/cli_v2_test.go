package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/soulcaster/pkg/intoto"
	"github.com/bonjoski/soulcaster/pkg/ux"
)

func TestSoulcasterExplain_AllTopicsAndFlags(t *testing.T) {
	topics := []string{"receipt", "slsa", "toctou", "verify-patch"}

	for _, topic := range topics {
		t.Run(topic+"/default", func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := runExplain([]string{topic}, &out, &errBuf)
			if code != 0 {
				t.Fatalf("runExplain(%q) exit=%d stderr=%s", topic, code, errBuf.String())
			}
			rendered := out.String()
			if strings.ContainsRune(rendered, 0x1b) {
				t.Fatalf("explain output contains raw ESC: %q", rendered)
			}
			lines := strings.Split(strings.TrimSuffix(rendered, "\n"), "\n")
			if len(lines) > 3 {
				t.Fatalf("default explain(%q) exceeded 3 lines (%d):\n%s", topic, len(lines), rendered)
			}
		})

		t.Run(topic+"/why", func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := runExplain([]string{topic, "--why"}, &out, &errBuf)
			if code != 0 {
				t.Fatalf("runExplain(%q, --why) exit=%d", topic, code)
			}
			if !strings.Contains(out.String(), "Deep Dive (--why):") {
				t.Fatalf("expected Deep Dive (--why) for %q", topic)
			}
		})

		t.Run(topic+"/json", func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := runExplain([]string{topic, "--json"}, &out, &errBuf)
			if code != 0 {
				t.Fatalf("runExplain(%q, --json) exit=%d", topic, code)
			}
			var decoded ux.FixForwardError
			if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
				t.Fatalf("invalid JSON for %q: %v", topic, err)
			}
			if decoded.Tool != "soulcaster" || decoded.Code == "" || decoded.Summary == "" || decoded.RemediationCmd == "" || decoded.WhyOneLiner == "" {
				t.Fatalf("incomplete FixForwardError JSON for %q: %+v", topic, decoded)
			}
		})
	}
}

func TestSoulcasterReceiptCLI_EndToEndAndErrors(t *testing.T) {
	tmp := t.TempDir()
	art := filepath.Join(tmp, "demo-bin")
	if err := os.WriteFile(art, []byte("hello-slsa-v1"), 0755); err != nil {
		t.Fatalf("write artifact: %v", err)
	}

	// 1. --json emits valid in-toto / SLSA v1.0 statement to stdout
	var out, errBuf bytes.Buffer
	code := runReceipt([]string{"--artifact", art, "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("runReceipt --json exit=%d stderr=%s", code, errBuf.String())
	}
	if strings.ContainsRune(out.String(), 0x1b) {
		t.Fatalf("receipt JSON contains raw ESC")
	}
	stmt, err := intoto.ParseStatement(bytes.TrimSpace(out.Bytes()))
	if err != nil {
		t.Fatalf("receipt JSON failed intoto.ParseStatement: %v", err)
	}
	if stmt.PredicateType != intoto.SLSAPredicateTypeV1 {
		t.Fatalf("unexpected predicateType: %q", stmt.PredicateType)
	}

	// 2. --out with calm default output (<=3 lines)
	out.Reset()
	errBuf.Reset()
	receiptFile := filepath.Join(tmp, "receipts", "provenance.intoto.jsonl")
	code = runReceipt([]string{"--artifact", art, "--out", receiptFile}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("runReceipt --out exit=%d stderr=%s", code, errBuf.String())
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) > 3 {
		t.Fatalf("default receipt output exceeded 3 lines (%d):\n%s", len(lines), out.String())
	}

	// 3. --why expands deep dive
	out.Reset()
	errBuf.Reset()
	code = runReceipt([]string{"--artifact", art, "--out", receiptFile, "--why"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("runReceipt --why exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Deep Dive (--why):") {
		t.Fatalf("expected Deep Dive (--why) in receipt output:\n%s", out.String())
	}

	// 4. Symlink artifact returns FixForwardError JSON with exit 1
	sym := filepath.Join(tmp, "evil-link")
	if err := os.Symlink(art, sym); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	code = runReceipt([]string{"--artifact", sym, "--json"}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected symlink receipt exit 1, got %d", code)
	}
	var ffe ux.FixForwardError
	if err := json.Unmarshal(errBuf.Bytes(), &ffe); err != nil {
		t.Fatalf("symlink error stderr invalid JSON: %v (raw: %q)", err, errBuf.String())
	}
	if ffe.Code != "SOULCASTER_RECEIPT_SYMLINK_REJECTED" || ffe.RemediationCmd == "" || ffe.WhyOneLiner == "" {
		t.Fatalf("unexpected FixForwardError for symlink: %+v", ffe)
	}

	// 5. Missing --artifact returns FixForwardError JSON with exit 1
	out.Reset()
	errBuf.Reset()
	code = runReceipt([]string{"--json"}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected missing artifact exit 1, got %d", code)
	}
	var missingFFE ux.FixForwardError
	if err := json.Unmarshal(errBuf.Bytes(), &missingFFE); err != nil {
		t.Fatalf("missing artifact stderr invalid JSON: %v", err)
	}
	if missingFFE.Code != "SOULCASTER_RECEIPT_MISSING_ARTIFACT" {
		t.Fatalf("unexpected code: %+v", missingFFE)
	}
}

func TestSoulcasterCLI_HelpStdoutUnknownFlagsAndVersion(t *testing.T) {
	helpCases := [][]string{
		{"--help"},
		{"wrap", "--help"},
		{"run", "--help"},
		{"verify", "--help"},
		{"verify-patch", "--help"},
		{"verify-variant", "--help"},
		{"receipt", "--help"},
		{"policy", "--help"},
		{"policy", "manifest", "--help"},
		{"policy", "validate", "--help"},
		{"explain", "--help"},
		{"version", "--help"},
	}
	for _, args := range helpCases {
		var stdout, stderr bytes.Buffer
		code := runCLI(args, nil, &stdout, &stderr)
		if code != ux.ExitOK {
			t.Fatalf("args %v exit=%d, want 0 (stderr=%q)", args, code, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("args %v wrote to stderr: %q", args, stderr.String())
		}
		if strings.TrimSpace(stdout.String()) == "" {
			t.Fatalf("args %v produced empty stdout", args)
		}
	}

	t.Run("root unknown flag honors SOULCASTER_OUTPUT=json", func(t *testing.T) {
		t.Setenv("SOULCASTER_OUTPUT", "json")
		var stdout, stderr bytes.Buffer
		code := runCLI([]string{"--bogus-flag"}, nil, &stdout, &stderr)
		if code != ux.ExitUsageErr || stdout.Len() != 0 {
			t.Fatalf("expected ExitUsageErr with empty stdout, got code=%d out=%q err=%q", code, stdout.String(), stderr.String())
		}
		var ffe ux.FixForwardError
		if err := json.Unmarshal(stderr.Bytes(), &ffe); err != nil {
			t.Fatalf("expected JSON FixForwardError, got err=%v body=%q", err, stderr.String())
		}
		if ffe.Code != "SOULCASTER_UNKNOWN_FLAG" {
			t.Fatalf("code = %q, want SOULCASTER_UNKNOWN_FLAG", ffe.Code)
		}
	})

	t.Run("last-wins --json=false overrides SOULCASTER_OUTPUT=json", func(t *testing.T) {
		t.Setenv("SOULCASTER_OUTPUT", "json")
		var stdout, stderr bytes.Buffer
		code := runCLI([]string{"--bogus-flag", "--json=false"}, nil, &stdout, &stderr)
		if code != ux.ExitUsageErr || strings.HasPrefix(strings.TrimSpace(stderr.String()), "{") {
			t.Fatalf("expected plain text error with --json=false, got code=%d err=%q", code, stderr.String())
		}
	})

	t.Run("version --json and -q", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := runCLI([]string{"version", "--json"}, nil, &stdout, &stderr); code != ux.ExitOK {
			t.Fatalf("version --json exit=%d err=%q", code, stderr.String())
		}
		var out map[string]string
		if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
			t.Fatalf("version json: %v", err)
		}
		for _, k := range []string{"tool", "version", "commit", "go_version", "os_arch"} {
			if strings.TrimSpace(out[k]) == "" {
				t.Fatalf("version --json missing %q: %v", k, out)
			}
		}

		stdout.Reset()
		stderr.Reset()
		if code := runCLI([]string{"version", "-q"}, nil, &stdout, &stderr); code != ux.ExitOK {
			t.Fatalf("version -q exit=%d err=%q", code, stderr.String())
		}
		if !strings.HasPrefix(strings.TrimSpace(stdout.String()), "v") {
			t.Fatalf("unexpected version -q output: %q", stdout.String())
		}
	})
}

func TestSoulcasterCLI_WrapVerifyJSONHermeticityTierAndExit10(t *testing.T) {
	workDir := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(workDir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	if err := os.WriteFile(filepath.Join(workDir, "main.go"), []byte("package main\nfunc main(){}\n"), 0600); err != nil {
		t.Fatal(err)
	}

	binPath := filepath.Join(workDir, "app.bin")
	var stdout, stderr bytes.Buffer
	code := runCLI([]string{"wrap", "--json", "-o", binPath, "--", "/bin/sh", "-c", "printf 'binary-v1' > " + binPath}, nil, &stdout, &stderr)
	if code != ux.ExitOK {
		t.Fatalf("wrap --json exit=%d stderr=%q", code, stderr.String())
	}
	var wrapOut map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &wrapOut); err != nil {
		t.Fatalf("wrap --json invalid JSON: %v (%q)", err, stdout.String())
	}
	if wrapOut["hermeticity_tier"] != intoto.HermeticityTierGoEnvOnly {
		t.Fatalf("hermeticity_tier = %v, want %s", wrapOut["hermeticity_tier"], intoto.HermeticityTierGoEnvOnly)
	}

	// Verify --allow-unsigned-dev --json
	stdout.Reset()
	stderr.Reset()
	code = runCLI([]string{"verify", "--allow-unsigned-dev", "--json", binPath}, nil, &stdout, &stderr)
	if code != ux.ExitOK {
		t.Fatalf("verify --json exit=%d stderr=%q", code, stderr.String())
	}
	var verOut map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &verOut); err != nil {
		t.Fatalf("verify --json invalid JSON: %v (%q)", err, stdout.String())
	}
	if verOut["hermeticity_tier"] != intoto.HermeticityTierGoEnvOnly || verOut["passed"] != true {
		t.Fatalf("unexpected verify --json output: %+v", verOut)
	}

	// Tamper binary -> verify must exit 10 (ExitPolicyDeny) with FixForwardError JSON.
	if err := os.WriteFile(binPath, []byte("tampered-v2"), 0755); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code = runCLI([]string{"verify", "--allow-unsigned-dev", "--json", binPath}, nil, &stdout, &stderr)
	if code != ux.ExitPolicyDeny {
		t.Fatalf("tampered verify exit=%d, want %d (stderr=%q)", code, ux.ExitPolicyDeny, stderr.String())
	}
	var ffe ux.FixForwardError
	if err := json.Unmarshal(stderr.Bytes(), &ffe); err != nil {
		t.Fatalf("tampered verify stderr not JSON: %v (%q)", err, stderr.String())
	}
	if ffe.Code != "SOULCASTER_VERIFY_FAILED" {
		t.Fatalf("code = %q, want SOULCASTER_VERIFY_FAILED", ffe.Code)
	}
}
