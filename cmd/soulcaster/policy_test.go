package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/soulcaster/pkg/epvp"
	"github.com/bonjoski/soulcaster/pkg/ux"
)

func TestCLI_PolicyManifestAndValidate(t *testing.T) {
	t.Run("manifest emits valid PPMS v1 JSON", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runCLI([]string{"policy", "manifest", "--json"}, nil, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stderr=%s)", code, stderr.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("invalid manifest JSON: %v", err)
		}
		if doc["tool"] != "soulcaster" || doc["manifest_version"] != "1.0" || doc["epvp_version"] != "1.0" || doc["category"] != "attestation" {
			t.Fatalf("unexpected manifest header: %+v", doc)
		}
	})

	t.Run("validate accepts valid stdin payload", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		in := strings.NewReader(`{"protocol_version":"1.0","tool":"soulcaster","policy":{"slsa_level":"SLSA_BUILD_LEVEL_3","in_toto_provenance":true}}`)
		code := runCLI([]string{"policy", "validate", "--stdin"}, in, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
		}
		var resp epvp.Response
		if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil || !resp.Valid {
			t.Fatalf("expected valid EPVP response, got err=%v resp=%+v", err, resp)
		}
	})

	t.Run("validate fails closed on invalid policy", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		in := strings.NewReader(`{"protocol_version":"1.0","tool":"soulcaster","policy":{"slsa_level":"SLSA_BUILD_LEVEL_99","in_toto_provenance":true}}`)
		code := runCLI([]string{"policy", "validate", "--stdin"}, in, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit 1, got %d", code)
		}
		var resp epvp.Response
		if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil || resp.Valid || len(resp.Errors) == 0 {
			t.Fatalf("expected invalid EPVP response with errors, got err=%v resp=%+v", err, resp)
		}
	})

	t.Run("validate rejects missing --stdin or positional argv smuggling", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runCLI([]string{"policy", "validate", `{"policy":{}}`}, strings.NewReader(""), &stdout, &stderr)
		if code != 2 {
			t.Fatalf("expected exit 2 (usage), got %d", code)
		}
	})
}

func TestCLI_StartupPolicyFailClosedRedactedAndExemptions(t *testing.T) {
	const rawSentinel = "SECRET_UNTRUSTED_SOULCASTER_VALUE_9911!"

	t.Run("malformed BONJOSKI_POLICY_SOULCASTER fails closed with redacted UB-CLI-v2 JSON", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_SOULCASTER", `{"slsa_level":"SLSA_BUILD_LEVEL_3","in_toto_provenance":true,"`+rawSentinel+`":"`+rawSentinel+`"}`)
		var stdout, stderr bytes.Buffer
		code := runCLI([]string{"wrap", "--dry-run", "--json", "-o", "bin/app", "--", "/usr/bin/go", "build", "."}, nil, &stdout, &stderr)
		if code != ux.ExitPolicyDeny {
			t.Fatalf("expected exit %d, got %d (stderr=%q)", ux.ExitPolicyDeny, code, stderr.String())
		}
		if strings.Contains(stderr.String(), rawSentinel) || strings.Contains(stdout.String(), rawSentinel) {
			t.Fatalf("RAW_LEAK: raw policy value echoed to output: %q", stderr.String())
		}
		var ff ux.FixForwardError
		if err := json.Unmarshal(stderr.Bytes(), &ff); err != nil || ff.Code != "SOULCASTER_POLICY_INVALID" || ff.EnvVar != "BONJOSKI_POLICY_SOULCASTER" || ff.Field != "$" || ff.RemediationCmd == "" {
			t.Fatalf("expected redacted UB-CLI-v2 FixForwardError with Field='$', got err=%v ff=%+v raw=%q", err, ff, stderr.String())
		}
	})

	t.Run("oversized policy fails closed", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_SOULCASTER", `{"slsa_level":"SLSA_BUILD_LEVEL_3","in_toto_provenance":true,"allowed_compilers":["`+strings.Repeat("A", epvp.MaxEnvPolicyBytes+32)+`"]}`)
		var stdout, stderr bytes.Buffer
		code := runCLI([]string{"inspect", "--json", "missing.jsonl"}, nil, &stdout, &stderr)
		if code != ux.ExitPolicyDeny {
			t.Fatalf("expected exit %d, got %d", ux.ExitPolicyDeny, code)
		}
		if strings.Contains(stderr.String(), strings.Repeat("A", 16)) {
			t.Fatalf("RAW_LEAK: oversized policy echoed to stderr")
		}
	})

	t.Run("exempt introspection commands stay usable under invalid policy", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_SOULCASTER", `{not-valid-json`)
		for _, args := range [][]string{
			{"--help"},
			{"version"},
			{"doctor", "--json"},
			{"policy", "manifest"},
			{"wrap", "--help"},
		} {
			if !isPolicyExemptCommand(args) {
				t.Fatalf("expected %v to be exempt", args)
			}
			var stdout, stderr bytes.Buffer
			if code := runCLI(args, nil, &stdout, &stderr); code != 0 {
				t.Fatalf("exempt command %v failed with code %d (stderr=%s)", args, code, stderr.String())
			}
		}
	})

	t.Run("flag smuggling does not bypass preflight", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_SOULCASTER", `{not-valid-json`)
		for _, args := range [][]string{
			{"wrap", "--dry-run", "--help"},
			{"--json", "wrap", "--dry-run"},
			{"wrap", "--", "doctor"},
			{"verify", "version"},
		} {
			if isPolicyExemptCommand(args) {
				t.Fatalf("expected %v NOT to be exempt", args)
			}
			var stdout, stderr bytes.Buffer
			if code := runCLI(args, nil, &stdout, &stderr); code != ux.ExitPolicyDeny {
				t.Fatalf("non-exempt command %v expected exit %d, got %d", args, ux.ExitPolicyDeny, code)
			}
		}
	})
}

func TestCLI_BehavioralPolicyEnforcement(t *testing.T) {
	dir := t.TempDir()
	allowed := filepath.Join(dir, "go")
	if err := os.WriteFile(allowed, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}

	t.Run("wrap rejects unlisted compiler in dry-run", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_SOULCASTER", `{"slsa_level":"SLSA_BUILD_LEVEL_3","in_toto_provenance":true,"allowed_compilers":["`+allowed+`"]}`)
		var stdout, stderr bytes.Buffer
		code := runCLI([]string{"wrap", "--dry-run", "--json", "-o", "bin/app", "--", "/bin/sh", "-c", "echo evil"}, nil, &stdout, &stderr)
		if code != ux.ExitPolicyDeny || !strings.Contains(stderr.String(), "SOULCASTER_POLICY_COMPILER_BLOCKED") {
			t.Fatalf("expected compiler block exit %d, got %d stderr=%q", ux.ExitPolicyDeny, code, stderr.String())
		}
	})

	t.Run("wrap allows listed compiler and rejects non-hermetic or unsigned L4", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_SOULCASTER", `{"slsa_level":"SLSA_BUILD_LEVEL_4","in_toto_provenance":true,"hermetic_network_isolation":true,"allowed_compilers":["`+allowed+`"]}`)
		var stdout, stderr bytes.Buffer
		code := runCLI([]string{"wrap", "--dry-run", "--hermetic=false", "--sign", "--json", "-o", "bin/app", "--", allowed, "build"}, nil, &stdout, &stderr)
		if code != ux.ExitPolicyDeny || !strings.Contains(stderr.String(), "SOULCASTER_POLICY_HERMETIC_REQUIRED") {
			t.Fatalf("expected hermetic block exit %d, got %d stderr=%q", ux.ExitPolicyDeny, code, stderr.String())
		}

		stdout.Reset()
		stderr.Reset()
		code = runCLI([]string{"wrap", "--dry-run", "--json", "-o", "bin/app", "--", allowed, "build"}, nil, &stdout, &stderr)
		if code != ux.ExitPolicyDeny || !strings.Contains(stderr.String(), "SOULCASTER_POLICY_SIGNING_REQUIRED") {
			t.Fatalf("expected L4 signing block exit %d, got %d stderr=%q", ux.ExitPolicyDeny, code, stderr.String())
		}

		stdout.Reset()
		stderr.Reset()
		code = runCLI([]string{"wrap", "--dry-run", "--sign", "--json", "-o", "bin/app", "--", allowed, "build"}, nil, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected compliant L4 dry-run exit 0, got %d stderr=%q", code, stderr.String())
		}
	})

	t.Run("verify rejects --allow-unsigned-dev under SLSA_BUILD_LEVEL_4", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_SOULCASTER", `{"slsa_level":"SLSA_BUILD_LEVEL_4","in_toto_provenance":true}`)
		var stdout, stderr bytes.Buffer
		code := runCLI([]string{"verify", "--allow-unsigned-dev", "--json", "bin/app"}, nil, &stdout, &stderr)
		if code != ux.ExitPolicyDeny || !strings.Contains(stderr.String(), "SOULCASTER_POLICY_UNSIGNED_DENIED") {
			t.Fatalf("expected L4 unsigned verify block exit %d, got %d stderr=%q", ux.ExitPolicyDeny, code, stderr.String())
		}
	})
}
