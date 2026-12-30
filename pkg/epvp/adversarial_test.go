package epvp

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/bonjoski/soulcaster/pkg/version"
)

func TestManifest_ParityVersionAndHermeticity(t *testing.T) {
	rootBytes, err := os.ReadFile(filepath.Join("..", "..", "policy.manifest.json"))
	if err != nil {
		t.Fatalf("read repo-root policy.manifest.json: %v", err)
	}
	embedded := ManifestBytes()
	if !bytes.Equal(bytes.TrimSpace(rootBytes), bytes.TrimSpace(embedded)) {
		t.Fatalf("embedded manifest drifted from repo-root policy.manifest.json")
	}

	var doc map[string]any
	if err := json.Unmarshal(embedded, &doc); err != nil {
		t.Fatalf("invalid manifest JSON: %v", err)
	}
	if doc["tool"] != ToolName || doc["version"] != strings.TrimPrefix(version.Version, "v") {
		t.Fatalf("manifest header mismatch: tool=%v version=%v want=%s", doc["tool"], doc["version"], version.Version)
	}

	defaults := doc["defaults"].(map[string]any)
	b, _ := json.Marshal(defaults["baseline"])
	if errs := ValidatePolicyBlock(b); len(errs) > 0 {
		t.Fatalf("baseline default failed validation: %+v", errs)
	}
	if strings.Contains(string(embedded), "file://") || strings.Contains(string(embedded), "/Users/") {
		t.Fatalf("public manifest must not embed local workstation paths")
	}
}

func TestValidate_AdversarialVectorsAndConcurrency(t *testing.T) {
	okReq := `{"protocol_version":"1.0","tool":"soulcaster","policy":{"slsa_level":"SLSA_BUILD_LEVEL_3","in_toto_provenance":true,"hermetic_network_isolation":true}}`
	if resp := ValidateReader(strings.NewReader(okReq)); !resp.Valid {
		t.Fatalf("expected valid baseline request, got %+v", resp)
	}

	for _, bad := range []struct{ name, payload, code string }{
		{"empty", "", "EMPTY_INPUT"},
		{"trailing", okReq + `{"a":1}`, "TRAILING_DATA"},
		{"wrong proto", `{"protocol_version":"2.0","tool":"soulcaster","policy":{"slsa_level":"SLSA_BUILD_LEVEL_3","in_toto_provenance":true}}`, "UNSUPPORTED_PROTOCOL"},
		{"spoofed tool", `{"protocol_version":"1.0","tool":"airlock","policy":{"slsa_level":"SLSA_BUILD_LEVEL_3","in_toto_provenance":true}}`, "TOOL_MISMATCH"},
		{"missing required", `{"protocol_version":"1.0","tool":"soulcaster","policy":{"slsa_level":"SLSA_BUILD_LEVEL_3"}}`, "REQUIRED_FIELD"},
		{"unknown field", `{"protocol_version":"1.0","tool":"soulcaster","policy":{"slsa_level":"SLSA_BUILD_LEVEL_3","in_toto_provenance":true,"skip_verify":true}}`, "UNKNOWN_FIELD"},
		{"bad enum", `{"protocol_version":"1.0","tool":"soulcaster","policy":{"slsa_level":"SLSA_BUILD_LEVEL_99","in_toto_provenance":true}}`, "INVALID_ENUM"},
	} {
		t.Run(bad.name, func(t *testing.T) {
			resp := ValidateReader(strings.NewReader(bad.payload))
			if resp.Valid || len(resp.Errors) == 0 || resp.Errors[0].Code != bad.code {
				t.Fatalf("want %s, got %+v", bad.code, resp)
			}
		})
	}

	if resp := ValidateReader(strings.NewReader(strings.Repeat("a", MaxRequestBytes+64))); resp.Valid || resp.Errors[0].Code != "PAYLOAD_TOO_LARGE" {
		t.Fatalf("expected PAYLOAD_TOO_LARGE, got %+v", resp)
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if resp := ValidateReader(strings.NewReader(okReq)); !resp.Valid {
					t.Errorf("concurrent validation failed: %+v", resp)
				}
			}
		}()
	}
	wg.Wait()
}

func TestLoadFromEnvValue_FailClosedAndRedacted(t *testing.T) {
	pol, active, err := LoadFromEnvValue("", false)
	if err != nil || active || pol.SLSALevel != "SLSA_BUILD_LEVEL_3" || !pol.InTotoProvenance || !pol.StripHostPaths {
		t.Fatalf("unexpected unset result: pol=%+v active=%v err=%v", pol, active, err)
	}

	pol, active, err = LoadFromEnvValue(`{"slsa_level":"SLSA_BUILD_LEVEL_4","in_toto_provenance":true,"allowed_compilers":["/usr/bin/clang"]}`, true)
	if err != nil || !active || pol.SLSALevel != "SLSA_BUILD_LEVEL_4" || len(pol.AllowedCompilers) != 1 {
		t.Fatalf("unexpected valid partial policy: pol=%+v active=%v err=%v", pol, active, err)
	}

	const sentinel = "RAW_SOULCASTER_SECRET_VALUE_9911"
	badCases := []struct {
		name string
		raw  string
	}{
		{"empty", "   "},
		{"oversized", `{"slsa_level":"SLSA_BUILD_LEVEL_3","in_toto_provenance":true,"allowed_compilers":["` + strings.Repeat("Z", MaxEnvPolicyBytes+16) + `"]}`},
		{"unknown field", `{"slsa_level":"SLSA_BUILD_LEVEL_3","in_toto_provenance":true,"evil":"` + sentinel + `"}`},
		{"unknown key sentinel", `{"slsa_level":"SLSA_BUILD_LEVEL_3","in_toto_provenance":true,"` + sentinel + `":true}`},
		{"duplicate key", `{"slsa_level":"SLSA_BUILD_LEVEL_1","slsa_level":"SLSA_BUILD_LEVEL_3","in_toto_provenance":true}`},
		{"trailing token", `{"slsa_level":"SLSA_BUILD_LEVEL_3","in_toto_provenance":true}{"extra":1}`},
		{"missing required", `{"slsa_level":"SLSA_BUILD_LEVEL_3"}`},
		{"whitespace array item", `{"slsa_level":"SLSA_BUILD_LEVEL_3","in_toto_provenance":true,"allowed_compilers":["   "]}`},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, isSet, err := LoadFromEnvValue(tc.raw, true)
			if !isSet || err == nil {
				t.Fatalf("expected fail-closed error for %s", tc.name)
			}
			if !errors.Is(err, ErrPolicyInvalid) {
				t.Fatalf("expected ErrPolicyInvalid unwrap, got %v", err)
			}
			var pe *PolicyError
			if tc.name == "unknown key sentinel" && errors.As(err, &pe) && pe.Field != "$" {
				t.Fatalf("UNKNOWN_FIELD must report Field='$', got %q", pe.Field)
			}
			if strings.Contains(err.Error(), sentinel) || strings.Contains(err.Error(), strings.Repeat("Z", 16)) {
				t.Fatalf("RAW_LEAK: error echoed raw policy payload: %q", err.Error())
			}
		})
	}
}

func TestPolicy_DomainChecks(t *testing.T) {
	dir := t.TempDir()
	allowedBin := filepath.Join(dir, "go")
	evilBin := filepath.Join(dir, "evil-cc")
	if err := os.WriteFile(allowedBin, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(evilBin, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	evilLink := filepath.Join(dir, "go-link")
	if err := os.Symlink(evilBin, evilLink); err != nil {
		t.Fatal(err)
	}

	pol := Policy{
		SLSALevel:                "SLSA_BUILD_LEVEL_4",
		InTotoProvenance:         true,
		HermeticNetworkIsolation: true,
		StripHostPaths:           true,
		AllowedCompilers:         []string{allowedBin, evilLink},
	}
	if err := pol.CheckCompilerAllowed(allowedBin); err != nil {
		t.Fatalf("expected allowedBin permitted: %v", err)
	}
	if err := pol.CheckCompilerAllowed(evilBin); err == nil {
		t.Fatalf("expected evilBin blocked")
	}
	if err := pol.CheckCompilerAllowed(evilLink); err == nil {
		t.Fatalf("expected symlink pointing outside allowed_compilers blocked")
	}
	if err := pol.CheckHermeticMode(false); err == nil {
		t.Fatalf("expected non-hermetic build blocked")
	}
	if err := pol.CheckSigningPolicy(false); err == nil {
		t.Fatalf("expected unsigned L4 wrap blocked")
	}
	if err := pol.CheckVerifyUnsignedAllowed(true); err == nil {
		t.Fatalf("expected --allow-unsigned-dev blocked at L4")
	}
	emptyPol := Policy{SLSALevel: "SLSA_BUILD_LEVEL_3", InTotoProvenance: true, AllowedCompilers: []string{}}
	if err := emptyPol.CheckCompilerAllowed(allowedBin); err == nil {
		t.Fatalf("expected empty allowed_compilers to fail closed (deny-all)")
	}
	if err := pol.CheckCompilerAllowed(allowedBin + " "); err == nil {
		t.Fatalf("expected whitespace-padded compiler path rejected")
	}
	relPol := Policy{SLSALevel: "SLSA_BUILD_LEVEL_3", InTotoProvenance: true, AllowedCompilers: []string{"go"}}
	if err := relPol.CheckCompilerAllowed("go"); err == nil {
		t.Fatalf("expected relative allowed_compilers entry rejected")
	}
	deep := strings.Repeat(`{"a":`, 20) + `1` + strings.Repeat(`}`, 20)
	if _, _, err := LoadFromEnvValue(deep, true); err == nil {
		t.Fatalf("expected deeply nested JSON rejected")
	}
	if !hasControlChars("bad\u009b[31m") || !hasControlChars("bad\u202eoverride") {
		t.Fatalf("hasControlChars must reject C1 and bidi override runes")
	}
}

func TestHasControlChars_UnicodeCfAndLineSeparators(t *testing.T) {
	for _, r := range []string{"a\u2028b", "a\u2029b", "a\u200bb", "a\ufeffb"} {
		if !hasControlChars(r) {
			t.Fatalf("expected hasControlChars(%q) = true", r)
		}
	}
}

func TestFuzzInvariant_NoRawLeak(t *testing.T) {
	const sentinel = "RAW_SOULCASTER_FUZZ_SENTINEL_77"
	_, _, err := LoadFromEnvValue(`{"slsa_level":"SLSA_BUILD_LEVEL_3","in_toto_provenance":true,"`+sentinel+`":"`+sentinel+`"}`, true)
	if err == nil || strings.Contains(err.Error(), sentinel) {
		t.Fatalf("expected redacted error, got %v", err)
	}
}

func TestResolveAllowedCompiler_RelativePathReturnsAbsolute(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "go")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	pol := Policy{
		SLSALevel:        "SLSA_BUILD_LEVEL_3",
		InTotoProvenance: true,
		AllowedCompilers: []string{bin},
	}
	pinned, err := pol.ResolveAllowedCompiler("./go")
	if err != nil {
		t.Fatalf("ResolveAllowedCompiler(./go) failed: %v", err)
	}
	want := canonicalizeAncestorPath(bin)
	if !filepath.IsAbs(pinned) || pinned != want {
		t.Fatalf("expected pinned absolute path %q, got %q", want, pinned)
	}
}

func FuzzLoadFromEnvValue(f *testing.F) {
	f.Add(`{"slsa_level":"SLSA_BUILD_LEVEL_3","in_toto_provenance":true}`, true)
	f.Add(`{"slsa_level":"SLSA_BUILD_LEVEL_3","in_toto_provenance":true,"evil":"SECRET"}`, true)
	f.Add(`{"slsa_level":"SLSA_BUILD_LEVEL_1","slsa_level":"SLSA_BUILD_LEVEL_3","in_toto_provenance":true}`, true)
	f.Add(`{"slsa_level":"SLSA_BUILD_LEVEL_3","in_toto_provenance":true}{"extra":1}`, true)
	f.Fuzz(func(t *testing.T, raw string, isSet bool) {
		_, active, err := LoadFromEnvValue(raw, isSet)
		if !isSet && (active || err != nil) {
			t.Fatalf("unset policy must return active=false err=nil")
		}
	})
}
