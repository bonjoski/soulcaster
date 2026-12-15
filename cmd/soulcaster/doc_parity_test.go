package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSoulcasterDocsParityAndZeroPrivateRefs(t *testing.T) {
	var helpBuf, errBuf bytes.Buffer
	if code := runCLI([]string{"--help"}, nil, &helpBuf, &errBuf); code != 0 {
		t.Fatalf("root --help failed: code=%d stderr=%q", code, errBuf.String())
	}
	helpText := helpBuf.String()

	requiredLiveCommands := []string{
		"wrap",
		"run",
		"receipt",
		"inspect",
		"verify",
		"verify-patch",
		"verify-variant",
		"doctor",
		"policy",
		"explain",
		"completion",
		"version",
	}
	for _, cmd := range requiredLiveCommands {
		if !strings.Contains(helpText, cmd) {
			t.Fatalf("root --help missing live subcommand %q", cmd)
		}
	}

	repoRoot := filepath.Join("..", "..")
	docFiles := []string{"README.md", "llms.txt", "AGENTS.md"}
	useCaseFiles := []string{
		filepath.Join("docs", "use-cases", "01-hermetic-compiler-wrapping.md"),
		filepath.Join("docs", "use-cases", "02-slsa-provenance-attestation.md"),
		filepath.Join("docs", "use-cases", "03-offline-provenance-verification.md"),
	}
	bannedPhantomFlags := []string{
		"wrap --attest",
		"verify --binary",
		"--allow-env",
		"--predicate-out",
		"--allow-dirty",
		"--out bin/myapp",
		"verify bin/",
	}

	for _, name := range docFiles {
		raw, err := os.ReadFile(filepath.Join(repoRoot, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		text := string(raw)
		lower := strings.ToLower(text)

		for _, cmd := range requiredLiveCommands {
			if !strings.Contains(text, cmd) {
				t.Errorf("%s missing live subcommand %q", name, cmd)
			}
		}
		for _, phantom := range bannedPhantomFlags {
			if strings.Contains(lower, phantom) {
				t.Errorf("%s still contains phantom flag %q", name, phantom)
			}
		}
	}

	for _, name := range useCaseFiles {
		raw, err := os.ReadFile(filepath.Join(repoRoot, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		lower := strings.ToLower(string(raw))
		for _, phantom := range bannedPhantomFlags {
			if strings.Contains(lower, phantom) {
				t.Errorf("%s still contains phantom syntax %q", name, phantom)
			}
		}
	}
}
