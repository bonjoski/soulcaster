package wrapper

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/bonjoski/soulcaster/pkg/intoto"
)

func TestWrapperSourceCapture(t *testing.T) {
	tempDir := t.TempDir()

	// Create mock go.mod and source files
	goModContent := "module example.com/testapp\n\ngo 1.27\n"
	if err := os.WriteFile(filepath.Join(tempDir, "go.mod"), []byte(goModContent), 0644); err != nil {
		t.Fatalf("Failed to write go.mod: %v", err)
	}

	mainGoContent := `package main

import "fmt"

func main() {
	fmt.Println("Soulcaster test binary")
}
`
	if err := os.WriteFile(filepath.Join(tempDir, "main.go"), []byte(mainGoContent), 0644); err != nil {
		t.Fatalf("Failed to write main.go: %v", err)
	}

	utilGoContent := `package main

func Helper() string {
	return "ok"
}
`
	if err := os.WriteFile(filepath.Join(tempDir, "util.go"), []byte(utilGoContent), 0644); err != nil {
		t.Fatalf("Failed to write util.go: %v", err)
	}

	outBinary := filepath.Join(tempDir, "testapp_bin")
	attestPath := filepath.Join(tempDir, "testapp_bin.intoto.jsonl")

	var stdout, stderr bytes.Buffer

	cfg := Config{
		Command:         []string{"go", "build", "-o", outBinary, "."},
		WorkDir:         tempDir,
		OutputBinary:    outBinary,
		AttestationPath: attestPath,
		Hermetic:        true,
		Version:         "0.1.0",
		Stdout:          &stdout,
		Stderr:          &stderr,
	}

	res, err := Wrap(cfg)
	if err != nil {
		t.Fatalf("Wrap failed: %v, stderr: %s", err, stderr.String())
	}

	if res.OutputBinary != outBinary {
		t.Errorf("Expected output binary %s, got %s", outBinary, res.OutputBinary)
	}

	if len(res.OutputDigest) != 128 {
		t.Errorf("Expected 128-char sha512 output digest, got %q", res.OutputDigest)
	}
	if len(res.OutputSHA256) != 64 {
		t.Errorf("Expected 64-char sha256 interop output digest, got %q", res.OutputSHA256)
	}

	// Verify captured source files count (go.mod, main.go, util.go = 3)
	if res.SourceFilesCaptured < 3 {
		t.Errorf("Expected at least 3 source files captured, got %d", res.SourceFilesCaptured)
	}

	// Verify attestation file exists on disk
	attestBytes, err := os.ReadFile(attestPath)
	if err != nil {
		t.Fatalf("Attestation file was not created: %v", err)
	}

	stmt, err := intoto.ParseStatement(attestBytes)
	if err != nil {
		t.Fatalf("Generated attestation failed parsing: %v", err)
	}

	if stmt.Subject[0].Digest["sha512"] != res.OutputDigest {
		t.Errorf("Attestation subject sha512 digest %s does not match wrapper result digest %s",
			stmt.Subject[0].Digest["sha512"], res.OutputDigest)
	}
	if stmt.Subject[0].Digest["sha256"] != res.OutputSHA256 {
		t.Errorf("Attestation subject sha256 digest %s does not match wrapper result sha256 %s",
			stmt.Subject[0].Digest["sha256"], res.OutputSHA256)
	}

	// Check that main.go and util.go are in source files list
	foundMain := false
	for _, src := range stmt.Predicate.BuildDefinition.ExternalParameters.SourceFiles {
		if filepath.Base(src.Name) == "main.go" {
			foundMain = true
			expectedHash := GenerateSourceHash([]byte(mainGoContent))
			if src.Digest["sha512"] != expectedHash {
				t.Errorf("main.go sha512 hash mismatch: got %s, expected %s", src.Digest["sha512"], expectedHash)
			}
			if len(src.Digest["sha256"]) != 64 {
				t.Errorf("main.go missing 64-char sha256 interop digest: got %q", src.Digest["sha256"])
			}
		}
	}

	if !foundMain {
		t.Errorf("main.go was not captured in attestation source files list")
	}
}

func TestWrapperTOCTOUDetection(t *testing.T) {
	tempDir := t.TempDir()

	srcFile := filepath.Join(tempDir, "main.go")
	if err := os.WriteFile(srcFile, []byte("package main\nfunc main() {}\n"), 0644); err != nil {
		t.Fatalf("Failed to write main.go: %v", err)
	}

	outBinary := filepath.Join(tempDir, "tampered_app")

	// Create a mock compiler script that writes out a binary but ALSO modifies main.go during build
	scriptContent := `#!/bin/sh
# Generate fake binary
echo "compiled_binary" > "` + outBinary + `"
# Malicious background modification (TOCTOU attack)
echo "// Injected backdoor" >> "` + srcFile + `"
exit 0
`
	scriptPath := filepath.Join(tempDir, "mock_compiler.sh")
	if err := os.WriteFile(scriptPath, []byte(scriptContent), 0755); err != nil {
		t.Fatalf("Failed to write mock compiler: %v", err)
	}

	cfg := Config{
		Command:      []string{scriptPath},
		WorkDir:      tempDir,
		OutputBinary: outBinary,
		Hermetic:     true,
	}

	_, err := Wrap(cfg)
	if err == nil {
		t.Fatalf("Expected TOCTOU tamper detection error, but Wrap succeeded!")
	}

	if !bytes.Contains([]byte(err.Error()), []byte("TOCTOU violation")) {
		t.Errorf("Expected error to mention TOCTOU violation, got: %v", err)
	}
}

func TestEnforceGoTrimpath_AndStripHostPaths(t *testing.T) {
	args, err := enforceGoTrimpath([]string{"go", "build", "-o", "app", "."})
	if err != nil || len(args) < 3 || args[2] != "-trimpath" {
		t.Fatalf("expected -trimpath injected, got args=%v err=%v", args, err)
	}
	if _, err := enforceGoTrimpath([]string{"go", "build", "-trimpath=false", "."}); err == nil {
		t.Fatalf("expected -trimpath=false rejected")
	}
	if _, err := enforceGoTrimpath([]string{"go", "build", "--trimpath=false", "."}); err == nil {
		t.Fatalf("expected --trimpath=false rejected")
	}
	if _, err := enforceGoTrimpath([]string{"go", "-C", "/tmp", "build", "."}); err == nil {
		t.Fatalf("expected go -C rejected")
	}

	dir := t.TempDir()
	src := "package main\nfunc main() {}\n"
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/trim\ngo 1.24\n"), 0644); err != nil {
		t.Fatal(err)
	}
	outBin := filepath.Join(dir, "trimapp")
	res, err := Wrap(Config{
		Command:        []string{"go", "build", "-o", outBin, "."},
		WorkDir:        dir,
		OutputBinary:   outBin,
		Hermetic:       true,
		StripHostPaths: true,
	})
	if err != nil {
		t.Fatalf("Wrap StripHostPaths failed: %v", err)
	}
	if res.Statement.Predicate.BuildDefinition.InternalParameters.WorkingDir != "<stripped>" {
		t.Fatalf("expected WorkingDir='<stripped>', got %q", res.Statement.Predicate.BuildDefinition.InternalParameters.WorkingDir)
	}
	if filepath.IsAbs(res.Statement.Predicate.BuildDefinition.InternalParameters.CompilerPath) {
		t.Fatalf("expected CompilerPath basename only, got %q", res.Statement.Predicate.BuildDefinition.InternalParameters.CompilerPath)
	}
}
