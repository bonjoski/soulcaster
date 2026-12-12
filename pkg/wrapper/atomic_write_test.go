package wrapper

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestWriteFileAtomic_SymlinkRefusedAndN8Concurrency(t *testing.T) {
	// 1. Symlinked target must fail closed without modifying victim.
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("KEEP-ME"), 0600); err != nil {
		t.Fatal(err)
	}
	symTarget := filepath.Join(dir, "app.intoto.jsonl")
	if err := os.Symlink(victim, symTarget); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(symTarget, []byte(`{"evil":true}`), 0600); err == nil {
		t.Fatal("expected symlinked attestation target to fail closed")
	}
	got, err := os.ReadFile(victim)
	if err != nil || string(got) != "KEEP-ME" {
		t.Fatalf("victim was modified via symlink: %q err=%v", string(got), err)
	}

	// 2. N=8 concurrent atomic writers must never corrupt or leave stray .tmp files.
	concDir := t.TempDir()
	dest := filepath.Join(concDir, "concurrent.intoto.jsonl")
	const workers = 8
	var wg sync.WaitGroup
	errs := make([]error, workers)
	payloads := make([][]byte, workers)
	for i := 0; i < workers; i++ {
		payloads[i] = []byte(fmt.Sprintf(`{"worker":%d,"pad":"%s"}`+"\n", i, strings.Repeat("a", 4096)))
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errs[idx] = writeFileAtomic(dest, payloads[idx], 0600)
		}(i)
	}
	wg.Wait()
	for i, werr := range errs {
		if werr != nil {
			t.Fatalf("worker %d failed atomic write: %v", i, werr)
		}
	}

	finalData, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("read final atomic file: %v", err)
	}
	matched := false
	for _, p := range payloads {
		if bytes.Equal(finalData, p) {
			matched = true
			break
		}
	}
	if !matched {
		t.Fatalf("final file content did not match any complete writer payload (len=%d)", len(finalData))
	}

	entries, err := os.ReadDir(concDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("stray temp file left behind: %s", e.Name())
		}
	}
}
