# Recipe: Generating SLSA Level 3 Provenance Attestation

> **Use Case ID:** `SOU-UC-02`  
> **Target Audience:** Release Engineers, Open-Source Maintainers, Compliance Officers  
> **Platform Mechanism:** in-toto / SLSA v1.0 Attestation Engine  

---

## 1. Problem Statement

To satisfy enterprise supply chain security requirements (Executive Order 14028, NIST SSDF), release artifacts must be accompanied by cryptographic provenance proving *how*, *where*, and from *which source commit* the binary was built.

---

## 2. When to Use This

Use **Soulcaster Provenance Generation** during release builds. Soulcaster generates an in-toto formatted JSON Lines file (`.intoto.jsonl`) capturing Git commit SHA, compiler flags, source tree digest, and build environment metadata, signed with local developer keys or Sigstore Cosign.

---

## 3. Architecture & Dataflow

```mermaid
flowchart TD
    Build["Release Build Execution"] --> Wrap["soulcaster wrap --sign -o bin/app"]
    
    Wrap --> Binary["Compiled Binary (bin/app)"]
    Wrap --> Attestation["ML-DSA-87 Signed SLSA Provenance (bin/app.intoto.jsonl)<br/>• Git Commit Hash<br/>• Source Tree SHA-512 Digest<br/>• Build Toolchain Hashes"]
```

---

## 4. Prerequisites

1. **Soulcaster CLI:** Version `v0.5.2+` on `$PATH` (via `brew install bonjoski/tap/soulcaster`).
2. **Git Repository:** Clean working tree recommended for release builds.

---

## 5. Step-by-Step Recipe

### Step 1: Preview and Compile Binary with ML-DSA-87 Signed Attestation
```bash
# Preview output paths and hermeticity tier first
soulcaster wrap --dry-run --sign -o bin/myapp -- go build -o bin/myapp ./cmd/myapp

# Build and emit signed DSSE in-toto provenance (writes bin/myapp.intoto.jsonl by default)
soulcaster wrap \
  --sign \
  -o bin/myapp \
  --attestation bin/myapp.intoto.jsonl \
  -- go build -o bin/myapp ./cmd/myapp
```

---

## 6. Verification & Expected Output

Inspect the generated provenance metadata without trusting remote network endpoints:
```bash
soulcaster inspect --attestation bin/myapp.intoto.jsonl --json | jq .
```
Expected payload inside the signed DSSE envelope:
```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    {
      "name": "bin/myapp",
      "digest": {
        "sha512": "c4f19a...",
        "sha256": "8f3e2a1b9c..."
      }
    }
  ],
  "predicateType": "https://slsa.dev/provenance/v1",
  "predicate": {
    "buildDefinition": {
      "buildType": "https://github.com/bonjoski/soulcaster/build/v1",
      "externalParameters": {
        "command": ["go", "build", "-o", "bin/myapp", "./cmd/myapp"]
      }
    }
  }
}
```

---

## 7. Security Invariants & Blast Radius

- **Tamper Evidence:** If the binary is modified by even a single byte after compilation, the cryptographic SHA-512 + SHA-256 subject digest mismatch causes verification to fail.

---

## 8. Troubleshooting & Common Pitfalls

- **Issue:** Signed build has untracked or uncommitted workspace changes.  
  **Remediation:** Commit staged changes before release signing, or inspect the captured source manifest and `hermeticity_tier` with `soulcaster inspect bin/myapp.intoto.jsonl` and `soulcaster explain wrap`.
