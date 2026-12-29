# Soulcaster 🔮

[![SLSA 3](https://slsa.dev/images/gh-badge-level3.svg)](https://slsa.dev)
[![CI](https://github.com/bonjoski/soulcaster/actions/workflows/ci.yml/badge.svg)](https://github.com/bonjoski/soulcaster/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

> **Runtime Hermetic Compiler Attestation & in-toto SLSA Level 3 Provenance**  
> *Part of the `bonjoski` Sovereign AI Agent Security Toolchain*

---

## Overview

Existing supply-chain security tools (like SBOM generators or static binary scanners) only inspect artifacts *post-build*. This leaves a critical vulnerability window: **ephemeral build-time tampering** — including in-memory compiler hijacking, source file swapping during compilation (TOCTOU attacks), and non-hermetic remote network fetches inside CI runners.

`Soulcaster` wraps your build toolchain (`go build`, `cargo`, `clang`, `rustc`, `gcc`), capturing input source files, compiler binary digests, environment flags, and resulting artifacts to generate cryptographically verifiable **in-toto v1.0 Statements** with **SLSA v1.0 Provenance predicates**.

---

## Features

- **Compiler Wrapping (`soulcaster wrap`)**: Transparently intercepts compiler invocations (`go build`, `make`, etc.).
- **TOCTOU Defense**: Takes cryptographic pre-build source snapshots and re-verifies all input digests immediately post-build to detect in-flight source swapping or backdoor injections.
- **Hermeticity Enforcement**: Blocks external network egress (`GOPROXY=off`, `GOSUMDB=off`) and records network activity indicators.
- **in-toto v1.0 & SLSA v1.0 Compliant (CNSA 2.0)**: Outputs machine-verifiable attestation JSONL files signed with **ML-DSA-87** (FIPS 204) DSSE v1 envelopes and paired **SHA-512 + SHA-256** subject/source/compiler digests.
- **Attestation Verifier (`soulcaster verify`)**: Re-hashes output binaries and validates **every** present digest (`sha512` and `sha256`) fail-closed, supporting read-only legacy Ed25519 transition verification and `--cnsa2-strict` / `SOULCASTER_CNSA2_STRICT=1` strict CNSA 2.0 enforcement.

---

## Quickstart

### 0. Pre-Flight Readiness Check
Verify compiler toolchains, key env readiness, CNSA 2.0 posture, and truthful OS isolation tier (`netns_isolated` on Linux with `unshare`, `go_env_only` on macOS):
```bash
soulcaster doctor --json
```

### Track A: 30-Second Unsigned Local Dev
Wrap your compiler locally, inspect the generated receipt, and verify with explicit `--allow-unsigned-dev` (never use `--allow-unsigned-dev` for release binaries):
```bash
soulcaster wrap -o bin/myapp -- go build -o bin/myapp ./cmd/myapp
soulcaster inspect --attestation bin/myapp.intoto.jsonl
soulcaster verify --allow-unsigned-dev bin/myapp
```

### Track B: Signed CNSA 2.0 Release (`ML-DSA-87` DSSE + Dual `SHA-512`/`SHA-256`)
1. Generate an ML-DSA-87 seed (`SOULCASTER_SIGNING_KEY` = base64 32-byte seed) and wrap-sign your release build:
```bash
SOULCASTER_SIGNING_KEY="$(openssl rand -base64 32)" \
  soulcaster wrap --sign -o bin/myapp -- go build -o bin/myapp ./cmd/myapp
```
2. Verify fail-closed in strict CNSA 2.0 mode (`SOULCASTER_CNSA2_STRICT=1` or `--cnsa2-strict`) with a trusted ML-DSA-87 public key (`--public-key`):
```bash
soulcaster verify --cnsa2-strict --public-key release.pub --attestation bin/myapp.intoto.jsonl bin/myapp
```

Example output:
```text
[PASS] Signed Attestation & Integrity Verified (key=a1b2c3d4...): 12 source files, hermetic=true, hermeticity_tier=go_env_only.
  Trust Posture:    ML-DSA-87 DSSE
  Binary:           /path/to/bin/myapp
  SHA-512 Digest:   cf83e1357eefb8bd...
  SHA-256 Digest:   821bc211ef5414a5...
  Attestation:      bin/myapp.intoto.jsonl
  DSSE Signed:      true
  Source Files:     12 checked (sources_verified=false)
  Hermetic Mode:    true
  Hermeticity Tier: go_env_only
```

If the binary or any tracked source file was tampered with, verification immediately halts with exit status `10`:
```text
[FAIL] verification failure: binary "myapp" has been tampered with or modified post-attestation: pqc: cryptographic digest mismatch: sha512 digest ...
  TAMPERED BINARY DETECTED! Multi-digest verification failed (pqc: cryptographic digest mismatch: ...)
```

---

## 💡 Core Use Cases & Recipes

Every primary developer use case is backed by dedicated, copy-pasteable recipes in [**`docs/use-cases/`**](docs/use-cases/README.md):

| Use Case | Scenario & Quick Recipe | Full Guide |
| :--- | :--- | :--- |
| **Hermetic Compiler Wrapping** | Enforce reproducible builds with `--dry-run` preview or full snapshot wrap:<br/>`soulcaster wrap --dry-run -o bin/myapp -- go build -o bin/myapp .` | [Guide](docs/use-cases/01-hermetic-compiler-wrapping.md) |
| **SLSA Level 3 Provenance Generation** | Output ML-DSA-87 DSSE signed in-toto SLSA v1.0 provenance during release builds:<br/>`soulcaster wrap --sign -o bin/myapp -- go build -o bin/myapp .` | [Guide](docs/use-cases/02-slsa-provenance-attestation.md) |
| **Offline Provenance Verification** | Validate downloaded binary (with auto-discovered `.intoto.jsonl` or `--attestation -` stdin pipe):<br/>`soulcaster verify --cnsa2-strict --public-key release.pub bin/myapp` | [Guide](docs/use-cases/03-offline-provenance-verification.md) |
| **Portable Local Provenance Receipts (`--why`)** | Emit a 100% local in-toto v1.0 / SLSA v1.0 JSONL receipt with symlink defense and progressive disclosure:<br/>`soulcaster receipt --artifact dist/app --out receipts/provenance.intoto.jsonl --why` | [Recipe](#portable-local-receipts--progressive-disclosure---why) |
| **Offline Inspection & Preflight** | Inspect any attestation offline (file or stdin) or check local toolchain readiness:<br/>`soulcaster inspect bin/myapp.intoto.jsonl --json && soulcaster doctor --json` | [CLI Help](#portable-local-receipts--progressive-disclosure---why) |
| **Differential & Variant Security Gates** | Analyze patches for secondary vulnerabilities or anti-patchslop regressions:<br/>`soulcaster verify-patch --base main --head HEAD --json && soulcaster verify-variant --help` | [CLI Help](#portable-local-receipts--progressive-disclosure---why) |

### Portable Local Receipts & Progressive Disclosure (`--why`)

Generate a portable, 100% local **in-toto v1.0 / SLSA v1.0** provenance receipt (dual **SHA-512 + SHA-256** via `os.OpenRoot` + `O_NOFOLLOW`, local git commit/branch metadata, zero cloud calls) directly compatible with `verify-local-receipts.yml` and `paved-road-release.yml`:

```bash
# Emit single-line JSONL receipt + calm <=3-line summary
soulcaster receipt --artifact dist/app --out receipts/provenance.intoto.jsonl

# Expand build/TOCTOU provenance rationale (--why) or pipe raw JSON (--json)
soulcaster receipt --artifact dist/app --out receipts/provenance.intoto.jsonl --why
soulcaster receipt --artifact dist/app --json

# Progressive disclosure topics: receipt, slsa, toctou, verify-patch, wrap, verify, cnsa2
soulcaster explain receipt --why
soulcaster explain cnsa2 --json

# Shell completions (bash, zsh, fish)
soulcaster completion zsh
```

---

## Architecture & Dataflow

```mermaid
flowchart TD
    subgraph Invocation ["Developer / CI Invocation"]
        BuildCmd["soulcaster wrap -o app -- go build -o app ."]
    end

    subgraph Core ["Soulcaster Runtime Interceptor"]
        EnvSanitize["1. Environment & Flag Capture<br/>(Sanitizes env, enforces hermeticity)"]
        PreSnapshot["2. Pre-Build Source Snapshot<br/>(Computes SHA-512 + SHA-256 for all source files)"]
        ExecCompiler["3. Execute Compiler Toolchain<br/>(Records compiler binary digest)"]
        PostAudit["4. Post-Build TOCTOU Audit<br/>(Detects in-flight source file changes)"]
        ArtifactHash["5. Output Artifact Capture<br/>(Computes resulting binary digest)"]
        AttestationGen["6. in-toto SLSA v1 Generator<br/>(Produces provenance.intoto.jsonl)"]
    end

    subgraph Verification ["Downstream Verification"]
        Verifier["soulcaster verify --attestation app.intoto.jsonl app"]
    end

    BuildCmd --> EnvSanitize
    EnvSanitize --> PreSnapshot
    PreSnapshot --> ExecCompiler
    ExecCompiler --> PostAudit
    PostAudit --> ArtifactHash
    ArtifactHash --> AttestationGen
    AttestationGen --> Verifier
```

---

## Supply Chain & SLSA Attestation

Soulcaster produces and adheres to the **SLSA v1.0** specification.

### 1. Self-Validating Local Builds (Offline / Air-Gapped)
Verify binary integrity and hermeticity against an in-toto SLSA attestation generated by `soulcaster wrap`:
```bash
soulcaster verify --attestation myapp.intoto.jsonl myapp
```

### 2. Verifying GitHub Releases (Online)
Verify release binaries against GitHub's cryptographic SLSA provenance attestation:
```bash
gh attestation verify soulcaster_v0.3.0_darwin_arm64.tar.gz --repo bonjoski/soulcaster
```

---

## Roadmap

- [x] Phase 0: 4-Hour MVP Spike (CLI wrapper, in-toto v1.0 Statement & SLSA v1.0 Provenance, verifier, TOCTOU defense).
- [ ] Phase 1: Real-Time Syscall File Tracker (`fanotify` on Linux, Endpoint Security / Seatbelt on macOS).
- [ ] Phase 2: Locksmith Biometric Hardware Signing & Cosign Keyless OIDC integration.

---

## License

Apache-2.0

---

## Policy Manifest (`PPMS v1`) & Delegated Validation (`EPVP v1`)

Inspect `soulcaster`'s canonical JSON policy manifest ([`policy.manifest.json`](policy.manifest.json)) or validate policy blocks fail-closed over `stdin` (zero `argv` secret leakage, zero interactive prompts):

```bash
# Emit canonical PPMS v1 policy manifest JSON
soulcaster policy manifest

# Validate an EPVP v1 policy envelope via stdin (exits 0 if valid, 1 if invalid)
echo '{"protocol_version":"1.0","tool":"soulcaster","policy":{"slsa_level":"SLSA_BUILD_LEVEL_3","in_toto_provenance":true}}' | soulcaster policy validate --stdin
```

Set `BONJOSKI_POLICY_SOULCASTER` to enforce an EPVP policy block fail-closed at startup across operational subcommands (exit `10` with redacted UB-CLI-v2 output, JSON with `--json` or `SOULCASTER_OUTPUT=json`, on invalid or oversized `>64 KiB` policies; enforces `allowed_compilers` [absolute non-whitespace paths; empty list denies all; leaf symlinks must resolve inside `allowed_compilers`, so on macOS Homebrew list the resolved Cellar binary target], `hermetic_network_isolation`, `strip_host_paths` [`-trimpath` on `go build` plus `internalParameters.workingDir`/`compilerPath` scrubbing on `wrap`/`run`], and `slsa_level` L4 signing / unsigned-verify restrictions; `help`, `version`, `doctor`, `policy manifest|validate|help`, and exact 2-arg `<cmd> -h|--help` remain exempt).
