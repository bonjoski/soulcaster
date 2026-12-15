package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/bonjoski/soulcaster/pkg/ux"
)

func runExplain(args []string, stdout, stderr io.Writer) int {
	asJSON := defaultJSONOutput()
	showWhy := false
	topic := "receipt"
	topicSet := false

	for _, a := range args {
		switch {
		case a == "--json" || a == "-json":
			asJSON = true
		case strings.HasPrefix(a, "--json="):
			v := strings.TrimPrefix(a, "--json=")
			asJSON = !strings.EqualFold(v, "false") && v != "0"
		case a == "--why":
			showWhy = true
		case isHelpArg(a):
			_, _ = fmt.Fprintln(stdout, "Usage: soulcaster explain [receipt|slsa|toctou|verify-patch|wrap|verify|cnsa2] [--why] [--json]")
			return ux.ExitOK
		case strings.HasPrefix(a, "-"):
			return renderUsageErr(stderr, "SOULCASTER_EXPLAIN_FLAGS", fmt.Sprintf("unknown flag %q", a), "soulcaster explain --help", resolveJSONFlag(args, defaultJSONOutput()), showWhy)
		default:
			if topicSet {
				return renderUsageErr(stderr, "SOULCASTER_EXPLAIN_ARGS", fmt.Sprintf("unexpected extra argument %q", a), "soulcaster explain [receipt|slsa|toctou|verify-patch|wrap|verify|cnsa2]", asJSON, showWhy)
			}
			topic = strings.ToLower(strings.TrimSpace(a))
			topicSet = true
		}
	}

	switch topic {
	case "", "soulcaster_receipt_missing_artifact", "soulcaster_receipt_symlink_rejected", "soulcaster_receipt_artifact_error":
		topic = "receipt"
	case "in-toto", "provenance":
		topic = "slsa"
	case "patch", "ast":
		topic = "verify-patch"
	case "cnsa", "ml-dsa-87", "mldsa87":
		topic = "cnsa2"
	}

	explanations := map[string]*ux.FixForwardError{
		"receipt": {
			Tool:           "soulcaster",
			Code:           "SOULCASTER_EXPLAIN_RECEIPT",
			Summary:        "Portable 100% local in-toto v1.0 / SLSA v1.0 provenance receipts with zero cloud control plane",
			RemediationCmd: "soulcaster receipt --artifact dist/app --out receipts/provenance.intoto.jsonl",
			WhyOneLiner:    "Binds your built binary's paired SHA-512 + SHA-256 digests to local git metadata in standard JSONL verifiable in GitHub Actions.",
			DeepWhy:        "Running `soulcaster receipt --artifact <path>` opens the target strictly via os.OpenRoot + O_NOFOLLOW (rejecting symlink swaps), computes paired SHA-512 + SHA-256 digests in one pass, captures local builder/timestamp/git metadata with zero network calls, and emits single-line in-toto v1.0 / SLSA v1.0 JSONL compatible with verify-local-receipts.yml and paved-road-release.yml.",
			References:     []string{"https://slsa.dev/spec/v1.0/provenance", "https://github.com/in-toto/attestation"},
			ExitCode:       0,
		},
		"slsa": {
			Tool:           "soulcaster",
			Code:           "SOULCASTER_EXPLAIN_SLSA",
			Summary:        "SLSA v1.0 / in-toto v1.0 build provenance attestations for reproducible software supply chains",
			RemediationCmd: "soulcaster wrap -o bin/app -- go build -o bin/app .",
			WhyOneLiner:    "Proves exactly which compiler, source files, and hermetic flags produced a binary artifact.",
			DeepWhy:        "SLSA (Supply-chain Levels for Software Artifacts) v1.0 separates the envelope (in-toto Statement v1, signed with CNSA 2.0 ML-DSA-87 DSSE and read-only legacy Ed25519 transition verification unless --cnsa2-strict) from the provenance predicate (buildDefinition + runDetails). Soulcaster records paired SHA-512 + SHA-256 input source hashes, compiler digests, and clean-room flags (GOPROXY=off, GOSUMDB=off) locally so downstream verifiers can detect tampering offline.",
			References:     []string{"https://slsa.dev/spec/v1.0/levels", "CWE-494"},
			ExitCode:       0,
		},
		"toctou": {
			Tool:           "soulcaster",
			Code:           "SOULCASTER_EXPLAIN_TOCTOU",
			Summary:        "Time-of-Check to Time-of-Use (TOCTOU) defense against mid-build source and symlink tampering",
			RemediationCmd: "soulcaster verify --verify-sources --attestation bin/app.intoto.jsonl bin/app",
			WhyOneLiner:    "Defeats in-flight source swaps and symlink escapes between pre-build hashing and artifact output.",
			DeepWhy:        "Build-time attackers can swap source files mid-compilation (AB-BA races) or plant symlinks pointing to host files. Soulcaster stages workspaces into read-only snapshots during `wrap`, re-verifies source digests post-build, and opens receipt targets with os.OpenRoot + O_NOFOLLOW + inode verification so any symlink or mid-flight swap fails closed.",
			References:     []string{"CWE-367", "CWE-59"},
			ExitCode:       0,
		},
		"verify-patch": {
			Tool:           "soulcaster",
			Code:           "SOULCASTER_EXPLAIN_VERIFY_PATCH",
			Summary:        "Differential AST security gate detecting secondary vulnerabilities introduced by patches",
			RemediationCmd: "soulcaster verify-patch --base main --head HEAD --json",
			WhyOneLiner:    "Catches AI-generated or rushed patches that fix one bug while introducing a new security flaw.",
			DeepWhy:        "`soulcaster verify-patch` parses base and head ASTs (Go, Python, Rust) across a unified diff or git range to flag dangerous regressions (command injection, disabled TLS checks, unsafe deserialization, auth bypasses) and emits an in-toto Secondary Vulnerability Gate attestation.",
			References:     []string{"OWASP-LLM02", "CWE-78"},
			ExitCode:       0,
		},
		"wrap": {
			Tool:           "soulcaster",
			Code:           "SOULCASTER_EXPLAIN_WRAP",
			Summary:        "Hermetic compiler wrapping with read-only staging and TOCTOU shred protection",
			RemediationCmd: "soulcaster wrap -o bin/app -- go build -o bin/app .",
			WhyOneLiner:    "Snapshots sources into an immutable staging dir, blocks network env leaks, and shreds output if inputs change mid-build.",
			DeepWhy:        "`soulcaster wrap` strips dangerous compiler/linker variables (`GOFLAGS`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`), records `hermeticity_tier` (`netns_isolated`, `go_env_only`, or `unisolated`), and atomically writes `<binary>.intoto.jsonl` (supporting `--dry-run` for previewing paths cleanly).",
			References:     []string{"https://slsa.dev/spec/v1.0/provenance", "CWE-367"},
			ExitCode:       0,
		},
		"verify": {
			Tool:           "soulcaster",
			Code:           "SOULCASTER_EXPLAIN_VERIFY",
			Summary:        "Offline binary and source verification against in-toto DSSE attestations",
			RemediationCmd: "soulcaster verify --public-key release.pub bin/app",
			WhyOneLiner:    "Enforces multi-digest AND verification (SHA-512 + SHA-256), DSSE signatures, and exit 10 on tampering.",
			DeepWhy:        "`soulcaster verify` auto-discovers `<binary>.intoto.jsonl` (or reads stdin via `--attestation -`), displays explicit trust posture (`ML-DSA-87 DSSE`, `WARN: legacy-ed25519`, or `UNSIGNED-DEV`), and optionally re-hashes every workspace source with `--verify-sources`.",
			References:     []string{"CWE-345", "CWE-494"},
			ExitCode:       0,
		},
		"cnsa2": {
			Tool:           "soulcaster",
			Code:           "SOULCASTER_EXPLAIN_CNSA2",
			Summary:        "CNSA 2.0 ML-DSA-87 signatures paired with dual SHA-512 + SHA-256 artifact digests",
			RemediationCmd: "SOULCASTER_CNSA2_STRICT=1 soulcaster verify --public-key release.pub bin/app",
			WhyOneLiner:    "Signs attestations with FIPS 204 ML-DSA-87 DSSE and requires valid SHA-512 digests under strict mode.",
			DeepWhy:        "Soulcaster signs with NIST FIPS 204 ML-DSA-87 and hashes subjects/sources with both SHA-512 and SHA-256. Pass `--cnsa2-strict` (or set `SOULCASTER_CNSA2_STRICT=1`) to fail closed on legacy Ed25519 signatures or SHA-256-only subjects.",
			References:     []string{"FIPS-204", "CNSA-2.0"},
			ExitCode:       0,
		},
	}

	entry, ok := explanations[topic]
	if !ok {
		ffe := &ux.FixForwardError{
			Tool:           "soulcaster",
			Code:           "SOULCASTER_EXPLAIN_UNKNOWN_TOPIC",
			Summary:        fmt.Sprintf("Unknown explain topic %q", topic),
			RemediationCmd: "soulcaster explain receipt --why",
			WhyOneLiner:    "Available topics: receipt, slsa, toctou, verify-patch, wrap, verify, cnsa2.",
			DeepWhy:        "Run `soulcaster explain <topic> --why` with one of: receipt, slsa, toctou, verify-patch, wrap, verify, cnsa2.",
			ExitCode:       1,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return 1
	}

	if err := entry.Render(stdout, asJSON, showWhy); err != nil {
		return 1
	}
	return 0
}
