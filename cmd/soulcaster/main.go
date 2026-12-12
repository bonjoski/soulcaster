package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/bonjoski/soulcaster/pkg/intoto"
	"github.com/bonjoski/soulcaster/pkg/ux"
	"github.com/bonjoski/soulcaster/pkg/verifier"
	"github.com/bonjoski/soulcaster/pkg/version"
	"github.com/bonjoski/soulcaster/pkg/wrapper"
)

const (
	Banner = "Soulcaster %s — Runtime Hermetic Compiler Attestation\n"
)

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func runCLI(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return ux.ExitOK
	}

	command := args[0]
	rest := args[1:]

	switch command {
	case "wrap", "run":
		return runWrap(rest, stdout, stderr)
	case "receipt":
		return runReceipt(rest, stdout, stderr)
	case "explain":
		return runExplain(rest, stdout, stderr)
	case "policy":
		return runPolicyIO(rest, stdin, stdout, stderr)
	case "verify":
		return runVerify(rest, stdout, stderr)
	case "verify-patch":
		return runVerifyPatch(rest, stdout, stderr)
	case "verify-variant":
		return runVerifyVariant(rest, stdout, stderr)
	case "version", "--version", "-v":
		return runVersion(rest, stdout, stderr)
	case "help", "--help", "-h":
		printUsage(stdout)
		return ux.ExitOK
	default:
		asJSON := resolveJSONFlag(args, defaultJSONOutput())
		showWhy := resolveBoolFlag(args, "why")
		if strings.HasPrefix(command, "-") {
			ffe := &ux.FixForwardError{
				Tool:           "soulcaster",
				Code:           "SOULCASTER_UNKNOWN_FLAG",
				Summary:        fmt.Sprintf("Unknown flag %q", command),
				RemediationCmd: "soulcaster --help",
				WhyOneLiner:    "Place subcommand flags after the command name (e.g. `soulcaster verify --json <binary>`).",
				ExitCode:       ux.ExitUsageErr,
			}
			_ = ffe.Render(stderr, asJSON, showWhy)
			return ux.ExitUsageErr
		}
		ffe := &ux.FixForwardError{
			Tool:           "soulcaster",
			Code:           "SOULCASTER_UNKNOWN_COMMAND",
			Summary:        fmt.Sprintf("Unknown command %q", command),
			RemediationCmd: "soulcaster --help",
			WhyOneLiner:    "Supported commands: wrap, run, receipt, verify, verify-patch, verify-variant, policy, explain, version.",
			ExitCode:       ux.ExitUsageErr,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return ux.ExitUsageErr
	}
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintf(w, Banner, version.Version)
	_, _ = fmt.Fprintln(w, `
Usage:
  soulcaster <command> [flags]

Build & Attest:
  wrap            Wrap a compiler/build command, capture provenance, and emit in-toto SLSA attestation
  run             Alias for wrap (universal ecosystem runner verb)
  receipt         Generate a portable 100% local in-toto v1.0 / SLSA v1.0 provenance receipt JSONL

Verify & Security Gates:
  verify          Verify binary integrity and hermeticity against an in-toto attestation
  verify-patch    Run differential AST security analysis on a patch/diff and emit SLSA gate attestation
  verify-variant  Run anti-patchslop variant mutation analysis and compiler hardening verification
  policy          Inspect or validate PPMS/EPVP policy manifests (manifest, validate)

Diagnostics & Help:
  explain         Explain receipt, slsa, toctou, or verify-patch with progressive disclosure (--why)
  version         Display Soulcaster version and build provenance [--json]

Exit Codes:
  0  ok | 1  build/runtime error | 2  usage/flag error | 10  signature/tamper/policy denial

Run 'soulcaster <command> --help' for details on a specific command.`)
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	asJSON := fs.Bool("json", defaultJSONOutput(), "Output version provenance as JSON")
	quiet := fs.Bool("quiet", false, "Print bare version string")
	fs.BoolVar(quiet, "q", false, "Alias for --quiet")
	showWhy := fs.Bool("why", false, "Show deep explanation on error")

	if code, ok := parseSoulcasterFlags(fs, args, stdout, stderr, "Usage: soulcaster version [--json] [-q|--quiet]", "SOULCASTER_VERSION_FLAGS", "soulcaster version --json"); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return renderUsageErr(stderr, "SOULCASTER_VERSION_ARGS", fmt.Sprintf("unexpected argument %q", fs.Arg(0)), "soulcaster version [--json]", *asJSON, *showWhy)
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(map[string]string{
			"tool":       "soulcaster",
			"version":    version.Version,
			"commit":     buildCommit(),
			"go_version": runtime.Version(),
			"os_arch":    runtime.GOOS + "/" + runtime.GOARCH,
		})
		return ux.ExitOK
	}
	if *quiet {
		_, _ = fmt.Fprintln(stdout, version.Version)
		return ux.ExitOK
	}
	_, _ = fmt.Fprintf(stdout, Banner, version.Version)
	return ux.ExitOK
}

func runWrap(args []string, stdout, stderr io.Writer) int {
	splitIdx := -1
	for i, arg := range args {
		if arg == "--" {
			splitIdx = i
			break
		}
	}

	var wrapFlags []string
	var buildCmd []string

	if splitIdx != -1 {
		wrapFlags = args[:splitIdx]
		buildCmd = args[splitIdx+1:]
	} else {
		wrapFlags = args
	}

	fs := flag.NewFlagSet("wrap", flag.ContinueOnError)
	outputBinary := fs.String("output-binary", "", "Explicit path to resulting binary")
	fs.StringVar(outputBinary, "o", "", "Alias for --output-binary")
	attestationPath := fs.String("attestation", "", "Output path for the attestation (default: <binary>.intoto.jsonl)")
	hermetic := fs.Bool("hermetic", true, "Enforce hermetic environment constraints (e.g. GOPROXY=off)")
	sign := fs.Bool("sign", false, "Cryptographically sign attestation as an ML-DSA-87 DSSE envelope (CNSA 2.0)")
	signingKey := fs.String("signing-key", "", "Path or encoded ML-DSA-87 private key (or SOULCASTER_SIGNING_KEY)")
	asJSON := fs.Bool("json", defaultJSONOutput(), "Emit structured JSON provenance summary to stdout")
	quiet := fs.Bool("quiet", false, "Suppress non-error summary output")
	fs.BoolVar(quiet, "q", false, "Alias for --quiet")
	showWhy := fs.Bool("why", false, "Progressive disclosure of SLSA/TOCTOU details on errors")

	if code, ok := parseSoulcasterFlags(fs, wrapFlags, stdout, stderr, "Usage: soulcaster wrap [flags] -- <build-command> [args...]", "SOULCASTER_WRAP_FLAGS", "soulcaster wrap -o bin/app -- go build -o bin/app ."); !ok {
		return code
	}

	if splitIdx == -1 {
		buildCmd = fs.Args()
	} else if fs.NArg() > 0 {
		return renderUsageErr(stderr, "SOULCASTER_WRAP_ARGS", fmt.Sprintf("unexpected argument %q before '--'", fs.Arg(0)), "soulcaster wrap [flags] -- <build-command> [args...]", *asJSON, *showWhy)
	}

	if len(buildCmd) == 0 {
		ffe := &ux.FixForwardError{
			Tool:           "soulcaster",
			Code:           "SOULCASTER_WRAP_MISSING_COMMAND",
			Summary:        "No build command specified for hermetic wrapping",
			RemediationCmd: "soulcaster wrap -o bin/app -- go build -o bin/app .",
			WhyOneLiner:    "Soulcaster snapshots inputs before invoking the compiler and verifies post-build TOCTOU integrity.",
			DeepWhy:        "Pass the compiler command after `--` so Soulcaster can stage a read-only source snapshot and emit an in-toto v1.0 / SLSA v1.0 provenance attestation.",
			ExitCode:       ux.ExitUsageErr,
			ExplainTopic:   "slsa",
		}
		_ = ffe.Render(stderr, *asJSON, *showWhy)
		return ux.ExitUsageErr
	}

	childStdout := stdout
	if *asJSON {
		// Keep stdout strictly reserved for the JSON summary envelope.
		childStdout = stderr
	}

	cfg := wrapper.Config{
		Command:         buildCmd,
		OutputBinary:    *outputBinary,
		AttestationPath: *attestationPath,
		Hermetic:        *hermetic,
		Sign:            *sign,
		SigningKey:      *signingKey,
		Version:         version.Version,
		Stdout:          childStdout,
		Stderr:          stderr,
	}

	res, err := wrapper.Wrap(cfg)
	if err != nil {
		ffe := &ux.FixForwardError{
			Tool:           "soulcaster",
			Code:           "SOULCASTER_WRAP_FAILED",
			Summary:        fmt.Sprintf("Soulcaster wrap failed: %v", err),
			RemediationCmd: "soulcaster explain toctou --why",
			WhyOneLiner:    "Build execution, compiler argument policy, or post-build TOCTOU integrity verification failed.",
			ExitCode:       ux.ExitGeneralErr,
			ExplainTopic:   "toctou",
		}
		_ = ffe.Render(stderr, *asJSON, *showWhy)
		return ux.ExitGeneralErr
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(map[string]any{
			"status":                "ok",
			"output_binary":         res.OutputBinary,
			"sha512":                res.OutputDigest,
			"sha256":                res.OutputSHA256,
			"source_files_captured": res.SourceFilesCaptured,
			"duration_ms":           res.ExecutionDuration.Milliseconds(),
			"attestation_path":      res.AttestationPath,
			"signed":                res.Signed,
			"key_id":                res.KeyID,
			"hermetic_mode":         *hermetic,
			"hermeticity_tier":      res.HermeticityTier,
		})
		return ux.ExitOK
	}

	if *quiet {
		return ux.ExitOK
	}

	_, _ = fmt.Fprintf(stdout, "\n[SOULCASTER] Build wrapped successfully!\n")
	_, _ = fmt.Fprintf(stdout, "  Target Binary:    %s\n", res.OutputBinary)
	_, _ = fmt.Fprintf(stdout, "  Binary SHA-512:   %s\n", res.OutputDigest)
	_, _ = fmt.Fprintf(stdout, "  Binary SHA-256:   %s\n", res.OutputSHA256)
	_, _ = fmt.Fprintf(stdout, "  Source Files:     %d captured\n", res.SourceFilesCaptured)
	_, _ = fmt.Fprintf(stdout, "  Duration:         %s\n", res.ExecutionDuration)
	_, _ = fmt.Fprintf(stdout, "  Attestation File: %s\n", res.AttestationPath)
	_, _ = fmt.Fprintf(stdout, "  DSSE Signed:      %t\n", res.Signed)
	_, _ = fmt.Fprintf(stdout, "  Hermetic Mode:    %t\n", *hermetic)
	_, _ = fmt.Fprintf(stdout, "  Hermeticity Tier: %s\n", res.HermeticityTier)
	return ux.ExitOK
}

func runVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	attestationPath := fs.String("attestation", "", "Path to in-toto SLSA attestation file")
	verifySources := fs.Bool("verify-sources", false, "Also verify local source file hashes match attestation")
	publicKey := fs.String("public-key", "", "Path or encoded trusted ML-DSA-87 (or legacy Ed25519) public key (or SOULCASTER_PUBLIC_KEY)")
	allowUnsignedDev := fs.Bool("allow-unsigned-dev", false, "Accept unsigned raw in-toto statements (local development only)")
	cnsa2Strict := fs.Bool("cnsa2-strict", false, "Reject legacy Ed25519 signatures and SHA-256-only subjects (also SOULCASTER_CNSA2_STRICT=1)")
	asJSON := fs.Bool("json", defaultJSONOutput(), "Emit structured JSON verification verdict to stdout")
	quiet := fs.Bool("quiet", false, "Suppress non-error verification output")
	fs.BoolVar(quiet, "q", false, "Alias for --quiet")
	showWhy := fs.Bool("why", false, "Progressive disclosure of verification failure context")

	var leadingPos string
	flagArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		leadingPos = args[0]
		flagArgs = args[1:]
	}

	if code, ok := parseSoulcasterFlags(fs, flagArgs, stdout, stderr, "Usage: soulcaster verify [flags] <binary>", "SOULCASTER_VERIFY_FLAGS", "soulcaster verify --allow-unsigned-dev --attestation bin/app.intoto.jsonl bin/app"); !ok {
		return code
	}

	remaining := fs.Args()
	if leadingPos != "" && len(remaining) > 0 {
		return renderUsageErr(stderr, "SOULCASTER_VERIFY_ARGS", fmt.Sprintf("unexpected extra argument %q", remaining[0]), "soulcaster verify [flags] <binary>", *asJSON, *showWhy)
	}
	if leadingPos == "" && len(remaining) > 1 {
		return renderUsageErr(stderr, "SOULCASTER_VERIFY_ARGS", fmt.Sprintf("unexpected extra argument %q", remaining[1]), "soulcaster verify [flags] <binary>", *asJSON, *showWhy)
	}
	binaryPath := leadingPos
	if binaryPath == "" && len(remaining) == 1 {
		binaryPath = remaining[0]
	}

	if binaryPath == "" {
		ffe := &ux.FixForwardError{
			Tool:           "soulcaster",
			Code:           "SOULCASTER_VERIFY_MISSING_BINARY",
			Summary:        "Target binary path must be specified for verification",
			RemediationCmd: "soulcaster verify --allow-unsigned-dev --attestation bin/app.intoto.jsonl bin/app",
			WhyOneLiner:    "Soulcaster re-hashes the target binary and compares paired SHA-512 + SHA-256 digests against the recorded in-toto subject.",
			DeepWhy:        "Provide the compiled binary path and either a trusted ML-DSA-87 --public-key (for DSSE-signed attestations, with --cnsa2-strict to reject legacy Ed25519) or --allow-unsigned-dev for local development receipts.",
			ExitCode:       ux.ExitUsageErr,
			ExplainTopic:   "slsa",
		}
		_ = ffe.Render(stderr, *asJSON, *showWhy)
		return ux.ExitUsageErr
	}

	attest := *attestationPath
	if attest == "" {
		attest = binaryPath + ".intoto.jsonl"
	}

	opts := verifier.Options{
		AttestationPath:  attest,
		BinaryPath:       binaryPath,
		VerifySources:    *verifySources,
		PublicKey:        *publicKey,
		AllowUnsignedDev: *allowUnsignedDev,
		CNSA2Strict:      *cnsa2Strict,
	}

	res, err := verifier.Verify(opts)
	if err != nil {
		summary := err.Error()
		if res != nil && res.Message != "" {
			summary = res.Message
		}
		ffe := &ux.FixForwardError{
			Tool:           "soulcaster",
			Code:           "SOULCASTER_VERIFY_FAILED",
			Summary:        summary,
			RemediationCmd: "soulcaster explain slsa --why",
			WhyOneLiner:    "Attestation cryptographic signature, CNSA 2.0 policy, or paired SHA-512/SHA-256 integrity check failed.",
			ExitCode:       ux.ExitPolicyDeny,
			ExplainTopic:   "slsa",
		}
		_ = ffe.Render(stderr, *asJSON, *showWhy)
		return ux.ExitPolicyDeny
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(map[string]any{
			"passed":                res.Passed,
			"signed":                res.Signed,
			"verified_key_id":       res.VerifiedKeyID,
			"binary_path":           res.BinaryPath,
			"attestation_path":      attest,
			"sha512":                res.ActualDigest,
			"sha256":                res.ActualSHA256,
			"source_files_verified": res.SourceFilesVerified,
			"hermetic_mode":         res.HermeticMode,
			"hermeticity_tier":      res.HermeticityTier,
			"message":               res.Message,
		})
		return ux.ExitOK
	}

	if *quiet {
		return ux.ExitOK
	}

	_, _ = fmt.Fprintf(stdout, "%s\n", res.Message)
	_, _ = fmt.Fprintf(stdout, "  Binary:           %s\n", res.BinaryPath)
	_, _ = fmt.Fprintf(stdout, "  SHA-512 Digest:   %s\n", res.ActualDigest)
	_, _ = fmt.Fprintf(stdout, "  SHA-256 Digest:   %s\n", res.ActualSHA256)
	_, _ = fmt.Fprintf(stdout, "  Attestation:      %s\n", attest)
	_, _ = fmt.Fprintf(stdout, "  DSSE Signed:      %t\n", res.Signed)
	_, _ = fmt.Fprintf(stdout, "  Source Files:     %d checked\n", res.SourceFilesVerified)
	_, _ = fmt.Fprintf(stdout, "  Hermetic Mode:    %t\n", res.HermeticMode)
	_, _ = fmt.Fprintf(stdout, "  Hermeticity Tier: %s\n", res.HermeticityTier)
	return ux.ExitOK
}

func runVerifyPatch(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-patch", flag.ContinueOnError)
	base := fs.String("base", "", "Base file, directory, or git ref")
	head := fs.String("head", "", "Head file, directory, or git ref")
	patchPath := fs.String("patch", "", "Path to unified diff / patch file")
	baseDir := fs.String("base-dir", "", "Base directory path")
	headDir := fs.String("head-dir", "", "Head directory path")
	attestationPath := fs.String("output-attestation", "", "Output path for the in-toto gate attestation")
	fs.StringVar(attestationPath, "o", "", "Alias for --output-attestation")
	jsonOutput := fs.Bool("json", defaultJSONOutput(), "Output machine-readable JSON diagnostic proof")
	strict := fs.Bool("strict", true, "Fail-closed on any secondary vulnerability finding")
	quiet := fs.Bool("quiet", false, "Suppress non-error text output")
	fs.BoolVar(quiet, "q", false, "Alias for --quiet")
	showWhy := fs.Bool("why", false, "Progressive disclosure of AST security gate context")

	if code, ok := parseSoulcasterFlags(fs, args, stdout, stderr, "Usage: soulcaster verify-patch [--base <ref|path> --head <ref|path> | --patch <diff>] [--strict] [--json]", "SOULCASTER_VERIFY_PATCH_FLAGS", "soulcaster verify-patch --base main --head HEAD --json"); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return renderUsageErr(stderr, "SOULCASTER_VERIFY_PATCH_ARGS", fmt.Sprintf("unexpected argument %q", fs.Arg(0)), "soulcaster verify-patch --help", *jsonOutput, *showWhy)
	}

	opts := verifier.PatchVerificationOptions{
		BaseRef:         *base,
		HeadRef:         *head,
		PatchPath:       *patchPath,
		BaseDir:         *baseDir,
		HeadDir:         *headDir,
		AttestationPath: *attestationPath,
		Strict:          *strict,
	}

	if *base != "" && *head != "" && *baseDir == "" && *headDir == "" {
		if fiBase, err := os.Stat(*base); err == nil && !fiBase.IsDir() {
			opts.BaseFile = *base
			opts.HeadFile = *head
			opts.BaseRef = ""
			opts.HeadRef = ""
		} else if fiBase, err := os.Stat(*base); err == nil && fiBase.IsDir() {
			opts.BaseDir = *base
			opts.HeadDir = *head
			opts.BaseRef = ""
			opts.HeadRef = ""
		}
	}

	res, err := verifier.VerifyPatch(opts)
	if err != nil {
		ffe := &ux.FixForwardError{
			Tool:           "soulcaster",
			Code:           "SOULCASTER_VERIFY_PATCH_ERROR",
			Summary:        fmt.Sprintf("Soulcaster verify-patch failed: %v", err),
			RemediationCmd: "soulcaster explain verify-patch --why",
			WhyOneLiner:    "Provide valid --base/--head paths, git refs, or a --patch unified diff file.",
			ExitCode:       ux.ExitGeneralErr,
			ExplainTopic:   "verify-patch",
		}
		_ = ffe.Render(stderr, *jsonOutput, *showWhy)
		return ux.ExitGeneralErr
	}

	if *jsonOutput {
		_, _ = fmt.Fprintln(stdout, res.DiagnosticJSON)
	} else if !*quiet {
		_, _ = fmt.Fprint(stdout, res.Summary)
		if res.Passed && res.AttestationPath != "" {
			_, _ = fmt.Fprintf(stdout, "  Attestation Emitted: %s\n", res.AttestationPath)
			_, _ = fmt.Fprintf(stdout, "  Predicate Type:      %s\n", intoto.SecondaryVulnerabilityGatePredicateTypeV1)
		}
	}

	if !res.Passed {
		return ux.ExitPolicyDeny
	}
	return ux.ExitOK
}
