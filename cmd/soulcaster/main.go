//go:debug tlskex=no256ecc

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	"github.com/bonjoski/soulcaster/pkg/epvp"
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

func isPolicyExemptCommand(args []string) bool {
	if len(args) == 0 {
		return false
	}
	cmd := args[0]
	var sub string
	if len(args) > 1 {
		sub = args[1]
	}
	switch cmd {
	case "help", "-h", "-help", "--help", "version", "-v", "-version", "--version", "doctor":
		return true
	case "policy":
		return sub == "manifest" || sub == "validate" || sub == "help" || sub == "-h" || sub == "-help" || sub == "--help"
	}
	if len(args) == 2 && (sub == "-h" || sub == "-help" || sub == "--help") {
		switch cmd {
		case "wrap", "run", "receipt", "inspect", "verify", "verify-patch", "verify-variant", "explain", "completion":
			return true
		}
	}
	return false
}

func renderInvalidPolicyError(args []string, stderr io.Writer, pErr error) int {
	field := "$"
	var pe *epvp.PolicyError
	if errors.As(pErr, &pe) && pe.Field != "" {
		field = pe.Field
	}
	ffe := &ux.FixForwardError{
		Tool:           "soulcaster",
		Code:           "SOULCASTER_POLICY_INVALID",
		EnvVar:         epvp.PolicyEnvVar,
		Field:          field,
		Summary:        ux.SanitizeSingleLine(pErr.Error()),
		RemediationCmd: "soulcaster policy validate --stdin",
		WhyOneLiner:    "BONJOSKI_POLICY_SOULCASTER failed fail-closed PPMS v1 schema validation at startup.",
		ExitCode:       ux.ExitPolicyDeny,
	}
	_ = ffe.Render(stderr, resolveJSONFlag(args, defaultJSONOutput()), resolveBoolFlag(args, "why"))
	return ux.ExitPolicyDeny
}

func renderPolicyBlockError(stderr io.Writer, code string, pErr error, why string, asJSON, showWhy bool) int {
	field := "$"
	var pe *epvp.PolicyError
	if errors.As(pErr, &pe) && pe.Field != "" {
		field = pe.Field
	}
	ffe := &ux.FixForwardError{
		Tool:           "soulcaster",
		Code:           code,
		EnvVar:         epvp.PolicyEnvVar,
		Field:          field,
		Summary:        ux.SanitizeSingleLine(pErr.Error()),
		RemediationCmd: "soulcaster policy validate --stdin",
		WhyOneLiner:    why,
		ExitCode:       ux.ExitPolicyDeny,
	}
	_ = ffe.Render(stderr, asJSON, showWhy)
	return ux.ExitPolicyDeny
}

func startupPolicyPreflight(args []string, stderr io.Writer) (epvp.Policy, bool, int) {
	if isPolicyExemptCommand(args) {
		return epvp.DefaultPolicy(), false, 0
	}
	pol, active, pErr := epvp.LoadFromEnv()
	if pErr != nil {
		return epvp.Policy{}, false, renderInvalidPolicyError(args, stderr, pErr)
	}
	return pol, active, 0
}

func runCLI(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return ux.ExitOK
	}
	epvpPol, epvpActive, preCode := startupPolicyPreflight(args, stderr)
	if preCode != 0 {
		return preCode
	}

	command := args[0]
	rest := args[1:]

	switch command {
	case "wrap", "run":
		return runWrapWithPolicy(rest, stdout, stderr, epvpPol, epvpActive)
	case "receipt":
		return runReceipt(rest, stdout, stderr)
	case "inspect":
		return runInspect(rest, stdin, stdout, stderr)
	case "doctor":
		return runDoctor(rest, stdout, stderr)
	case "completion":
		return runCompletion(rest, stdout, stderr)
	case "explain":
		return runExplain(rest, stdout, stderr)
	case "policy":
		return runPolicyIO(rest, stdin, stdout, stderr)
	case "verify":
		return runVerifyWithPolicy(rest, stdin, stdout, stderr, epvpPol, epvpActive)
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
			WhyOneLiner:    "Supported commands: wrap, run, receipt, inspect, verify, verify-patch, verify-variant, doctor, policy, explain, completion, version.",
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

Build & Attest (Mutating — wrap shreds tampered binaries on TOCTOU violation):
  wrap            Wrap a compiler/build command, capture provenance, and emit in-toto SLSA attestation [--dry-run]
  run             Alias for wrap (universal ecosystem runner verb)
  receipt         Generate a portable 100% local in-toto v1.0 / SLSA v1.0 provenance receipt JSONL

Verify & Security Gates (Read-Only):
  verify          Verify binary integrity and hermeticity against an in-toto attestation [--attestation <jsonl|->]
  inspect         Inspect an attestation JSONL offline without verifying against a live binary
  verify-patch    Run differential AST security analysis on a patch/diff and emit SLSA gate attestation
  verify-variant  Run anti-patchslop variant mutation analysis and compiler hardening verification
  policy          Inspect or validate PPMS/EPVP policy manifests (manifest, validate)

Diagnose & Help (Read-Only):
  doctor          Check compiler toolchains, key env readiness, CNSA 2.0 posture, and OS isolation [--json]
  explain         Explain receipt, slsa, toctou, verify-patch, wrap, verify, or cnsa2 (--why)
  completion      Generate shell completion scripts (bash, zsh, fish)
  version         Display Soulcaster version and build provenance [--json]

Start Here:
  1. soulcaster doctor
  2. soulcaster wrap -o bin/app -- go build -o bin/app .
  3. soulcaster verify --allow-unsigned-dev bin/app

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
	pol, active, code := startupPolicyPreflight(append([]string{"wrap"}, args...), stderr)
	if code != 0 {
		return code
	}
	return runWrapWithPolicy(args, stdout, stderr, pol, active)
}

func runWrapWithPolicy(args []string, stdout, stderr io.Writer, epvpPol epvp.Policy, epvpActive bool) int {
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
	dryRun := fs.Bool("dry-run", false, "Preview planned hermeticity tier and output paths without executing compiler")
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

	if epvpActive {
		pinnedCompiler, cErr := epvpPol.ResolveAllowedCompiler(buildCmd[0])
		if cErr != nil {
			return renderPolicyBlockError(stderr, "SOULCASTER_POLICY_COMPILER_BLOCKED", cErr, "BONJOSKI_POLICY_SOULCASTER allowed_compilers restricts trusted compiler binaries.", *asJSON, *showWhy)
		}
		buildCmd = append([]string{pinnedCompiler}, buildCmd[1:]...)
		if hErr := epvpPol.CheckHermeticMode(*hermetic); hErr != nil {
			return renderPolicyBlockError(stderr, "SOULCASTER_POLICY_HERMETIC_REQUIRED", hErr, "BONJOSKI_POLICY_SOULCASTER requires hermetic builds.", *asJSON, *showWhy)
		}
		if sErr := epvpPol.CheckSigningPolicy(*sign); sErr != nil {
			return renderPolicyBlockError(stderr, "SOULCASTER_POLICY_SIGNING_REQUIRED", sErr, "BONJOSKI_POLICY_SOULCASTER SLSA_BUILD_LEVEL_4 requires --sign.", *asJSON, *showWhy)
		}
	}

	if *dryRun {
		if err := wrapper.ValidateCompilerArgs(buildCmd); err != nil {
			ffe := &ux.FixForwardError{
				Tool:           "soulcaster",
				Code:           "SOULCASTER_WRAP_BLOCKED_ARGS",
				Summary:        fmt.Sprintf("Blocked compiler argument in --dry-run: %v", err),
				RemediationCmd: "soulcaster explain wrap --why",
				WhyOneLiner:    "Soulcaster blocks compiler plugin/overlay injection flags (-toolexec, -overlay, -fplugin).",
				ExitCode:       ux.ExitGeneralErr,
				ExplainTopic:   "wrap",
			}
			_ = ffe.Render(stderr, *asJSON, *showWhy)
			return ux.ExitGeneralErr
		}
		plannedOut := *outputBinary
		if plannedOut == "" {
			plannedOut = wrapper.DetectOutputBinary(buildCmd)
		}
		plannedAttest := *attestationPath
		if plannedAttest == "" && plannedOut != "" {
			plannedAttest = plannedOut + ".intoto.jsonl"
		}
		tier := intoto.HermeticityTierUnisolated
		if *hermetic {
			tier = intoto.HermeticityTierGoEnvOnly
		}
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetEscapeHTML(false)
			_ = enc.Encode(map[string]any{
				"status":           "dry_run",
				"dry_run":          true,
				"command":          buildCmd,
				"output_binary":    plannedOut,
				"attestation_path": plannedAttest,
				"signed":           *sign,
				"hermetic_mode":    *hermetic,
				"hermeticity_tier": tier,
			})
			return ux.ExitOK
		}
		if !*quiet {
			_, _ = fmt.Fprintf(stdout, "[DRY-RUN] Soulcaster wrap plan (tier=%s, hermetic=%t, sign=%t)\n", tier, *hermetic, *sign)
			_, _ = fmt.Fprintf(stdout, "  Command:          %s\n", strings.Join(buildCmd, " "))
			if plannedOut != "" {
				_, _ = fmt.Fprintf(stdout, "  Output Binary:    %s\n", plannedOut)
			}
			if plannedAttest != "" {
				_, _ = fmt.Fprintf(stdout, "  Attestation File: %s\n", plannedAttest)
			}
		}
		return ux.ExitOK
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
		StripHostPaths:  epvpActive && epvpPol.StripHostPaths,
		Sign:            *sign,
		SigningKey:      *signingKey,
		Version:         version.Version,
		Stdout:          childStdout,
		Stderr:          stderr,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	res, err := wrapper.WrapContext(ctx, cfg)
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

func runVerify(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	pol, active, code := startupPolicyPreflight(append([]string{"verify"}, args...), stderr)
	if code != 0 {
		return code
	}
	return runVerifyWithPolicy(args, stdin, stdout, stderr, pol, active)
}

func runVerifyWithPolicy(args []string, stdin io.Reader, stdout, stderr io.Writer, epvpPol epvp.Policy, epvpActive bool) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	attestationPath := fs.String("attestation", "", "Path to in-toto SLSA attestation file (or '-' for stdin)")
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

	if epvpActive {
		if uErr := epvpPol.CheckVerifyUnsignedAllowed(*allowUnsignedDev); uErr != nil {
			return renderPolicyBlockError(stderr, "SOULCASTER_POLICY_UNSIGNED_DENIED", uErr, "BONJOSKI_POLICY_SOULCASTER SLSA_BUILD_LEVEL_4 forbids --allow-unsigned-dev.", *asJSON, *showWhy)
		}
	}

	attest := *attestationPath
	if attest == "" {
		attest = binaryPath + ".intoto.jsonl"
	}

	var attestData []byte
	fromStdin := attest == "-"
	if fromStdin {
		var rerr error
		attestData, rerr = readAttestationBounded("-", stdin)
		if rerr != nil {
			ffe := &ux.FixForwardError{
				Tool:           "soulcaster",
				Code:           "SOULCASTER_VERIFY_READ_ERROR",
				Summary:        fmt.Sprintf("Failed reading attestation from stdin: %v", rerr),
				RemediationCmd: "soulcaster verify --attestation bin/app.intoto.jsonl bin/app",
				ExitCode:       ux.ExitGeneralErr,
			}
			_ = ffe.Render(stderr, *asJSON, *showWhy)
			return ux.ExitGeneralErr
		}
		if len(attestData) == 0 {
			ffe := &ux.FixForwardError{
				Tool:           "soulcaster",
				Code:           "SOULCASTER_VERIFY_EMPTY_STDIN",
				Summary:        "Empty attestation received on stdin ('-')",
				RemediationCmd: "cat bin/app.intoto.jsonl | soulcaster verify --attestation - bin/app",
				ExitCode:       ux.ExitUsageErr,
			}
			_ = ffe.Render(stderr, *asJSON, *showWhy)
			return ux.ExitUsageErr
		}
	}

	opts := verifier.Options{
		AttestationPath:      attest,
		AttestationFromStdin: fromStdin,
		AttestationData:      attestData,
		BinaryPath:           binaryPath,
		VerifySources:        *verifySources,
		PublicKey:            *publicKey,
		AllowUnsignedDev:     *allowUnsignedDev,
		CNSA2Strict:          *cnsa2Strict,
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

	cryptoBanner := "UNSIGNED-DEV"
	if res.Signed {
		switch res.KeyAlgorithm {
		case "Ed25519":
			cryptoBanner = "WARN: legacy-ed25519"
		case "ML-DSA-87", "":
			cryptoBanner = "ML-DSA-87 DSSE"
		default:
			cryptoBanner = res.KeyAlgorithm
		}
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(map[string]any{
			"passed":                res.Passed,
			"signed":                res.Signed,
			"crypto_banner":         cryptoBanner,
			"key_algorithm":         res.KeyAlgorithm,
			"verified_key_id":       res.VerifiedKeyID,
			"binary_path":           res.BinaryPath,
			"attestation_path":      attest,
			"sha512":                res.ActualDigest,
			"sha256":                res.ActualSHA256,
			"sources_verified":      *verifySources,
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
	_, _ = fmt.Fprintf(stdout, "  Trust Posture:    %s\n", cryptoBanner)
	_, _ = fmt.Fprintf(stdout, "  Binary:           %s\n", res.BinaryPath)
	_, _ = fmt.Fprintf(stdout, "  SHA-512 Digest:   %s\n", res.ActualDigest)
	_, _ = fmt.Fprintf(stdout, "  SHA-256 Digest:   %s\n", res.ActualSHA256)
	_, _ = fmt.Fprintf(stdout, "  Attestation:      %s\n", attest)
	_, _ = fmt.Fprintf(stdout, "  DSSE Signed:      %t\n", res.Signed)
	_, _ = fmt.Fprintf(stdout, "  Source Files:     %d checked (sources_verified=%t)\n", res.SourceFilesVerified, *verifySources)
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

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	res, err := verifier.VerifyPatchContext(ctx, opts)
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
