package main

import (
	"flag"
	"fmt"
	"os"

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
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	command := os.Args[1]

	switch command {
	case "wrap", "run":
		handleWrap(os.Args[2:])
	case "receipt":
		os.Exit(runReceipt(os.Args[2:], os.Stdout, os.Stderr))
	case "explain":
		os.Exit(runExplain(os.Args[2:], os.Stdout, os.Stderr))
	case "policy":
		os.Exit(runPolicy(os.Args[2:]))
	case "verify":
		handleVerify(os.Args[2:])
	case "verify-patch":
		handleVerifyPatch(os.Args[2:])
	case "verify-variant":
		handleVerifyVariant(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Printf(Banner, version.Version)
	case "help", "--help", "-h":
		printUsage()
	default:
		ffe := &ux.FixForwardError{
			Tool:           "soulcaster",
			Code:           "SOULCASTER_UNKNOWN_COMMAND",
			Summary:        fmt.Sprintf("Unknown command %q", command),
			RemediationCmd: "soulcaster --help",
			WhyOneLiner:    "Supported commands: wrap, run, receipt, explain, verify, verify-patch, verify-variant, version.",
			ExitCode:       1,
		}
		_ = ffe.Render(os.Stderr, false, false)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Printf(Banner, version.Version)
	fmt.Println(`
Usage:
  soulcaster <command> [flags]

Commands:
  wrap           Wrap a compiler/build command, capture provenance, and emit in-toto SLSA attestation
  run            Alias for wrap (universal ecosystem runner verb)
  receipt        Generate a portable 100% local in-toto v1.0 / SLSA v1.0 provenance receipt JSONL
  explain        Explain receipt, slsa, toctou, or verify-patch with progressive disclosure (--why)
  verify         Verify binary integrity and hermeticity against an in-toto attestation
  verify-patch   Run differential AST security analysis on a patch/diff and emit SLSA gate attestation
  verify-variant Run anti-patchslop variant mutation analysis and compiler hardening verification
  version        Display Soulcaster version

Run 'soulcaster <command> --help' for details on a specific command.`)
}

func handleWrap(args []string) {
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

	fs := flag.NewFlagSet("wrap", flag.ExitOnError)
	outputBinary := fs.String("output-binary", "", "Explicit path to resulting binary")
	fs.StringVar(outputBinary, "o", "", "Alias for --output-binary")
	attestationPath := fs.String("attestation", "", "Output path for the attestation (default: <binary>.intoto.jsonl)")
	hermetic := fs.Bool("hermetic", true, "Enforce hermetic environment constraints (e.g. GOPROXY=off)")
	sign := fs.Bool("sign", false, "Cryptographically sign attestation as an ML-DSA-87 DSSE envelope (CNSA 2.0)")
	signingKey := fs.String("signing-key", "", "Path or encoded ML-DSA-87 private key (or SOULCASTER_SIGNING_KEY)")
	showWhy := fs.Bool("why", false, "Progressive disclosure of SLSA/TOCTOU details on errors")

	if err := fs.Parse(wrapFlags); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing wrap flags: %v\n", err)
		os.Exit(1)
	}

	if splitIdx == -1 {
		buildCmd = fs.Args()
	}

	if len(buildCmd) == 0 {
		ffe := &ux.FixForwardError{
			Tool:           "soulcaster",
			Code:           "SOULCASTER_WRAP_MISSING_COMMAND",
			Summary:        "No build command specified for hermetic wrapping",
			RemediationCmd: "soulcaster wrap -o bin/app -- go build -o bin/app .",
			WhyOneLiner:    "Soulcaster snapshots inputs before invoking the compiler and verifies post-build TOCTOU integrity.",
			DeepWhy:        "Pass the compiler command after `--` so Soulcaster can stage a read-only source snapshot and emit an in-toto v1.0 / SLSA v1.0 provenance attestation.",
			ExitCode:       1,
		}
		_ = ffe.Render(os.Stderr, false, *showWhy)
		os.Exit(1)
	}

	cfg := wrapper.Config{
		Command:         buildCmd,
		OutputBinary:    *outputBinary,
		AttestationPath: *attestationPath,
		Hermetic:        *hermetic,
		Sign:            *sign,
		SigningKey:      *signingKey,
		Version:         version.Version,
		Stdout:          os.Stdout,
		Stderr:          os.Stderr,
	}

	res, err := wrapper.Wrap(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "\n[ERROR] Soulcaster Wrap Failed: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("\n[SOULCASTER] Build wrapped successfully!\n")
	fmt.Printf("  Target Binary:    %s\n", res.OutputBinary)
	fmt.Printf("  Binary SHA-512:   %s\n", res.OutputDigest)
	fmt.Printf("  Binary SHA-256:   %s\n", res.OutputSHA256)
	fmt.Printf("  Source Files:     %d captured\n", res.SourceFilesCaptured)
	fmt.Printf("  Duration:         %s\n", res.ExecutionDuration)
	fmt.Printf("  Attestation File: %s\n", res.AttestationPath)
	fmt.Printf("  DSSE Signed:      %t\n", res.Signed)
	fmt.Printf("  Hermetic Mode:    %t\n", *hermetic)
}

func handleVerify(args []string) {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	attestationPath := fs.String("attestation", "", "Path to in-toto SLSA attestation file")
	verifySources := fs.Bool("verify-sources", false, "Also verify local source file hashes match attestation")
	publicKey := fs.String("public-key", "", "Path or encoded trusted ML-DSA-87 (or legacy Ed25519) public key (or SOULCASTER_PUBLIC_KEY)")
	allowUnsignedDev := fs.Bool("allow-unsigned-dev", false, "Accept unsigned raw in-toto statements (local development only)")
	cnsa2Strict := fs.Bool("cnsa2-strict", false, "Reject legacy Ed25519 signatures and SHA-256-only subjects (also SOULCASTER_CNSA2_STRICT=1)")
	showWhy := fs.Bool("why", false, "Progressive disclosure of verification failure context")

	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing verify flags: %v\n", err)
		os.Exit(1)
	}

	remaining := fs.Args()
	if len(remaining) == 0 {
		ffe := &ux.FixForwardError{
			Tool:           "soulcaster",
			Code:           "SOULCASTER_VERIFY_MISSING_BINARY",
			Summary:        "Target binary path must be specified for verification",
			RemediationCmd: "soulcaster verify --allow-unsigned-dev --attestation bin/app.intoto.jsonl bin/app",
			WhyOneLiner:    "Soulcaster re-hashes the target binary and compares paired SHA-512 + SHA-256 digests against the recorded in-toto subject.",
			DeepWhy:        "Provide the compiled binary path and either a trusted ML-DSA-87 --public-key (for DSSE-signed attestations, with --cnsa2-strict to reject legacy Ed25519) or --allow-unsigned-dev for local development receipts.",
			ExitCode:       1,
		}
		_ = ffe.Render(os.Stderr, false, *showWhy)
		os.Exit(1)
	}

	binaryPath := remaining[0]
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
		fmt.Fprintf(os.Stderr, "\n[FAIL] %v\n", err)
		if res != nil && res.Message != "" {
			fmt.Fprintf(os.Stderr, "  %s\n", res.Message)
		}
		os.Exit(1)
	}

	fmt.Printf("%s\n", res.Message)
	fmt.Printf("  Binary:           %s\n", res.BinaryPath)
	fmt.Printf("  SHA-512 Digest:   %s\n", res.ActualDigest)
	fmt.Printf("  SHA-256 Digest:   %s\n", res.ActualSHA256)
	fmt.Printf("  Attestation:      %s\n", attest)
	fmt.Printf("  DSSE Signed:      %t\n", res.Signed)
	fmt.Printf("  Source Files:     %d checked\n", res.SourceFilesVerified)
	fmt.Printf("  Hermetic Mode:    %t\n", res.HermeticMode)
}

func handleVerifyPatch(args []string) {
	fs := flag.NewFlagSet("verify-patch", flag.ExitOnError)
	base := fs.String("base", "", "Base file, directory, or git ref")
	head := fs.String("head", "", "Head file, directory, or git ref")
	patchPath := fs.String("patch", "", "Path to unified diff / patch file")
	baseDir := fs.String("base-dir", "", "Base directory path")
	headDir := fs.String("head-dir", "", "Head directory path")
	attestationPath := fs.String("output-attestation", "", "Output path for the in-toto gate attestation")
	fs.StringVar(attestationPath, "o", "", "Alias for --output-attestation")
	jsonOutput := fs.Bool("json", false, "Output machine-readable JSON diagnostic proof")
	strict := fs.Bool("strict", true, "Fail-closed on any secondary vulnerability finding")
	_ = fs.Bool("why", false, "Progressive disclosure of AST security gate context")

	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing verify-patch flags: %v\n", err)
		os.Exit(1)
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
		fmt.Fprintf(os.Stderr, "[ERROR] Soulcaster verify-patch failed: %v\n", err)
		os.Exit(1)
	}

	if *jsonOutput {
		fmt.Println(res.DiagnosticJSON)
	} else {
		fmt.Print(res.Summary)
		if res.Passed && res.AttestationPath != "" {
			fmt.Printf("  Attestation Emitted: %s\n", res.AttestationPath)
			fmt.Printf("  Predicate Type:      %s\n", intoto.SecondaryVulnerabilityGatePredicateTypeV1)
		}
	}

	if !res.Passed {
		os.Exit(1)
	}
}
