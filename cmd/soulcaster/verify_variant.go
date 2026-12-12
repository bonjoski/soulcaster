package main

import (
	"flag"
	"fmt"
	"io"

	"github.com/bonjoski/soulcaster/pkg/intoto"
	"github.com/bonjoski/soulcaster/pkg/ux"
	"github.com/bonjoski/soulcaster/pkg/verifier"
)

func runVerifyVariant(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-variant", flag.ContinueOnError)
	diffPath := fs.String("diff", "", "Path to patch diff file to inspect")
	targetBinary := fs.String("target-binary", "", "Optional compiled binary to check for hardening flags")
	testCmd := fs.String("test-cmd", "", "Command to execute test/variant suite")
	attestationPath := fs.String("output-attestation", "", "Output path for the in-toto gate attestation")
	fs.StringVar(attestationPath, "o", "", "Alias for --output-attestation")
	jsonOutput := fs.Bool("json", defaultJSONOutput(), "Output machine-readable JSON diagnostic proof")
	quiet := fs.Bool("quiet", false, "Suppress non-error text output")
	fs.BoolVar(quiet, "q", false, "Alias for --quiet")
	showWhy := fs.Bool("why", false, "Show deep explanation on error")

	if code, ok := parseSoulcasterFlags(fs, args, stdout, stderr, "Usage: soulcaster verify-variant --diff <patch.diff> [--target-binary <binary>] [--test-cmd <cmd>] [--json]", "SOULCASTER_VERIFY_VARIANT_FLAGS", "soulcaster verify-variant --diff patch.diff"); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return renderUsageErr(stderr, "SOULCASTER_VERIFY_VARIANT_ARGS", fmt.Sprintf("unexpected argument %q", fs.Arg(0)), "soulcaster verify-variant --diff <patch.diff>", *jsonOutput, *showWhy)
	}

	if *diffPath == "" {
		return renderUsageErr(stderr, "SOULCASTER_VERIFY_VARIANT_MISSING_DIFF", "--diff flag is required", "soulcaster verify-variant --diff <patch.diff>", *jsonOutput, *showWhy)
	}

	opts := verifier.VariantVerificationOptions{
		DiffPath:        *diffPath,
		TargetBinary:    *targetBinary,
		TestCmd:         *testCmd,
		AttestationPath: *attestationPath,
	}

	res, err := verifier.VerifyVariant(opts)
	if err != nil {
		ffe := &ux.FixForwardError{
			Tool:           "soulcaster",
			Code:           "SOULCASTER_VERIFY_VARIANT_ERROR",
			Summary:        fmt.Sprintf("Soulcaster verify-variant failed: %v", err),
			RemediationCmd: "soulcaster verify-variant --help",
			WhyOneLiner:    "Verify diff path, target binary, and variant test command inputs.",
			ExitCode:       ux.ExitGeneralErr,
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
			_, _ = fmt.Fprintf(stdout, "  Predicate Type:      %s\n", intoto.VariantGatePredicateTypeV1)
		}
	}

	if !res.Passed {
		return ux.ExitPolicyDeny
	}
	return ux.ExitOK
}
