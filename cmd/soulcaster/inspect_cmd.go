package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/bonjoski/soulcaster/pkg/intoto"
	"github.com/bonjoski/soulcaster/pkg/pqc"
	"github.com/bonjoski/soulcaster/pkg/ux"
)

const maxInspectBytes = 32 << 20

func runInspect(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	attestationPath := fs.String("attestation", "", "Path to .intoto.jsonl file (or '-' for stdin)")
	fs.StringVar(attestationPath, "a", "", "Alias for --attestation")
	asJSON := fs.Bool("json", defaultJSONOutput(), "Emit structured JSON inspection output")
	quiet := fs.Bool("quiet", false, "Suppress verbose output on success")
	fs.BoolVar(quiet, "q", false, "Alias for --quiet")
	showWhy := fs.Bool("why", false, "Progressive disclosure context on errors")

	var leadingPos string
	flagArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		leadingPos = args[0]
		flagArgs = args[1:]
	} else if len(args) > 0 && args[0] == "-" {
		leadingPos = "-"
		flagArgs = args[1:]
	}

	if code, ok := parseSoulcasterFlags(fs, flagArgs, stdout, stderr, "Usage: soulcaster inspect [--attestation <jsonl|->] [--json] [-q|--quiet] [<jsonl>]", "SOULCASTER_INSPECT_FLAGS", "soulcaster inspect --attestation app.intoto.jsonl --json"); !ok {
		return code
	}

	remaining := fs.Args()
	if leadingPos != "" && len(remaining) > 0 {
		return renderUsageErr(stderr, "SOULCASTER_INSPECT_ARGS", fmt.Sprintf("unexpected extra argument %q", remaining[0]), "soulcaster inspect [--attestation <jsonl|->] [<jsonl>]", *asJSON, *showWhy)
	}
	if leadingPos == "" && len(remaining) > 1 {
		return renderUsageErr(stderr, "SOULCASTER_INSPECT_ARGS", fmt.Sprintf("unexpected extra argument %q", remaining[1]), "soulcaster inspect [--attestation <jsonl|->] [<jsonl>]", *asJSON, *showWhy)
	}

	target := strings.TrimSpace(*attestationPath)
	if target == "" {
		target = leadingPos
	}
	if target == "" && len(remaining) == 1 {
		target = remaining[0]
	}
	if target == "" {
		ffe := &ux.FixForwardError{
			Tool:           "soulcaster",
			Code:           "SOULCASTER_INSPECT_MISSING_ATTESTATION",
			Summary:        "No attestation path or '-' stdin specified",
			RemediationCmd: "soulcaster inspect --attestation bin/app.intoto.jsonl --json",
			WhyOneLiner:    "Provide an in-toto / DSSE `.intoto.jsonl` file path or `-` to inspect over stdin without verifying against a live binary.",
			ExitCode:       ux.ExitUsageErr,
			ExplainTopic:   "slsa",
		}
		_ = ffe.Render(stderr, *asJSON, *showWhy)
		return ux.ExitUsageErr
	}

	data, err := readAttestationBounded(target, stdin)
	if err != nil {
		ffe := &ux.FixForwardError{
			Tool:           "soulcaster",
			Code:           "SOULCASTER_INSPECT_READ_ERROR",
			Summary:        fmt.Sprintf("Failed reading attestation %q: %v", target, err),
			RemediationCmd: "soulcaster explain receipt --why",
			WhyOneLiner:    "Attestation reads enforce a 32 MiB limit and refuse symlinks.",
			ExitCode:       ux.ExitGeneralErr,
			ExplainTopic:   "receipt",
		}
		_ = ffe.Render(stderr, *asJSON, *showWhy)
		return ux.ExitGeneralErr
	}

	line, err := intoto.SingleNonEmptyLine(data)
	if err != nil {
		ffe := &ux.FixForwardError{
			Tool:           "soulcaster",
			Code:           "SOULCASTER_INSPECT_PARSE_ERROR",
			Summary:        fmt.Sprintf("Invalid attestation JSONL: %v", err),
			RemediationCmd: "soulcaster explain slsa --why",
			WhyOneLiner:    "Each `.intoto.jsonl` file must contain a single non-empty JSON line.",
			ExitCode:       ux.ExitGeneralErr,
			ExplainTopic:   "slsa",
		}
		_ = ffe.Render(stderr, *asJSON, *showWhy)
		return ux.ExitGeneralErr
	}

	envelopeType := "UNSIGNED-DEV"
	var keyIDs []string
	stmtBytes := line

	var env intoto.DSSEEnvelope
	if err := json.Unmarshal(line, &env); err == nil && env.PayloadType != "" {
		if env.PayloadType != intoto.DSSEPayloadTypeInToto {
			ffe := &ux.FixForwardError{
				Tool:           "soulcaster",
				Code:           "SOULCASTER_INSPECT_PARSE_ERROR",
				Summary:        fmt.Sprintf("Unsupported DSSE payloadType %q (expected %q)", env.PayloadType, intoto.DSSEPayloadTypeInToto),
				RemediationCmd: "soulcaster explain slsa --why",
				WhyOneLiner:    "Soulcaster inspects in-toto v1.0 DSSE envelopes (`application/vnd.in-toto+json`).",
				ExitCode:       ux.ExitGeneralErr,
				ExplainTopic:   "slsa",
			}
			_ = ffe.Render(stderr, *asJSON, *showWhy)
			return ux.ExitGeneralErr
		}
		decoded, derr := pqc.DecodeBase64Flexible(strings.TrimSpace(env.Payload))
		if derr != nil {
			ffe := &ux.FixForwardError{
				Tool:           "soulcaster",
				Code:           "SOULCASTER_INSPECT_PARSE_ERROR",
				Summary:        fmt.Sprintf("Failed decoding DSSE base64 payload: %v", derr),
				RemediationCmd: "soulcaster explain slsa --why",
				WhyOneLiner:    "DSSE envelopes must carry base64-encoded in-toto v1.0 statements.",
				ExitCode:       ux.ExitGeneralErr,
				ExplainTopic:   "slsa",
			}
			_ = ffe.Render(stderr, *asJSON, *showWhy)
			return ux.ExitGeneralErr
		}
		stmtBytes = decoded
		envelopeType = detectDSSEEnvelopeType(env.Signatures)
		for _, s := range env.Signatures {
			if strings.TrimSpace(s.KeyID) != "" {
				keyIDs = append(keyIDs, s.KeyID)
			}
		}
	}

	stmt, err := intoto.ParseStatement(stmtBytes)
	if err != nil {
		ffe := &ux.FixForwardError{
			Tool:           "soulcaster",
			Code:           "SOULCASTER_INSPECT_PARSE_ERROR",
			Summary:        fmt.Sprintf("Invalid in-toto statement: %v", err),
			RemediationCmd: "soulcaster explain slsa --why",
			WhyOneLiner:    "Statement failed in-toto v1.0 / SLSA v1.0 validation.",
			ExitCode:       ux.ExitGeneralErr,
			ExplainTopic:   "slsa",
		}
		_ = ffe.Render(stderr, *asJSON, *showWhy)
		return ux.ExitGeneralErr
	}

	tier := intoto.InferHermeticityTier(stmt.Predicate.BuildDefinition.InternalParameters)
	subjectName := stmt.Subject[0].Name
	subjectSHA512 := stmt.Subject[0].Digest["sha512"]
	subjectSHA256 := stmt.Subject[0].Digest["sha256"]
	srcCount := len(stmt.Predicate.BuildDefinition.ExternalParameters.SourceFiles)
	finishedOn := ""
	if stmt.Predicate.RunDetails.Metadata.FinishedOn != nil {
		finishedOn = stmt.Predicate.RunDetails.Metadata.FinishedOn.UTC().Format("2006-01-02T15:04:05Z")
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(map[string]any{
			"attestation":        target,
			"envelope_type":      envelopeType,
			"key_ids":            keyIDs,
			"subject":            subjectName,
			"sha512":             subjectSHA512,
			"sha256":             subjectSHA256,
			"predicate_type":     stmt.PredicateType,
			"build_type":         stmt.Predicate.BuildDefinition.BuildType,
			"hermeticity_tier":   tier,
			"hermetic_mode":      stmt.Predicate.BuildDefinition.InternalParameters.HermeticMode,
			"source_files_count": srcCount,
			"builder_id":         stmt.Predicate.RunDetails.Builder.ID,
			"invocation_id":      stmt.Predicate.RunDetails.Metadata.InvocationID,
			"finished_on":        finishedOn,
		})
		return ux.ExitOK
	}

	if *quiet {
		return ux.ExitOK
	}

	_, _ = fmt.Fprintf(stdout, "Attestation Inspection (%s)\n", ux.SanitizeTerminalText(envelopeType))
	_, _ = fmt.Fprintf(stdout, "  Subject:          %s\n", ux.SanitizeTerminalText(subjectName))
	if subjectSHA512 != "" {
		_, _ = fmt.Fprintf(stdout, "  Subject SHA-512:  %s\n", ux.SanitizeTerminalText(subjectSHA512))
	}
	if subjectSHA256 != "" {
		_, _ = fmt.Fprintf(stdout, "  Subject SHA-256:  %s\n", ux.SanitizeTerminalText(subjectSHA256))
	}
	if len(keyIDs) > 0 {
		_, _ = fmt.Fprintf(stdout, "  Key IDs:          %s\n", ux.SanitizeTerminalText(strings.Join(keyIDs, ", ")))
	}
	_, _ = fmt.Fprintf(stdout, "  Build Type:       %s\n", ux.SanitizeTerminalText(stmt.Predicate.BuildDefinition.BuildType))
	_, _ = fmt.Fprintf(stdout, "  Hermeticity Tier: %s\n", ux.SanitizeTerminalText(tier))
	_, _ = fmt.Fprintf(stdout, "  Source Files:     %d\n", srcCount)
	_, _ = fmt.Fprintf(stdout, "  Builder ID:       %s\n", ux.SanitizeTerminalText(stmt.Predicate.RunDetails.Builder.ID))
	if finishedOn != "" {
		_, _ = fmt.Fprintf(stdout, "  Finished On:      %s\n", ux.SanitizeTerminalText(finishedOn))
	}
	return ux.ExitOK
}

func detectDSSEEnvelopeType(sigs []intoto.DSSESignature) string {
	if len(sigs) == 0 {
		return "DSSE (unsigned: 0 signatures)"
	}
	for _, s := range sigs {
		raw, err := pqc.DecodeBase64Flexible(s.Sig)
		if err != nil {
			continue
		}
		if len(raw) == pqc.MLDSA87SignatureSize {
			return "ML-DSA-87 DSSE"
		}
		if len(raw) == 64 {
			return "legacy-ed25519 DSSE"
		}
	}
	return "DSSE (unclassified signature)"
}

func readAttestationBounded(path string, stdin io.Reader) ([]byte, error) {
	if path == "-" {
		if stdin == nil {
			stdin = os.Stdin
		}
		data, err := io.ReadAll(io.LimitReader(stdin, maxInspectBytes+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > maxInspectBytes {
			return nil, fmt.Errorf("stdin attestation exceeds maximum allowed size (%d bytes)", maxInspectBytes)
		}
		return data, nil
	}
	return pqc.ReadRegularNoFollow(path, maxInspectBytes)
}
