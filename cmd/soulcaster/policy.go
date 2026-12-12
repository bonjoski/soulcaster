package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/bonjoski/soulcaster/pkg/epvp"
)

func runPolicy(args []string) int {
	return runPolicyIO(args, os.Stdin, os.Stdout, os.Stderr)
}

func runPolicyIO(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: soulcaster policy <manifest|validate> [--json|--stdin]")
		return 2
	}
	if isHelpArg(args[0]) {
		fmt.Fprintln(stdout, "Usage: soulcaster policy <manifest|validate> [--json|--stdin]")
		return 0
	}
	switch args[0] {
	case "manifest":
		fs := flag.NewFlagSet("soulcaster policy manifest", flag.ContinueOnError)
		_ = fs.Bool("json", true, "Emit PPMS v1 manifest JSON")
		if code, ok := parseSoulcasterFlags(fs, args[1:], stdout, stderr, "Usage: soulcaster policy manifest [--json]", "SOULCASTER_POLICY_FLAGS", "soulcaster policy manifest --json"); !ok {
			return code
		}
		if fs.NArg() > 0 {
			return renderUsageErr(stderr, "SOULCASTER_POLICY_ARGS", fmt.Sprintf("unexpected argument %q", fs.Arg(0)), "soulcaster policy manifest --json", resolveJSONFlag(args[1:], defaultJSONOutput()), false)
		}
		raw := epvp.ManifestBytes()
		_, _ = stdout.Write(raw)
		if len(raw) > 0 && raw[len(raw)-1] != '\n' {
			_, _ = fmt.Fprintln(stdout)
		}
		return 0
	case "validate":
		fs := flag.NewFlagSet("soulcaster policy validate", flag.ContinueOnError)
		useStdin := fs.Bool("stdin", false, "Read EPVP v1 JSON envelope from stdin (required)")
		if code, ok := parseSoulcasterFlags(fs, args[1:], stdout, stderr, "Usage: soulcaster policy validate --stdin", "SOULCASTER_POLICY_FLAGS", "soulcaster policy validate --stdin"); !ok {
			return code
		}
		if !*useStdin || fs.NArg() > 0 {
			fmt.Fprintln(stderr, "Error: soulcaster policy validate requires --stdin with no positional arguments")
			return 2
		}
		resp := epvp.ValidateReader(stdin)
		_ = json.NewEncoder(stdout).Encode(resp)
		if !resp.Valid {
			return 1
		}
		return 0
	default:
		fmt.Fprintf(stderr, "Error: unknown policy subcommand %q (expected manifest or validate)\n", args[0])
		return 2
	}
}
