package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/bonjoski/soulcaster/pkg/intoto"
	"github.com/bonjoski/soulcaster/pkg/pqc"
	"github.com/bonjoski/soulcaster/pkg/ux"
)

type doctorCheck struct {
	Name        string `json:"name"`
	Status      string `json:"status"` // pass | warn | fail
	Summary     string `json:"summary"`
	Remediation string `json:"remediation,omitempty"`
}

func runDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	asJSON := fs.Bool("json", defaultJSONOutput(), "Emit structured JSON diagnostics to stdout")
	quiet := fs.Bool("quiet", false, "Suppress informational output unless checks fail")
	fs.BoolVar(quiet, "q", false, "Alias for --quiet")
	showWhy := fs.Bool("why", false, "Progressive disclosure context on errors")

	if code, ok := parseSoulcasterFlags(fs, args, stdout, stderr, "Usage: soulcaster doctor [--json] [-q|--quiet]", "SOULCASTER_DOCTOR_FLAGS", "soulcaster doctor --json"); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return renderUsageErr(stderr, "SOULCASTER_DOCTOR_ARGS", fmt.Sprintf("unexpected argument %q", fs.Arg(0)), "soulcaster doctor [--json]", *asJSON, *showWhy)
	}

	var checks []doctorCheck
	overall := "READY"
	remediation := ""

	// 1. Compiler toolchain readiness.
	var foundCompilers []string
	for _, bin := range []string{"go", "clang", "gcc", "cargo"} {
		if _, err := exec.LookPath(bin); err == nil {
			foundCompilers = append(foundCompilers, bin)
		}
	}
	if len(foundCompilers) == 0 {
		overall = "DEGRADED"
		remediation = "Install a supported compiler toolchain (e.g. go, clang, gcc, cargo) on PATH"
		checks = append(checks, doctorCheck{
			Name:        "compilers",
			Status:      "warn",
			Summary:     "No supported compilers (go, clang, gcc, cargo) detected on PATH",
			Remediation: remediation,
		})
	} else {
		checks = append(checks, doctorCheck{
			Name:    "compilers",
			Status:  "pass",
			Summary: fmt.Sprintf("Detected compiler toolchains on PATH: %s", strings.Join(foundCompilers, ", ")),
		})
	}

	// 2. Key environment readiness (boolean only — never leak key material).
	signSet := strings.TrimSpace(os.Getenv("SOULCASTER_SIGNING_KEY")) != ""
	pubSet := strings.TrimSpace(os.Getenv("SOULCASTER_PUBLIC_KEY")) != ""
	if !signSet && !pubSet {
		if overall == "READY" {
			overall = "DEGRADED"
		}
		fix := "Set SOULCASTER_SIGNING_KEY / SOULCASTER_PUBLIC_KEY (ML-DSA-87) or use --allow-unsigned-dev for local dev"
		if remediation == "" {
			remediation = fix
		}
		checks = append(checks, doctorCheck{
			Name:        "signing_keys",
			Status:      "warn",
			Summary:     "SOULCASTER_SIGNING_KEY and SOULCASTER_PUBLIC_KEY are unset; unsigned local runs require --allow-unsigned-dev on verify",
			Remediation: fix,
		})
	} else {
		checks = append(checks, doctorCheck{
			Name:    "signing_keys",
			Status:  "pass",
			Summary: fmt.Sprintf("Key env vars configured (signing_key_set=%t, public_key_set=%t)", signSet, pubSet),
		})
	}

	// 3. CNSA 2.0 strict posture.
	strictEnv := pqc.IsCNSA2Strict()
	cnsaMsg := "Default CNSA 2.0 ML-DSA-87 + dual SHA-512/SHA-256 active (SOULCASTER_CNSA2_STRICT not set; pass --cnsa2-strict to reject legacy Ed25519)"
	if strictEnv {
		cnsaMsg = "SOULCASTER_CNSA2_STRICT=1 enabled; legacy Ed25519 and SHA-256-only subjects rejected fail-closed"
	}
	checks = append(checks, doctorCheck{
		Name:    "cnsa2_policy",
		Status:  "pass",
		Summary: cnsaMsg,
	})

	// 4. OS isolation & truthful hermeticity tier (wrap defaults to go_env_only unless netns wrapper is active).
	defaultTier := intoto.HermeticityTierGoEnvOnly
	isoSummary := fmt.Sprintf("%s/%s: hermetic env sanitization active (default_hermeticity_tier=%s; netns unshare available on Linux only)", runtime.GOOS, runtime.GOARCH, defaultTier)
	isoStatus := "pass"
	if runtime.GOOS == "linux" {
		if unsharePath, err := exec.LookPath("unshare"); err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			cmd := exec.CommandContext(ctx, unsharePath, "-rn", "true")
			err := cmd.Run()
			cancel()
			if err == nil {
				isoSummary = fmt.Sprintf("Linux netns (`unshare -rn`) available on host; `wrap` records default_hermeticity_tier=%s", defaultTier)
			} else {
				isoStatus = "warn"
				isoSummary = fmt.Sprintf("Linux `unshare -rn` blocked in current namespace; builds report %s", defaultTier)
			}
		} else {
			isoStatus = "warn"
			isoSummary = fmt.Sprintf("`unshare` not installed on PATH; builds report %s", defaultTier)
		}
	}
	checks = append(checks, doctorCheck{
		Name:    "os_isolation",
		Status:  isoStatus,
		Summary: isoSummary,
	})

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(map[string]any{
			"tool":                    "soulcaster",
			"overall_status":          overall,
			"cnsa2_strict_env":        strictEnv,
			"default_hermeticity_tier": defaultTier,
			"checks":                  checks,
			"remediation_cmd":         remediation,
		})
		return ux.ExitOK
	}

	if *quiet && overall == "READY" {
		return ux.ExitOK
	}

	_, _ = fmt.Fprintf(stdout, "soulcaster doctor: %s (tier=%s)\n", overall, defaultTier)
	for _, c := range checks {
		_, _ = fmt.Fprintf(stdout, "  [%s] %-16s %s\n", strings.ToUpper(c.Status), c.Name, c.Summary)
		if c.Remediation != "" && c.Status != "pass" {
			_, _ = fmt.Fprintf(stdout, "         fix: %s\n", c.Remediation)
		}
	}
	return ux.ExitOK
}
