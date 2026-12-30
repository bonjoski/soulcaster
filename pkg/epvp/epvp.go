// Package epvp implements PPMS v1 policy manifest emission, schema-driven
// fail-closed EPVP v1 policy validation, and BONJOSKI_POLICY_SOULCASTER
// startup enforcement for Soulcaster via github.com/bonjoski/kit/epvp.
package epvp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"unicode"

	kitepvp "github.com/bonjoski/kit/epvp"
)

const (
	// ProtocolVersion is the supported EPVP wire protocol version.
	ProtocolVersion = kitepvp.ProtocolVersion
	// ToolName is the canonical Soulcaster tool identifier.
	ToolName = "soulcaster"
	// PolicyEnvVar is the ambient environment variable carrying the effective policy JSON.
	PolicyEnvVar = "BONJOSKI_POLICY_SOULCASTER"
	// MaxEnvPolicyBytes caps BONJOSKI_POLICY_SOULCASTER at 64 KiB.
	MaxEnvPolicyBytes = kitepvp.MaxEnvPolicyBytes
	// MaxRequestBytes caps incoming EPVP stdin envelopes at 64 KiB.
	MaxRequestBytes = kitepvp.MaxRequestBytes
	// MaxArrayItems caps per-field list lengths to prevent resource exhaustion.
	MaxArrayItems = kitepvp.MaxArrayItems
	// MaxStringLen caps individual string values to prevent resource exhaustion.
	MaxStringLen = kitepvp.MaxStringLen
)

// ErrPolicyInvalid is returned when BONJOSKI_POLICY_SOULCASTER fails fail-closed validation.
var ErrPolicyInvalid = errors.New("epvp: invalid BONJOSKI_POLICY_SOULCASTER policy")

// PolicyError wraps a redacted fail-closed validation or enforcement failure.
type PolicyError struct {
	Field   string
	Code    string
	Message string
}

func (e *PolicyError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("%s: field %s (%s): %s", ErrPolicyInvalid.Error(), e.Field, e.Code, e.Message)
}

func (e *PolicyError) Unwrap() error {
	return ErrPolicyInvalid
}

//go:embed policy.manifest.json
var embeddedManifest []byte

// Request is the EPVP v1 validation request envelope.
type Request = kitepvp.Request

// ValidationError describes a single fail-closed policy violation without echoing raw policy values.
type ValidationError = kitepvp.ValidationError

// Response is the EPVP v1 validation response envelope.
type Response = kitepvp.Response

// Policy represents the effective runtime policy for Soulcaster.
type Policy struct {
	SLSALevel                string   `json:"slsa_level"`
	InTotoProvenance         bool     `json:"in_toto_provenance"`
	TOCTOUDefenseEnabled     bool     `json:"toctou_defense_enabled"`
	HermeticNetworkIsolation bool     `json:"hermetic_network_isolation"`
	StripHostPaths           bool     `json:"strip_host_paths"`
	AllowedCompilers         []string `json:"allowed_compilers"`
}

// DefaultPolicy returns Soulcaster's fail-closed PPMS v1 baseline policy.
func DefaultPolicy() Policy {
	return Policy{
		SLSALevel:                "SLSA_BUILD_LEVEL_3",
		InTotoProvenance:         true,
		TOCTOUDefenseEnabled:     true,
		HermeticNetworkIsolation: true,
		StripHostPaths:           true,
		AllowedCompilers:         []string{"/usr/local/go/bin/go", "/usr/bin/go", "/usr/bin/clang", "/usr/bin/cargo"},
	}
}

// SLSALevelRank maps the configured slsa_level enum to 1..4 (0 if invalid).
func (p Policy) SLSALevelRank() int {
	switch p.SLSALevel {
	case "SLSA_BUILD_LEVEL_1":
		return 1
	case "SLSA_BUILD_LEVEL_2":
		return 2
	case "SLSA_BUILD_LEVEL_3":
		return 3
	case "SLSA_BUILD_LEVEL_4":
		return 4
	default:
		return 0
	}
}

func canonicalizeAncestorPath(p string) string {
	clean := filepath.Clean(strings.TrimSpace(p))
	dir := filepath.Dir(clean)
	base := filepath.Base(clean)
	if resolvedDir, err := filepath.EvalSymlinks(dir); err == nil {
		return filepath.Clean(filepath.Join(resolvedDir, base))
	}
	return clean
}

// ResolveAllowedCompiler validates compiler against allowed_compilers and returns the
// pinned canonical absolute path to execute (preventing LookPath TOCTOU drift).
func (p Policy) ResolveAllowedCompiler(compiler string) (string, error) {
	if len(p.AllowedCompilers) == 0 {
		return "", &PolicyError{
			Field:   "allowed_compilers",
			Code:    "POLICY_BLOCK",
			Message: "empty allowed_compilers policy denies all compilers",
		}
	}
	if compiler == "" || compiler != strings.TrimSpace(compiler) {
		return "", &PolicyError{
			Field:   "allowed_compilers",
			Code:    "POLICY_BLOCK",
			Message: "compiler path must be non-empty without leading or trailing whitespace",
		}
	}
	allowed := make(map[string]struct{}, len(p.AllowedCompilers)*2)
	for _, entry := range p.AllowedCompilers {
		if entry == "" || entry != strings.TrimSpace(entry) || !filepath.IsAbs(entry) {
			return "", &PolicyError{
				Field:   "allowed_compilers",
				Code:    "POLICY_BLOCK",
				Message: "allowed_compilers entries must be absolute paths without surrounding whitespace",
			}
		}
		c := filepath.Clean(entry)
		allowed[c] = struct{}{}
		allowed[canonicalizeAncestorPath(c)] = struct{}{}
	}
	candidate := filepath.Clean(compiler)
	if !filepath.IsAbs(candidate) {
		resolved, err := exec.LookPath(compiler)
		if err != nil {
			return "", &PolicyError{
				Field:   "allowed_compilers",
				Code:    "POLICY_BLOCK",
				Message: "compiler executable could not be resolved",
			}
		}
		abs, aErr := filepath.Abs(resolved)
		if aErr != nil {
			return "", &PolicyError{
				Field:   "allowed_compilers",
				Code:    "POLICY_BLOCK",
				Message: "compiler executable path could not be normalized",
			}
		}
		candidate = filepath.Clean(abs)
	}
	canonCandidate := canonicalizeAncestorPath(candidate)
	if _, ok := allowed[canonCandidate]; !ok {
		if _, rawOK := allowed[candidate]; !rawOK {
			return "", &PolicyError{
				Field:   "allowed_compilers",
				Code:    "POLICY_BLOCK",
				Message: "compiler executable is not permitted by allowed_compilers policy",
			}
		}
	}
	if lfi, err := os.Lstat(candidate); err == nil && lfi.Mode()&os.ModeSymlink != 0 {
		realPath, rErr := filepath.EvalSymlinks(candidate)
		if rErr != nil {
			return "", &PolicyError{
				Field:   "allowed_compilers",
				Code:    "POLICY_BLOCK",
				Message: "compiler symlink target could not be resolved",
			}
		}
		realClean := canonicalizeAncestorPath(realPath)
		if _, ok := allowed[realClean]; !ok {
			if _, rawOK := allowed[filepath.Clean(realPath)]; !rawOK {
				return "", &PolicyError{
					Field:   "allowed_compilers",
					Code:    "POLICY_BLOCK",
					Message: "compiler symlink target is not permitted by allowed_compilers policy",
				}
			}
		}
	}
	if !filepath.IsAbs(canonCandidate) {
		return "", &PolicyError{
			Field:   "allowed_compilers",
			Code:    "POLICY_BLOCK",
			Message: "resolved compiler path must be absolute",
		}
	}
	return canonCandidate, nil
}

// CheckCompilerAllowed verifies compiler executable paths against allowed_compilers.
func (p Policy) CheckCompilerAllowed(compiler string) error {
	_, err := p.ResolveAllowedCompiler(compiler)
	return err
}

// CheckHermeticMode enforces hermetic_network_isolation and SLSA L3+ hermetic build requirements.
func (p Policy) CheckHermeticMode(hermetic bool) error {
	if (p.HermeticNetworkIsolation || p.SLSALevelRank() >= 3) && !hermetic {
		return &PolicyError{
			Field:   "hermetic_network_isolation",
			Code:    "POLICY_BLOCK",
			Message: "non-hermetic build rejected by policy",
		}
	}
	return nil
}

// CheckSigningPolicy requires DSSE signing for SLSA_BUILD_LEVEL_4.
func (p Policy) CheckSigningPolicy(sign bool) error {
	if p.SLSALevelRank() >= 4 && !sign {
		return &PolicyError{
			Field:   "slsa_level",
			Code:    "POLICY_BLOCK",
			Message: "SLSA_BUILD_LEVEL_4 requires DSSE-signed provenance (--sign)",
		}
	}
	return nil
}

// CheckVerifyUnsignedAllowed rejects --allow-unsigned-dev under SLSA_BUILD_LEVEL_4.
func (p Policy) CheckVerifyUnsignedAllowed(allowUnsigned bool) error {
	if p.SLSALevelRank() >= 4 && allowUnsigned {
		return &PolicyError{
			Field:   "slsa_level",
			Code:    "POLICY_BLOCK",
			Message: "SLSA_BUILD_LEVEL_4 disallows --allow-unsigned-dev verification",
		}
	}
	return nil
}

var (
	validatorOnce sync.Once
	validatorInst *kitepvp.Validator
)

func validator() *kitepvp.Validator {
	validatorOnce.Do(func() {
		v, err := kitepvp.NewValidator(ToolName, embeddedManifest)
		if err != nil {
			panic("epvp: corrupt embedded policy.manifest.json: " + err.Error())
		}
		validatorInst = v
	})
	return validatorInst
}

// ManifestBytes returns a copy of the embedded canonical PPMS v1 manifest.
func ManifestBytes() []byte {
	return validator().ManifestBytes()
}

// LoadFromEnv reads and strictly validates BONJOSKI_POLICY_SOULCASTER if set.
// When unset, it returns (DefaultPolicy(), false, nil) to preserve zero-config UX.
// When set, malformed, oversized (>64 KiB), or schema-invalid payloads fail closed.
func LoadFromEnv() (Policy, bool, error) {
	raw, ok := os.LookupEnv(PolicyEnvVar)
	return LoadFromEnvValue(raw, ok)
}

// LoadFromEnvValue validates a candidate policy environment value.
func LoadFromEnvValue(raw string, isSet bool) (Policy, bool, error) {
	if !isSet {
		return DefaultPolicy(), false, nil
	}
	pol := DefaultPolicy()
	if _, err := validator().LoadEnvValueInto(raw, true, &pol); err != nil {
		var pe *kitepvp.PolicyError
		if errors.As(err, &pe) {
			field := pe.Field
			if pe.Code == "UNKNOWN_FIELD" {
				field = "$"
			}
			return Policy{}, true, &PolicyError{Field: field, Code: pe.Code, Message: pe.Message}
		}
		return Policy{}, true, &PolicyError{Field: "$", Code: "MALFORMED_JSON", Message: "failed to decode policy object"}
	}
	if errs := validateTrimmedSlices(pol); len(errs) > 0 {
		return Policy{}, true, &PolicyError{Field: errs[0].Field, Code: errs[0].Code, Message: errs[0].Message}
	}
	return pol, true, nil
}

// DecodePolicyBlock validates and decodes a raw Soulcaster policy JSON block.
func DecodePolicyBlock(raw []byte) (Policy, error) {
	pol, _, err := LoadFromEnvValue(string(raw), true)
	return pol, err
}

// ValidateReader reads an EPVP v1 JSON request from r and validates the policy block.
func ValidateReader(r io.Reader) Response {
	resp := Response{ProtocolVersion: ProtocolVersion, Tool: ToolName}
	if r == nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "validation input stream is nil"}}
		return resp
	}
	raw, err := io.ReadAll(io.LimitReader(r, MaxRequestBytes+1))
	if err != nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "READ_ERROR", Message: "failed to read validation request"}}
		return resp
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		resp.Errors = []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "empty validation payload"}}
		return resp
	}
	if len(raw) > MaxRequestBytes {
		resp.Errors = []ValidationError{{Field: "$", Code: "PAYLOAD_TOO_LARGE", Message: fmt.Sprintf("validation payload exceeds %d byte cap", MaxRequestBytes)}}
		return resp
	}
	return ValidateBytes(raw)
}

// ValidateBytes validates a raw JSON EPVP v1 request payload.
func ValidateBytes(raw []byte) Response {
	resp := validator().ValidateBytes(raw)
	resp.Errors = normalizeValidationErrors(resp.Errors)
	if !resp.Valid {
		return resp
	}
	var req Request
	if err := json.Unmarshal(bytes.TrimSpace(raw), &req); err != nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "MALFORMED_JSON", Message: "invalid EPVP request JSON"}}
		resp.Valid = false
		return resp
	}
	if extra := postValidatePolicy(req.Policy); len(extra) > 0 {
		resp.Errors = append(resp.Errors, extra...)
		resp.Valid = false
	}
	return resp
}

// ValidatePolicyBlock validates a raw policy JSON object against the embedded PPMS v1 schema.
// All error messages are redacted and never echo raw policy values.
func ValidatePolicyBlock(rawPolicy []byte) []ValidationError {
	errs, _ := validator().ValidatePolicyBlock(rawPolicy)
	errs = normalizeValidationErrors(errs)
	if len(errs) > 0 {
		return errs
	}
	return postValidatePolicy(rawPolicy)
}

func normalizeValidationErrors(errs []ValidationError) []ValidationError {
	for i := range errs {
		if errs[i].Code == "UNKNOWN_FIELD" {
			errs[i].Field = "$"
		}
	}
	return errs
}

func postValidatePolicy(rawPolicy []byte) []ValidationError {
	var pol Policy
	if err := json.Unmarshal(rawPolicy, &pol); err != nil {
		return []ValidationError{{Field: "policy", Code: "MALFORMED_JSON", Message: "failed to decode policy object"}}
	}
	return validateTrimmedSlices(pol)
}

func validateTrimmedSlices(pol Policy) []ValidationError {
	var errs []ValidationError
	for i, s := range pol.AllowedCompilers {
		if strings.TrimSpace(s) == "" || s != strings.TrimSpace(s) {
			errs = append(errs, ValidationError{
				Field:   fmt.Sprintf("allowed_compilers[%d]", i),
				Code:    "INVALID_VALUE",
				Message: fmt.Sprintf("allowed_compilers[%d] invalid string", i),
			})
		}
	}
	return errs
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Cf, r) {
			return true
		}
	}
	return false
}
