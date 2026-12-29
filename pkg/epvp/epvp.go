// Package epvp implements PPMS v1 policy manifest emission, schema-driven
// fail-closed EPVP v1 policy validation, and BONJOSKI_POLICY_SOULCASTER
// startup enforcement for Soulcaster.
package epvp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
)

const (
	// ProtocolVersion is the supported EPVP wire protocol version.
	ProtocolVersion = "1.0"
	// ToolName is the canonical Soulcaster tool identifier.
	ToolName = "soulcaster"
	// PolicyEnvVar is the ambient environment variable carrying the effective policy JSON.
	PolicyEnvVar = "BONJOSKI_POLICY_SOULCASTER"
	// MaxEnvPolicyBytes caps BONJOSKI_POLICY_SOULCASTER at 64 KiB.
	MaxEnvPolicyBytes = 64 << 10
	// MaxRequestBytes caps incoming EPVP stdin envelopes at 64 KiB.
	MaxRequestBytes = MaxEnvPolicyBytes
	// MaxArrayItems caps per-field list lengths to prevent resource exhaustion.
	MaxArrayItems = 256
	// MaxStringLen caps individual string values to prevent resource exhaustion.
	MaxStringLen = 512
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
type Request struct {
	ProtocolVersion string          `json:"protocol_version"`
	Tool            string          `json:"tool"`
	Policy          json.RawMessage `json:"policy"`
}

// ValidationError describes a single fail-closed policy violation without echoing raw policy values.
type ValidationError struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Response is the EPVP v1 validation response envelope.
type Response struct {
	ProtocolVersion string            `json:"protocol_version"`
	Tool            string            `json:"tool"`
	Valid           bool              `json:"valid"`
	Errors          []ValidationError `json:"errors,omitempty"`
	Warnings        []string          `json:"warnings,omitempty"`
}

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
// Empty/non-nil allowlists fail closed (deny-all), leading/trailing whitespace is rejected,
// allowlist entries must be absolute paths, parent OS symlinks (e.g. macOS /var -> /private/var)
// are canonicalized, and leaf symlinks pointing outside allowed_compilers fail closed.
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

type itemSchema struct {
	Type    string `json:"type"`
	Pattern string `json:"pattern"`
	Enum    []any  `json:"enum"`
	re      *regexp.Regexp
}

type propSchema struct {
	Type      string      `json:"type"`
	Enum      []any       `json:"enum"`
	Minimum   *float64    `json:"minimum"`
	Maximum   *float64    `json:"maximum"`
	MinLength *int        `json:"minLength"`
	MaxLength *int        `json:"maxLength"`
	Pattern   string      `json:"pattern"`
	Items     *itemSchema `json:"items"`
	re        *regexp.Regexp
}

type manifestSchema struct {
	Tool   string `json:"tool"`
	Schema struct {
		Required             []string              `json:"required"`
		AdditionalProperties *bool                 `json:"additionalProperties"`
		Properties           map[string]propSchema `json:"properties"`
	} `json:"schema"`
}

var (
	schemaOnce sync.Once
	parsedSpec manifestSchema
)

func loadSchema() *manifestSchema {
	schemaOnce.Do(func() {
		if err := json.Unmarshal(embeddedManifest, &parsedSpec); err != nil {
			panic("epvp: corrupt embedded policy.manifest.json: " + err.Error())
		}
		for k, p := range parsedSpec.Schema.Properties {
			if p.Pattern != "" {
				p.re = regexp.MustCompile(p.Pattern)
			}
			if p.Items != nil && p.Items.Pattern != "" {
				p.Items.re = regexp.MustCompile(p.Items.Pattern)
			}
			parsedSpec.Schema.Properties[k] = p
		}
	})
	return &parsedSpec
}

// ManifestBytes returns a copy of the embedded canonical PPMS v1 manifest.
func ManifestBytes() []byte {
	out := make([]byte, len(embeddedManifest))
	copy(out, embeddedManifest)
	return out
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
	if len(raw) > MaxEnvPolicyBytes {
		return Policy{}, true, &PolicyError{
			Field:   "$",
			Code:    "PAYLOAD_TOO_LARGE",
			Message: fmt.Sprintf("%s exceeds %d byte cap", PolicyEnvVar, MaxEnvPolicyBytes),
		}
	}
	if strings.TrimSpace(raw) == "" {
		return Policy{}, true, &PolicyError{
			Field:   "$",
			Code:    "EMPTY_INPUT",
			Message: fmt.Sprintf("%s is set but empty", PolicyEnvVar),
		}
	}

	errs := ValidatePolicyBlock([]byte(raw))
	if len(errs) > 0 {
		return Policy{}, true, &PolicyError{
			Field:   errs[0].Field,
			Code:    errs[0].Code,
			Message: errs[0].Message,
		}
	}

	pol := DefaultPolicy()
	if err := json.Unmarshal([]byte(raw), &pol); err != nil {
		return Policy{}, true, &PolicyError{
			Field:   "$",
			Code:    "MALFORMED_JSON",
			Message: "failed to decode policy object",
		}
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
	resp := Response{ProtocolVersion: ProtocolVersion, Tool: ToolName}
	req, envErr := decodeEnvelope(raw)
	if envErr != nil {
		resp.Errors = []ValidationError{*envErr}
		return resp
	}
	resp.Errors = append(resp.Errors, validateHeader(req)...)
	trimmedPol := bytes.TrimSpace(req.Policy)
	if len(trimmedPol) == 0 || bytes.Equal(trimmedPol, []byte("null")) {
		resp.Errors = append(resp.Errors, ValidationError{Field: "policy", Code: "REQUIRED_FIELD", Message: "policy object is required"})
		return resp
	}
	if len(trimmedPol) > MaxEnvPolicyBytes {
		resp.Errors = append(resp.Errors, ValidationError{Field: "policy", Code: "PAYLOAD_TOO_LARGE", Message: fmt.Sprintf("policy object exceeds %d byte cap", MaxEnvPolicyBytes)})
		return resp
	}
	resp.Errors = append(resp.Errors, ValidatePolicyBlock(req.Policy)...)
	resp.Valid = len(resp.Errors) == 0
	return resp
}

func decodeEnvelope(raw []byte) (Request, *ValidationError) {
	if len(raw) > MaxRequestBytes {
		return Request{}, &ValidationError{Field: "$", Code: "PAYLOAD_TOO_LARGE", Message: fmt.Sprintf("validation payload exceeds %d byte cap", MaxRequestBytes)}
	}
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		return Request{}, &ValidationError{Field: "$", Code: "MALFORMED_JSON", Message: "duplicate or malformed JSON keys in EPVP request"}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var req Request
	if err := dec.Decode(&req); err != nil {
		return Request{}, &ValidationError{Field: "$", Code: "MALFORMED_JSON", Message: "invalid EPVP request JSON"}
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return Request{}, &ValidationError{Field: "$", Code: "TRAILING_DATA", Message: "unexpected trailing data after EPVP request"}
	}
	if err := validateExactEnvelopeKeys(raw); err != nil {
		return Request{}, &ValidationError{Field: "$", Code: "MALFORMED_JSON", Message: "EPVP envelope keys must match canonical lowercase names"}
	}
	return req, nil
}

func validateHeader(req Request) []ValidationError {
	var errs []ValidationError
	if req.ProtocolVersion != ProtocolVersion {
		errs = append(errs, ValidationError{Field: "protocol_version", Code: "UNSUPPORTED_PROTOCOL", Message: fmt.Sprintf("expected protocol_version %q", ProtocolVersion)})
	}
	if req.Tool != ToolName {
		errs = append(errs, ValidationError{Field: "tool", Code: "TOOL_MISMATCH", Message: fmt.Sprintf("expected tool %q", ToolName)})
	}
	return errs
}

// ValidatePolicyBlock validates a raw policy JSON object against the embedded PPMS v1 schema.
// All error messages are redacted and never echo raw policy values.
func ValidatePolicyBlock(rawPolicy []byte) []ValidationError {
	if len(bytes.TrimSpace(rawPolicy)) > MaxEnvPolicyBytes {
		return []ValidationError{{Field: "policy", Code: "PAYLOAD_TOO_LARGE", Message: fmt.Sprintf("policy object exceeds %d byte cap", MaxEnvPolicyBytes)}}
	}
	obj, decErr := decodePolicyObject(rawPolicy)
	if decErr != nil {
		return []ValidationError{*decErr}
	}
	spec := loadSchema()
	var errs []ValidationError
	errs = append(errs, checkUnknownAndRequired(spec, obj)...)
	for _, k := range sortedKeys(obj) {
		prop, known := spec.Schema.Properties[k]
		if !known {
			continue
		}
		errs = append(errs, validateProperty(k, prop, obj[k])...)
	}
	return errs
}

func decodePolicyObject(raw []byte) (map[string]any, *ValidationError) {
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		return nil, &ValidationError{Field: "policy", Code: "MALFORMED_JSON", Message: "duplicate or malformed JSON keys in policy object"}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, &ValidationError{Field: "policy", Code: "INVALID_TYPE", Message: "policy must be a JSON object"}
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, &ValidationError{Field: "policy", Code: "TRAILING_DATA", Message: "unexpected trailing data in policy object"}
	}
	return obj, nil
}

func validateExactEnvelopeKeys(raw []byte) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return err
	}
	for k := range top {
		if k != "protocol_version" && k != "tool" && k != "policy" {
			return fmt.Errorf("non-canonical envelope key")
		}
	}
	return nil
}

func rejectDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return checkDuplicateTokens(dec)
}

const maxJSONDepth = 16

func checkDuplicateTokens(dec *json.Decoder) error {
	type frame struct {
		isObj     bool
		expectKey bool
		seen      map[string]struct{}
	}
	var stack []frame
	for {
		tok, err := dec.Token()
		if err != nil {
			if err == io.EOF {
				if len(stack) != 0 {
					return fmt.Errorf("unexpected EOF")
				}
				return nil
			}
			return err
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{':
				if len(stack) >= maxJSONDepth {
					return fmt.Errorf("JSON nesting depth exceeds %d", maxJSONDepth)
				}
				if len(stack) > 0 && stack[len(stack)-1].isObj && stack[len(stack)-1].expectKey {
					return fmt.Errorf("expected object key")
				}
				stack = append(stack, frame{isObj: true, expectKey: true, seen: make(map[string]struct{})})
			case '[':
				if len(stack) >= maxJSONDepth {
					return fmt.Errorf("JSON nesting depth exceeds %d", maxJSONDepth)
				}
				if len(stack) > 0 && stack[len(stack)-1].isObj && stack[len(stack)-1].expectKey {
					return fmt.Errorf("expected object key")
				}
				stack = append(stack, frame{isObj: false})
			case '}', ']':
				if len(stack) == 0 {
					return fmt.Errorf("unexpected closing delimiter")
				}
				top := stack[len(stack)-1]
				if (d == '}' && !top.isObj) || (d == ']' && top.isObj) {
					return fmt.Errorf("mismatched closing delimiter")
				}
				if top.isObj && !top.expectKey {
					return fmt.Errorf("expected object value")
				}
				stack = stack[:len(stack)-1]
				if len(stack) > 0 && stack[len(stack)-1].isObj {
					stack[len(stack)-1].expectKey = true
				}
			}
			continue
		}
		if len(stack) == 0 {
			continue
		}
		top := &stack[len(stack)-1]
		if top.isObj {
			if top.expectKey {
				k, ok := tok.(string)
				if !ok {
					return fmt.Errorf("expected object key")
				}
				if _, dup := top.seen[k]; dup {
					return fmt.Errorf("duplicate key")
				}
				top.seen[k] = struct{}{}
				top.expectKey = false
			} else {
				top.expectKey = true
			}
		}
	}
}

func checkUnknownAndRequired(spec *manifestSchema, obj map[string]any) []ValidationError {
	var errs []ValidationError
	denyAdditional := spec.Schema.AdditionalProperties == nil || !*spec.Schema.AdditionalProperties
	if denyAdditional {
		for _, k := range sortedKeys(obj) {
			if _, ok := spec.Schema.Properties[k]; !ok {
				errs = append(errs, ValidationError{Field: "$", Code: "UNKNOWN_FIELD", Message: "unknown policy field rejected (additionalProperties=false)"})
			}
		}
	}
	for _, reqField := range spec.Schema.Required {
		if _, ok := obj[reqField]; !ok {
			errs = append(errs, ValidationError{Field: reqField, Code: "REQUIRED_FIELD", Message: fmt.Sprintf("%s is required", reqField)})
		}
	}
	return errs
}

func validateProperty(field string, prop propSchema, val any) []ValidationError {
	switch prop.Type {
	case "string":
		return validateString(field, prop, val)
	case "boolean":
		if _, ok := val.(bool); !ok {
			return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be a boolean"}}
		}
	case "integer":
		return validateInt(field, prop, val)
	case "number":
		return validateNumber(field, prop, val)
	case "array":
		return validateArray(field, prop, val)
	case "object":
		if _, ok := val.(map[string]any); !ok {
			return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be an object"}}
		}
	}
	return nil
}

func validateString(field string, prop propSchema, val any) []ValidationError {
	s, ok := val.(string)
	if !ok {
		return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be a string"}}
	}
	if len(s) > MaxStringLen || hasControlChars(s) {
		return []ValidationError{{Field: field, Code: "INVALID_VALUE", Message: field + " contains control chars or exceeds max length"}}
	}
	if prop.MinLength != nil && len(s) < *prop.MinLength {
		return []ValidationError{{Field: field, Code: "OUT_OF_RANGE", Message: field + " shorter than minLength"}}
	}
	if prop.MaxLength != nil && len(s) > *prop.MaxLength {
		return []ValidationError{{Field: field, Code: "OUT_OF_RANGE", Message: field + " exceeds maxLength"}}
	}
	if prop.re != nil && !prop.re.MatchString(s) {
		return []ValidationError{{Field: field, Code: "INVALID_VALUE", Message: field + " failed pattern validation"}}
	}
	if len(prop.Enum) > 0 && !inEnum(prop.Enum, s) {
		return []ValidationError{{Field: field, Code: "INVALID_ENUM", Message: field + " value not allowed"}}
	}
	return nil
}

func validateInt(field string, prop propSchema, val any) []ValidationError {
	num, ok := val.(json.Number)
	if !ok || strings.ContainsAny(num.String(), ".eE") {
		return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be an integer"}}
	}
	n, err := num.Int64()
	if err != nil || n == math.MinInt64 {
		return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be a valid integer"}}
	}
	f := float64(n)
	if (prop.Minimum != nil && f < *prop.Minimum) || (prop.Maximum != nil && f > *prop.Maximum) {
		return []ValidationError{{Field: field, Code: "OUT_OF_RANGE", Message: field + " value out of allowed range"}}
	}
	return nil
}

func validateNumber(field string, prop propSchema, val any) []ValidationError {
	num, ok := val.(json.Number)
	if !ok {
		return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be a number"}}
	}
	f, err := num.Float64()
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be finite"}}
	}
	if (prop.Minimum != nil && f < *prop.Minimum) || (prop.Maximum != nil && f > *prop.Maximum) {
		return []ValidationError{{Field: field, Code: "OUT_OF_RANGE", Message: field + " value out of allowed range"}}
	}
	return nil
}

func validateArray(field string, prop propSchema, val any) []ValidationError {
	arr, ok := val.([]any)
	if !ok {
		return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be an array"}}
	}
	if len(arr) > MaxArrayItems {
		return []ValidationError{{Field: field, Code: "LIMIT_EXCEEDED", Message: field + " exceeds max items"}}
	}
	if prop.Items == nil {
		return nil
	}
	var errs []ValidationError
	for i, elem := range arr {
		if e := validateArrayItem(fmt.Sprintf("%s[%d]", field, i), prop.Items, elem); e != nil {
			errs = append(errs, *e)
		}
	}
	return errs
}

func validateArrayItem(field string, item *itemSchema, elem any) *ValidationError {
	switch item.Type {
	case "string":
		s, ok := elem.(string)
		if !ok {
			return &ValidationError{Field: field, Code: "INVALID_TYPE", Message: field + " must be a string"}
		}
		if len(s) > MaxStringLen || hasControlChars(s) || strings.TrimSpace(s) == "" || s != strings.TrimSpace(s) {
			return &ValidationError{Field: field, Code: "INVALID_VALUE", Message: field + " invalid string"}
		}
		if item.re != nil && !item.re.MatchString(s) {
			return &ValidationError{Field: field, Code: "INVALID_VALUE", Message: field + " failed pattern match"}
		}
		if len(item.Enum) > 0 && !inEnum(item.Enum, s) {
			return &ValidationError{Field: field, Code: "INVALID_ENUM", Message: field + " value not allowed"}
		}
	case "integer":
		num, ok := elem.(json.Number)
		if !ok || strings.ContainsAny(num.String(), ".eE") {
			return &ValidationError{Field: field, Code: "INVALID_TYPE", Message: field + " must be an integer"}
		}
		if _, err := num.Int64(); err != nil {
			return &ValidationError{Field: field, Code: "INVALID_TYPE", Message: field + " invalid integer"}
		}
	}
	return nil
}

func inEnum(enum []any, target string) bool {
	for _, e := range enum {
		if s, ok := e.(string); ok && s == target {
			return true
		}
	}
	return false
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return true
		}
		if (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
