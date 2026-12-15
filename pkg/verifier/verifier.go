package verifier

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/bonjoski/soulcaster/pkg/intoto"
	"github.com/bonjoski/soulcaster/pkg/pqc"
	"github.com/bonjoski/soulcaster/pkg/wrapper"
)

const maxAttestationBytes = 32 << 20 // 32 MiB max attestation file size

// Options specifies inputs for attestation verification.
type Options struct {
	AttestationPath      string
	AttestationFromStdin bool   // True when reading attestation from stdin ('-'); fails closed if AttestationData is empty
	AttestationData      []byte // Optional raw attestation bytes (e.g. from stdin '-')
	BinaryPath           string
	WorkDir          string
	VerifySources    bool
	PublicKey        string
	TrustedKeys      []pqc.VerifyingKey
	AllowUnsignedDev bool
	CNSA2Strict      bool
}

// Result describes the verification outcome.
type Result struct {
	Passed              bool
	Signed              bool
	KeyAlgorithm        string
	VerifiedKeyID       string
	BinaryPath          string
	ExpectedDigest      string // Primary expected digest (SHA-512 when present, else SHA-256)
	ActualDigest        string // Primary computed digest (SHA-512)
	ActualSHA256        string // Computed interop SHA-256 digest
	SourceFilesVerified int
	HermeticMode        bool
	HermeticityTier     string
	SubjectName         string
	Message             string
}

// Verify checks the cryptographic DSSE signature and hermetic integrity of the given binary
// against its in-toto SLSA attestation using fail-closed multi-digest AND verification.
func Verify(opts Options) (*Result, error) {
	if opts.AttestationPath == "" && len(opts.AttestationData) == 0 {
		return nil, errors.New("attestation file path must be specified")
	}
	if opts.BinaryPath == "" {
		return nil, errors.New("target binary path must be specified")
	}

	strict := opts.CNSA2Strict || pqc.IsCNSA2Strict()

	workDir := opts.WorkDir
	if workDir == "" {
		var err error
		workDir, err = os.Getwd()
		if err != nil {
			return nil, fmt.Errorf("failed to get current working directory: %w", err)
		}
	}
	absWorkDir, err := filepath.Abs(workDir)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve working directory: %w", err)
	}

	absAttestation := opts.AttestationPath
	if absAttestation != "" && absAttestation != "-" && !filepath.IsAbs(absAttestation) {
		absAttestation = filepath.Join(absWorkDir, opts.AttestationPath)
	}

	absBinary := opts.BinaryPath
	if !filepath.IsAbs(absBinary) {
		absBinary = filepath.Join(absWorkDir, opts.BinaryPath)
	}

	// 1. Resolve trusted verifying public keys (ML-DSA-87 primary, legacy Ed25519 in non-strict transition).
	trustedKeys, err := collectTrustedKeys(opts)
	if err != nil {
		return nil, err
	}
	if !opts.AllowUnsignedDev && len(trustedKeys) == 0 {
		return nil, errors.New("signature verification required: provide --public-key or SOULCASTER_PUBLIC_KEY (or --allow-unsigned-dev for local development)")
	}

	// 2. Read bounded attestation payload and verify DSSE signature (unless explicit dev mode).
	var data []byte
	if opts.AttestationFromStdin {
		if len(opts.AttestationData) == 0 {
			return nil, errors.New("empty attestation payload from stdin ('-')")
		}
		if int64(len(opts.AttestationData)) > maxAttestationBytes {
			return nil, fmt.Errorf("attestation stream exceeds maximum allowed size (%d bytes)", maxAttestationBytes)
		}
		data = opts.AttestationData
	} else if len(opts.AttestationData) > 0 {
		if int64(len(opts.AttestationData)) > maxAttestationBytes {
			return nil, fmt.Errorf("attestation stream exceeds maximum allowed size (%d bytes)", maxAttestationBytes)
		}
		data = opts.AttestationData
	} else {
		data, err = pqc.ReadRegularNoFollow(absAttestation, maxAttestationBytes)
		if err != nil {
			return nil, fmt.Errorf("failed to read attestation file %q: %w", absAttestation, err)
		}
	}

	var stmt *intoto.Statement
	var signed bool
	var verifiedKeyID string
	keyAlg := "unsigned"
	if !opts.AllowUnsignedDev || len(trustedKeys) > 0 {
		stmt, verifiedKeyID, err = intoto.VerifyDSSEWithOptions(data, intoto.VerifyDSSEOptions{
			TrustedKeys: trustedKeys,
			CNSA2Strict: strict,
		})
		if err != nil {
			return &Result{
				Passed:     false,
				Signed:     false,
				BinaryPath: absBinary,
				Message:    fmt.Sprintf("ATTESTATION SIGNATURE VERIFICATION FAILED: %v", err),
			}, fmt.Errorf("attestation signature verification failed: %w", err)
		}
		signed = true
		for _, tk := range trustedKeys {
			if intoto.KeyIDForPublicKey(tk) == verifiedKeyID {
				keyAlg = tk.Algorithm()
				break
			}
		}
	} else {
		line, lineErr := intoto.SingleNonEmptyLine(data)
		if lineErr != nil {
			return nil, fmt.Errorf("attestation schema validation error: %w", lineErr)
		}
		stmt, err = intoto.ParseStatement(line)
		if err != nil {
			return nil, fmt.Errorf("attestation schema validation error: %w", err)
		}
	}

	// 3. Hash actual binary on disk (dual SHA-512 + SHA-256 in one pass).
	if _, err := os.Stat(absBinary); err != nil {
		return nil, fmt.Errorf("target binary %q does not exist: %w", absBinary, err)
	}

	actualDigests, err := wrapper.HashBinaryDual(absBinary)
	if err != nil {
		return nil, fmt.Errorf("failed to calculate binary hashes: %w", err)
	}

	// 4. Match subject in attestation.
	binaryBaseName := filepath.Base(absBinary)
	var matchedSubject *intoto.ResourceDescriptor
	for i := range stmt.Subject {
		subj := &stmt.Subject[i]
		if subj.Name == binaryBaseName || subj.Name == opts.BinaryPath || strings.HasSuffix(subj.URI, binaryBaseName) {
			matchedSubject = subj
			break
		}
	}
	if matchedSubject == nil && len(stmt.Subject) == 1 {
		matchedSubject = &stmt.Subject[0]
	}
	if matchedSubject == nil {
		return &Result{
			Passed:         false,
			Signed:         signed,
			VerifiedKeyID:  verifiedKeyID,
			BinaryPath:     absBinary,
			ActualDigest:   actualDigests.SHA512,
			ActualSHA256:   actualDigests.SHA256,
			ExpectedDigest: "(no matching subject)",
			Message:        fmt.Sprintf("binary %q not found in attestation subjects", binaryBaseName),
		}, fmt.Errorf("tamper alert: binary %q is not covered by attestation subjects", binaryBaseName)
	}

	expectedPrimary := strings.ToLower(strings.TrimSpace(matchedSubject.Digest["sha512"]))
	if expectedPrimary == "" {
		expectedPrimary = strings.ToLower(strings.TrimSpace(matchedSubject.Digest["sha256"]))
	}

	// 5. Fail-closed multi-digest AND verification across ALL present subject digests (sha512 + sha256).
	if err := pqc.VerifyDigestSet(matchedSubject.Digest, actualDigests, strict); err != nil {
		if errors.Is(err, pqc.ErrLegacyRejectedStrict) {
			return &Result{
				Passed:         false,
				Signed:         signed,
				VerifiedKeyID:  verifiedKeyID,
				BinaryPath:     absBinary,
				SubjectName:    matchedSubject.Name,
				ExpectedDigest: expectedPrimary,
				ActualDigest:   actualDigests.SHA512,
				ActualSHA256:   actualDigests.SHA256,
				Message:        fmt.Sprintf("CNSA 2.0 STRICT REJECTION: %v", err),
			}, fmt.Errorf("CNSA 2.0 strict verification failure for %q: %w", binaryBaseName, err)
		}
		return &Result{
			Passed:         false,
			Signed:         signed,
			VerifiedKeyID:  verifiedKeyID,
			BinaryPath:     absBinary,
			SubjectName:    matchedSubject.Name,
			ExpectedDigest: expectedPrimary,
			ActualDigest:   actualDigests.SHA512,
			ActualSHA256:   actualDigests.SHA256,
			Message: fmt.Sprintf("TAMPERED BINARY DETECTED! Multi-digest verification failed (%v)",
				err),
		}, fmt.Errorf("verification failure: binary %q has been tampered with or modified post-attestation: %w", binaryBaseName, err)
	}

	// 6. Verify source files fail-closed if requested.
	verifiedSources := 0
	sources := stmt.Predicate.BuildDefinition.ExternalParameters.SourceFiles
	if opts.VerifySources {
		if err := verifyWorkspaceSources(absWorkDir, absBinary, absAttestation, sources, strict); err != nil {
			return &Result{
				Passed:         false,
				Signed:         signed,
				VerifiedKeyID:  verifiedKeyID,
				BinaryPath:     absBinary,
				SubjectName:    matchedSubject.Name,
				ExpectedDigest: expectedPrimary,
				ActualDigest:   actualDigests.SHA512,
				ActualSHA256:   actualDigests.SHA256,
				Message:        fmt.Sprintf("SOURCE TAMPER DETECTED: %v", err),
			}, fmt.Errorf("verification failure: %w", err)
		}
		verifiedSources = len(sources)
	} else {
		verifiedSources = len(sources)
	}

	hermetic := stmt.Predicate.BuildDefinition.InternalParameters.HermeticMode
	hermeticityTier := intoto.InferHermeticityTier(stmt.Predicate.BuildDefinition.InternalParameters)
	msg := fmt.Sprintf("[PASS] Unsigned-Dev Integrity Checked: %d source files, hermeticity_tier=%s (NOT SLSA Level 3 signed).", verifiedSources, hermeticityTier)
	if signed {
		msg = fmt.Sprintf("[PASS] Signed Attestation & Integrity Verified (key=%s): %d source files, hermetic=%t, hermeticity_tier=%s.",
			verifiedKeyID, verifiedSources, hermetic, hermeticityTier)
	}

	return &Result{
		Passed:              true,
		Signed:              signed,
		KeyAlgorithm:        keyAlg,
		VerifiedKeyID:       verifiedKeyID,
		BinaryPath:          absBinary,
		SubjectName:         matchedSubject.Name,
		ExpectedDigest:      expectedPrimary,
		ActualDigest:        actualDigests.SHA512,
		ActualSHA256:        actualDigests.SHA256,
		SourceFilesVerified: verifiedSources,
		HermeticMode:        hermetic,
		HermeticityTier:     hermeticityTier,
		Message:             msg,
	}, nil
}

func collectTrustedKeys(opts Options) ([]pqc.VerifyingKey, error) {
	keys := make([]pqc.VerifyingKey, 0, len(opts.TrustedKeys)+2)
	for _, k := range opts.TrustedKeys {
		if err := k.Validate(); err != nil {
			return nil, fmt.Errorf("invalid trusted verifying public key: %w", err)
		}
		keys = append(keys, k)
	}

	for _, spec := range []string{opts.PublicKey, os.Getenv("SOULCASTER_PUBLIC_KEY")} {
		if strings.TrimSpace(spec) == "" {
			continue
		}
		pub, err := intoto.ParseVerifyingKey(spec)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted verifying public key: %w", err)
		}
		keys = append(keys, pub)
	}
	return keys, nil
}

func verifyWorkspaceSources(absWorkDir, absBinary, absAttestation string, sources []intoto.ResourceDescriptor, strict bool) error {
	realWorkDir, err := filepath.EvalSymlinks(absWorkDir)
	if err != nil {
		return fmt.Errorf("failed to resolve workspace root %q: %w", absWorkDir, err)
	}

	attestedSet := make(map[string]bool, len(sources))
	for _, src := range sources {
		if src.Name == "" || strings.ContainsRune(src.Name, 0) {
			return errors.New("attestation contains empty or NUL source file path")
		}
		fromSlash := filepath.FromSlash(src.Name)
		if filepath.IsAbs(fromSlash) {
			return fmt.Errorf("source path %q must be relative to workspace", src.Name)
		}
		cleanRel := filepath.Clean(fromSlash)
		if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("source path traversal rejected: %q escapes workspace", src.Name)
		}

		if err := pqc.ValidateDigestSetFormat(src.Digest); err != nil {
			return fmt.Errorf("source file %q has missing or invalid digest in attestation: %w", src.Name, err)
		}

		localPath := filepath.Join(absWorkDir, cleanRel)
		linfo, err := os.Lstat(localPath)
		if err != nil {
			return fmt.Errorf("attested source file %q is missing on disk: %w", src.Name, err)
		}
		if linfo.IsDir() {
			return fmt.Errorf("attested source file %q is a directory on disk", src.Name)
		}

		realLocal, err := filepath.EvalSymlinks(localPath)
		if err != nil {
			return fmt.Errorf("failed to resolve source path %q: %w", src.Name, err)
		}
		if !wrapper.IsWithinDir(realWorkDir, realLocal) {
			return fmt.Errorf("symlink escape detected: source file %q resolves outside workspace", src.Name)
		}

		localDigests, err := hashFileDual(realLocal)
		if err != nil {
			return fmt.Errorf("failed to read source file %q: %w", localPath, err)
		}
		if err := pqc.VerifyDigestSet(src.Digest, localDigests, strict); err != nil {
			return fmt.Errorf("source file %q failed multi-digest verification: %w", src.Name, err)
		}
		attestedSet[filepath.ToSlash(cleanRel)] = true
	}

	// Ensure no unattested source/manifest/vendor files were added to workDir.
	diskFiles, err := wrapper.ScanSourceFiles(absWorkDir)
	if err != nil {
		return fmt.Errorf("workspace source scan failed: %w", err)
	}
	cleanBin := filepath.Clean(absBinary)
	cleanAttest := filepath.Clean(absAttestation)
	for _, f := range diskFiles {
		cleanDisk := filepath.Clean(f.Path)
		if cleanDisk == cleanBin || cleanDisk == cleanAttest {
			continue
		}
		if !attestedSet[f.RelPath] {
			return fmt.Errorf("unattested source file %q found in workspace", f.RelPath)
		}
	}
	return nil
}

func hashFileDual(path string) (pqc.DualDigests, error) {
	return wrapper.HashFileDual(path)
}
