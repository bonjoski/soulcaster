package intoto

import (
	"bufio"
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/bonjoski/soulcaster/pkg/pqc"
)

const (
	// DSSEPayloadTypeInToto is the standard DSSE payload media type for in-toto statements.
	DSSEPayloadTypeInToto = "application/vnd.in-toto+json"

	maxDSSEBytes      = 32 << 20 // 32 MiB max DSSE envelope/payload size
	maxDSSESignatures = 16       // Cap signature entries to prevent verification CPU amplification
)

// DSSESignature represents a single signature entry inside a DSSE envelope.
type DSSESignature struct {
	KeyID string `json:"keyid,omitempty"`
	Sig   string `json:"sig"`
}

// DSSEEnvelope represents a Dead Simple Signing Envelope (DSSE v1.0).
type DSSEEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"`
	Signatures  []DSSESignature `json:"signatures"`
}

// VerifyDSSEOptions configures DSSE envelope verification with CNSA 2.0 strictness controls.
type VerifyDSSEOptions struct {
	TrustedKeys []pqc.VerifyingKey
	CNSA2Strict bool
}

// ComputePAE constructs the DSSEv1 Pre-Authentication Encoding byte slice:
// "DSSEv1 " + len(payloadType) + " " + payloadType + " " + len(payload) + " " + payload
func ComputePAE(payloadType string, payload []byte) []byte {
	prefix := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	out := make([]byte, len(prefix)+len(payload))
	copy(out, prefix)
	copy(out[len(prefix):], payload)
	return out
}

// KeyIDForPublicKey returns a deterministic 128-bit lowercase hex SHA-512 key identifier.
func KeyIDForPublicKey(pub pqc.VerifyingKey) string {
	return pub.KeyID()
}

// SignStatementDSSE serializes stmt and signs it inside a CNSA 2.0 ML-DSA-87 DSSEv1 envelope,
// returning both the structured envelope and newline-terminated JSONL bytes.
func SignStatementDSSE(stmt *Statement, priv *mldsa.PrivateKey) (*DSSEEnvelope, []byte, error) {
	if stmt == nil {
		return nil, nil, errors.New("cannot sign nil statement")
	}
	if priv == nil {
		return nil, nil, fmt.Errorf("%w: nil ML-DSA-87 private key", pqc.ErrInvalidMLDSA87Key)
	}
	vk, err := pqc.VerifyingKeyFromMLDSA87(priv.PublicKey())
	if err != nil {
		return nil, nil, err
	}
	if err := stmt.Validate(); err != nil {
		return nil, nil, fmt.Errorf("statement validation failed before signing: %w", err)
	}

	payloadBytes, err := json.Marshal(stmt)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to marshal statement payload: %w", err)
	}

	pae := ComputePAE(DSSEPayloadTypeInToto, payloadBytes)
	sig, err := pqc.SignMLDSA87(priv, pae)
	if err != nil {
		return nil, nil, err
	}

	env := &DSSEEnvelope{
		PayloadType: DSSEPayloadTypeInToto,
		Payload:     base64.StdEncoding.EncodeToString(payloadBytes),
		Signatures: []DSSESignature{
			{
				KeyID: KeyIDForPublicKey(vk),
				Sig:   base64.StdEncoding.EncodeToString(sig),
			},
		},
	}

	envJSON, err := json.Marshal(env)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to marshal DSSE envelope: %w", err)
	}
	return env, append(envJSON, '\n'), nil
}

// VerifyDSSE verifies a DSSEv1 signed attestation against one or more trusted verifying public keys
// (ML-DSA-87 primary, or legacy Ed25519 during non-strict migration), returning the validated
// in-toto Statement and the matched key ID.
func VerifyDSSE(data []byte, trustedKeys ...pqc.VerifyingKey) (*Statement, string, error) {
	return VerifyDSSEWithOptions(data, VerifyDSSEOptions{
		TrustedKeys: trustedKeys,
		CNSA2Strict: pqc.IsCNSA2Strict(),
	})
}

// VerifyDSSEWithOptions verifies a DSSEv1 signed attestation with explicit CNSA 2.0 strictness controls.
func VerifyDSSEWithOptions(data []byte, opts VerifyDSSEOptions) (*Statement, string, error) {
	if len(opts.TrustedKeys) == 0 {
		return nil, "", errors.New("no trusted verifying public keys provided for DSSE verification")
	}
	if len(data) == 0 {
		return nil, "", errors.New("empty DSSE attestation")
	}
	if len(data) > maxDSSEBytes {
		return nil, "", fmt.Errorf("DSSE attestation exceeds maximum allowed size (%d bytes)", maxDSSEBytes)
	}

	line, err := SingleNonEmptyLine(data)
	if err != nil {
		return nil, "", err
	}

	strict := opts.CNSA2Strict || pqc.IsCNSA2Strict()
	for i, k := range opts.TrustedKeys {
		if err := k.Validate(); err != nil {
			return nil, "", fmt.Errorf("trusted key[%d] invalid: %w", i, err)
		}
	}

	var env DSSEEnvelope
	if err := json.Unmarshal(line, &env); err != nil {
		return nil, "", fmt.Errorf("failed to unmarshal DSSE envelope: %w", err)
	}

	if env.PayloadType == "" && len(env.Signatures) == 0 {
		return nil, "", errors.New("unsigned attestation rejected: expected signed DSSE envelope")
	}
	if env.PayloadType != DSSEPayloadTypeInToto {
		return nil, "", fmt.Errorf("unexpected DSSE payloadType %q (want %q)", env.PayloadType, DSSEPayloadTypeInToto)
	}
	if env.Payload == "" {
		return nil, "", errors.New("DSSE envelope payload is empty")
	}
	if len(env.Signatures) == 0 {
		return nil, "", errors.New("DSSE envelope contains zero signatures")
	}
	if len(env.Signatures) > maxDSSESignatures {
		return nil, "", fmt.Errorf("DSSE envelope exceeds maximum signature count (%d)", maxDSSESignatures)
	}

	payloadBytes, err := pqc.DecodeBase64Flexible(env.Payload)
	if err != nil {
		return nil, "", fmt.Errorf("failed to decode DSSE base64 payload: %w", err)
	}
	if len(payloadBytes) > maxDSSEBytes {
		return nil, "", fmt.Errorf("decoded DSSE payload exceeds maximum allowed size (%d bytes)", maxDSSEBytes)
	}

	pae := ComputePAE(env.PayloadType, payloadBytes)

	var (
		matchedKeyID  string
		verified      bool
		lastStrictErr error
	)
	for _, entry := range env.Signatures {
		sigBytes, err := pqc.DecodeBase64Flexible(entry.Sig)
		if err != nil {
			continue
		}
		for _, pub := range opts.TrustedKeys {
			if err := pub.Verify(pae, sigBytes, strict); err == nil {
				verified = true
				matchedKeyID = KeyIDForPublicKey(pub)
				break
			} else if errors.Is(err, pqc.ErrLegacyRejectedStrict) || errors.Is(err, pqc.ErrFIPSModuleIncompatible) {
				lastStrictErr = err
			}
		}
		if verified {
			break
		}
	}

	if !verified {
		if lastStrictErr != nil {
			return nil, "", fmt.Errorf("DSSE signature verification failed: %w", lastStrictErr)
		}
		return nil, "", errors.New("DSSE signature verification failed against trusted keys")
	}

	stmt, err := ParseStatement(payloadBytes)
	if err != nil {
		return nil, "", fmt.Errorf("verified DSSE payload failed in-toto statement validation: %w", err)
	}

	return stmt, matchedKeyID, nil
}

// SingleNonEmptyLine extracts the sole non-empty JSONL line from data, failing closed if empty
// or if multiple non-empty lines are present (preventing multi-line JSONL smuggling).
func SingleNonEmptyLine(data []byte) ([]byte, error) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), maxDSSEBytes+1024)
	var first []byte
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		if len(first) > 0 {
			return nil, errors.New("attestation JSONL contains multiple non-empty lines (single statement required)")
		}
		first = make([]byte, len(line))
		copy(first, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan attestation JSONL: %w", err)
	}
	if len(first) == 0 {
		return nil, errors.New("empty attestation JSONL")
	}
	return first, nil
}

// ParseMLDSA87PrivateKey loads an ML-DSA-87 private key from a file path, PEM block, or 32-byte seed.
func ParseMLDSA87PrivateKey(input string) (*mldsa.PrivateKey, error) {
	return pqc.ParseMLDSA87PrivateKey(input)
}

// ParseVerifyingKey loads an ML-DSA-87 (primary) or legacy Ed25519 (transition) public key.
func ParseVerifyingKey(input string) (pqc.VerifyingKey, error) {
	return pqc.ParseVerifyingKey(input)
}

// EncodeMLDSA87PublicKeyPEM encodes an ML-DSA-87 public key into PKIX PEM format.
func EncodeMLDSA87PublicKeyPEM(pub *mldsa.PublicKey) ([]byte, error) {
	return pqc.EncodeMLDSA87PublicKeyPEM(pub)
}

// EncodeMLDSA87PrivateKeyPEM encodes an ML-DSA-87 private key into PKCS#8 PEM format.
func EncodeMLDSA87PrivateKeyPEM(priv *mldsa.PrivateKey) ([]byte, error) {
	return pqc.EncodeMLDSA87PrivateKeyPEM(priv)
}
