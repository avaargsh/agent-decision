package decision

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"time"
)

const metadataCommitReceiptSchema = "decision.metadata-commit-receipt.v1"
const metadataCommitReceiptDomain = "decision-metadata-commit-receipt-v1\x00"
const maxMetadataCommitReceiptBytes = 4096

// Historical commit attestation, not a live authorization, Permit, approval,
// execution token or proof of an atomic cross-service authority fence.
// No caller-supplied issuer or key is permitted in eventual service wiring.
type metadataCommitReceiptBody struct {
	SchemaVersion string `json:"schema_version"`
	Issuer string `json:"issuer"`
	KeyID string `json:"key_id"`
	TenantID string `json:"tenant_id"`
	InvocationID string `json:"invocation_id"`
	PlanHash string `json:"plan_hash"`
	ObservationSHA256 string `json:"observation_sha256"`
	RecordSHA256 string `json:"record_sha256"`
	RecordCreatedAt time.Time `json:"record_created_at"`
}

type metadataCommitReceipt struct {
	Body metadataCommitReceiptBody `json:"body"`
	Signature []byte `json:"signature"`
}

func metadataReceiptBody(issuer string, key ed25519.PublicKey, record metadataRecordCandidate) metadataCommitReceiptBody {
	return metadataCommitReceiptBody{
		SchemaVersion: metadataCommitReceiptSchema, Issuer: issuer, KeyID: acpHash(key),
		TenantID: record.TenantID, InvocationID: record.InvocationID,
		PlanHash: record.Plan.PlanHash, ObservationSHA256: record.ObservationSHA256,
		RecordSHA256: record.RecordSHA256, RecordCreatedAt: record.CreatedAt,
	}
}

// This private path takes the independently resolved candidate (never a
// client record), verifies actual stored bytes and waits for successful
// COMMIT before signing. A signing/transport failure after commit may be
// retried with fresh authority resolution. No wire is returned on DB error.
func (signer *metadataReceiptSigner) commit(ctx context.Context, s *PostgresStore, resolver *metadataCandidateResolver, expected metadataResolvedCandidate, now time.Time) ([]byte, bool, error) {
	if signer == nil || ctx == nil || signer.trust == nil || expected.Runtime.TenantID != signer.trust.tenant || len(signer.key) != ed25519.PrivateKeySize {
		return nil, false, ErrAuthorityRejected
	}
	record, created, err := s.saveOrGetMetadataCandidate(ctx, resolver, expected, now)
	if err != nil {
		return nil, false, err
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	body := metadataReceiptBody(signer.trust.issuer, signer.key.Public().(ed25519.PublicKey), record)
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, false, ErrAuthorityRejected
	}
	wire, err := json.Marshal(metadataCommitReceipt{
		Body: body, Signature: ed25519.Sign(signer.key, append([]byte(metadataCommitReceiptDomain), payload...)),
	})
	if err != nil || len(wire) > maxMetadataCommitReceiptBytes {
		return nil, false, ErrAuthorityRejected
	}
	return wire, created, nil
}

// Verify against a deployment-pinned issuer/key and independent observation
// plus expected record; never trust the wire's own claims as expectations.
// The signature attests a trusted issuer's claim, not current database state.
// Revocation, expiry and live policy checks belong to the separate PEP.
func verifyMetadataCommitReceipt(wire []byte, key ed25519.PublicKey, issuer string, resolver *metadataCandidateResolver, expected metadataResolvedCandidate, record metadataRecordCandidate) error {
	if len(key) != ed25519.PublicKeySize || !nameRe.MatchString(issuer) {
		return ErrAuthorityRejected
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return ErrAuthorityRejected
	}
	verified, err := resolver.verifyRecordCandidate(raw, expected)
	if err != nil {
		return err
	}
	var receipt metadataCommitReceipt
	if !decodeACP(wire, maxMetadataCommitReceiptBytes, &receipt, true) ||
		receipt.Body != metadataReceiptBody(issuer, key, verified) ||
		len(receipt.Signature) != ed25519.SignatureSize {
		return ErrAuthorityRejected
	}
	payload, err := json.Marshal(receipt.Body)
	if err != nil || !ed25519.Verify(key, append([]byte(metadataCommitReceiptDomain), payload...), receipt.Signature) {
		return ErrAuthorityRejected
	}
	return nil
}
