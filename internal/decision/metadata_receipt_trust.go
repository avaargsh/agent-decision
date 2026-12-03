package decision

import (
	"bytes"
	"crypto/ed25519"
)

type metadataReceiptKeyState string

const (
	metadataReceiptActive metadataReceiptKeyState = "active"
	metadataReceiptVerifyOnly metadataReceiptKeyState = "verify_only"
	metadataReceiptRevoked metadataReceiptKeyState = "revoked"
	maxMetadataReceiptKeys = 16
)

type metadataReceiptKey struct {
	public ed25519.PublicKey
	state metadataReceiptKeyState
}

// Deployment-owned immutable snapshot. Key IDs derive from copied public
// keys; wire key IDs select only from this tenant/issuer allowlist.
// Installing a new snapshot is a trusted deployment operation, not a
// request parameter. This does not implement distributed rotation,
// rollback protection or live revocation propagation.
type metadataReceiptTrust struct {
	tenant string
	issuer string
	active string
	keys map[string]metadataReceiptKey
}

func newMetadataReceiptTrust(tenant, issuer string, keys []metadataReceiptKey) (*metadataReceiptTrust, error) {
	if !nameRe.MatchString(tenant) || !nameRe.MatchString(issuer) || len(keys) == 0 || len(keys) > maxMetadataReceiptKeys {
		return nil, ErrAuthorityRejected
	}
	t := &metadataReceiptTrust{tenant: tenant, issuer: issuer, keys: make(map[string]metadataReceiptKey, len(keys))}
	for _, key := range keys {
		if len(key.public) != ed25519.PublicKeySize {
			return nil, ErrAuthorityRejected
		}
		id := acpHash(key.public)
		if _, exists := t.keys[id]; exists {
			return nil, ErrAuthorityRejected
		}
		switch key.state {
		case metadataReceiptActive:
			if t.active != "" {
				return nil, ErrAuthorityRejected
			}
			t.active = id
		case metadataReceiptVerifyOnly, metadataReceiptRevoked:
		default:
			return nil, ErrAuthorityRejected
		}
		t.keys[id] = metadataReceiptKey{public: bytes.Clone(key.public), state: key.state}
	}
	if t.active == "" {
		return nil, ErrAuthorityRejected
	}
	return t, nil
}

// Only an active matching key may sign. Own a copy of private key material;
// callers cannot replace it by mutating the input slice after construction.
// A production signer still needs isolated key custody and rotation controls.
type metadataReceiptSigner struct {
	trust *metadataReceiptTrust
	key ed25519.PrivateKey
}

func newMetadataReceiptSigner(trust *metadataReceiptTrust, key ed25519.PrivateKey) (*metadataReceiptSigner, error) {
	if trust == nil || len(key) != ed25519.PrivateKeySize ||
		!bytes.Equal(key, ed25519.NewKeyFromSeed(key.Seed())) {
		return nil, ErrAuthorityRejected
	}
	if acpHash(key.Public().(ed25519.PublicKey)) != trust.active {
		return nil, ErrAuthorityRejected
	}
	return &metadataReceiptSigner{trust: trust, key: bytes.Clone(key)}, nil
}

// Verify using only the pinned snapshot and independent record/observation.
// Revoked and unknown keys never fall back to another key or issuer.
func (t *metadataReceiptTrust) verify(wire []byte, resolver *metadataCandidateResolver, expected metadataResolvedCandidate, record metadataRecordCandidate) error {
	if t == nil || record.TenantID != t.tenant || expected.Runtime.TenantID != t.tenant {
		return ErrAuthorityRejected
	}
	var receipt metadataCommitReceipt
	if !decodeACP(wire, maxMetadataCommitReceiptBytes, &receipt, true) ||
		receipt.Body.Issuer != t.issuer || receipt.Body.TenantID != t.tenant {
		return ErrAuthorityRejected
	}
	key, ok := t.keys[receipt.Body.KeyID]
	if !ok || (key.state != metadataReceiptActive && key.state != metadataReceiptVerifyOnly) {
		return ErrAuthorityRejected
	}
	return verifyMetadataCommitReceipt(wire, key.public, t.issuer, resolver, expected, record)
}
