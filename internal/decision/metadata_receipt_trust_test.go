package decision

import (
	"crypto/ed25519"
	"errors"
	"testing"
)

func TestMetadataReceiptTrustRejectsInvalidConfiguration(t *testing.T) {
	a, privateA, err := ed25519.GenerateKey(nil)
	if err != nil { t.Fatal(err) }
	b, _, err := ed25519.GenerateKey(nil)
	if err != nil { t.Fatal(err) }
	for _, tc := range []struct{
		name string
		tenant string
		issuer string
		keys []metadataReceiptKey
	}{
		{"empty", "tenant-a", "decision", nil},
		{"invalid tenant", "", "decision", []metadataReceiptKey{{a, metadataReceiptActive}}},
		{"invalid issuer", "tenant-a", "", []metadataReceiptKey{{a, metadataReceiptActive}}},
		{"no active", "tenant-a", "decision", []metadataReceiptKey{{a, metadataReceiptVerifyOnly}}},
		{"two active", "tenant-a", "decision", []metadataReceiptKey{{a, metadataReceiptActive}, {b, metadataReceiptActive}}},
		{"duplicate", "tenant-a", "decision", []metadataReceiptKey{{a, metadataReceiptActive}, {a, metadataReceiptRevoked}}},
		{"bad length", "tenant-a", "decision", []metadataReceiptKey{{a[:1], metadataReceiptActive}}},
		{"unknown state", "tenant-a", "decision", []metadataReceiptKey{{a, "unknown"}}},
		{"unbounded", "tenant-a", "decision", make([]metadataReceiptKey,maxMetadataReceiptKeys+1)},
	} {
		t.Run(tc.name,func(t *testing.T) {
			if got, err := newMetadataReceiptTrust(tc.tenant,tc.issuer,tc.keys); got != nil || !errors.Is(err,ErrAuthorityRejected) {
				t.Fatalf("invalid trust accepted: %v",err)
			}
		})
	}
	trust, err := newMetadataReceiptTrust("tenant-a","decision",[]metadataReceiptKey{{a,metadataReceiptActive}})
	if err != nil { t.Fatal(err) }
	privateA[0] ^= 1
	if got,err:=newMetadataReceiptSigner(trust,privateA); got != nil || !errors.Is(err,ErrAuthorityRejected) {
		t.Fatal("inconsistent private key accepted")
	}
}
