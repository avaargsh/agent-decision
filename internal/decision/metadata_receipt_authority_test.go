package decision

import (
	"crypto/ed25519"
	"errors"
	"sync"
	"testing"
)

func TestMetadataReceiptAuthorityMonotonicTransitions(t *testing.T) {
	a, _, err := ed25519.GenerateKey(nil)
	if err != nil { t.Fatal(err) }
	b, _, err := ed25519.GenerateKey(nil)
	if err != nil { t.Fatal(err) }
	makeTrust := func(tenant string, keys ...metadataReceiptKey) *metadataReceiptTrust {
		t.Helper()
		s, err := newMetadataReceiptTrust(tenant, "decision", keys)
		if err != nil { t.Fatal(err) }
		return s
	}
	initial := makeTrust("tenant-a", metadataReceiptKey{a,metadataReceiptActive})
	rotated := makeTrust("tenant-a", metadataReceiptKey{a,metadataReceiptVerifyOnly},metadataReceiptKey{b,metadataReceiptActive})
	revoked := makeTrust("tenant-a",metadataReceiptKey{a,metadataReceiptRevoked},metadataReceiptKey{b,metadataReceiptActive})
	auth, err := newMetadataReceiptAuthority(1,initial)
	if err != nil { t.Fatal(err) }
	if err := auth.install(1,2,rotated); err != nil { t.Fatal(err) }
	for _, tc := range []struct{
		name string
		expected,next uint64
		trust *metadataReceiptTrust
	}{
		{"stale CAS",1,2,revoked},
		{"same revision",2,2,rotated},
		{"revision gap",2,4,revoked},
		{"remove old key",2,3,makeTrust("tenant-a",metadataReceiptKey{b,metadataReceiptActive})},
		{"reactivate retired key",2,3,makeTrust("tenant-a",metadataReceiptKey{a,metadataReceiptActive},metadataReceiptKey{b,metadataReceiptVerifyOnly})},
		{"cross tenant",2,3,makeTrust("tenant-b",metadataReceiptKey{a,metadataReceiptRevoked},metadataReceiptKey{b,metadataReceiptActive})},
	} {
		t.Run(tc.name,func(t *testing.T) {
			if err := auth.install(tc.expected,tc.next,tc.trust); !errors.Is(err,ErrAuthorityRejected) { t.Fatalf("invalid transition accepted: %v",err) }
		})
	}
	if err := auth.install(2,3,revoked); err != nil { t.Fatal(err) }
	if err := auth.install(3,4,rotated); !errors.Is(err,ErrAuthorityRejected) { t.Fatal("revocation reversed") }
	// Two competing deployment updates cannot both win the same CAS.
	var wg sync.WaitGroup
	results := make(chan error,2)
	for i:=0;i<2;i++ {
		wg.Add(1)
		go func(){ defer wg.Done(); results<-auth.install(3,4,revoked) }()
	}
	wg.Wait()
	close(results)
	success:=0
	for err:=range results {
		if err==nil { success++ } else if !errors.Is(err,ErrAuthorityRejected) { t.Fatal(err) }
	}
	if success!=1 { t.Fatalf("CAS winners: %d",success) }
}
