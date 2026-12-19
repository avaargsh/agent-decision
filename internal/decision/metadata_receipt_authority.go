package decision

import (
	"context"
	"crypto/ed25519"
	"sync"
	"time"
)

// In-process authority for explicitly installed deployment trust snapshots.
// It is not a durable monotonic anchor or a distributed revocation protocol.
// All operations must use this authority (not retained raw snapshots/signers).
type metadataReceiptAuthority struct {
	mu sync.RWMutex
	revision uint64
	trust *metadataReceiptTrust
}

func newMetadataReceiptAuthority(revision uint64, trust *metadataReceiptTrust) (*metadataReceiptAuthority,error) {
	if revision==0 || trust==nil || trust.active=="" {
		return nil,ErrAuthorityRejected
	}
	return &metadataReceiptAuthority{revision:revision,trust:trust},nil
}

// A reviewed update must use exact CAS and the next contiguous revision.
// Retain every historical key (including revoked tombstones); the bounded
// 16-key snapshot fails closed at capacity rather than discarding revocations.
func (a *metadataReceiptAuthority) install(expected,next uint64, trust *metadataReceiptTrust) error {
	if a==nil || trust==nil { return ErrAuthorityRejected }
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.trust==nil || expected!=a.revision || next==0 || next!=expected+1 ||
		trust.tenant!=a.trust.tenant || trust.issuer!=a.trust.issuer {
		return ErrAuthorityRejected
	}
	for id,previous:=range a.trust.keys {
		current,ok:=trust.keys[id]
		if !ok { return ErrAuthorityRejected }
		switch previous.state {
		case metadataReceiptActive:
			// Active may remain active, retire, or be revoked.
		case metadataReceiptVerifyOnly:
			if current.state==metadataReceiptActive { return ErrAuthorityRejected }
		case metadataReceiptRevoked:
			if current.state!=metadataReceiptRevoked { return ErrAuthorityRejected }
		default:
			return ErrAuthorityRejected
		}
	}
	for id,key:=range trust.keys {
		if _,ok:=a.trust.keys[id]; !ok && key.state!=metadataReceiptActive {
			return ErrAuthorityRejected
		}
	}
	a.trust=trust
	a.revision=next
	return nil
}

// A bound signer handle cannot sign after any newer snapshot is installed.
// Raw signer remains an internal codec helper, never a service entrypoint.
type metadataReceiptAuthoritySigner struct {
	authority *metadataReceiptAuthority
	revision uint64
	signer *metadataReceiptSigner
}

func (a *metadataReceiptAuthority) bindSigner(key ed25519.PrivateKey) (*metadataReceiptAuthoritySigner,error) {
	if a==nil { return nil,ErrAuthorityRejected }
	a.mu.RLock()
	defer a.mu.RUnlock()
	signer,err:=newMetadataReceiptSigner(a.trust,key)
	if err!=nil { return nil,err }
	return &metadataReceiptAuthoritySigner{authority:a,revision:a.revision,signer:signer},nil
}

// Hold the read lock through the bounded database transaction and signature.
// An installed revision therefore orders before or after the entire local
// issuance operation. A concurrent update waits; no claim about network
// delivery, independently cached consumers, or external authority freshness.
func (b *metadataReceiptAuthoritySigner) commit(ctx context.Context, store *PostgresStore, resolver *metadataCandidateResolver, expected metadataResolvedCandidate, now time.Time) ([]byte,bool,error) {
	if b==nil || b.authority==nil || b.signer==nil || ctx==nil {
		return nil,false,ErrAuthorityRejected
	}
	ctx,cancel:=context.WithTimeout(ctx,15*time.Second)
	defer cancel()
	a:=b.authority
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.revision!=b.revision || a.trust!=b.signer.trust {
		return nil,false,ErrAuthorityRejected
	}
	if err:=ctx.Err(); err!=nil { return nil,false,err }
	return b.signer.commit(ctx,store,resolver,expected,now)
}

func (a *metadataReceiptAuthority) verify(wire []byte,resolver *metadataCandidateResolver,expected metadataResolvedCandidate,record metadataRecordCandidate) error {
	if a==nil { return ErrAuthorityRejected }
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.trust.verify(wire,resolver,expected,record)
}
