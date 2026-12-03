package decision

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"time"
)

// Candidate service boundary: only reader pools, deployment-owned key
// material and an independently confirmed exact anchor. Never hand the
// recovered process-local authority to a request caller.
type metadataCheckpointReceiptGate struct {
	checkpoint *metadataCheckpointStore
	history *metadataTrustHistoryStore
}

func newMetadataCheckpointReceiptGate(checkpoint *metadataCheckpointStore,history *metadataTrustHistoryStore)(*metadataCheckpointReceiptGate,error) {
	if checkpoint==nil || history==nil || checkpoint.publisher || history.kind!=metadataTrustReader ||
		checkpoint.binding.Database==history.binding.Database || checkpoint.tenant!=history.tenant ||
		checkpoint.issuer!=history.issuer || checkpoint.genesis!=history.genesis {
		return nil,ErrAuthorityRejected
	}
	return &metadataCheckpointReceiptGate{checkpoint:checkpoint,history:history},nil
}

type metadataCheckpointSigner struct {
	gate *metadataCheckpointReceiptGate
	anchor metadataTrustAnchor
	key ed25519.PrivateKey
}

func (g *metadataCheckpointReceiptGate) bindSigner(ctx context.Context,key ed25519.PrivateKey)(*metadataCheckpointSigner,error) {
	if g==nil || ctx==nil { return nil,ErrAuthorityRejected }
	ctx,cancel:=context.WithTimeout(ctx,15*time.Second)
	defer cancel()
	a,anchor,err:=g.checkpoint.recover(ctx,g.history)
	if err!=nil { return nil,err }
	if _,err:=a.bindSigner(key);err!=nil { return nil,err }
	return &metadataCheckpointSigner{gate:g,anchor:anchor,key:bytes.Clone(key)},nil
}

// The exact anchor must remain observed before and after signing. A record
// may already be durably committed if the final observation fails; return
// no receipt and retry idempotently with fresh authority and signer.
// This is a sampled fence, NOT atomic across databases or network delivery.
func (s *metadataCheckpointSigner) commit(ctx context.Context,store *PostgresStore,resolver *metadataCandidateResolver,expected metadataResolvedCandidate,now time.Time)([]byte,bool,error) {
	if s==nil || s.gate==nil || ctx==nil || store==nil || resolver==nil {
		return nil,false,ErrAuthorityRejected
	}
	ctx,cancel:=context.WithTimeout(ctx,15*time.Second)
	defer cancel()
	g:=s.gate
	a,head,err:=g.checkpoint.recover(ctx,g.history)
	if err!=nil { return nil,false,err }
	if head!=s.anchor { return nil,false,ErrAuthorityRejected }
	signer,err:=a.bindSigner(s.key)
	if err!=nil { return nil,false,err }
	wire,created,err:=signer.commit(ctx,store,resolver,expected,now)
	if err!=nil { return nil,false,err }
	_,last,err:=g.checkpoint.recover(ctx,g.history)
	if err!=nil { return nil,false,err }
	if last!=head { return nil,false,ErrAuthorityRejected }
	if err:=ctx.Err();err!=nil { return nil,false,err }
	return wire,created,nil
}

// Historical receipts are checked against currently observed confirmed trust,
// with an independent record and observation. This is not a Permit check.
func (g *metadataCheckpointReceiptGate) verify(ctx context.Context,wire []byte,resolver *metadataCandidateResolver,expected metadataResolvedCandidate,record metadataRecordCandidate) error {
	if g==nil || ctx==nil || resolver==nil { return ErrAuthorityRejected }
	ctx,cancel:=context.WithTimeout(ctx,15*time.Second)
	defer cancel()
	a,head,err:=g.checkpoint.recover(ctx,g.history)
	if err!=nil { return err }
	if err:=a.verify(wire,resolver,expected,record);err!=nil { return err }
	_,last,err:=g.checkpoint.recover(ctx,g.history)
	if err!=nil { return err }
	if last!=head { return ErrAuthorityRejected }
	return ctx.Err()
}
