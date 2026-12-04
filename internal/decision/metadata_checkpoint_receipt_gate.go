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

// commitAndDeliver holds a shared Checkpoint transaction lock across the
// durable Decision commit, post-commit history revalidation and synchronous
// delivery callback. Checkpoint confirmation takes the matching exclusive
// lock, so revocation cannot become confirmed between commit and delivery.
// The callback MUST perform the irreversible response write synchronously;
// it must not retain the bytes for delivery after returning. A failed callback
// may leave a committed row; a fresh signer can safely replay it idempotently.
func (s *metadataCheckpointSigner) commitAndDeliver(ctx context.Context,store *PostgresStore,resolver *metadataCandidateResolver,expected metadataResolvedCandidate,now time.Time,deliver func([]byte,bool)error)(bool,error) {
	if s==nil || s.gate==nil || ctx==nil || store==nil || resolver==nil || deliver==nil {
		return false,ErrAuthorityRejected
	}
	ctx,cancel:=context.WithTimeout(ctx,15*time.Second)
	defer cancel()
	g:=s.gate
	fenceTx,a,head,err:=g.checkpoint.acquireFence(ctx,g.history)
	if err!=nil { return false,err }
	defer fenceTx.Rollback()
	if head!=s.anchor { return false,ErrAuthorityRejected }
	signer,err:=a.bindSigner(s.key)
	if err!=nil { return false,err }
	wire,created,err:=signer.commit(ctx,store,resolver,expected,now)
	if err!=nil { return false,err }
	observed,err:=g.checkpoint.readTx(ctx,fenceTx)
	if err!=nil { return false,err }
	if observed!=head { return false,ErrAuthorityRejected }
	_,historyHead,err:=g.history.load(ctx,head)
	if err!=nil { return false,err }
	if historyHead!=head { return false,ErrAuthorityRejected }
	if err:=ctx.Err();err!=nil { return false,err }
	if err:=deliver(bytes.Clone(wire),created);err!=nil { return created,err }
	return created,nil
}

// Historical receipt verification is serialized against confirmed checkpoint
// changes, but returning from this method is not a Permit/PEP execution fence.
// A protected effect must be performed under its own synchronous gate.
func (g *metadataCheckpointReceiptGate) verify(ctx context.Context,wire []byte,resolver *metadataCandidateResolver,expected metadataResolvedCandidate,record metadataRecordCandidate) error {
	if g==nil || ctx==nil || resolver==nil { return ErrAuthorityRejected }
	ctx,cancel:=context.WithTimeout(ctx,15*time.Second)
	defer cancel()
	fenceTx,a,head,err:=g.checkpoint.acquireFence(ctx,g.history)
	if err!=nil { return err }
	defer fenceTx.Rollback()
	if err:=a.verify(wire,resolver,expected,record);err!=nil { return err }
	observed,err:=g.checkpoint.readTx(ctx,fenceTx)
	if err!=nil { return err }
	if observed!=head { return ErrAuthorityRejected }
	_,historyHead,err:=g.history.load(ctx,head)
	if err!=nil { return err }
	if historyHead!=head { return ErrAuthorityRejected }
	return ctx.Err()
}
