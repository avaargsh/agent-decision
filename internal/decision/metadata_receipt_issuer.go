package decision

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"time"
)

// metadataReceiptIssuer is the only orchestration path for issuing a metadata
// commit receipt. It composes the independently resolved Runtime/ACP
// observation, the tenant-bound ledger, and the read-only checkpoint gate.
// It does not authorize a protected effect or create an EngageGuard Permit.
type metadataReceiptIssuer struct {
	catalogAttestor *sql.DB
	catalogAttestorBinding runtimeLoginBinding
	store *PostgresStore
	resolver *metadataCandidateResolver
	gate *metadataCheckpointReceiptGate
	key ed25519.PrivateKey
}

func newMetadataReceiptIssuer(store *PostgresStore,resolver *metadataCandidateResolver,gate *metadataCheckpointReceiptGate,key ed25519.PrivateKey)(*metadataReceiptIssuer,error) {
	if store==nil || store.db==nil || store.bound==nil || resolver==nil ||
		resolver.runtime==nil || resolver.runtime.runtime==nil || resolver.acp==nil || resolver.acp.client==nil ||
		!validMetadataPins(resolver.capability,resolver.toolBinding) ||
		len(key)!=ed25519.PrivateKeySize || gate==nil || gate.checkpoint==nil || gate.history==nil {
		return nil,ErrAuthorityRejected
	}
	app:=store.bound
	checkpoint,history:=gate.checkpoint,gate.history
	if !validDecisionSchema(app.schema) || !nameRe.MatchString(app.tenantID) ||
		resolver.runtime.tenant!=app.tenantID || app.tenantID!=history.tenant ||
		app.schema!=history.schema || app.login.Database!=history.binding.Database ||
		app.login.RoleName==history.binding.RoleName || app.login.RoleOID==history.binding.RoleOID ||
		history.kind!=metadataTrustReader || checkpoint.publisher ||
		checkpoint.db==nil || history.db==nil ||
		checkpoint.tenant!=history.tenant || checkpoint.issuer!=history.issuer ||
		checkpoint.genesis!=history.genesis ||
		checkpoint.binding.Database==history.binding.Database ||
		checkpoint.binding.RoleName==history.binding.RoleName ||
		checkpoint.binding.RoleOID==history.binding.RoleOID ||
		!validDecisionSchema(checkpoint.schema) ||
		checkpoint.binding.Database=="" || checkpoint.binding.RoleName=="" || checkpoint.binding.RoleOID==0 ||
		history.binding.Database=="" || history.binding.RoleName=="" || history.binding.RoleOID==0 ||
		app.login.Database=="" || app.login.RoleName=="" || app.login.RoleOID==0 ||
		resolver.runtime.runtime.origin=="" || resolver.acp.origin=="" ||
		resolver.runtime.runtime.origin==resolver.acp.origin {
		return nil,ErrAuthorityRejected
	}
	return &metadataReceiptIssuer{store:store,resolver:resolver,gate:gate,key:append(ed25519.PrivateKey(nil),key...)},nil
}

// issueResolved is the single synchronous commit-and-deliver path. The
// callback runs while the independent checkpoint shared lock is held. It must
// write the receipt response before returning and must never queue it for
// later delivery.
func (s *metadataReceiptIssuer) issueResolved(ctx context.Context,expected metadataResolvedCandidate,now time.Time,deliver func([]byte,bool)error)(bool,error) {
	if s==nil || ctx==nil || deliver==nil || now.IsZero() ||
		expected.Runtime.TenantID!=s.gate.history.tenant ||
		!expected.Runtime.valid(expected.Runtime.TenantID,expected.Runtime.RunID,expected.Runtime.InvocationID) {
		return false,ErrAuthorityRejected
	}
	signer,err:=s.gate.bindSigner(ctx,s.key)
	if err!=nil { return false,err }
	return signer.commitAndDeliver(ctx,s.store,s.resolver,expected,now.UTC().Truncate(time.Microsecond),deliver)
}

func (s *metadataReceiptIssuer) acquireDecisionCatalogFence(ctx context.Context)(*sql.Tx,error) {
	if s==nil || ctx==nil || s.catalogAttestor==nil || s.store==nil || s.store.bound==nil ||
		s.catalogAttestorBinding.Database=="" || s.catalogAttestorBinding.RoleName=="" || s.catalogAttestorBinding.RoleOID==0 {
		return nil,ErrCatalogDrift
	}
	tx,err:=s.catalogAttestor.BeginTx(ctx,&sql.TxOptions{ReadOnly:true})
	if err!=nil { return nil,storeUnavailable("begin Decision catalog fence",err) }
	fail:=func(err error)(*sql.Tx,error){ _=tx.Rollback();return nil,err }
	if err:=verifyCatalogAttestorTransactionIdentity(ctx,tx,s.store.bound.schema);err!=nil { return fail(err) }
	binding,err:=catalogAttestorBindingTx(ctx,tx)
	if err!=nil || binding!=s.catalogAttestorBinding { return fail(ErrCatalogDrift) }
	if _,err:=tx.ExecContext(ctx,"SELECT pg_catalog.pg_advisory_xact_lock_shared(71004,1)");err!=nil {
		return fail(storeUnavailable("lock Decision migration fence",err))
	}
	return tx,nil
}

func (s *metadataReceiptIssuer) verifyDeploymentCatalog(ctx context.Context,fence *sql.Tx) error {
	if s==nil || ctx==nil || fence==nil { return ErrCatalogDrift }
	// The shared advisory fence remains held by the caller through commit and
	// synchronous delivery. V5/V6 migration transactions take its exclusive mate.
	if err:=verifyInstalledDecisionCatalog(ctx,s.catalogAttestor,s.store.bound.schema,6);err!=nil { return err }
	if err:=verifyMetadataRuntimeRoleV5(ctx,s.store.db,s.store.bound.schema,RuntimeRoleApplication,s.store.bound.login);err!=nil { return err }
	if err:=VerifyInstalledMetadataCheckpointV1(ctx,s.gate.checkpoint.db,s.gate.checkpoint.schema,s.gate.checkpoint.binding.Database,s.gate.history.binding.Database);err!=nil { return err }
	return nil
}

// IssueAndDeliver re-attests the deployment and both live authorities for
// every request, then keeps the external checkpoint fence through the
// synchronous response write.
func (s *metadataReceiptIssuer) IssueAndDeliver(ctx context.Context,runID,invocationID string,deliver func([]byte,bool)error)(bool,error) {
	if s==nil || ctx==nil || deliver==nil { return false,ErrAuthorityRejected }
	ctx,cancel:=context.WithTimeout(ctx,30*time.Second)
	defer cancel()
	fence,err:=s.acquireDecisionCatalogFence(ctx)
	if err!=nil { return false,err }
	defer fence.Rollback()
	if err:=s.verifyDeploymentCatalog(ctx,fence);err!=nil { return false,err }
	expected,err:=s.resolver.resolve(ctx,runID,invocationID)
	if err!=nil { return false,err }
	return s.issueResolved(ctx,expected,time.Now().UTC(),deliver)
}

// Ready performs a fresh read-only catalog/role audit and confirms that the
// currently checkpointed trust snapshot still authorizes this signing key.
func (s *metadataReceiptIssuer) Ready(ctx context.Context) error {
	if s==nil || ctx==nil { return ErrAuthorityRejected }
	ctx,cancel:=context.WithTimeout(ctx,30*time.Second)
	defer cancel()
	fence,err:=s.acquireDecisionCatalogFence(ctx)
	if err!=nil { return err }
	defer fence.Rollback()
	if err:=s.verifyDeploymentCatalog(ctx,fence);err!=nil { return err }
	_,err=s.gate.bindSigner(ctx,s.key)
	return err
}

// MetadataReceiptIssuer exposes the checkpoint-gated issuer to transport adapters.
// Construction remains deployment-controlled; callers cannot supply trust state.
type MetadataReceiptIssuer = metadataReceiptIssuer
