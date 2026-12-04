package decision

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"fmt"
	"time"
)

// MetadataReceiptIssuerConfig is deployment-owned. Each role receives its
// own connection pool; Application, History and Catalog Attestor must share
// the pinned Decision database identity, while Checkpoint must have a
// different pinned server certificate identity and database.
type MetadataReceiptIssuerConfig struct {
	TenantID string
	Issuer string
	DecisionSchema string
	CheckpointSchema string
	ApplicationDB *PinnedPostgres
	HistoryReaderDB *PinnedPostgres
	CatalogAttestorDB *PinnedPostgres
	CheckpointReaderDB *PinnedPostgres
	Runtime AuthorityEndpoint
	ACP AuthorityEndpoint
	OutboundTLS AuthorityTLS
	Capability CapabilityRef
	ToolBindingDigest string
	GenesisPublicKey ed25519.PublicKey
	SigningKey ed25519.PrivateKey
}

func validatePinnedMetadataReceiptDatabaseSet(application,history,attestor,checkpoint *PinnedPostgres)error {
	all:=[]*PinnedPostgres{application,history,attestor,checkpoint}
	for _,pool:=range all {
		if pool==nil || pool.db==nil || !pool.verified || !digestRe.MatchString(pool.serverCertSHA256) {
			return ErrCatalogDrift
		}
	}
	decisionPin:=application.serverCertSHA256
	if history.serverCertSHA256!=decisionPin || attestor.serverCertSHA256!=decisionPin ||
		checkpoint.serverCertSHA256==decisionPin {
		return ErrCatalogDrift
	}
	return nil
}

func inspectRuntimeLoginBinding(ctx context.Context,db *sql.DB,schema string)(runtimeLoginBinding,error) {
	var binding runtimeLoginBinding
	if ctx==nil || db==nil || !validDecisionSchema(schema) { return binding,ErrCatalogDrift }
	tx,err:=db.BeginTx(ctx,&sql.TxOptions{ReadOnly:true})
	if err!=nil { return binding,storeUnavailable("begin runtime LOGIN inspection",err) }
	defer tx.Rollback()
	if err:=verifyRuntimeTransactionIdentity(ctx,tx,schema,nil);err!=nil { return binding,err }
	var oid int64
	err=tx.QueryRowContext(ctx,`SELECT pg_catalog.current_database(),session_user::text,r.oid::bigint
		FROM pg_catalog.pg_roles r WHERE r.rolname=session_user AND r.rolcanlogin`).Scan(&binding.Database,&binding.RoleName,&oid)
	if err!=nil || oid<1 || oid>int64(^uint32(0)) { return runtimeLoginBinding{},ErrCatalogDrift }
	binding.RoleOID=uint32(oid)
	if err:=tx.Commit();err!=nil { return runtimeLoginBinding{},storeUnavailable("commit runtime LOGIN inspection",err) }
	return binding,nil
}

func verifyCatalogAttestorTransactionIdentity(ctx context.Context,tx *sql.Tx,schema string)error {
	if tx==nil || !validDecisionSchema(schema) { return ErrCatalogDrift }
	var configuredPath string
	if err:=tx.QueryRowContext(ctx,"SELECT pg_catalog.current_setting('search_path')").Scan(&configuredPath);err!=nil ||
		configuredPath!=schema+", pg_catalog, pg_temp" {
		return fmt.Errorf("%w: catalog attestor search_path is not pinned",ErrCatalogDrift)
	}
	if err:=verifyRuntimeTransactionIdentity(ctx,tx,schema,nil);err!=nil { return err }
	var ok bool
	err:=tx.QueryRowContext(ctx,`
		WITH migration AS (
			SELECT pg_catalog.to_regclass(pg_catalog.format('%I.%I',$1::text,'schema_migrations')) AS oid
		)
		SELECT (SELECT oid IS NOT NULL AND pg_catalog.has_table_privilege(current_user,oid,'SELECT')
		  AND NOT pg_catalog.has_table_privilege(current_user,oid,'INSERT')
		  AND NOT pg_catalog.has_table_privilege(current_user,oid,'UPDATE')
		  AND NOT pg_catalog.has_table_privilege(current_user,oid,'DELETE')
		  AND NOT pg_catalog.has_table_privilege(current_user,oid,'TRUNCATE')
		  AND NOT pg_catalog.has_table_privilege(current_user,oid,'REFERENCES')
		  AND NOT pg_catalog.has_table_privilege(current_user,oid,'TRIGGER')
		  AND NOT EXISTS (
		    SELECT 1 FROM pg_catalog.pg_attribute a
		    WHERE a.attrelid=oid AND a.attnum>0 AND NOT a.attisdropped
		      AND (pg_catalog.has_column_privilege(current_user,oid,a.attnum,'INSERT')
		        OR pg_catalog.has_column_privilege(current_user,oid,a.attnum,'UPDATE')
		        OR pg_catalog.has_column_privilege(current_user,oid,a.attnum,'REFERENCES'))
		  ) FROM migration)
		AND NOT EXISTS (
		  SELECT 1 FROM pg_catalog.pg_class rel
		  JOIN pg_catalog.pg_namespace ns ON ns.oid=rel.relnamespace
		  WHERE ns.nspname=$1 AND rel.relname<>'schema_migrations'
		    AND (
		      (rel.relkind='S' AND (
		        pg_catalog.has_sequence_privilege(current_user,rel.oid,'USAGE')
		        OR pg_catalog.has_sequence_privilege(current_user,rel.oid,'SELECT')
		        OR pg_catalog.has_sequence_privilege(current_user,rel.oid,'UPDATE')))
		      OR (rel.relkind IN ('r','p','v','m','f') AND (
		        pg_catalog.has_table_privilege(current_user,rel.oid,'SELECT')
		        OR pg_catalog.has_table_privilege(current_user,rel.oid,'INSERT')
		        OR pg_catalog.has_table_privilege(current_user,rel.oid,'UPDATE')
		        OR pg_catalog.has_table_privilege(current_user,rel.oid,'DELETE')
		        OR pg_catalog.has_table_privilege(current_user,rel.oid,'TRUNCATE')
		        OR pg_catalog.has_table_privilege(current_user,rel.oid,'REFERENCES')
		        OR pg_catalog.has_table_privilege(current_user,rel.oid,'TRIGGER')
		        OR EXISTS (
		          SELECT 1 FROM pg_catalog.pg_attribute a
		          WHERE a.attrelid=rel.oid AND a.attnum>0 AND NOT a.attisdropped
		            AND (pg_catalog.has_column_privilege(current_user,rel.oid,a.attnum,'SELECT')
		              OR pg_catalog.has_column_privilege(current_user,rel.oid,a.attnum,'INSERT')
		              OR pg_catalog.has_column_privilege(current_user,rel.oid,a.attnum,'UPDATE')
		              OR pg_catalog.has_column_privilege(current_user,rel.oid,a.attnum,'REFERENCES'))
		        )))
		    )
		)
	`,schema).Scan(&ok)
	if err!=nil || !ok { return fmt.Errorf("%w: catalog attestor must have SELECT-only access to schema_migrations",ErrCatalogDrift) }
	return nil
}

func catalogAttestorBindingTx(ctx context.Context,tx *sql.Tx)(runtimeLoginBinding,error) {
	var binding runtimeLoginBinding
	if ctx==nil || tx==nil { return binding,ErrCatalogDrift }
	var oid int64
	err:=tx.QueryRowContext(ctx,`SELECT pg_catalog.current_database(),session_user::text,r.oid::bigint
		FROM pg_catalog.pg_roles r WHERE r.rolname=session_user AND r.rolcanlogin`).Scan(&binding.Database,&binding.RoleName,&oid)
	if err!=nil || oid<1 || oid>int64(^uint32(0)) { return runtimeLoginBinding{},ErrCatalogDrift }
	binding.RoleOID=uint32(oid)
	return binding,nil
}

func inspectCatalogAttestorBinding(ctx context.Context,db *sql.DB,schema string)(runtimeLoginBinding,error) {
	var binding runtimeLoginBinding
	if ctx==nil || db==nil || !validDecisionSchema(schema) { return binding,ErrCatalogDrift }
	tx,err:=db.BeginTx(ctx,&sql.TxOptions{ReadOnly:true})
	if err!=nil { return binding,storeUnavailable("begin catalog attestor inspection",err) }
	defer tx.Rollback()
	if err:=verifyCatalogAttestorTransactionIdentity(ctx,tx,schema);err!=nil { return binding,err }
	binding,err=catalogAttestorBindingTx(ctx,tx)
	if err!=nil { return runtimeLoginBinding{},err }
	if err:=tx.Commit();err!=nil { return runtimeLoginBinding{},storeUnavailable("commit catalog attestor inspection",err) }
	return binding,nil
}

// VerifyMetadataReceiptDeploymentCatalog accepts only a dedicated read-only
// LOGIN. It first audits that LOGIN's effective privileges, then verifies the
// exact V1-V6 migration chain and catalog shape without migration privileges.
func VerifyMetadataReceiptDeploymentCatalog(ctx context.Context,db *sql.DB,schema string)error {
	if ctx==nil || db==nil { return ErrStoreUnavailable }
	tx,err:=db.BeginTx(ctx,&sql.TxOptions{ReadOnly:true})
	if err!=nil { return storeUnavailable("begin metadata receipt catalog attestation",err) }
	if err:=verifyCatalogAttestorTransactionIdentity(ctx,tx,schema);err!=nil { _=tx.Rollback();return err }
	if err:=tx.Commit();err!=nil { return storeUnavailable("commit metadata receipt catalog identity",err) }
	return verifyInstalledDecisionCatalog(ctx,db,schema,6)
}

// NewMetadataReceiptIssuer builds the only production issuance composition.
// It refuses unpinned pools, shared Decision/Checkpoint server identities,
// mismatched databases, role reuse, catalog drift, unconfirmed genesis or a
// signing key absent from the externally checkpointed trust history.
func NewMetadataReceiptIssuer(ctx context.Context,cfg MetadataReceiptIssuerConfig)(*MetadataReceiptIssuer,error) {
	if ctx==nil || !nameRe.MatchString(cfg.TenantID) || !nameRe.MatchString(cfg.Issuer) ||
		!validDecisionSchema(cfg.DecisionSchema) || !validDecisionSchema(cfg.CheckpointSchema) ||
		len(cfg.SigningKey)!=ed25519.PrivateKeySize || len(cfg.GenesisPublicKey)!=ed25519.PublicKeySize {
		return nil,ErrAuthorityRejected
	}
	if err:=validatePinnedMetadataReceiptDatabaseSet(cfg.ApplicationDB,cfg.HistoryReaderDB,cfg.CatalogAttestorDB,cfg.CheckpointReaderDB);err!=nil { return nil,err }
	ctx,cancel:=context.WithTimeout(ctx,30*time.Second)
	defer cancel()
	appBinding,err:=inspectRuntimeLoginBinding(ctx,cfg.ApplicationDB.db,cfg.DecisionSchema)
	if err!=nil { return nil,err }
	historyBinding,err:=inspectRuntimeLoginBinding(ctx,cfg.HistoryReaderDB.db,cfg.DecisionSchema)
	if err!=nil { return nil,err }
	attestorBinding,err:=inspectCatalogAttestorBinding(ctx,cfg.CatalogAttestorDB.db,cfg.DecisionSchema)
	if err!=nil { return nil,err }
	checkpointBinding,err:=inspectRuntimeLoginBinding(ctx,cfg.CheckpointReaderDB.db,cfg.CheckpointSchema)
	if err!=nil { return nil,err }
	if appBinding.Database!=historyBinding.Database || appBinding.Database!=attestorBinding.Database ||
		checkpointBinding.Database==historyBinding.Database ||
		appBinding.RoleName==historyBinding.RoleName || appBinding.RoleName==attestorBinding.RoleName ||
		historyBinding.RoleName==attestorBinding.RoleName || checkpointBinding.RoleName==historyBinding.RoleName ||
		checkpointBinding.RoleName==appBinding.RoleName || checkpointBinding.RoleName==attestorBinding.RoleName {
		return nil,ErrCatalogDrift
	}
	if err:=verifyMetadataRuntimeRoleV5(ctx,cfg.ApplicationDB.db,cfg.DecisionSchema,RuntimeRoleApplication,appBinding);err!=nil { return nil,err }
	if err:=VerifyMetadataReceiptDeploymentCatalog(ctx,cfg.CatalogAttestorDB.db,cfg.DecisionSchema);err!=nil { return nil,err }
	if err:=VerifyInstalledMetadataCheckpointV1(ctx,cfg.CheckpointReaderDB.db,cfg.CheckpointSchema,checkpointBinding.Database,historyBinding.Database);err!=nil { return nil,err }
	trust,err:=newMetadataReceiptTrust(cfg.TenantID,cfg.Issuer,[]metadataReceiptKey{{public:bytes.Clone(cfg.GenesisPublicKey),state:metadataReceiptActive}})
	if err!=nil { return nil,err }
	_,genesis,err:=encodeMetadataTrustSnapshot(trust,1,"")
	if err!=nil { return nil,err }
	history,err:=newMetadataTrustHistoryStore(cfg.HistoryReaderDB.db,cfg.DecisionSchema,cfg.TenantID,cfg.Issuer,genesis,historyBinding,metadataTrustReader)
	if err!=nil { return nil,err }
	checkpoint,err:=newMetadataCheckpointStore(cfg.CheckpointReaderDB.db,cfg.CheckpointSchema,cfg.TenantID,cfg.Issuer,checkpointBinding,genesis,false)
	if err!=nil { return nil,err }
	resolver,err:=newMetadataCandidateResolver(cfg.TenantID,cfg.Runtime,cfg.ACP,cfg.OutboundTLS,cfg.Capability,cfg.ToolBindingDigest)
	if err!=nil { return nil,err }
	gate,err:=newMetadataCheckpointReceiptGate(checkpoint,history)
	if err!=nil { return nil,err }
	store,err:=newBoundPostgresStore(cfg.ApplicationDB.db,cfg.DecisionSchema,cfg.TenantID,appBinding)
	if err!=nil { return nil,err }
	issuer,err:=newMetadataReceiptIssuer(store,resolver,gate,cfg.SigningKey)
	if err!=nil { return nil,err }
	issuer.catalogAttestor=cfg.CatalogAttestorDB.db
	issuer.catalogAttestorBinding=attestorBinding
	if err:=issuer.Ready(ctx);err!=nil { return nil,err }
	return issuer,nil
}

