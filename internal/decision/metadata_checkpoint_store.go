package decision

import (
	"context"
	"database/sql"
	"fmt"
)

// Private external checkpoint candidate. The independently provisioned
// database and LOGINs are a separate trust boundary, not a second table in
// the history database. This does not attest server TLS/physical custody.
type metadataCheckpointStore struct {
	db *sql.DB
	schema, tenant, issuer string
	binding runtimeLoginBinding
	genesis metadataTrustAnchor
	publisher bool
}

func newMetadataCheckpointStore(db *sql.DB,schema,tenant,issuer string,binding runtimeLoginBinding,genesis metadataTrustAnchor,publisher bool)(*metadataCheckpointStore,error) {
	if db==nil || !validDecisionSchema(schema) || !nameRe.MatchString(tenant) || !nameRe.MatchString(issuer) ||
		binding.Database=="" || binding.RoleName=="" || binding.RoleOID==0 || genesis.Revision!=1 || !digestRe.MatchString(genesis.SHA256) {
		return nil,ErrAuthorityRejected
	}
	return &metadataCheckpointStore{db:db,schema:schema,tenant:tenant,issuer:issuer,binding:binding,genesis:genesis,publisher:publisher},nil
}

func (s *metadataCheckpointStore) begin(ctx context.Context,write bool)(*sql.Tx,error) {
	if s==nil || ctx==nil || (write && !s.publisher) { return nil,ErrAuthorityRejected }
	tx,err:=s.db.BeginTx(ctx,&sql.TxOptions{ReadOnly:!write})
	if err!=nil { return nil,storeUnavailable("begin checkpoint transaction",err) }
	if err:=verifyRuntimeTransactionIdentity(ctx,tx,s.schema,&s.binding);err!=nil { tx.Rollback();return nil,err }
	if err:=verifyMetadataCheckpointCatalog(ctx,tx);err!=nil { tx.Rollback();return nil,err }
	if err:=s.verifyCheckpointLoginTx(ctx,tx);err!=nil { tx.Rollback();return nil,err }
	return tx,nil
}

func (s *metadataCheckpointStore) readTx(ctx context.Context,tx *sql.Tx)(metadataTrustAnchor,error) {
	var head metadataTrustAnchor
	rows,err:=tx.QueryContext(ctx,"SELECT revision,digest,previous_digest FROM "+s.schema+".receipt_checkpoints WHERE tenant_id=$1 AND issuer=$2 ORDER BY revision LIMIT 257",s.tenant,s.issuer)
	if err!=nil { return head,storeUnavailable("read external checkpoint",err) }
	defer rows.Close()
	for rows.Next() {
		var n int64
		var digest,previous string
		if err:=rows.Scan(&n,&digest,&previous);err!=nil { return metadataTrustAnchor{},storeUnavailable("scan external checkpoint",err) }
		if n<1 || n>maxMetadataTrustHistory || uint64(n)!=head.Revision+1 ||
			!digestRe.MatchString(digest) || previous!=head.SHA256 {
			return metadataTrustAnchor{},ErrAuthorityRejected
		}
		head=metadataTrustAnchor{Revision:uint64(n),SHA256:digest}
		if n==1 && head!=s.genesis { return metadataTrustAnchor{},ErrAuthorityRejected }
	}
	if err:=rows.Err();err!=nil { return metadataTrustAnchor{},storeUnavailable("iterate external checkpoint",err) }
	return head,nil
}

func (s *metadataCheckpointStore) current(ctx context.Context)(metadataTrustAnchor,error) {
	var empty metadataTrustAnchor
	tx,err:=s.begin(ctx,false)
	if err!=nil { return empty,err }
	defer tx.Rollback()
	head,err:=s.readTx(ctx,tx)
	if err!=nil { return empty,err }
	if head==empty { return empty,ErrAuthorityRejected }
	if err:=tx.Commit();err!=nil { return empty,storeUnavailable("commit checkpoint read",err) }
	return head,nil
}

// Only the separately authorized checkpoint publisher may confirm an exact
// proposed history head. A committed but unconfirmed history suffix is not
// automatically trusted. The unique revision provides cross-pool CAS.
func (s *metadataCheckpointStore) confirm(ctx context.Context,history *metadataTrustHistoryStore,expected,proposed metadataTrustAnchor) error {
	if s==nil || history==nil || !s.publisher || s.binding.Database==history.binding.Database ||
		s.tenant!=history.tenant || s.issuer!=history.issuer || s.genesis!=history.genesis ||
		proposed.Revision==0 || proposed.Revision>maxMetadataTrustHistory ||
		proposed.Revision!=expected.Revision+1 || !digestRe.MatchString(proposed.SHA256) {
		return ErrAuthorityRejected
	}
	minimum:=expected
	if expected==(metadataTrustAnchor{}) {
		minimum=s.genesis
		if proposed!=minimum { return ErrAuthorityRejected }
	}
	_,head,err:=history.load(ctx,minimum)
	if err!=nil { return err }
	if head!=proposed { return ErrAuthorityRejected }
	tx,err:=s.begin(ctx,true)
	if err!=nil { return err }
	defer tx.Rollback()
	current,err:=s.readTx(ctx,tx)
	if err!=nil { return err }
	if current!=expected { return ErrAuthorityRejected }
	result,err:=tx.ExecContext(ctx,"INSERT INTO "+s.schema+".receipt_checkpoints (tenant_id,issuer,revision,digest,previous_digest) VALUES ($1,$2,$3,$4,$5) ON CONFLICT (tenant_id,issuer,revision) DO NOTHING",s.tenant,s.issuer,int64(proposed.Revision),proposed.SHA256,expected.SHA256)
	if err!=nil { return storeUnavailable("append external checkpoint",err) }
	n,err:=result.RowsAffected()
	if err!=nil || n!=1 { return ErrAuthorityRejected }
	if err:=tx.Commit();err!=nil { return storeUnavailable("commit external checkpoint",err) }
	return nil
}

// An exact checkpoint match is mandatory; do not accept an unconfirmed
// newer history even if its hashes and state transitions are internally valid.
// The second checkpoint read detects observed concurrent changes only; this
// is not an atomic cross-database signing/authorization fence.
func (s *metadataCheckpointStore) recover(ctx context.Context,history *metadataTrustHistoryStore)(*metadataReceiptAuthority,metadataTrustAnchor,error) {
	var empty metadataTrustAnchor
	if s==nil || history==nil || s.binding.Database==history.binding.Database ||
		s.tenant!=history.tenant || s.issuer!=history.issuer || s.genesis!=history.genesis {
		return nil,empty,ErrAuthorityRejected
	}
	first,err:=s.current(ctx)
	if err!=nil { return nil,empty,err }
	a,head,err:=history.load(ctx,first)
	if err!=nil { return nil,empty,err }
	if head!=first { return nil,empty,ErrAuthorityRejected }
	last,err:=s.current(ctx)
	if err!=nil { return nil,empty,err }
	if last!=first { return nil,empty,ErrAuthorityRejected }
	return a,head,nil
}

func (s *metadataCheckpointStore) verifyCheckpointLoginTx(ctx context.Context,tx *sql.Tx) error {
	kind:="reader"
	if s.publisher { kind="publisher" }
	var bound bool
	err:=tx.QueryRowContext(ctx,"SELECT EXISTS (SELECT 1 FROM "+s.schema+".receipt_checkpoint_logins WHERE login_role=SESSION_USER AND tenant_id=$1 AND issuer=$2 AND login_kind=$3)",s.tenant,s.issuer,kind).Scan(&bound)
	if err!=nil || !bound { return fmt.Errorf("%w: checkpoint LOGIN scope mismatch",ErrCatalogDrift) }
	for _,rel:=range []struct{name string; cols int; insert bool}{
		{"receipt_checkpoints",5,s.publisher},
		{"receipt_checkpoint_logins",4,false},
	} {
		var ok bool
		err:=tx.QueryRowContext(ctx,`
			WITH rel AS (
				SELECT c.oid,c.relowner,c.relrowsecurity,c.relforcerowsecurity FROM pg_catalog.pg_class c
				JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
				WHERE n.nspname=$1 AND c.relname=$2 AND c.relkind='r'
			), attrs AS (
				SELECT a.attnum,rel.oid FROM pg_catalog.pg_attribute a,rel
				WHERE a.attrelid=rel.oid AND a.attnum>0 AND NOT a.attisdropped
			)
			SELECT (SELECT count(*)=1 FROM rel WHERE relrowsecurity
				AND ($2<>'receipt_checkpoints' OR relforcerowsecurity)
				AND NOT pg_catalog.pg_has_role(current_user,relowner,'MEMBER')
				AND NOT pg_catalog.has_table_privilege(current_user,oid,'UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
				AND NOT pg_catalog.has_table_privilege(current_user,oid,'SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION'))
				AND (SELECT count(*)=$3 FROM attrs)
				AND NOT EXISTS (SELECT 1 FROM attrs WHERE
					NOT pg_catalog.has_column_privilege(current_user,oid,attnum,'SELECT')
					OR pg_catalog.has_column_privilege(current_user,oid,attnum,'INSERT')<>$4
					OR pg_catalog.has_column_privilege(current_user,oid,attnum,'UPDATE,REFERENCES')
					OR pg_catalog.has_column_privilege(current_user,oid,attnum,'SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION'))
		`,s.schema,rel.name,rel.cols,rel.insert).Scan(&ok)
		if err!=nil || !ok { return fmt.Errorf("%w: checkpoint relation ACL %s",ErrCatalogDrift,rel.name) }
	}
	return verifyUnreviewedDatabaseAccessTx(ctx,tx,s.schema,false,false,true)
}
