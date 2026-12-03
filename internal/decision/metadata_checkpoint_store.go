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
	var ok bool
	err=tx.QueryRowContext(ctx,`
		SELECT c.relkind='r' AND c.relpersistence='p'
		  AND NOT pg_catalog.pg_has_role(current_user,c.relowner,'MEMBER')
		  AND pg_catalog.has_table_privilege(current_user,c.oid,'SELECT')
		  AND pg_catalog.has_table_privilege(current_user,c.oid,'INSERT')=$2
		  AND NOT pg_catalog.has_table_privilege(current_user,c.oid,'UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
		  AND NOT pg_catalog.has_table_privilege(current_user,c.oid,'SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION')
		  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid=c.oid
		    AND a.attnum>0 AND NOT a.attisdropped
		    AND (pg_catalog.has_column_privilege(current_user,c.oid,a.attnum,'INSERT')<>$2
		      OR pg_catalog.has_column_privilege(current_user,c.oid,a.attnum,'UPDATE,REFERENCES')
		      OR pg_catalog.has_column_privilege(current_user,c.oid,a.attnum,'SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION')))
		FROM pg_catalog.pg_class c
		WHERE c.oid=pg_catalog.to_regclass($1)
	`,s.schema+".receipt_checkpoints",s.publisher).Scan(&ok)
	if err!=nil || !ok { tx.Rollback();return nil,fmt.Errorf("%w: checkpoint LOGIN ACL",ErrCatalogDrift) }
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
