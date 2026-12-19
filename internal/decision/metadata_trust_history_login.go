package decision

import (
	"context"
	"database/sql"
	"fmt"
)

type metadataTrustLoginKind string
const (
	metadataTrustPublisher metadataTrustLoginKind = "publisher"
	metadataTrustReader metadataTrustLoginKind = "reader"
)

// Check the same authenticated backend used by the history operation.
// Verify allowed ACLs and disallow effective access to all unreviewed
// relations, routines and external namespaces. V6 registration is separate.
func (s *metadataTrustHistoryStore) verifyTrustLoginTx(ctx context.Context,tx *sql.Tx) error {
	if err:=verifyRuntimeTransactionIdentity(ctx,tx,s.schema,&s.binding);err!=nil { return err }
	if err:=verifyMetadataTrustCatalog(ctx,tx);err!=nil { return err }
	var bound bool
	err:=tx.QueryRowContext(ctx,"SELECT EXISTS (SELECT 1 FROM "+s.schema+".metadata_receipt_trust_logins WHERE login_role=SESSION_USER AND tenant_id=$1 AND issuer=$2 AND login_kind=$3)",s.tenant,s.issuer,string(s.kind)).Scan(&bound)
	if err!=nil || !bound { return fmt.Errorf("%w: trust LOGIN scope mismatch",ErrCatalogDrift) }
	for _,rel:=range []struct{name string; cols int; insert bool}{
		{"metadata_receipt_trust_history",5,s.kind==metadataTrustPublisher},
		{"metadata_receipt_trust_logins",4,false},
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
				AND ($2<>'metadata_receipt_trust_history' OR relforcerowsecurity)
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
		if err!=nil || !ok { return fmt.Errorf("%w: trust relation ACL %s",ErrCatalogDrift,rel.name) }
	}
	return verifyUnreviewedDatabaseAccessTx(ctx,tx,s.schema,false,true,false)
}
