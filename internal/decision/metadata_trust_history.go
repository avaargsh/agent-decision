package decision

import (
	"context"
	"database/sql"
	"errors"
)

// Private, test-only persistence candidate. A production store requires
// installed catalog and complete role attestation, and independently held
// genesis/checkpoint pins. The current candidate checks restricted logins.
// No database value is accepted as its own trust root.
type metadataTrustHistoryStore struct {
	db *sql.DB
	schema,tenant,issuer string
	genesis metadataTrustAnchor
	binding runtimeLoginBinding
	kind metadataTrustLoginKind
}

func newMetadataTrustHistoryStore(db *sql.DB,schema,tenant,issuer string,genesis metadataTrustAnchor,binding runtimeLoginBinding,kind metadataTrustLoginKind)(*metadataTrustHistoryStore,error) {
	if db==nil || !validDecisionSchema(schema) || !nameRe.MatchString(tenant) || !nameRe.MatchString(issuer) ||
		genesis.Revision!=1 || !digestRe.MatchString(genesis.SHA256) || binding.Database=="" || binding.RoleName=="" || binding.RoleOID==0 || (kind!=metadataTrustPublisher && kind!=metadataTrustReader) {
		return nil,ErrAuthorityRejected
	}
	return &metadataTrustHistoryStore{db:db,schema:schema,tenant:tenant,issuer:issuer,genesis:genesis,binding:binding,kind:kind},nil
}

func (s *metadataTrustHistoryStore) table() string {
	// validDecisionSchema restricts this identifier at construction.
	return s.schema+".metadata_receipt_trust_history"
}

// Explicit genesis provisioning only; duplicate insert never overwrites.
func (s *metadataTrustHistoryStore) initialize(ctx context.Context,trust *metadataReceiptTrust) error {
	raw,anchor,err:=encodeMetadataTrustSnapshot(trust,1,"")
	if err!=nil || anchor!=s.genesis || trust.tenant!=s.tenant || trust.issuer!=s.issuer || len(trust.keys)!=1 {
		return ErrAuthorityRejected
	}
	return s.append(ctx,anchor,raw)
}

func (s *metadataTrustHistoryStore) append(ctx context.Context,anchor metadataTrustAnchor,raw []byte) error {
	if s==nil || s.kind!=metadataTrustPublisher { return ErrAuthorityRejected }
	tx,err:=s.db.BeginTx(ctx,nil)
	if err!=nil { return storeUnavailable("begin trust history append",err) }
	defer tx.Rollback()
	if err:=s.verifyTrustLoginTx(ctx,tx);err!=nil { return err }
	result,err:=tx.ExecContext(ctx,"INSERT INTO "+s.table()+" (tenant_id,issuer,revision,snapshot_sha256,payload) VALUES ($1,$2,$3,$4,$5) ON CONFLICT (tenant_id,issuer,revision) DO NOTHING",s.tenant,s.issuer,int64(anchor.Revision),anchor.SHA256,raw)
	if err!=nil { return storeUnavailable("append trust history",err) }
	n,err:=result.RowsAffected()
	if err!=nil || n!=1 { return ErrAuthorityRejected }
	if err:=tx.Commit();err!=nil { return storeUnavailable("commit trust history",err) }
	return nil
}

// Read all bounded history from one statement snapshot. Reconstruct the
// monotonic authority and require the caller's independent minimum checkpoint
// to appear exactly. This detects rollback behind the held pin, not a
// privileged database rewrite of unpinned future history.
func (s *metadataTrustHistoryStore) load(ctx context.Context,minimum metadataTrustAnchor)(*metadataReceiptAuthority,metadataTrustAnchor,error) {
	var empty metadataTrustAnchor
	if minimum.Revision==0 || !digestRe.MatchString(minimum.SHA256) {
		return nil,empty,ErrAuthorityRejected
	}
	tx,err:=s.db.BeginTx(ctx,&sql.TxOptions{ReadOnly:true})
	if err!=nil { return nil,empty,storeUnavailable("begin trust history read",err) }
	defer tx.Rollback()
	if err:=s.verifyTrustLoginTx(ctx,tx);err!=nil { return nil,empty,err }
	rows,err:=tx.QueryContext(ctx,"SELECT revision,snapshot_sha256,payload FROM "+s.table()+" WHERE tenant_id=$1 AND issuer=$2 ORDER BY revision LIMIT 257",s.tenant,s.issuer)
	if err!=nil { return nil,empty,storeUnavailable("read trust history",err) }
	defer rows.Close()
	var a *metadataReceiptAuthority
	var head metadataTrustAnchor
	found:=false
	for rows.Next() {
		var n int64
		var anchor metadataTrustAnchor
		var raw []byte
		if err:=rows.Scan(&n,&anchor.SHA256,&raw);err!=nil { return nil,empty,storeUnavailable("scan trust history",err) }
		if n<1 || n>maxMetadataTrustHistory || uint64(n)!=head.Revision+1 {
			return nil,empty,ErrAuthorityRejected
		}
		anchor.Revision=uint64(n)
		trust,err:=decodeMetadataTrustSnapshot(raw,s.tenant,s.issuer,anchor,head.SHA256)
		if err!=nil { return nil,empty,err }
		if a==nil {
			if anchor!=s.genesis || len(trust.keys)!=1 { return nil,empty,ErrAuthorityRejected }
			a,err=newMetadataReceiptAuthority(1,trust)
		} else {
			err=a.install(head.Revision,anchor.Revision,trust)
		}
		if err!=nil { return nil,empty,err }
		if anchor==minimum { found=true }
		head=anchor
	}
	if err:=rows.Err();err!=nil { return nil,empty,storeUnavailable("iterate trust history",err) }
	if a==nil || !found { return nil,empty,ErrAuthorityRejected }
	if err:=rows.Close();err!=nil { return nil,empty,storeUnavailable("close trust history",err) }
	if err:=tx.Commit();err!=nil { return nil,empty,storeUnavailable("commit trust history read",err) }
	return a,head,nil
}

// Compare both revision and digest before validating the transition. The
// immutable unique revision makes competing appenders race on exactly one
// key. A losing writer must reload, never silently retry a stale proposal.
func (s *metadataTrustHistoryStore) install(ctx context.Context,expected metadataTrustAnchor,trust *metadataReceiptTrust)(metadataTrustAnchor,error) {
	var empty metadataTrustAnchor
	if s==nil || s.kind!=metadataTrustPublisher { return empty,ErrAuthorityRejected }
	a,head,err:=s.load(ctx,expected)
	if err!=nil { return empty,err }
	if head!=expected { return empty,ErrAuthorityRejected }
	next:=head.Revision+1
	if err:=a.install(head.Revision,next,trust);err!=nil { return empty,err }
	raw,anchor,err:=encodeMetadataTrustSnapshot(trust,next,head.SHA256)
	if err!=nil { return empty,err }
	if err:=s.append(ctx,anchor,raw);err!=nil {
		if errors.Is(err,ErrAuthorityRejected) { return empty,ErrAuthorityRejected }
		return empty,err
	}
	return anchor,nil
}
