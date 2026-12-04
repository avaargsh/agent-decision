package decision

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

func metadataReceiptIssuerFixture() (*PostgresStore,*metadataCandidateResolver,*metadataCheckpointReceiptGate,ed25519.PrivateKey) {
	public,private,_:=ed25519.GenerateKey(nil)
	genesis:=metadataTrustAnchor{Revision:1,SHA256:strings.Repeat("a",64)}
	app:=runtimeLoginBinding{Database:"decision",RoleName:"metadata_app",RoleOID:11}
	historyLogin:=runtimeLoginBinding{Database:"decision",RoleName:"metadata_history_reader",RoleOID:12}
	checkpointLogin:=runtimeLoginBinding{Database:"checkpoint",RoleName:"metadata_checkpoint_reader",RoleOID:13}
	store:=&PostgresStore{db:&sql.DB{},bound:&tenantTransactionBinding{tenantID:"tenant-a",schema:"decision",login:app}}
	capability:=CapabilityRef{ID:"data.metadata.lineage.capture",Version:"0.1.0",EffectClass:"protected_write",Idempotency:"guard_permit_once",TenantScoped:true,ContractSHA256:strings.Repeat("c",64),InputSchemaRef:metadataInputSchemaRef,OutputSchemaRef:metadataOutputSchemaRef}
	resolver:=&metadataCandidateResolver{
		runtime:&metadataRuntimeClient{tenant:"tenant-a",runtime:&authorityClient{origin:"https://runtime.example",client:&http.Client{}}},
		acp:&authorityClient{origin:"https://acp.example",client:&http.Client{}},
		capability:capability,toolBinding:strings.Repeat("b",64),
	}
	history:=&metadataTrustHistoryStore{db:&sql.DB{},schema:"decision",tenant:"tenant-a",issuer:"decision",genesis:genesis,binding:historyLogin,kind:metadataTrustReader}
	checkpoint:=&metadataCheckpointStore{db:&sql.DB{},schema:"anchor",tenant:"tenant-a",issuer:"decision",binding:checkpointLogin,genesis:genesis}
	gate:=&metadataCheckpointReceiptGate{checkpoint:checkpoint,history:history}
	_ = public
	return store,resolver,gate,private
}

func TestMetadataReceiptIssuerRequiresCompleteSeparatedDependencies(t *testing.T) {
	store,resolver,gate,key:=metadataReceiptIssuerFixture()
	for _,tc:=range []struct{name string; store *PostgresStore; resolver *metadataCandidateResolver; gate *metadataCheckpointReceiptGate; key ed25519.PrivateKey}{
		{"nil store",nil,resolver,gate,key},
		{"unbound store",&PostgresStore{db:&sql.DB{}},resolver,gate,key},
		{"nil resolver",store,nil,gate,key},
		{"nil runtime client",store,&metadataCandidateResolver{acp:resolver.acp,capability:resolver.capability,toolBinding:resolver.toolBinding},gate,key},
		{"nil ACP client",store,&metadataCandidateResolver{runtime:resolver.runtime,capability:resolver.capability,toolBinding:resolver.toolBinding},gate,key},
		{"nil gate",store,resolver,nil,key},
		{"nil checkpoint",store,resolver,&metadataCheckpointReceiptGate{history:gate.history},key},
		{"publisher checkpoint",store,resolver,&metadataCheckpointReceiptGate{checkpoint:&metadataCheckpointStore{db:&sql.DB{},schema:"anchor",tenant:"tenant-a",issuer:"decision",binding:gate.checkpoint.binding,genesis:gate.checkpoint.genesis,publisher:true},history:gate.history},key},
		{"publisher history",store,resolver,&metadataCheckpointReceiptGate{checkpoint:gate.checkpoint,history:&metadataTrustHistoryStore{db:&sql.DB{},schema:"decision",tenant:"tenant-a",issuer:"decision",genesis:gate.history.genesis,binding:gate.history.binding,kind:metadataTrustPublisher}},key},
		{"database not separated",store,resolver,&metadataCheckpointReceiptGate{checkpoint:&metadataCheckpointStore{db:&sql.DB{},schema:"anchor",tenant:"tenant-a",issuer:"decision",binding:runtimeLoginBinding{Database:"decision",RoleName:"checkpoint",RoleOID:14},genesis:gate.checkpoint.genesis},history:gate.history},key},
		{"tenant mismatch",store,resolver,&metadataCheckpointReceiptGate{checkpoint:gate.checkpoint,history:&metadataTrustHistoryStore{db:&sql.DB{},schema:"decision",tenant:"other",issuer:"decision",genesis:gate.history.genesis,binding:gate.history.binding,kind:metadataTrustReader}},key},
		{"issuer mismatch",store,resolver,&metadataCheckpointReceiptGate{checkpoint:&metadataCheckpointStore{db:&sql.DB{},schema:"anchor",tenant:"tenant-a",issuer:"other",binding:gate.checkpoint.binding,genesis:gate.checkpoint.genesis},history:gate.history},key},
		{"invalid signing key",store,resolver,gate,[]byte("short")},
	} {
		t.Run(tc.name,func(t *testing.T){
			if _,err:=newMetadataReceiptIssuer(tc.store,tc.resolver,tc.gate,tc.key);err==nil {
				t.Fatal("incomplete or unsafe receipt issuer dependencies accepted")
			}
		})
	}
	if _,err:=newMetadataReceiptIssuer(store,resolver,gate,key);err!=nil {
		t.Fatalf("valid isolated issuer dependencies rejected: %v",err)
	}
}

func TestMetadataReceiptIssuerRejectsDeliveryWithoutCheckpointTransaction(t *testing.T) {
	store,resolver,gate,key:=metadataReceiptIssuerFixture()
	issuer,err:=newMetadataReceiptIssuer(store,resolver,gate,key)
	if err!=nil { t.Fatal(err) }
	if _,err:=issuer.issueResolved(context.Background(),metadataResolvedCandidate{},time.Now(),nil);!errors.Is(err,ErrAuthorityRejected) {
		t.Fatalf("nil synchronous delivery callback was not rejected before DB access: %v",err)
	}
	if err:=issuer.Ready(nil);!errors.Is(err,ErrAuthorityRejected) {
		t.Fatalf("nil readiness context accepted: %v",err)
	}
}
