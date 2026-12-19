package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-decision/internal/decision"
)

const receiptClientSPIFFE = "spiffe://example.org/agent-runtime/receipt-client"
const receiptRunID = "11111111-1111-4111-8111-111111111111"
const receiptInvocationID = "22222222-2222-4222-8222-222222222222"

type receiptAPIIssuer struct {
	readyErr error
	issueErr error
	created bool
	wire []byte
	calls int
	readyCalls int
}

func (f *receiptAPIIssuer) Ready(context.Context) error {
	f.readyCalls++
	return f.readyErr
}

func (f *receiptAPIIssuer) IssueAndDeliver(_ context.Context,runID,invocationID string,deliver func([]byte,bool)error)(bool,error) {
	f.calls++
	if runID!=receiptRunID || invocationID!=receiptInvocationID { return false,decision.ErrInvalidRequest }
	if f.issueErr!=nil { return false,f.issueErr }
	if err:=deliver(bytes.Clone(f.wire),f.created);err!=nil { return f.created,err }
	return f.created,nil
}

func receiptTLS(spiffe string,verified bool,usage x509.ExtKeyUsage)*tls.ConnectionState {
	u,_:=url.Parse(spiffe)
	cert:=&x509.Certificate{URIs:[]*url.URL{u},NotBefore:time.Now().Add(-time.Minute),NotAfter:time.Now().Add(time.Hour),KeyUsage:x509.KeyUsageDigitalSignature,ExtKeyUsage:[]x509.ExtKeyUsage{usage}}
	state:=&tls.ConnectionState{PeerCertificates:[]*x509.Certificate{cert}}
	if verified { state.VerifiedChains=[][]*x509.Certificate{{cert}} }
	return state
}

func receiptAPIRequest() []byte {
	body,_:=json.Marshal(struct {
		RunID string `json:"run_id"`
		InvocationID string `json:"invocation_id"`
	}{receiptRunID,receiptInvocationID})
	return body
}

func sendReceiptAPI(h http.Handler,body []byte,contentType string,state *tls.ConnectionState)*httptest.ResponseRecorder {
	w:=httptest.NewRecorder()
	r:=httptest.NewRequest(http.MethodPost,"/v1/metadata/receipts",bytes.NewReader(body))
	r.Header.Set("Content-Type",contentType)
	r.TLS=state
	h.ServeHTTP(w,r)
	return w
}

func TestMetadataReceiptHTTPCreateAndReplayRequirePinnedMTLS(t *testing.T) {
	issuer:=&receiptAPIIssuer{created:true,wire:[]byte(`{"body":{"schema_version":"decision.metadata-commit-receipt.v1"},"signature":"AQ=="}`)}
	h:=NewMetadataReceiptHandler(issuer,receiptClientSPIFFE)
	good:=receiptTLS(receiptClientSPIFFE,true,x509.ExtKeyUsageClientAuth)
	if w:=sendReceiptAPI(h,receiptAPIRequest(),"application/json",good);w.Code!=http.StatusCreated || w.Body.String()!=string(issuer.wire) {
		t.Fatalf("first receipt: status=%d body=%s",w.Code,w.Body.String())
	}
	issuer.created=false
	if w:=sendReceiptAPI(h,receiptAPIRequest(),"application/json",good);w.Code!=http.StatusOK || w.Body.String()!=string(issuer.wire) {
		t.Fatalf("idempotent replay: status=%d body=%s",w.Code,w.Body.String())
	}
	if issuer.calls!=2 { t.Fatalf("issuer calls=%d",issuer.calls) }
	for _,tc:=range []struct{name string; state *tls.ConnectionState}{
		{"missing TLS",nil},
		{"unverified peer",receiptTLS(receiptClientSPIFFE,false,x509.ExtKeyUsageClientAuth)},
		{"wrong SPIFFE",receiptTLS("spiffe://example.org/other",true,x509.ExtKeyUsageClientAuth)},
		{"wrong EKU",receiptTLS(receiptClientSPIFFE,true,x509.ExtKeyUsageServerAuth)},
	} {
		t.Run(tc.name,func(t *testing.T){
			before:=issuer.calls
			w:=sendReceiptAPI(h,receiptAPIRequest(),"application/json",tc.state)
			if w.Code!=http.StatusUnauthorized || issuer.calls!=before { t.Fatalf("unauthenticated peer reached issuer: status=%d calls=%d",w.Code,issuer.calls) }
		})
	}
}

func TestMetadataReceiptHTTPStrictRequestContract(t *testing.T) {
	issuer:=&receiptAPIIssuer{created:true,wire:[]byte(`{"ok":true}`)}
	h:=NewMetadataReceiptHandler(issuer,receiptClientSPIFFE)
	state:=receiptTLS(receiptClientSPIFFE,true,x509.ExtKeyUsageClientAuth)
	body:=receiptAPIRequest()
	duplicate:=bytes.Replace(body,[]byte(`"run_id":"`+receiptRunID+`"`),[]byte(`"run_id":"`+receiptRunID+`","run_id":"`+receiptRunID+`"`),1)
	unknown:=[]byte(strings.TrimSuffix(string(body),"}")+`, "tenant_id":"tenant-evil"}`)
	trailing:=append(append([]byte{},body...),[]byte("{}")...)
	badID:=bytes.Replace(body,[]byte(receiptRunID),[]byte("not-a-run"),1)
	for _,tc:=range []struct{name string; body []byte; contentType string}{
		{"duplicate key",duplicate,"application/json"},
		{"unknown tenant",unknown,"application/json"},
		{"trailing JSON",trailing,"application/json"},
		{"invalid run ID",badID,"application/json"},
		{"wrong content type",body,"text/plain"},
	} {
		t.Run(tc.name,func(t *testing.T){
			before:=issuer.calls
			w:=sendReceiptAPI(h,tc.body,tc.contentType,state)
			want:=http.StatusBadRequest
			if tc.name=="wrong content type" { want=http.StatusUnsupportedMediaType }
			if w.Code!=want || issuer.calls!=before { t.Fatalf("invalid request reached issuer: status=%d want=%d calls=%d",w.Code,want,issuer.calls) }
		})
	}
	large:=bytes.Repeat([]byte(" "),17<<10)
	if w:=sendReceiptAPI(h,large,"application/json",state);w.Code!=http.StatusBadRequest { t.Fatalf("oversized body status=%d",w.Code) }
}

func TestMetadataReceiptHTTPReadinessAndErrorMapping(t *testing.T) {
	state:=receiptTLS(receiptClientSPIFFE,true,x509.ExtKeyUsageClientAuth)
	issuer:=&receiptAPIIssuer{created:true,wire:[]byte(`{"ok":true}`)}
	h:=NewMetadataReceiptHandler(issuer,receiptClientSPIFFE)
	w:=httptest.NewRecorder()
	r:=httptest.NewRequest(http.MethodGet,"/readyz",nil)
	r.TLS=state
	h.ServeHTTP(w,r)
	if w.Code!=http.StatusNoContent || issuer.readyCalls!=1 { t.Fatalf("ready status=%d calls=%d",w.Code,issuer.readyCalls) }
	issuer.readyErr=errors.New("catalog drift")
	w=httptest.NewRecorder()
	r=httptest.NewRequest(http.MethodGet,"/readyz",nil)
	r.TLS=state
	h.ServeHTTP(w,r)
	if w.Code!=http.StatusServiceUnavailable { t.Fatalf("failed readiness status=%d",w.Code) }
	for _,tc:=range []struct{err error; want int}{
		{decision.ErrConflict,http.StatusConflict},
		{decision.ErrAuthorityRejected,http.StatusForbidden},
		{decision.ErrAuthorityUnavailable,http.StatusServiceUnavailable},
		{decision.ErrStoreUnavailable,http.StatusServiceUnavailable},
		{decision.ErrInvalidRequest,http.StatusBadRequest},
	} {
		issuer.readyErr=nil
		issuer.issueErr=tc.err
		before:=issuer.calls
		w=sendReceiptAPI(h,receiptAPIRequest(),"application/json",state)
		if w.Code!=tc.want || issuer.calls!=before+1 { t.Fatalf("error %v: status=%d want=%d",tc.err,w.Code,tc.want) }
	}
}

func TestMetadataReceiptHTTPLivenessDoesNotRequireMTLS(t *testing.T) {
	h:=NewMetadataReceiptHandler(nil,receiptClientSPIFFE)
	w:=httptest.NewRecorder()
	h.ServeHTTP(w,httptest.NewRequest(http.MethodGet,"/healthz",nil))
	if w.Code!=http.StatusNoContent { t.Fatalf("liveness status=%d",w.Code) }
}
