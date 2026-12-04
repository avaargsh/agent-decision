package api

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/avaargsh/agent-decision/internal/decision"
)

const maxMetadataReceiptBodyBytes = 16 << 10

var metadataReceiptUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// MetadataReceiptIssuer is the narrow transport boundary. The delivery
// callback executes inside the independent Checkpoint shared-lock transaction.
type MetadataReceiptIssuer interface {
	IssueAndDeliver(context.Context,string,string,func([]byte,bool)error)(bool,error)
	Ready(context.Context) error
}

type metadataReceiptRequest struct {
	RunID string `json:"run_id"`
	InvocationID string `json:"invocation_id"`
}

// NewMetadataReceiptHandler exposes only the signed historical commit receipt.
// Tenant and issuer are deployment-pinned in the issuer; request bodies cannot
// select them. The surrounding HTTPS server MUST use TLS 1.3,
// RequireAndVerifyClientCert, and a deployment-managed client trust bundle.
func NewMetadataReceiptHandler(issuer MetadataReceiptIssuer,clientSPIFFEID string) http.Handler {
	mux:=http.NewServeMux()
	mux.HandleFunc("GET /healthz",func(w http.ResponseWriter,_ *http.Request){w.WriteHeader(http.StatusNoContent)})
	authenticated:=func(r *http.Request)bool{return validMetadataReceiptClient(r,clientSPIFFEID)}
	mux.HandleFunc("GET /readyz",func(w http.ResponseWriter,r *http.Request){
		if !authenticated(r) { problem(w,http.StatusUnauthorized,"UNAUTHENTICATED","verified receipt client certificate required");return }
		if issuer==nil || issuer.Ready(r.Context())!=nil { problem(w,http.StatusServiceUnavailable,"RECEIPT_UNAVAILABLE","receipt service is not ready");return }
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/metadata/receipts",func(w http.ResponseWriter,r *http.Request){
		if !authenticated(r) { problem(w,http.StatusUnauthorized,"UNAUTHENTICATED","verified receipt client certificate required");return }
		if issuer==nil { problem(w,http.StatusServiceUnavailable,"RECEIPT_UNAVAILABLE","receipt service is not configured");return }
		contentTypes:=r.Header.Values("Content-Type")
		if len(contentTypes)!=1 { problem(w,http.StatusUnsupportedMediaType,"UNSUPPORTED_MEDIA_TYPE","Content-Type must be application/json");return }
		media,_,err:=mime.ParseMediaType(contentTypes[0])
		if err!=nil || media!="application/json" { problem(w,http.StatusUnsupportedMediaType,"UNSUPPORTED_MEDIA_TYPE","Content-Type must be application/json");return }
		r.Body=http.MaxBytesReader(w,r.Body,maxMetadataReceiptBodyBytes)
		body,err:=io.ReadAll(r.Body)
		if err!=nil { problem(w,http.StatusBadRequest,"INVALID_JSON","invalid or oversized JSON body");return }
		if err:=validateJSONObjects(body);err!=nil { problem(w,http.StatusBadRequest,"INVALID_JSON","duplicate keys or malformed JSON");return }
		decoder:=json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		var req metadataReceiptRequest
		if err:=decoder.Decode(&req);err!=nil { problem(w,http.StatusBadRequest,"INVALID_JSON","invalid or unknown request field");return }
		if err:=decoder.Decode(new(any));!errors.Is(err,io.EOF) { problem(w,http.StatusBadRequest,"INVALID_JSON","trailing JSON content");return }
		if !metadataReceiptUUID.MatchString(req.RunID) || !metadataReceiptUUID.MatchString(req.InvocationID) {
			problem(w,http.StatusBadRequest,"INVALID_REQUEST","run_id and invocation_id must be canonical UUIDs");return
		}
		delivered:=false
		_,err=issuer.IssueAndDeliver(r.Context(),req.RunID,req.InvocationID,func(wire []byte,created bool)error{
			if delivered { return errors.New("receipt response callback invoked more than once") }
			if len(wire)==0 { return errors.New("empty receipt response") }
			delivered=true
			w.Header().Set("Content-Type","application/json")
			w.Header().Set("Cache-Control","no-store")
			w.Header().Set("X-Content-Type-Options","nosniff")
			if created { w.WriteHeader(http.StatusCreated) } else { w.WriteHeader(http.StatusOK) }
			if _,err:=w.Write(wire);err!=nil { return err }
			if flusher,ok:=w.(http.Flusher);ok { flusher.Flush() }
			return nil
		})
		if err!=nil {
			if delivered { return }
			writeMetadataReceiptError(w,err)
			return
		}
		if !delivered { problem(w,http.StatusInternalServerError,"INTERNAL_ERROR","receipt issuer returned without synchronous delivery") }
	})
	return mux
}

func validMetadataReceiptSPIFFE(value string)bool {
	u,err:=url.Parse(value)
	return err==nil && u.Scheme=="spiffe" && u.Host!="" && u.User==nil && u.Opaque=="" &&
		u.Port()=="" && u.RawQuery=="" && u.Fragment=="" && u.Path!="" && u.String()==value
}

func validMetadataReceiptClient(r *http.Request,expectedSPIFFE string)bool {
	if r==nil || r.TLS==nil || !validMetadataReceiptSPIFFE(expectedSPIFFE) ||
		len(r.TLS.PeerCertificates)==0 || len(r.TLS.VerifiedChains)==0 || len(r.TLS.VerifiedChains[0])==0 { return false }
	leaf:=r.TLS.PeerCertificates[0]
	if leaf==nil || r.TLS.VerifiedChains[0][0]==nil || !bytes.Equal(leaf.Raw,r.TLS.VerifiedChains[0][0].Raw) { return false }
	now:=time.Now()
	if leaf==nil || leaf.IsCA || len(leaf.URIs)!=1 || leaf.URIs[0]==nil ||
		leaf.URIs[0].String()!=expectedSPIFFE || now.Before(leaf.NotBefore) ||
		!now.Before(leaf.NotAfter) || leaf.KeyUsage&x509.KeyUsageDigitalSignature==0 { return false }
	for _,usage:=range leaf.ExtKeyUsage {
		if usage==x509.ExtKeyUsageClientAuth { return true }
	}
	return false
}

func writeMetadataReceiptError(w http.ResponseWriter,err error) {
	switch {
	case errors.Is(err,decision.ErrConflict):
		problem(w,http.StatusConflict,"INVOCATION_ID_REUSED","invocation_id already has a different committed observation")
	case errors.Is(err,decision.ErrAuthorityRejected):
		problem(w,http.StatusForbidden,"AUTHORITY_REJECTED","current Runtime, ACP, or receipt trust authority rejected the request")
	case errors.Is(err,decision.ErrAuthorityUnavailable):
		problem(w,http.StatusServiceUnavailable,"AUTHORITY_UNAVAILABLE","authoritative service is unavailable")
	case errors.Is(err,decision.ErrStoreUnavailable),errors.Is(err,decision.ErrCatalogDrift):
		problem(w,http.StatusServiceUnavailable,"STORE_UNAVAILABLE","receipt persistence or catalog attestation is unavailable")
	case errors.Is(err,decision.ErrInvalidRequest):
		problem(w,http.StatusBadRequest,"INVALID_REQUEST","receipt request failed contract validation")
	default:
		problem(w,http.StatusInternalServerError,"INTERNAL_ERROR","receipt request could not be processed")
	}
}
