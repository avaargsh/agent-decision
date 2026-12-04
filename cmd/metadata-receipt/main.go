package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/avaargsh/agent-decision/internal/api"
	"github.com/avaargsh/agent-decision/internal/decision"
)

func requiredEnv(name string)(string,error) {
	value:=strings.TrimSpace(os.Getenv(name))
	if value=="" { return "",fmt.Errorf("missing %s",name) }
	return value,nil
}

func readRequiredFile(name string)([]byte,error) {
	path,err:=requiredEnv(name)
	if err!=nil { return nil,err }
	return os.ReadFile(path)
}

func parseRawEd25519PublicKey(raw []byte)(ed25519.PublicKey,error) {
	if len(raw)!=ed25519.PublicKeySize { return nil,errors.New("invalid Ed25519 public key length") }
	return ed25519.PublicKey(append([]byte(nil),raw...)),nil
}

func parseRawEd25519PrivateKey(raw []byte)(ed25519.PrivateKey,error) {
	if len(raw)!=ed25519.PrivateKeySize { return nil,errors.New("invalid Ed25519 private key length") }
	return ed25519.PrivateKey(append([]byte(nil),raw...)),nil
}

func validSPIFFE(value string)bool {
	u,err:=url.Parse(value)
	return err==nil && u.Scheme=="spiffe" && u.Host!="" && u.User==nil && u.Opaque=="" &&
		u.Port()=="" && u.RawQuery=="" && u.Fragment=="" && u.Path!="" && u.String()==value
}

func verifyInboundClient(state tls.ConnectionState,expected string)error {
	if !validSPIFFE(expected) || state.Version!=tls.VersionTLS13 ||
		len(state.PeerCertificates)==0 || len(state.VerifiedChains)==0 || len(state.VerifiedChains[0])==0 { return errors.New("unverified client identity") }
	leaf:=state.PeerCertificates[0]
	if leaf==nil || state.VerifiedChains[0][0]==nil || !bytes.Equal(leaf.Raw,state.VerifiedChains[0][0].Raw) { return errors.New("verified client chain does not match peer") }
	now:=time.Now()
	if leaf==nil || leaf.IsCA || len(leaf.URIs)!=1 || leaf.URIs[0]==nil ||
		leaf.URIs[0].String()!=expected || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) ||
		leaf.KeyUsage&x509.KeyUsageDigitalSignature==0 { return errors.New("client SPIFFE identity mismatch") }
	for _,usage:=range leaf.ExtKeyUsage {
		if usage==x509.ExtKeyUsageClientAuth { return nil }
	}
	return errors.New("client certificate lacks ClientAuth EKU")
}

func newInboundTLSConfig(serverCert tls.Certificate,clientRoots *x509.CertPool,clientSPIFFE string)(*tls.Config,error) {
	if len(serverCert.Certificate)==0 || serverCert.PrivateKey==nil || clientRoots==nil || !validSPIFFE(clientSPIFFE) {
		return nil,errors.New("incomplete inbound mTLS configuration")
	}
	return &tls.Config{
		MinVersion:tls.VersionTLS13,
		NextProtos:[]string{"http/1.1"},
		ClientAuth:tls.RequireAndVerifyClientCert,
		ClientCAs:clientRoots,
		Certificates:[]tls.Certificate{serverCert},
		VerifyConnection:func(state tls.ConnectionState)error{return verifyInboundClient(state,clientSPIFFE)},
	},nil
}

func loadCertPool(name string)(*x509.CertPool,error) {
	raw,err:=readRequiredFile(name)
	if err!=nil { return nil,err }
	roots:=x509.NewCertPool()
	if !roots.AppendCertsFromPEM(raw) { return nil,fmt.Errorf("invalid PEM trust bundle %s",name) }
	return roots,nil
}

func loadCapability(path string)(decision.CapabilityRef,error) {
	var capability decision.CapabilityRef
	raw,err:=os.ReadFile(path)
	if err!=nil { return capability,err }
	decoder:=json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err:=decoder.Decode(&capability);err!=nil { return capability,err }
	if err:=decoder.Decode(new(any));!errors.Is(err,io.EOF) { return capability,errors.New("trailing capability JSON") }
	return capability,nil
}

func run(ctx context.Context)error {
	tenant,err:=requiredEnv("METADATA_TENANT_ID");if err!=nil{return err}
	issuerID,err:=requiredEnv("METADATA_ISSUER_ID");if err!=nil{return err}
	decisionSchema,err:=requiredEnv("DECISION_SCHEMA");if err!=nil{return err}
	checkpointSchema,err:=requiredEnv("CHECKPOINT_SCHEMA");if err!=nil{return err}
	decisionPin,err:=requiredEnv("DECISION_DB_SERVER_CERT_SHA256");if err!=nil{return err}
	checkpointPin,err:=requiredEnv("CHECKPOINT_DB_SERVER_CERT_SHA256");if err!=nil{return err}
	toolBinding,err:=requiredEnv("METADATA_TOOL_BINDING_SHA256");if err!=nil{return err}
	runtimeOrigin,err:=requiredEnv("RUNTIME_ORIGIN");if err!=nil{return err}
	runtimeSPIFFE,err:=requiredEnv("RUNTIME_SPIFFE_ID");if err!=nil{return err}
	acpOrigin,err:=requiredEnv("ACP_ORIGIN");if err!=nil{return err}
	acpSPIFFE,err:=requiredEnv("ACP_SPIFFE_ID");if err!=nil{return err}

	appDSN,err:=requiredEnv("APPLICATION_DATABASE_URL");if err!=nil{return err}
	historyDSN,err:=requiredEnv("TRUST_HISTORY_DATABASE_URL");if err!=nil{return err}
	attestorDSN,err:=requiredEnv("CATALOG_ATTEST_DATABASE_URL");if err!=nil{return err}
	checkpointDSN,err:=requiredEnv("CHECKPOINT_READER_DATABASE_URL");if err!=nil{return err}

	appDB,err:=decision.OpenPinnedPostgres(ctx,appDSN,decisionPin,decisionSchema);if err!=nil{return err};defer appDB.Close()
	historyDB,err:=decision.OpenPinnedPostgres(ctx,historyDSN,decisionPin,decisionSchema);if err!=nil{return err};defer historyDB.Close()
	attestorDB,err:=decision.OpenPinnedPostgres(ctx,attestorDSN,decisionPin,decisionSchema);if err!=nil{return err};defer attestorDB.Close()
	checkpointDB,err:=decision.OpenPinnedPostgres(ctx,checkpointDSN,checkpointPin,checkpointSchema);if err!=nil{return err};defer checkpointDB.Close()

	genesisRaw,err:=readRequiredFile("RECEIPT_GENESIS_PUBLIC_KEY_FILE");if err!=nil{return err}
	genesis,err:=parseRawEd25519PublicKey(genesisRaw);if err!=nil{return err}
	signingRaw,err:=readRequiredFile("RECEIPT_SIGNING_PRIVATE_KEY_FILE");if err!=nil{return err}
	signingKey,err:=parseRawEd25519PrivateKey(signingRaw);if err!=nil{return err}
	capabilityPath,err:=requiredEnv("METADATA_CAPABILITY_FILE");if err!=nil{return err}
	capability,err:=loadCapability(capabilityPath);if err!=nil{return err}

	authorityRoots,err:=loadCertPool("AUTHORITY_CA_FILE");if err!=nil{return err}
	authorityCertPath,err:=requiredEnv("AUTHORITY_CLIENT_CERT_FILE");if err!=nil{return err}
	authorityKeyPath,err:=requiredEnv("AUTHORITY_CLIENT_KEY_FILE");if err!=nil{return err}
	authorityCert,err:=tls.LoadX509KeyPair(authorityCertPath,authorityKeyPath);if err!=nil{return err}

	receiptIssuer,err:=decision.NewMetadataReceiptIssuer(ctx,decision.MetadataReceiptIssuerConfig{
		TenantID:tenant,Issuer:issuerID,DecisionSchema:decisionSchema,CheckpointSchema:checkpointSchema,
		ApplicationDB:appDB,HistoryReaderDB:historyDB,CatalogAttestorDB:attestorDB,CheckpointReaderDB:checkpointDB,
		Runtime:decision.AuthorityEndpoint{Origin:runtimeOrigin,SPIFFEID:runtimeSPIFFE},
		ACP:decision.AuthorityEndpoint{Origin:acpOrigin,SPIFFEID:acpSPIFFE},
		OutboundTLS:decision.AuthorityTLS{Roots:authorityRoots,Certificate:authorityCert},
		Capability:capability,ToolBindingDigest:toolBinding,GenesisPublicKey:genesis,SigningKey:signingKey,
	})
	if err!=nil{return err}

	serverCertPath,err:=requiredEnv("INBOUND_SERVER_CERT_FILE");if err!=nil{return err}
	serverKeyPath,err:=requiredEnv("INBOUND_SERVER_KEY_FILE");if err!=nil{return err}
	serverCert,err:=tls.LoadX509KeyPair(serverCertPath,serverKeyPath);if err!=nil{return err}
	clientRoots,err:=loadCertPool("INBOUND_CLIENT_CA_FILE");if err!=nil{return err}
	clientSPIFFE,err:=requiredEnv("INBOUND_CLIENT_SPIFFE_ID");if err!=nil{return err}
	inboundTLS,err:=newInboundTLSConfig(serverCert,clientRoots,clientSPIFFE);if err!=nil{return err}

	listenAddr:=strings.TrimSpace(os.Getenv("LISTEN_ADDR"))
	if listenAddr=="" { listenAddr=":8443" }
	listener,err:=net.Listen("tcp",listenAddr)
	if err!=nil{return err}
	server:=&http.Server{
		Handler:api.NewMetadataReceiptHandler(receiptIssuer,clientSPIFFE),
		ReadHeaderTimeout:5*time.Second,
		ReadTimeout:15*time.Second,
		WriteTimeout:45*time.Second,
		IdleTimeout:60*time.Second,
		MaxHeaderBytes:32<<10,
	}
	tlsListener:=tls.NewListener(listener,inboundTLS)
	serveErr:=make(chan error,1)
	go func(){serveErr<-server.Serve(tlsListener)}()
	select {
	case <-ctx.Done():
		shutdownCtx,cancel:=context.WithTimeout(context.Background(),10*time.Second)
		defer cancel()
		if err:=server.Shutdown(shutdownCtx);err!=nil { _=server.Close();return err }
		err:=<-serveErr
		if errors.Is(err,http.ErrServerClosed) { return nil }
		return err
	case err:=<-serveErr:
		if errors.Is(err,http.ErrServerClosed) { return nil }
		return err
	}
}

func main() {
	ctx,stop:=signal.NotifyContext(context.Background(),os.Interrupt,syscall.SIGTERM)
	defer stop()
	if err:=run(ctx);err!=nil {
		fmt.Fprintln(os.Stderr,"Metadata Receipt service failed; startup or release remains blocked")
		os.Exit(1)
	}
}
