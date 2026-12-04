package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"net/url"
	"strings"
	"testing"
	"time"
)

const testClientSPIFFE="spiffe://example.org/agent-runtime/receipt-client"

func TestRawEd25519KeyMaterialRequiresExactLengths(t *testing.T) {
	public,private,err:=ed25519.GenerateKey(rand.Reader)
	if err!=nil { t.Fatal(err) }
	if got,err:=parseRawEd25519PublicKey(public);err!=nil || len(got)!=ed25519.PublicKeySize { t.Fatalf("valid public key rejected: %v",err) }
	if got,err:=parseRawEd25519PrivateKey(private);err!=nil || len(got)!=ed25519.PrivateKeySize { t.Fatalf("valid private key rejected: %v",err) }
	if _,err:=parseRawEd25519PublicKey([]byte("short"));err==nil { t.Fatal("short public key accepted") }
	if _,err:=parseRawEd25519PrivateKey([]byte("short"));err==nil { t.Fatal("short private key accepted") }
}

func TestInboundTLSRequiresVerifiedClientSPIFFE(t *testing.T) {
	_,private,err:=ed25519.GenerateKey(rand.Reader)
	if err!=nil { t.Fatal(err) }
	cert:=tls.Certificate{Certificate:[][]byte{[]byte("server cert")},PrivateKey:private}
	roots:=x509.NewCertPool()
	cfg,err:=newInboundTLSConfig(cert,roots,testClientSPIFFE)
	if err!=nil { t.Fatal(err) }
	if cfg.MinVersion!=tls.VersionTLS13 || cfg.ClientAuth!=tls.RequireAndVerifyClientCert || cfg.ClientCAs!=roots {
		t.Fatal("inbound listener did not enforce TLS 1.3 mutual authentication")
	}
	u,_:=url.Parse(testClientSPIFFE)
	leaf:=&x509.Certificate{URIs:[]*url.URL{u},NotBefore:time.Now().Add(-time.Minute),NotAfter:time.Now().Add(time.Hour),KeyUsage:x509.KeyUsageDigitalSignature,ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	valid:=tls.ConnectionState{Version:tls.VersionTLS13,PeerCertificates:[]*x509.Certificate{leaf},VerifiedChains:[][]*x509.Certificate{{leaf}}}
	if err:=verifyInboundClient(valid,testClientSPIFFE);err!=nil { t.Fatalf("valid client identity rejected: %v",err) }
	for _,tc:=range []struct{name string; state tls.ConnectionState; spiffe string}{
		{"TLS 1.2",tls.ConnectionState{Version:tls.VersionTLS12,PeerCertificates:valid.PeerCertificates,VerifiedChains:valid.VerifiedChains},testClientSPIFFE},
		{"unverified",tls.ConnectionState{Version:tls.VersionTLS13,PeerCertificates:valid.PeerCertificates},testClientSPIFFE},
		{"wrong URI",valid,"spiffe://example.org/other"},
		{"wrong EKU",tls.ConnectionState{Version:tls.VersionTLS13,PeerCertificates:[]*x509.Certificate{{URIs:[]*url.URL{u},NotBefore:time.Now().Add(-time.Minute),NotAfter:time.Now().Add(time.Hour),KeyUsage:x509.KeyUsageDigitalSignature,ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}},VerifiedChains:valid.VerifiedChains},testClientSPIFFE},
	} {
		t.Run(tc.name,func(t *testing.T){ if err:=verifyInboundClient(tc.state,tc.spiffe);err==nil { t.Fatal("invalid client identity accepted") } })
	}
	if _,err:=newInboundTLSConfig(cert,roots,"https://example.org/not-spiffe");err==nil { t.Fatal("non-SPIFFE client pin accepted") }
	if _,err:=newInboundTLSConfig(cert,nil,testClientSPIFFE);err==nil { t.Fatal("missing client CA bundle accepted") }
	if _,err:=newInboundTLSConfig(tls.Certificate{},roots,testClientSPIFFE);err==nil { t.Fatal("missing server certificate accepted") }
	if strings.TrimSpace(testClientSPIFFE)=="" { t.Fatal("invalid test fixture") }
}
