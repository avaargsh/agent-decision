package decision

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// PinnedPostgres is a PostgreSQL pool whose server certificate was verified
// against an explicit SHA-256 leaf-certificate pin during a TLS 1.3 handshake.
// Its fields are private so callers cannot manufacture a verified identity.
type PinnedPostgres struct {
	db *sql.DB
	serverCertSHA256 string
	verified bool
}

func (p *PinnedPostgres) DB() *sql.DB {
	if p==nil || !p.verified { return nil }
	return p.db
}

func (p *PinnedPostgres) ServerCertificateSHA256() string {
	if p==nil || !p.verified { return "" }
	return p.serverCertSHA256
}

func (p *PinnedPostgres) Close() error {
	if p==nil || p.db==nil { return nil }
	return p.db.Close()
}

func verifyPinnedPostgresPeer(state tls.ConnectionState,expected string) error {
	if !digestRe.MatchString(expected) || state.Version!=tls.VersionTLS13 ||
		len(state.PeerCertificates)==0 || len(state.VerifiedChains)==0 || len(state.VerifiedChains[0])==0 || state.VerifiedChains[0][0]==nil ||
		state.PeerCertificates[0]==nil || len(state.PeerCertificates[0].Raw)==0 ||
		!bytes.Equal(state.PeerCertificates[0].Raw,state.VerifiedChains[0][0].Raw) {
		return ErrCatalogDrift
	}
	sum:=sha256.Sum256(state.PeerCertificates[0].Raw)
	if hex.EncodeToString(sum[:])!=expected { return ErrCatalogDrift }
	return nil
}

// OpenPinnedPostgres opens a TLS 1.3 PostgreSQL pool with full CA/hostname
// validation, client-certificate authentication and an additional exact leaf
// certificate pin. The schema is deployment configuration and becomes the
// connection's immutable search_path.
func OpenPinnedPostgres(ctx context.Context,dsn,expectedServerCertSHA256,schema string)(*PinnedPostgres,error) {
	if ctx==nil || strings.TrimSpace(dsn)=="" || !digestRe.MatchString(expectedServerCertSHA256) || !validDecisionSchema(schema) {
		return nil,ErrCatalogDrift
	}
	cfg,err:=pgx.ParseConfig(dsn)
	if err!=nil || cfg==nil || cfg.TLSConfig==nil { return nil,ErrCatalogDrift }
	base:=cfg.TLSConfig
	if base.InsecureSkipVerify || base.RootCAs==nil || strings.TrimSpace(base.ServerName)=="" || len(base.Certificates)==0 {
		return nil,ErrCatalogDrift
	}
	for _,cert:=range base.Certificates {
		if len(cert.Certificate)==0 || cert.PrivateKey==nil { return nil,ErrCatalogDrift }
	}
	pinned:=base.Clone()
	pinned.MinVersion=tls.VersionTLS13
	previous:=pinned.VerifyConnection
	pinned.VerifyConnection=func(state tls.ConnectionState)error {
		if previous!=nil {
			if err:=previous(state);err!=nil { return err }
		}
		return verifyPinnedPostgresPeer(state,expectedServerCertSHA256)
	}
	cfg.TLSConfig=pinned
	if cfg.RuntimeParams==nil { cfg.RuntimeParams=map[string]string{} }
	cfg.RuntimeParams["search_path"]=schema+", pg_catalog, pg_temp"
	db:=stdlib.OpenDB(*cfg)
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(4)
	db.SetConnMaxIdleTime(5*time.Minute)
	if err:=db.PingContext(ctx);err!=nil {
		_ = db.Close()
		return nil,ErrStoreUnavailable
	}
	var ssl bool
	var version string
	var clientDN sql.NullString
	if err:=db.QueryRowContext(ctx,"SELECT ssl,version,client_dn FROM pg_catalog.pg_stat_ssl WHERE pid=pg_catalog.pg_backend_pid()").Scan(&ssl,&version,&clientDN);err!=nil ||
		!ssl || version!="TLSv1.3" || !clientDN.Valid || strings.TrimSpace(clientDN.String)=="" {
		_ = db.Close()
		return nil,ErrCatalogDrift
	}
	return &PinnedPostgres{db:db,serverCertSHA256:expectedServerCertSHA256,verified:true},nil
}
