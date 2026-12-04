// Command metadata-checkpoint installs or read-only attests the independent
// Metadata receipt checkpoint database. Install and attest must use separate
// credentials; this command never starts a network service.
package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/avaargsh/agent-decision/internal/decision"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func run(ctx context.Context, mode string, db *sql.DB, schema, checkpointDatabase, decisionDatabase string) error {
	if ctx == nil || db == nil { return errors.New("missing checkpoint operation context or database") }
	if strings.TrimSpace(schema)=="" || strings.TrimSpace(checkpointDatabase)=="" || strings.TrimSpace(decisionDatabase)=="" {
		return errors.New("missing explicit checkpoint installation identity")
	}
	if checkpointDatabase==decisionDatabase { return errors.New("checkpoint and decision database names must differ") }
	switch mode {
	case "install":
		return decision.InstallMetadataCheckpointV1(ctx,db,schema,checkpointDatabase,decisionDatabase)
	case "attest":
		return decision.VerifyInstalledMetadataCheckpointV1(ctx,db,schema,checkpointDatabase,decisionDatabase)
	default:
		return errors.New("unsupported checkpoint operation mode")
	}
}

func main() {
	ctx,stop:=signal.NotifyContext(context.Background(),os.Interrupt,syscall.SIGTERM)
	defer stop()
	ctx,cancel:=context.WithTimeout(ctx,60*time.Second)
	defer cancel()
	dsn:=os.Getenv("METADATA_CHECKPOINT_DATABASE_URL")
	if strings.TrimSpace(dsn)=="" {
		fmt.Fprintln(os.Stderr,"Metadata Checkpoint operation FAILED; deployment remains blocked")
		os.Exit(1)
	}
	db,err:=sql.Open("pgx",dsn)
	if err==nil {
		defer db.Close()
		err=run(ctx,os.Getenv("METADATA_CHECKPOINT_MODE"),db,
			os.Getenv("METADATA_CHECKPOINT_SCHEMA"),
			os.Getenv("METADATA_CHECKPOINT_DATABASE_NAME"),
			os.Getenv("DECISION_DATABASE_NAME"))
	}
	if err!=nil {
		// Never log connection strings, driver details, or database credentials.
		fmt.Fprintln(os.Stderr,"Metadata Checkpoint operation FAILED; deployment remains blocked")
		os.Exit(1)
	}
	if os.Getenv("METADATA_CHECKPOINT_MODE")=="install" {
		fmt.Fprintln(os.Stdout,"Metadata Checkpoint installation PASS")
	} else {
		fmt.Fprintln(os.Stdout,"Metadata Checkpoint read-only attestation PASS")
	}
}
