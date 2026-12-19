package decision

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"
)

// Run only from the pinned Runtime PostgreSQL/mTLS integration driver.
// The expected observation is provided by the Runtime test's independent
// committed-state read, not by the HTTP response being tested.
func TestExternalMetadataRuntimeObservation(t *testing.T) {
	if os.Getenv("DECISION_METADATA_EXTERNAL") != "1" {
		t.Skip("requires pinned Runtime cross-repository integration driver")
	}
	required := func(name string) string {
		t.Helper()
		v := os.Getenv(name)
		if v == "" {
			t.Fatalf("missing %s", name)
		}
		return v
	}
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(required(name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(read("DECISION_METADATA_CA")) {
		t.Fatal("invalid test trust root")
	}
	cert, err := tls.LoadX509KeyPair(required("DECISION_METADATA_CERT"), required("DECISION_METADATA_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	var want RuntimeMetadataAuthority
	if err := json.Unmarshal(read("DECISION_METADATA_EXPECTED"), &want); err != nil || !want.valid(want.TenantID, want.RunID, want.InvocationID) {
		t.Fatal("invalid independent expected observation")
	}
	endpoint := AuthorityEndpoint{Origin: required("DECISION_METADATA_ORIGIN"), SPIFFEID: "spiffe://example.org/runtime/metadata"}
	credentials := AuthorityTLS{Roots: roots, Certificate: cert}
	c, err := newMetadataRuntimeClient(want.TenantID, endpoint, credentials)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	got, err := c.currentRuntime(ctx, want.RunID, want.InvocationID)
	switch required("DECISION_METADATA_PHASE") {
	case "current":
		if err != nil || got != want {
			t.Fatalf("actual Runtime observation mismatch: %v", err)
		}
		badPeer := endpoint
		badPeer.SPIFFEID = "spiffe://example.org/runtime/wrong"
		wrong, err := newMetadataRuntimeClient(want.TenantID, badPeer, credentials)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := wrong.currentRuntime(ctx, want.RunID, want.InvocationID); !errors.Is(err, ErrAuthorityUnavailable) || got != (RuntimeMetadataAuthority{}) {
			t.Fatal("wrong server SPIFFE pin accepted")
		}
		if got, err := c.currentRuntime(ctx, want.RunID, "99999999-9999-4999-8999-999999999999"); !errors.Is(err, ErrAuthorityRejected) || got != (RuntimeMetadataAuthority{}) {
			t.Fatal("wrong invocation accepted")
		}
	case "role-revoked":
		if !errors.Is(err, ErrAuthorityUnavailable) || got != (RuntimeMetadataAuthority{}) {
			t.Fatalf("revoked database role returned observation: %v", err)
		}
	case "cancelled":
		if !errors.Is(err, ErrAuthorityRejected) || got != (RuntimeMetadataAuthority{}) {
			t.Fatalf("cancelled Run returned observation: %v", err)
		}
	default:
		t.Fatal("unknown external test phase")
	}
	t.Log("verified actual Runtime metadata client phase: " + required("DECISION_METADATA_PHASE"))
}
