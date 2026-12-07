package decision

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"
)

// This test driver is invoked by the ACP real issuer / real PostgreSQL /
// mTLS service integration. It never signs the artifact itself. The public
// key and expected binding are provisioned by the isolated harness, not
// decoded from the untrusted publication.
func TestExternalACPSignedPublication(t *testing.T) {
	if os.Getenv("DECISION_EXTERNAL_ACP_PUBLICATION") != "1" {
		t.Skip("external real ACP service acceptance only")
	}
	read := func(name string) []byte {
		t.Helper()
		path := os.Getenv(name)
		if path == "" {
			t.Fatalf("external verifier requires %s", name)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	wire := read("DECISION_PUBLICATION_FILE")
	key := ed25519.PublicKey(read("DECISION_ACP_PINNED_KEY_FILE"))
	var expected ACPRunBinding
	if err := json.Unmarshal(read("DECISION_EXPECTED_BINDING_FILE"), &expected); err != nil {
		t.Fatal(err)
	}
	got, err := VerifyACPPublication(wire, key, expected, time.Now().UTC())
	if err != nil || got.Input.Objective != "sre_incident_triage" || got.Input.Service != "payments" ||
		len(got.Capabilities) != 3 || got.ContextSnapshot.SHA256 == "" ||
		got.CapabilitySnapshot.SHA256 != expected.ConfigDigest[len("sha256:"):] {
		t.Fatalf("actual ACP publication rejected: %+v %v", got, err)
	}
	changed := expected
	changed.RunID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	if _, err := VerifyACPPublication(wire, key, changed, time.Now()); err == nil {
		t.Fatal("signed publication replayed for another Run")
	}
	var signed signedACP
	if err := json.Unmarshal(wire, &signed); err != nil {
		t.Fatal(err)
	}
	signed.Payload = bytes.Replace(signed.Payload, []byte("payments"), []byte("changed-service"), 1)
	tampered, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyACPPublication(tampered, key, expected, time.Now()); err == nil {
		t.Fatal("tampered ACP publication was accepted")
	}
	other := append(ed25519.PublicKey(nil), key...)
	other[0] ^= 1
	if _, err := VerifyACPPublication(wire, other, expected, time.Now()); err == nil {
		t.Fatal("untrusted public key accepted")
	}
	if _, err := VerifyACPPublication(wire, key, expected, got.ContextSnapshot.ExpiresAt); err == nil {
		t.Fatal("expired signed publication accepted")
	}
	// Even with the real signature, the digest pinned in the Runtime binding
	// must not be substituted with another release.
	changed = expected
	sum := sha256.Sum256([]byte("other release"))
	changed.ConfigDigest = "sha256:" + hex.EncodeToString(sum[:])
	if _, err := VerifyACPPublication(wire, key, changed, time.Now()); err == nil {
		t.Fatal("different Runtime config digest accepted")
	}
	t.Logf("independent Decision process verified actual ACP signed publication for Run %s", expected.RunID)
}

func TestVerifyACPCandidateToolBindingRelease(t *testing.T) {
	now := time.Date(2025, 11, 24, 0, 0, 0, 0, time.UTC)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize))
	public := key.Public().(ed25519.PublicKey)
	keyID := acpHash(public)
	capability := acpReleaseContract{
		ID: "sre.metrics.read", Version: "1.0.0",
		InputSchema: json.RawMessage(`{}`), OutputSchema: json.RawMessage(`{}`),
		EffectClass: "read_only", Idempotency: "safe", TenantScoped: true,
	}
	binding := acpToolBinding{
		SchemaVersion: "acp.tool-binding.v1", CapabilityID: capability.ID, CapabilityVersion: capability.Version,
		ToolID: "fixture-sre.metrics.read", ToolVersion: "1.0.0", Audience: "fixture-sre-executor",
	}
	base := acpRelease{
		SchemaVersion: "acp.release-publication.v2", TenantID: "tenant-a", ProjectID: "project-1",
		AgentID: "agent-1", AgentReleaseID: "release-1", PolicyRevision: "policy-1",
		CatalogVersion: "1.0.0", IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
		Services: []string{"payments"}, Capabilities: []acpReleaseContract{capability},
		ToolBindings: []acpToolBinding{binding},
	}
	marshal := func(v any) []byte {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	// Sign even the malformed releases and pin their exact config digest.
	// Denial must be the verifier's independent semantic check, not merely
	// bad signature or a mismatched caller-provided digest.
	signedRelease := func(release acpRelease) ([]byte, ACPRunBinding) {
		releaseBytes := marshal(release)
		a := acpWireBinding{
			SchemaVersion: "acp.run-authority.v1", TenantID: release.TenantID,
			RunIntentID: "22222222-2222-4222-8222-222222222222",
			RunID:       "11111111-1111-4111-8111-111111111111", RequestDigest: "sha256:" + acpHash([]byte("request")),
			ProjectID: release.ProjectID, AgentID: release.AgentID, AgentReleaseID: release.AgentReleaseID,
			SessionID: "session-1", PrincipalID: "principal-1", SubjectID: "subject-1", ActorID: "subject-1",
			PolicyRevision: release.PolicyRevision, ConfigDigest: "sha256:" + acpHash(releaseBytes),
		}
		contextValue := acpContext{Authority: a, Objective: "sre_incident_triage", Service: "payments", Signal: "latency"}
		contextBytes := marshal(contextValue)
		snapshot := func(kind, version string, content []byte) SnapshotRef {
			hash := acpHash(content)
			return SnapshotRef{
				ID: kind + "-" + hash, Version: version, SHA256: hash, Source: "agent-control-panel",
				AttestationRef: "acp:publication:" + keyID + ":" + a.RunID, TrustLevel: "attested",
				IssuedAt: release.IssuedAt, ExpiresAt: release.ExpiresAt,
			}
		}
		caps := []CapabilityRef{}
		for _, c := range release.Capabilities {
			caps = append(caps, CapabilityRef{
				ID: c.ID, Version: c.Version, ContractSHA256: acpHash(marshal(c)),
				InputSchemaRef: "sha256:" + acpHash(c.InputSchema), OutputSchemaRef: "sha256:" + acpHash(c.OutputSchema),
				EffectClass: c.EffectClass, Idempotency: c.Idempotency, TenantScoped: c.TenantScoped,
			})
		}
		payload := marshal(acpPublication{
			SchemaVersion: "acp.decision-publication.v1", Authority: a, Context: contextValue,
			ContextSnapshot: snapshot("ctx", "acp-context-v1", contextBytes),
			CapabilitySnapshot: snapshot("cap", release.CatalogVersion, releaseBytes),
			Capabilities: caps, ContextContent: contextBytes, CapabilityContent: releaseBytes,
		})
		return marshal(signedACP{KeyID: keyID, Payload: payload, Signature: ed25519.Sign(key, payload)}), a.binding()
	}
	wire, expected := signedRelease(base)
	verified, err := VerifyACPPublication(wire, public, expected, now)
	if err != nil || len(verified.Capabilities) != 1 || verified.Capabilities[0].ContractSHA256 != acpHash(marshal(capability)) {
		t.Fatalf("independent valid bound release verification failed: %v", err)
	}
	legacy := base
	legacy.SchemaVersion = "acp.release-publication.v1"
	legacy.ToolBindings = nil
	wire, expected = signedRelease(legacy)
	old, err := VerifyACPPublication(wire, public, expected, now)
	if err != nil || len(old.Capabilities) != 1 || old.Capabilities[0] != verified.Capabilities[0] {
		t.Fatalf("legacy release behavior or contract digest changed: %v", err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*acpRelease)
	}{
		{"legacy-with-binding", func(c *acpRelease) { c.SchemaVersion = "acp.release-publication.v1" }},
		{"unknown-schema", func(c *acpRelease) { c.SchemaVersion = "acp.release-publication.v3" }},
		{"missing", func(c *acpRelease) { c.ToolBindings = nil }},
		{"duplicate-binding", func(c *acpRelease) { c.ToolBindings = append(c.ToolBindings, c.ToolBindings[0]) }},
		{"duplicate-pair", func(c *acpRelease) {
			c.Capabilities = append(c.Capabilities, c.Capabilities[0])
			c.ToolBindings = append(c.ToolBindings, c.ToolBindings[0])
		}},
		{"wrong-capability", func(c *acpRelease) { c.ToolBindings[0].CapabilityID = "sre.logs.read" }},
		{"wrong-version", func(c *acpRelease) { c.ToolBindings[0].CapabilityVersion = "2.0.0" }},
		{"bad-tool", func(c *acpRelease) { c.ToolBindings[0].ToolID = "" }},
		{"bad-audience", func(c *acpRelease) { c.ToolBindings[0].Audience = "other audience" }},
		{"bad-binding-schema", func(c *acpRelease) { c.ToolBindings[0].SchemaVersion = "acp.tool-binding.v2" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			release := base
			release.Capabilities = append([]acpReleaseContract(nil), base.Capabilities...)
			release.ToolBindings = append([]acpToolBinding(nil), base.ToolBindings...)
			tc.mutate(&release)
			wire, expected := signedRelease(release)
			got, err := VerifyACPPublication(wire, public, expected, now)
			if !errors.Is(err, ErrAuthorityRejected) || len(got.Capabilities) != 0 {
				t.Fatalf("trusted signed malformed binding accepted: %+v %v", got, err)
			}
		})
	}
	t.Log("DECISION_CANDIDATE_RELEASE_TOOL_BINDING_PASS independent_signed_validation=true invalid_denied=true legacy_contract_unchanged=true executor=not_verified")
}
