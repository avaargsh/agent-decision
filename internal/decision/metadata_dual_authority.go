package decision

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"
	"unicode"
)

const (
	metadataACPSchema       = "acp.metadata-candidate-observation.v1"
	metadataInputSchemaRef  = "sha256:02625c915559bf2baa519eac89b9d8d8726ab5944f85c2bdc6115b7f29483248"
	metadataOutputSchemaRef = "sha256:b9c722a1a5025e5be4873e28ddaf910255d8095d7cb6a8a1ced54590e0a2574a"
)

type metadataCaptureScope struct {
	ResourceRef string                   `json:"resource_ref"`
	Arguments   MetadataCaptureArguments `json:"arguments"`
}

type metadataACPObservation struct {
	SchemaVersion     string               `json:"schema_version"`
	Authority         acpWireBinding       `json:"authority"`
	Scope             metadataCaptureScope `json:"scope"`
	Capability        CapabilityRef        `json:"capability"`
	ToolBindingDigest string               `json:"tool_binding_digest"`
	InputDigest       string               `json:"input_digest"`
}

// Only deployment configuration can supply these independent pins. Do not
// derive either pin from the ACP response or a caller's plan.
type metadataCandidateResolver struct {
	runtime     *metadataRuntimeClient
	acp         *authorityClient
	capability  CapabilityRef
	toolBinding string
}

func validMetadataPins(capability CapabilityRef, tool string) bool {
	return capability.ID == "data.metadata.lineage.capture" && capability.Version == "0.1.0" && capability.EffectClass == "protected_write" && capability.Idempotency == "guard_permit_once" && capability.TenantScoped && digestRe.MatchString(capability.ContractSHA256) && capability.InputSchemaRef == metadataInputSchemaRef && capability.OutputSchemaRef == metadataOutputSchemaRef && digestRe.MatchString(tool)
}

func newMetadataCandidateResolver(tenant string, runtime, acp AuthorityEndpoint, tls AuthorityTLS, capability CapabilityRef, tool string) (*metadataCandidateResolver, error) {
	if runtime.Origin == acp.Origin || runtime.SPIFFEID == acp.SPIFFEID || !validMetadataPins(capability, tool) {
		return nil, ErrAuthorityUnavailable
	}
	r, err := newMetadataRuntimeClient(tenant, runtime, tls)
	if err != nil {
		return nil, err
	}
	a, err := newAuthorityClient(acp, tls)
	if err != nil {
		return nil, err
	}
	return &metadataCandidateResolver{runtime: r, acp: a, capability: capability, toolBinding: tool}, nil
}

// Keep both full observations for later persistence/correlation. The plan
// hash alone does not commit the full request, config or principal binding.
// This candidate is NOT an ACP signed publication, committed Decision or
// grant. Both owners may revoke state immediately after the last read.
type metadataResolvedCandidate struct {
	Runtime RuntimeMetadataAuthority
	ACP     metadataACPObservation
	Plan    MetadataPlanCandidate
}

func (c *metadataCandidateResolver) readACP(ctx context.Context, r RuntimeMetadataAuthority) (metadataACPObservation, MetadataPlanCandidate, error) {
	var a metadataACPObservation
	fail := func(err error) (metadataACPObservation, MetadataPlanCandidate, error) {
		return metadataACPObservation{}, MetadataPlanCandidate{}, err
	}
	raw, err := c.acp.read(ctx, http.MethodGet, "/internal/v1/metadata-candidate-observation/"+r.RunID, nil, 8192)
	if err != nil {
		return fail(err)
	}
	if ctx.Err() != nil {
		return fail(ErrAuthorityUnavailable)
	}
	if !decodeACP(bytes.TrimSpace(raw), 8192, &a, true) {
		return fail(ErrAuthorityRejected)
	}
	return c.bindACP(r, a)
}

// bindACP applies the same consistency checks to live and record candidates.
func (c *metadataCandidateResolver) bindACP(r RuntimeMetadataAuthority, a metadataACPObservation) (metadataACPObservation, MetadataPlanCandidate, error) {
	fail := func(err error) (metadataACPObservation, MetadataPlanCandidate, error) {
		return metadataACPObservation{}, MetadataPlanCandidate{}, err
	}
	if !validMetadataPins(c.capability, c.toolBinding) || a.SchemaVersion != metadataACPSchema || a.Authority.SchemaVersion != "acp.run-authority.v1" || a.Authority.binding() != RuntimeDecisionAuthority(r).acpBinding() || !nameRe.MatchString(a.Authority.PrincipalID) || a.Capability != c.capability || a.ToolBindingDigest != c.toolBinding || a.InputDigest != r.InputDigest || strings.ContainsRune(a.Scope.Arguments.DatasetURN, unicode.ReplacementChar) {
		return fail(ErrAuthorityRejected)
	}
	// Recompute the Runtime commitment from the typed, independently read
	// scope. Equal digests reported by both services alone are insufficient.
	input, err := json.Marshal(struct {
		Objective string               `json:"objective"`
		Scope     metadataCaptureScope `json:"scope"`
	}{"datahub_lineage_capture", a.Scope})
	if err != nil || "sha256:"+acpHash(append([]byte("runtime-metadata-decision-input-v1\x00"), input...)) != r.InputDigest {
		return fail(ErrAuthorityRejected)
	}
	p, err := sealMetadataPlanCandidate(MetadataPlanCandidate{SchemaVersion: metadataPlanCandidateSchema, TenantID: r.TenantID, ProjectID: r.ProjectID, SubjectID: r.SubjectID, AgentID: r.AgentID, AgentReleaseID: r.AgentReleaseID, SessionID: r.SessionID, PolicyRevision: r.PolicyRevision, RunID: r.RunID, RunAttemptID: r.AttemptID, TurnID: r.TurnID, StepID: "capture-1", Capability: a.Capability, ResourceRef: a.Scope.ResourceRef, Arguments: a.Scope.Arguments, ToolBindingDigest: a.ToolBindingDigest, Audience: "data-agent", BreakerEpoch: r.BreakerEpoch, BreakerVersion: r.BreakerVersion})
	if err != nil {
		return fail(err)
	}
	return a, p, nil
}

// Five bounded reads, R-A-R-A-R, detect observed drift on either source.
// This is not a distributed transaction or an irreversible revocation fence.
// No handler, store, workflow, Guard or effect is mounted here.
func (c *metadataCandidateResolver) resolve(ctx context.Context, runID, invocation string) (metadataResolvedCandidate, error) {
	var empty metadataResolvedCandidate
	if c == nil || c.runtime == nil || c.acp == nil || ctx == nil || !validMetadataPins(c.capability, c.toolBinding) {
		return empty, ErrAuthorityUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	r, err := c.runtime.currentRuntime(ctx, runID, invocation)
	if err != nil {
		return empty, err
	}
	a, p, err := c.readACP(ctx, r)
	if err != nil {
		return empty, err
	}
	next, err := c.runtime.currentRuntime(ctx, runID, invocation)
	if err != nil {
		return empty, err
	}
	if next != r {
		return empty, ErrAuthorityRejected
	}
	other, q, err := c.readACP(ctx, next)
	if err != nil {
		return empty, err
	}
	if other != a || q != p {
		return empty, ErrAuthorityRejected
	}
	last, err := c.runtime.currentRuntime(ctx, runID, invocation)
	if err != nil {
		return empty, err
	}
	if last != r || ctx.Err() != nil {
		return empty, ErrAuthorityRejected
	}
	return metadataResolvedCandidate{Runtime: r, ACP: a, Plan: p}, nil
}
