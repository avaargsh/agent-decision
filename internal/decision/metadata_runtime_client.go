package decision

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
)

const runtimeMetadataAuthoritySchema = "runtime.metadata-decision-authority.v1"

// RuntimeMetadataAuthority is a point-in-time observation, not a committed
// Decision, ACP enrollment verification, approval, or Permit.
type RuntimeMetadataAuthority RuntimeDecisionAuthority

func (r RuntimeMetadataAuthority) valid(tenant, runID, invocation string) bool {
	return r.BreakerEpoch == 1 && r.BreakerVersion == 1 && RuntimeDecisionAuthority(r).validSchema(runtimeMetadataAuthoritySchema, tenant, runID, invocation)
}

type metadataRuntimeClient struct {
	tenant  string
	runtime *authorityClient
}

// Keep the metadata protocol separate from the deployed SRE LiveAuthority.
// Only deployment configuration may select a peer, origin, or credentials.
func newMetadataRuntimeClient(tenant string, endpoint AuthorityEndpoint, tls AuthorityTLS) (*metadataRuntimeClient, error) {
	if !nameRe.MatchString(tenant) {
		return nil, ErrAuthorityUnavailable
	}
	c, err := newAuthorityClient(endpoint, tls)
	if err != nil {
		return nil, err
	}
	return &metadataRuntimeClient{tenant: tenant, runtime: c}, nil
}

func (c *metadataRuntimeClient) currentRuntime(ctx context.Context, runID, invocation string) (RuntimeMetadataAuthority, error) {
	var out RuntimeMetadataAuthority
	if c == nil || c.runtime == nil || ctx == nil || !nameRe.MatchString(c.tenant) || !acpUUID.MatchString(runID) || !acpUUID.MatchString(invocation) {
		return out, ErrAuthorityRejected
	}
	raw, err := c.runtime.read(ctx, http.MethodGet, "/internal/v1/metadata-decision-authority/"+runID+"?"+url.Values{"invocation_id": {invocation}}.Encode(), nil, 8192)
	if err != nil {
		return out, err
	}
	if ctx.Err() != nil {
		return out, ErrAuthorityUnavailable
	}
	if !decodeACP(bytes.TrimSpace(raw), 8192, &out, true) || !out.valid(c.tenant, runID, invocation) {
		return RuntimeMetadataAuthority{}, ErrAuthorityRejected
	}
	return out, nil
}
