package decision

import (
	"strings"
	"testing"
)

func validACPBindingFixture() ACPRunBinding {
	return ACPRunBinding{
		TenantID:       "tenant-1",
		RunIntentID:    "00000000-0000-4000-8000-000000000001",
		RunID:          "00000000-0000-4000-8000-000000000002",
		RequestDigest:  "sha256:" + strings.Repeat("a", 64),
		ProjectID:      "project-1",
		AgentID:        "agent-1",
		AgentReleaseID: "release-1",
		SessionID:      "session-1",
		SubjectID:      "subject-1",
		ActorID:        "actor-1",
		PolicyRevision: "policy-1",
		ConfigDigest:   "sha256:" + strings.Repeat("b", 64),
	}
}

func TestValidACPExpectedBindingAllowsDistinctSubjectAndActor(t *testing.T) {
	binding := validACPBindingFixture()
	if binding.SubjectID == binding.ActorID {
		t.Fatal("fixture must exercise distinct identity dimensions")
	}
	if !validACPExpectedBinding(binding) {
		t.Fatal("independently valid SubjectID and ActorID must remain distinct")
	}
}

func TestValidACPExpectedBindingValidatesSubjectAndActorIndividually(t *testing.T) {
	binding := validACPBindingFixture()
	binding.ActorID = " "
	if validACPExpectedBinding(binding) {
		t.Fatal("invalid ActorID accepted")
	}
	binding = validACPBindingFixture()
	binding.SubjectID = " "
	if validACPExpectedBinding(binding) {
		t.Fatal("invalid SubjectID accepted")
	}
}
