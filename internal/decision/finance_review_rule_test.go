package decision

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

// Two exact Decision-owned synthetic rule artifacts. The expected pins are
// separately fixed in the test, not decoded from the bytes under test.
func financeRuleFixture(t *testing.T, revision int) ([]byte, financeReviewRulePin) {
	t.Helper()
	var filename string
	pin := financeReviewRulePin{RuleID: "finance-personal-shortfall-review", Revision: revision}
	switch revision {
	case 1:
		filename = "testdata/finance_review_rule_v1.json"
		pin.ContentSHA256 = "1612e15471c451c859591233685073bfd03e5a072b152a3eb8aaffaa158fca3b"
		pin.ReviewDigest = "sha256:" + strings.Repeat("c", 64)
	case 2:
		filename = "testdata/finance_review_rule_v2.json"
		pin.ContentSHA256 = "8876df353bb68925c25d61909809da5e9aabc9a98abcba87f5e818b11d0b7dfe"
		pin.ReviewDigest = "sha256:" + strings.Repeat("d", 64)
	default:
		t.Fatal("unknown synthetic rule revision")
	}
	raw, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	return raw, pin
}

func financeRuleDocument(t *testing.T, raw []byte) financeReviewRuleDocument {
	t.Helper()
	var d financeReviewRuleDocument
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func financeRuleBytes(t *testing.T, d financeReviewRuleDocument) []byte {
	t.Helper()
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Test-only host constructing boundary cases from independently selected
// threshold values. Never resolve a real rule pin from candidate bytes.
func financeRuleParameters(t *testing.T, rule financeTargetRule) ([]byte, financeReviewRulePin) {
	t.Helper()
	raw, pin := financeRuleFixture(t, 1)
	d := financeRuleDocument(t, raw)
	d.StrategyVersion = rule.Version
	d.MinimumShortfallCents = rule.MinimumShortfallCents
	d.MaxReviews = rule.MaxReviews
	raw = financeRuleBytes(t, d)
	pin.ContentSHA256 = acpHash(raw)
	return raw, pin
}

func TestOfflineFinanceTargetRuleRevisionAndReuse(t *testing.T) {
	complete, completeScope := financeFixture(t, "complete")
	partial, partialScope := financeFixture(t, "partial")
	v1, pin1 := financeRuleFixture(t, 1)
	v2, pin2 := financeRuleFixture(t, 2)
	for _, tc := range []struct {
		name     string
		evidence []byte
		scope    financeTargetScope
		rule     []byte
		pin      financeReviewRulePin
		status   string
		gaps     []int64
	}{
		{"review v1", complete, completeScope, v1, pin1, "REVIEW_REQUIRED", []int64{10000, 3000}},
		{"same evidence v2", complete, completeScope, v2, pin2, "NO_REVIEW_REQUIRED", []int64{}},
		{"reuse v1 on second batch", partial, partialScope, v1, pin1, "ABSTAINED", []int64{}},
		{"reuse v2 on second batch", partial, partialScope, v2, pin2, "ABSTAINED", []int64{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := evaluateOfflineFinanceTarget(tc.evidence, tc.scope, tc.rule, tc.pin)
			if err != nil || result.Status != tc.status || result.RulePin != tc.pin || result.ContentSHA256 != tc.scope.ContentSHA256 || result.ComparisonDigest != tc.scope.ComparisonDigest {
				t.Fatalf("unexpected rule evaluation: %+v %v", result, err)
			}
			gaps := make([]int64, 0, len(result.Reviews))
			for _, row := range result.Reviews {
				gaps = append(gaps, row.ShortfallCents)
			}
			if !reflect.DeepEqual(gaps, tc.gaps) {
				t.Fatalf("gaps %v, want %v", gaps, tc.gaps)
			}
			replay, err := evaluateOfflineFinanceTarget(tc.evidence, tc.scope, tc.rule, tc.pin)
			if err != nil || !reflect.DeepEqual(replay, result) {
				t.Fatal("rule revision replay must be deterministic")
			}
		})
	}
	for _, tc := range []struct {
		name string
		rule []byte
		pin  financeReviewRulePin
	}{
		{"old revision under new pin", v1, pin2},
		{"new revision under old pin", v2, pin1},
		// Even if byte hash is changed, revision must match the independent pin.
		{"old bytes with new revision and repinned hash", v1, financeReviewRulePin{pin1.ContentSHA256, pin2.RuleID, pin2.Revision, pin2.ReviewDigest}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := evaluateOfflineFinanceTarget(complete, completeScope, tc.rule, tc.pin)
			if !errors.Is(err, ErrAuthorityRejected) || !reflect.DeepEqual(got, financeTargetResult{}) {
				t.Fatalf("wrong revision accepted: %+v %v", got, err)
			}
		})
	}
}

func TestOfflineFinanceTargetRuleScopeAndCanonicalBinding(t *testing.T) {
	evidence, scope := financeFixture(t, "complete")
	raw, pin := financeRuleFixture(t, 1)
	for name, bad := range map[string]financeReviewRulePin{
		"missing all":    {},
		"missing hash":   {"", pin.RuleID, pin.Revision, pin.ReviewDigest},
		"wrong hash":     {strings.Repeat("0", 64), pin.RuleID, pin.Revision, pin.ReviewDigest},
		"wrong rule id":  {pin.ContentSHA256, "other-rule", pin.Revision, pin.ReviewDigest},
		"wrong revision": {pin.ContentSHA256, pin.RuleID, 2, pin.ReviewDigest},
		"missing review": {pin.ContentSHA256, pin.RuleID, pin.Revision, ""},
		"invalid review": {pin.ContentSHA256, pin.RuleID, pin.Revision, strings.Repeat("c", 64)},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := evaluateOfflineFinanceTarget(evidence, scope, raw, bad)
			if !errors.Is(err, ErrAuthorityRejected) || !reflect.DeepEqual(got, financeTargetResult{}) {
				t.Fatalf("bad rule pin accepted: %+v %v", got, err)
			}
		})
	}
	for _, tc := range []struct {
		name   string
		change func(*financeReviewRuleDocument)
	}{
		{"act", func(d *financeReviewRuleDocument) { d.CanAct = true }},
		{"execute", func(d *financeReviewRuleDocument) { d.CanExecute = true }},
		{"publish", func(d *financeReviewRuleDocument) { d.CanPublish = true }},
		{"answer", func(d *financeReviewRuleDocument) { d.AnswerReleasable = true }},
		{"dispatch", func(d *financeReviewRuleDocument) { d.DecisionDispatchable = true }},
		{"action effect", func(d *financeReviewRuleDocument) { d.Effect = "SEND_NOTIFICATION" }},
		{"other subject", func(d *financeReviewRuleDocument) { d.SubjectDigest = "sha256:" + strings.Repeat("e", 64) }},
		{"subject missing", func(d *financeReviewRuleDocument) { d.SubjectDigest = "" }},
		{"definition drift", func(d *financeReviewRuleDocument) { d.DefinitionHash = "sha256:" + strings.Repeat("9", 64) }},
		{"release drift", func(d *financeReviewRuleDocument) { d.SemanticRelease = "finance@2.0.0" }},
		{"org scope", func(d *financeReviewRuleDocument) { d.Scope = "ORGANIZATION" }},
		{"metric", func(d *financeReviewRuleDocument) { d.MetricID = "gross_revenue" }},
		{"grain", func(d *financeReviewRuleDocument) { d.Grain = "day_region" }},
		{"currency", func(d *financeReviewRuleDocument) { d.Unit = "CNY" }},
		{"signed", func(d *financeReviewRuleDocument) { d.Status = "APPROVED" }},
		{"schema", func(d *financeReviewRuleDocument) { d.SchemaVersion = "decision.v1" }},
		{"unknown strategy", func(d *financeReviewRuleDocument) { d.StrategyVersion = "unknown" }},
		{"zero threshold", func(d *financeReviewRuleDocument) { d.MinimumShortfallCents = 0 }},
		{"negative threshold", func(d *financeReviewRuleDocument) { d.MinimumShortfallCents = -1 }},
		{"threshold exceeds domain", func(d *financeReviewRuleDocument) { d.MinimumShortfallCents = maxFinanceRuleShortfall + 1 }},
		{"zero review cap", func(d *financeReviewRuleDocument) { d.MaxReviews = 0 }},
		{"too many reviews", func(d *financeReviewRuleDocument) { d.MaxReviews = 4 }},
		{"invalid rule id", func(d *financeReviewRuleDocument) { d.RuleID = "rule/other" }},
		{"zero revision", func(d *financeReviewRuleDocument) { d.Revision = 0 }},
		{"oversized revision", func(d *financeReviewRuleDocument) { d.Revision = maxFinanceRuleRevision + 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := financeRuleDocument(t, raw)
			tc.change(&d)
			changed := financeRuleBytes(t, d)
			bad := pin
			// Rehash to test independent semantic checks, not merely bytes.
			bad.ContentSHA256 = acpHash(changed)
			// Deliberately match candidate ID/revision here to exercise their validity checks.
			bad.RuleID, bad.Revision = d.RuleID, d.Revision
			got, err := evaluateOfflineFinanceTarget(evidence, scope, changed, bad)
			if !errors.Is(err, ErrAuthorityRejected) || !reflect.DeepEqual(got, financeTargetResult{}) {
				t.Fatalf("bad rule accepted: %+v %v", got, err)
			}
		})
	}
	for name, malformed := range map[string][]byte{
		"duplicates":        bytes.Replace(raw, []byte(`"can_act":false`), []byte(`"can_act":true,"can_act":false`), 1),
		"missing flag":      bytes.Replace(raw, []byte(`"can_act":false,`), nil, 1),
		"null flag":         bytes.Replace(raw, []byte(`"can_act":false`), []byte(`"can_act":null`), 1),
		"unknown field":     append([]byte(`{"unknown":1,`), raw[1:]...),
		"fraction":          bytes.Replace(raw, []byte(`"minimum_shortfall_cents":3000`), []byte(`"minimum_shortfall_cents":3000.0`), 1),
		"boolean threshold": bytes.Replace(raw, []byte(`"minimum_shortfall_cents":3000`), []byte(`"minimum_shortfall_cents":true`), 1),
		"oversize":          bytes.Repeat([]byte(" "), maxFinanceRuleContent+1),
		"trailing":          append(append([]byte{}, raw...), []byte("{}")...),
		"whitespace":        append(append([]byte{}, raw...), '\n'),
	} {
		t.Run(name, func(t *testing.T) {
			bad := pin
			bad.ContentSHA256 = acpHash(malformed)
			got, err := evaluateOfflineFinanceTarget(evidence, scope, malformed, bad)
			if !errors.Is(err, ErrAuthorityRejected) || !reflect.DeepEqual(got, financeTargetResult{}) {
				t.Fatalf("malformed rule accepted: %+v %v", got, err)
			}
		})
	}
	// A different but valid policy is not allowed under the original review pin.
	d := financeRuleDocument(t, raw)
	d.MinimumShortfallCents = 1
	if _, err := evaluateOfflineFinanceTarget(evidence, scope, financeRuleBytes(t, d), pin); !errors.Is(err, ErrAuthorityRejected) {
		t.Fatal("self-revised threshold accepted under original pin")
	}
	// The semantic subject cannot be selected by the rule independently of the evidence.
	wrongScope := scope
	wrongScope.SubjectDigest = "sha256:" + strings.Repeat("e", 64)
	if _, err := evaluateOfflineFinanceTarget(evidence, wrongScope, raw, pin); !errors.Is(err, ErrAuthorityRejected) {
		t.Fatal("cross-subject evidence scope accepted")
	}
}
