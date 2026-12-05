package decision

import "fmt"

const (
	financeReviewRuleSchema = "local.finance-review-rule.v1"
	maxFinanceRuleContent   = 4096
	maxFinanceRuleRevision  = 2147483647
	// Same bound as the largest valid target, in exact cents; no float or FX.
	maxFinanceRuleShortfall = 99999999999999
)

// financeReviewRulePin is resolved as one binding by the trusted policy
// host, independently of both candidate objects. The review digest is a
// reference to its review, not an attestation or permission on its own.
// The host owns active revision selection, review authenticity, freshness,
// revocation, and tenant/subject authorization. This code cannot establish
// those facts, and never reads a "latest" rule or falls back to a default.
type financeReviewRulePin struct {
	ContentSHA256 string
	RuleID        string
	Revision      int
	ReviewDigest  string
}

// The reusable rule is private candidate content, not a DecisionRecord,
// registered strategy, capability or authorization. Exact compact JSON
// uses alphabetical field order and only bounded ASCII contract tokens.
type financeReviewRuleDocument struct {
	AnswerReleasable      bool   `json:"answer_releasable"`
	CanAct                bool   `json:"can_act"`
	CanExecute            bool   `json:"can_execute"`
	CanPublish            bool   `json:"can_publish"`
	DecisionDispatchable  bool   `json:"decision_dispatchable"`
	DefinitionHash        string `json:"definition_hash"`
	Effect                string `json:"effect"`
	Grain                 string `json:"grain"`
	MaxReviews            int    `json:"max_reviews"`
	MetricID              string `json:"metric_id"`
	MinimumShortfallCents int64  `json:"minimum_shortfall_cents"`
	Revision              int    `json:"revision"`
	RuleID                string `json:"rule_id"`
	SchemaVersion         string `json:"schema_version"`
	Scope                 string `json:"scope"`
	SemanticRelease       string `json:"semantic_release"`
	Status                string `json:"status"`
	StrategyVersion       string `json:"strategy_version"`
	SubjectDigest         string `json:"subject_digest"`
	Unit                  string `json:"unit"`
}

// validateFinanceReviewRule binds the exact reusable rule to an independently
// resolved review pin and to the separately pinned comparison semantic scope.
// It deliberately has no storage, API, clock-based authorization or IAM.
func validateFinanceReviewRule(raw []byte, pin financeReviewRulePin, scope financeTargetScope) (financeTargetRule, error) {
	fail := func() (financeTargetRule, error) {
		return financeTargetRule{}, fmt.Errorf("%w: invalid private finance review rule", ErrAuthorityRejected)
	}
	var d financeReviewRuleDocument
	if len(raw) == 0 || len(raw) > maxFinanceRuleContent ||
		!digestRe.MatchString(pin.ContentSHA256) || acpHash(raw) != pin.ContentSHA256 ||
		!acpDigest(pin.ReviewDigest) || !decodeACP(raw, maxFinanceRuleContent, &d, true) ||
		d.SchemaVersion != financeReviewRuleSchema || d.Status != "UNSIGNED_CANDIDATE" ||
		d.Scope != "PERSONAL" || d.Effect != "HUMAN_REVIEW_ONLY" ||
		d.AnswerReleasable || d.CanAct || d.CanExecute || d.CanPublish || d.DecisionDispatchable ||
		!nameRe.MatchString(d.RuleID) || d.RuleID != pin.RuleID ||
		d.Revision < 1 || d.Revision > maxFinanceRuleRevision || d.Revision != pin.Revision ||
		d.StrategyVersion != financeTargetRuleVersion ||
		d.MetricID != "net_revenue" || d.Grain != "month_region" || d.Unit != "USD" ||
		d.MinimumShortfallCents < 1 || d.MinimumShortfallCents > maxFinanceRuleShortfall ||
		d.MaxReviews < 1 || d.MaxReviews > 3 ||
		!financeRelease.MatchString(d.SemanticRelease) || d.SemanticRelease != scope.SemanticRelease ||
		!acpDigest(d.DefinitionHash) || d.DefinitionHash != scope.DefinitionHash ||
		!acpDigest(d.SubjectDigest) || d.SubjectDigest != scope.SubjectDigest {
		return fail()
	}
	return financeTargetRule{Version: d.StrategyVersion, MinimumShortfallCents: d.MinimumShortfallCents, MaxReviews: d.MaxReviews}, nil
}
