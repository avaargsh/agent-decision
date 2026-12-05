package decision

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	financeTargetSchema      = "local.revenue-target-comparison.v1"
	financeTargetRuleVersion = "finance-target-shortfall-v1"
	maxFinanceTargetContent  = 64 * 1024
	maxFinanceTargetRows     = 32
)

var (
	financeRegion      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	financeRelease     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@:/-]{0,127}$`)
	financeTargetMoney = regexp.MustCompile(`^(0|[1-9][0-9]{0,11})\.[0-9]{2}$`)
	financeActualMoney = regexp.MustCompile(`^(0|[1-9][0-9]{0,16})\.[0-9]{2}$`)
)

// financeTargetScope is supplied independently by the trusted replay host,
// NOT extracted from the candidate. Comparing these pins does not authenticate
// that host, attest receipts, check freshness/revocation or authorize egress.
type financeTargetScope struct {
	ContentSHA256       string
	AsOf                string
	BatchDigest         string
	ComparisonDigest    string
	DatasetDigest       string
	DefinitionHash      string
	ProjectionDigest    string
	RequestDigest       string
	ReviewedScopeDigest string
	SemanticRelease     string
	SubjectDigest       string
}

// Independently reviewed business rule; no implicit/default threshold.
// Deliberately private: not a registered strategy, DecisionRequest or Action.
type financeTargetRule struct {
	Version               string
	MinimumShortfallCents int64
	MaxReviews            int
}

type financeTargetRow struct {
	Actual            *string `json:"actual,omitempty"`
	ActualStatus      string  `json:"actual_status"`
	ComparisonStatus  string  `json:"comparison_status"`
	IntentDigest      string  `json:"intent_digest"`
	Month             string  `json:"month"`
	ReceiptDigest     string  `json:"receipt_digest"`
	Region            string  `json:"region"`
	Target            string  `json:"target"`
	TargetMinusActual *string `json:"target_minus_actual,omitempty"`
	Unit              string  `json:"unit"`
}

// Alphabetical JSON fields match the producer's compact sorted ASCII JSON.
// All accepted string values are restricted to ASCII contract tokens.
type financeTargetDocument struct {
	AnswerReleasable       bool               `json:"answer_releasable"`
	AsOf                   string             `json:"as_of"`
	AvailableCount         int                `json:"available_count"`
	BatchDigest            string             `json:"batch_digest"`
	CanAct                 bool               `json:"can_act"`
	CanExecute             bool               `json:"can_execute"`
	CanPublish             bool               `json:"can_publish"`
	ComparisonDigest       string             `json:"comparison_digest"`
	ComparisonStatus       string             `json:"comparison_status"`
	DatasetDigest          string             `json:"dataset_digest"`
	DecisionDispatchable   bool               `json:"decision_dispatchable"`
	DefinitionHash         string             `json:"definition_hash"`
	Grain                  string             `json:"grain"`
	MetricID               string             `json:"metric_id"`
	PositiveShortfallOrder [][2]string        `json:"positive_shortfall_order"`
	ProjectionDigest       string             `json:"projection_digest"`
	RequestDigest          string             `json:"request_digest"`
	ReviewedScopeDigest    string             `json:"reviewed_scope_digest"`
	Rows                   []financeTargetRow `json:"rows"`
	SchemaVersion          string             `json:"schema_version"`
	Scope                  string             `json:"scope"`
	SemanticRelease        string             `json:"semantic_release"`
	Status                 string             `json:"status"`
	SubjectDigest          string             `json:"subject_digest"`
	UnavailableCount       int                `json:"unavailable_count"`
	Unit                   string             `json:"unit"`
}

type financeTargetReview struct {
	Month, Region               string
	ShortfallCents              int64
	IntentDigest, ReceiptDigest string
}

type financeTargetResult struct {
	Status           string
	Reason           string
	ContentSHA256    string
	ComparisonDigest string
	Rule             financeTargetRule
	Reviews          []financeTargetReview
}

func (d financeTargetDocument) matches(scope financeTargetScope) bool {
	if d.AsOf != scope.AsOf || d.SemanticRelease != scope.SemanticRelease ||
		!financeRelease.MatchString(d.SemanticRelease) {
		return false
	}
	const cutoffLayout = "2006-01-02T15:04:05Z"
	cutoff, err := time.Parse(cutoffLayout, d.AsOf)
	if err != nil || cutoff.Year() < 1 || cutoff.Format(cutoffLayout) != d.AsOf {
		return false
	}
	for _, pair := range [][2]string{
		{d.BatchDigest, scope.BatchDigest}, {d.ComparisonDigest, scope.ComparisonDigest},
		{d.DatasetDigest, scope.DatasetDigest}, {d.DefinitionHash, scope.DefinitionHash},
		{d.ProjectionDigest, scope.ProjectionDigest}, {d.RequestDigest, scope.RequestDigest},
		{d.ReviewedScopeDigest, scope.ReviewedScopeDigest}, {d.SubjectDigest, scope.SubjectDigest},
	} {
		if !acpDigest(pair[0]) || pair[0] != pair[1] {
			return false
		}
	}
	return true
}

func financeCents(amount string, target bool) (int64, bool) {
	pattern := financeActualMoney
	if target {
		pattern = financeTargetMoney
	}
	if len(amount) > 20 || !pattern.MatchString(amount) {
		return 0, false
	}
	cents, err := strconv.ParseInt(strings.Replace(amount, ".", "", 1), 10, 64)
	return cents, err == nil
}

func financeMoney(cents int64) string {
	sign := ""
	if cents < 0 {
		sign, cents = "-", -cents
	}
	return fmt.Sprintf("%s%d.%02d", sign, cents/100, cents%100)
}

// The producer hashes sorted evidence objects but represents ranked rows as
// ordered key/value pairs (its row insertion order). Rebuild both, including
// intent/receipt bindings, instead of trusting a self-reported digest.
func financeComparisonDigest(d financeTargetDocument, ranked []financeTargetReview, byKey map[[2]string]map[string]string, evidence [][3]any) string {
	priorities := make([][][2]string, 0, len(ranked))
	for _, review := range ranked {
		row := byKey[[2]string{review.Month, review.Region}]
		fields := []string{"month", "region", "unit", "target", "actual_status", "actual", "target_minus_actual", "comparison_status"}
		pairs := make([][2]string, 0, len(fields))
		for _, field := range fields {
			pairs = append(pairs, [2]string{field, row[field]})
		}
		priorities = append(priorities, pairs)
	}
	encoded, err := json.Marshal(map[string]any{
		"batch_digest": d.BatchDigest, "status": d.ComparisonStatus, "evidence": evidence, "priorities": priorities,
	})
	if err != nil {
		return ""
	}
	return "sha256:" + acpHash(append([]byte("local-target-comparison-v1\x00"), encoded...))
}

// evaluateOfflineFinanceTarget only evaluates private, already replayed
// candidate bytes against independent scope pins and a reviewed business rule.
// No public API, ledger record, capability, release, permit or dispatch.
func evaluateOfflineFinanceTarget(raw []byte, expected financeTargetScope, rule financeTargetRule) (financeTargetResult, error) {
	fail := func() (financeTargetResult, error) {
		return financeTargetResult{}, fmt.Errorf("%w: invalid private finance candidate", ErrAuthorityRejected)
	}
	if rule.Version != financeTargetRuleVersion || rule.MinimumShortfallCents <= 0 || rule.MaxReviews < 1 || rule.MaxReviews > 3 {
		return financeTargetResult{}, fmt.Errorf("%w: invalid offline finance rule", ErrInvalidRequest)
	}
	var d financeTargetDocument
	if len(raw) == 0 || len(raw) > maxFinanceTargetContent || !digestRe.MatchString(expected.ContentSHA256) ||
		acpHash(raw) != expected.ContentSHA256 || !decodeACP(raw, maxFinanceTargetContent, &d, true) ||
		!d.matches(expected) || d.SchemaVersion != financeTargetSchema || d.Scope != "PERSONAL" ||
		d.Status != "UNSIGNED_CANDIDATE" || d.Unit != "USD" || d.Grain != "month_region" || d.MetricID != "net_revenue" ||
		d.AnswerReleasable || d.CanAct || d.CanExecute || d.CanPublish || d.DecisionDispatchable ||
		len(d.Rows) < 1 || len(d.Rows) > maxFinanceTargetRows || d.PositiveShortfallOrder == nil {
		return fail()
	}
	intents, receipts := map[string]bool{}, map[string]bool{}
	byKey := map[[2]string]map[string]string{}
	evidence := make([][3]any, 0, len(d.Rows))
	ranked := make([]financeTargetReview, 0, len(d.Rows))
	available := 0
	var previous [2]string
	for _, row := range d.Rows {
		month, err := time.Parse("2006-01", row.Month)
		key := [2]string{row.Month, row.Region}
		target, ok := financeCents(row.Target, true)
		if err != nil || month.Year() < 1 || month.Format("2006-01") != row.Month || !financeRegion.MatchString(row.Region) ||
			previous[0] > key[0] || (previous[0] == key[0] && previous[1] >= key[1]) ||
			!ok || row.Unit != "USD" || !acpDigest(row.IntentDigest) || !acpDigest(row.ReceiptDigest) ||
			intents[row.IntentDigest] || receipts[row.ReceiptDigest] {
			return fail()
		}
		previous = key
		intents[row.IntentDigest], receipts[row.ReceiptDigest] = true, true
		facts := map[string]string{"month": row.Month, "region": row.Region, "unit": row.Unit,
			"target": row.Target, "actual_status": row.ActualStatus, "comparison_status": row.ComparisonStatus}
		switch row.ActualStatus {
		case "AVAILABLE":
			if row.Actual == nil || row.TargetMinusActual == nil {
				return fail()
			}
			actual, ok := financeCents(*row.Actual, false)
			gap := target - actual // two nonnegative int64 operands: cannot overflow
			if !ok || *row.TargetMinusActual != financeMoney(gap) {
				return fail()
			}
			status := "MET_TARGET"
			if gap > 0 {
				status = "BELOW_TARGET"
				ranked = append(ranked, financeTargetReview{row.Month, row.Region, gap, row.IntentDigest, row.ReceiptDigest})
			}
			if row.ComparisonStatus != status {
				return fail()
			}
			facts["actual"], facts["target_minus_actual"] = *row.Actual, *row.TargetMinusActual
			available++
		case "NO_GROUP", "QUALITY_BLOCKED":
			if row.Actual != nil || row.TargetMinusActual != nil || row.ComparisonStatus != "UNAVAILABLE" {
				return fail()
			}
		default:
			return fail()
		}
		byKey[key] = facts
		evidence = append(evidence, [3]any{row.IntentDigest, row.ReceiptDigest, facts})
	}
	missing := len(d.Rows) - available
	if d.AvailableCount != available || d.UnavailableCount != missing {
		return fail()
	}
	status := "COMPARED"
	if missing > 0 {
		status, ranked = "PARTIAL_ACTUALS", ranked[:0]
	}
	sort.Slice(ranked, func(i, j int) bool {
		a, b := ranked[i], ranked[j]
		if a.ShortfallCents != b.ShortfallCents {
			return a.ShortfallCents > b.ShortfallCents
		}
		if a.Month != b.Month {
			return a.Month < b.Month
		}
		return a.Region < b.Region
	})
	if d.ComparisonStatus != status || len(d.PositiveShortfallOrder) != len(ranked) {
		return fail()
	}
	for i, review := range ranked {
		if d.PositiveShortfallOrder[i] != [2]string{review.Month, review.Region} {
			return fail()
		}
	}
	if financeComparisonDigest(d, ranked, byKey, evidence) != d.ComparisonDigest {
		return fail()
	}
	result := financeTargetResult{Status: "NO_REVIEW_REQUIRED", Reason: "BELOW_REVIEW_THRESHOLD",
		ContentSHA256: expected.ContentSHA256, ComparisonDigest: d.ComparisonDigest, Rule: rule, Reviews: []financeTargetReview{}}
	if missing > 0 {
		result.Status, result.Reason = "ABSTAINED", "INCOMPLETE_ACTUALS"
		return result, nil
	}
	for _, review := range ranked {
		if review.ShortfallCents < rule.MinimumShortfallCents || len(result.Reviews) == rule.MaxReviews {
			break
		}
		result.Reviews = append(result.Reviews, review)
	}
	if len(result.Reviews) > 0 {
		result.Status, result.Reason = "REVIEW_REQUIRED", "SHORTFALL_THRESHOLD_MET"
	}
	return result, nil
}
