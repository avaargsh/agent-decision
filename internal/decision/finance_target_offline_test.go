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

// Expected pins originate from the separately replayed Data Agent fixture,
// never from decoding the bytes under test. See fixture provenance.
func financeFixture(t *testing.T, name string) ([]byte, financeTargetScope) {
	t.Helper()
	raw, err := os.ReadFile("testdata/finance_target_" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	scope := financeTargetScope{
		AsOf:             "2026-11-05T00:00:00Z",
		DefinitionHash:   "sha256:" + strings.Repeat("a", 64),
		ProjectionDigest: "sha256:" + strings.Repeat("b", 64),
		SubjectDigest:    "sha256:" + strings.Repeat("f", 64),
		SemanticRelease:  "finance@1.0.0",
	}
	switch name {
	case "complete":
		scope.ContentSHA256 = "61f671cf425bf8461bc94ec6d6be3402eca29e0f1e23e9f731e42fc644ce1398"
		scope.BatchDigest = "sha256:3ade6ea83eb62bb2b060861f7fc221a9626f3454aae61e991137963744c07728"
		scope.ComparisonDigest = "sha256:d4830a02443fd10e233d57ead175de6da21debe5ca0713c15dca0f9658359848"
		scope.DatasetDigest = "sha256:b68bf4855d504f1996ba685c99ae4c0a7877abab71f9c4776de6bf2acfdc99a8"
		scope.RequestDigest = "sha256:682898bf6cb1dd8e58b9fea9fd9722ca8e321f22f04d785fd19e9510aa914dcb"
		scope.ReviewedScopeDigest = "sha256:c7f33f195734c6e8427802f3b96fd0b749e22c1e3f2acd2c620b1bb89d5d2953"
	case "partial":
		scope.ContentSHA256 = "accd6669e234b4cc5f4ee55bece1547ba78d8a0dc68cbdb287efda9da762077c"
		scope.BatchDigest = "sha256:c07ba70e95dc3d55836818956f609e11c2f51045d16bf82ef2de53bbd001de50"
		scope.ComparisonDigest = "sha256:f80355c9d6e4b76c05827a9c5fc2db92cf243e942ec2977288f9ac5cd835b954"
		scope.DatasetDigest = "sha256:092eec15d6953d16614d935c77021f6fb64b5750fdec3a9a663e944d3772b622"
		scope.RequestDigest = "sha256:cc6933ced70962384e496e14424ce4024e6d1031dfe2c6253c4c69d0e73317b6"
		scope.ReviewedScopeDigest = "sha256:9f93f0d665af2f66a640a61183d1f03b680f2cf35b509ba149efe80b6d5331c8"
	default:
		t.Fatalf("unknown fixture %q", name)
	}
	return raw, scope
}

func TestOfflineFinanceTargetProducerFixtures(t *testing.T) {
	raw, scope := financeFixture(t, "complete")
	for _, tc := range []struct {
		name       string
		threshold  int64
		limit      int
		wantStatus string
		wantGaps   []int64
	}{
		{"rank all", 1, 3, "REVIEW_REQUIRED", []int64{10000, 3000, 2000}},
		{"inclusive cutoff", 3000, 3, "REVIEW_REQUIRED", []int64{10000, 3000}},
		{"bounded", 1, 1, "REVIEW_REQUIRED", []int64{10000}},
		{"no review", 10001, 3, "NO_REVIEW_REQUIRED", []int64{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule := financeTargetRule{financeTargetRuleVersion, tc.threshold, tc.limit}
			ruleRaw, pin := financeRuleParameters(t, rule)
			got, err := evaluateOfflineFinanceTarget(raw, scope, ruleRaw, pin)
			if err != nil || got.Status != tc.wantStatus || got.ContentSHA256 != scope.ContentSHA256 ||
				got.ComparisonDigest != scope.ComparisonDigest || got.Rule != rule || got.RulePin != pin {
				t.Fatalf("unexpected result: %+v, %v", got, err)
			}
			gaps := make([]int64, 0, len(got.Reviews))
			for i, review := range got.Reviews {
				gaps = append(gaps, review.ShortfallCents)
				want := [][2]string{{"2026-10", "north"}, {"2026-09", "east"}, {"2026-10", "south"}}[i]
				if [2]string{review.Month, review.Region} != want || !acpDigest(review.IntentDigest) || !acpDigest(review.ReceiptDigest) {
					t.Fatalf("unexpected review: %+v", review)
				}
			}
			if !reflect.DeepEqual(gaps, tc.wantGaps) {
				t.Fatalf("gaps %v, want %v", gaps, tc.wantGaps)
			}
			again, err := evaluateOfflineFinanceTarget(raw, scope, ruleRaw, pin)
			if err != nil || !reflect.DeepEqual(got, again) {
				t.Fatal("replay not deterministic")
			}
		})
	}
	raw, scope = financeFixture(t, "partial")
	ruleRaw, pin := financeRuleParameters(t, financeTargetRule{financeTargetRuleVersion, 1, 3})
	got, err := evaluateOfflineFinanceTarget(raw, scope, ruleRaw, pin)
	if err != nil || got.Status != "ABSTAINED" || got.Reason != "INCOMPLETE_ACTUALS" || len(got.Reviews) != 0 {
		t.Fatalf("partial data must not yield a review: %+v, %v", got, err)
	}
}

func TestOfflineFinanceTargetRejectsBadRuleAndScope(t *testing.T) {
	raw, scope := financeFixture(t, "complete")
	ruleRaw, pin := financeRuleParameters(t, financeTargetRule{financeTargetRuleVersion, 1, 3})
	for _, bad := range []financeTargetRule{
		{}, {"SRE", 1, 1}, {financeTargetRuleVersion, 0, 1},
		{financeTargetRuleVersion, -1, 1}, {financeTargetRuleVersion, 1, 0},
		{financeTargetRuleVersion, 1, 4},
	} {
		badRaw, badPin := financeRuleParameters(t, bad)
		if got, err := evaluateOfflineFinanceTarget(raw, scope, badRaw, badPin); !errors.Is(err, ErrAuthorityRejected) || !reflect.DeepEqual(got, financeTargetResult{}) {
			t.Fatalf("bad rule accepted: %+v, %v", got, err)
		}
	}
	// All independent pins are mandatory and exact.
	for i := 0; i < reflect.TypeOf(scope).NumField(); i++ {
		bad := scope
		v := reflect.ValueOf(&bad).Elem()
		v.Field(i).SetString("")
		t.Run(v.Type().Field(i).Name, func(t *testing.T) {
			if _, err := evaluateOfflineFinanceTarget(raw, bad, ruleRaw, pin); !errors.Is(err, ErrAuthorityRejected) {
				t.Fatalf("bad independent scope accepted: %v", err)
			}
		})
	}
}

func TestOfflineFinanceTargetRejectsTamperingEvenWithNewByteHash(t *testing.T) {
	raw, scope := financeFixture(t, "complete")
	ruleRaw, pin := financeRuleParameters(t, financeTargetRule{financeTargetRuleVersion, 1, 3})
	str := func(v string) *string { return &v }
	for _, tc := range []struct {
		name   string
		change func(*financeTargetDocument)
	}{
		{"release", func(d *financeTargetDocument) { d.AnswerReleasable = true }},
		{"publish", func(d *financeTargetDocument) { d.CanPublish = true }},
		{"act", func(d *financeTargetDocument) { d.CanAct = true }},
		{"execute", func(d *financeTargetDocument) { d.CanExecute = true }},
		{"dispatch", func(d *financeTargetDocument) { d.DecisionDispatchable = true }},
		{"currency", func(d *financeTargetDocument) { d.Unit = "CNY" }},
		{"metric", func(d *financeTargetDocument) { d.MetricID = "gross_revenue" }},
		{"scope", func(d *financeTargetDocument) { d.Scope = "ORGANIZATION" }},
		{"signed", func(d *financeTargetDocument) { d.Status = "SIGNED" }},
		{"empty rows", func(d *financeTargetDocument) { d.Rows = []financeTargetRow{} }},
		{"row currency", func(d *financeTargetDocument) { d.Rows[0].Unit = "CNY" }},
		{"invalid month", func(d *financeTargetDocument) { d.Rows[0].Month = "2026-13" }},
		{"invalid region", func(d *financeTargetDocument) { d.Rows[0].Region = "east west" }},
		{"leading zero", func(d *financeTargetDocument) { d.Rows[0].Target = "0150.00" }},
		{"fraction", func(d *financeTargetDocument) { d.Rows[0].Target = "150.0" }},
		{"overflow", func(d *financeTargetDocument) { d.Rows[0].Actual = str("92233720368547758.08") }},
		{"negative actual", func(d *financeTargetDocument) { d.Rows[0].Actual = str("-120.00") }},
		{"incorrect gap", func(d *financeTargetDocument) { d.Rows[0].TargetMinusActual = str("99.00") }},
		{"incorrect status", func(d *financeTargetDocument) { d.Rows[0].ComparisonStatus = "MET_TARGET" }},
		{"coherent changed value", func(d *financeTargetDocument) {
			d.Rows[0].Target = "151.00"
			d.Rows[0].TargetMinusActual = str("31.00")
		}},
		{"no actual", func(d *financeTargetDocument) { d.Rows[0].Actual = nil }},
		{"missing falsely imputed", func(d *financeTargetDocument) { d.Rows[0].ActualStatus = "NO_GROUP" }},
		{"unknown actual status", func(d *financeTargetDocument) { d.Rows[0].ActualStatus = "ESTIMATED" }},
		{"duplicate intent", func(d *financeTargetDocument) { d.Rows[0].IntentDigest = d.Rows[1].IntentDigest }},
		{"duplicate receipt", func(d *financeTargetDocument) { d.Rows[0].ReceiptDigest = d.Rows[1].ReceiptDigest }},
		{"receipt changed", func(d *financeTargetDocument) { d.Rows[0].ReceiptDigest = "sha256:" + strings.Repeat("9", 64) }},
		{"row order", func(d *financeTargetDocument) { d.Rows[0], d.Rows[1] = d.Rows[1], d.Rows[0] }},
		{"duplicate key", func(d *financeTargetDocument) { d.Rows[1].Month = d.Rows[0].Month; d.Rows[1].Region = d.Rows[0].Region }},
		{"available count", func(d *financeTargetDocument) { d.AvailableCount = 3 }},
		{"unavailable count", func(d *financeTargetDocument) { d.UnavailableCount = 1 }},
		{"priority order", func(d *financeTargetDocument) {
			d.PositiveShortfallOrder[0], d.PositiveShortfallOrder[1] = d.PositiveShortfallOrder[1], d.PositiveShortfallOrder[0]
		}},
		{"priority missing", func(d *financeTargetDocument) { d.PositiveShortfallOrder = d.PositiveShortfallOrder[:2] }},
		{"comparison status", func(d *financeTargetDocument) { d.ComparisonStatus = "PARTIAL_ACTUALS" }},
		{"projection changed", func(d *financeTargetDocument) { d.ProjectionDigest = "sha256:" + strings.Repeat("9", 64) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var d financeTargetDocument
			if err := json.Unmarshal(raw, &d); err != nil {
				t.Fatal(err)
			}
			tc.change(&d)
			mutated, err := json.Marshal(d)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(raw, mutated) {
				t.Fatal("mutation did not change fixture")
			}
			// Simulate a newly supplied byte digest while retaining every independent scope pin.
			expected := scope
			expected.ContentSHA256 = acpHash(mutated)
			got, err := evaluateOfflineFinanceTarget(mutated, expected, ruleRaw, pin)
			if !errors.Is(err, ErrAuthorityRejected) || !reflect.DeepEqual(got, financeTargetResult{}) {
				t.Fatalf("tampered candidate accepted: %+v, %v", got, err)
			}
		})
	}
	for name, mutated := range map[string][]byte{
		"duplicate raw key":       bytes.Replace(raw, []byte(`"can_act":false`), []byte(`"can_act":true,"can_act":false`), 1),
		"missing flag":            bytes.Replace(raw, []byte(`"can_act":false,`), nil, 1),
		"null flag":               bytes.Replace(raw, []byte(`"can_act":false`), []byte(`"can_act":null`), 1),
		"unknown field":           append([]byte(`{"unknown":1,`), raw[1:]...),
		"noncanonical whitespace": append(append([]byte{}, raw...), '\n'),
		"trailing object":         append(append([]byte{}, raw...), []byte("{}")...),
		"oversized":               bytes.Repeat([]byte(" "), maxFinanceTargetContent+1),
	} {
		t.Run(name, func(t *testing.T) {
			expected := scope
			expected.ContentSHA256 = acpHash(mutated)
			if _, err := evaluateOfflineFinanceTarget(mutated, expected, ruleRaw, pin); !errors.Is(err, ErrAuthorityRejected) {
				t.Fatalf("malformed content accepted: %v", err)
			}
		})
	}
}

func TestOfflineFinanceTargetCanonicalMoney(t *testing.T) {
	for _, tc := range []struct {
		amount string
		target bool
		value  int64
		ok     bool
	}{
		{"0.00", true, 0, true}, {"999999999999.99", true, 99999999999999, true},
		{"1000000000000.00", true, 0, false}, {"92233720368547758.07", false, 9223372036854775807, true},
		{"92233720368547758.08", false, 0, false}, {"1e2", false, 0, false}, {"01.00", false, 0, false}, {"-0.00", false, 0, false},
	} {
		t.Run(tc.amount, func(t *testing.T) {
			got, ok := financeCents(tc.amount, tc.target)
			if ok != tc.ok || (ok && (got != tc.value || financeMoney(got) != tc.amount)) {
				t.Fatalf("amount = %d, %v", got, ok)
			}
		})
	}
	if financeMoney(-9223372036854775807) != "-92233720368547758.07" {
		t.Fatal("incorrect signed boundary")
	}
}
