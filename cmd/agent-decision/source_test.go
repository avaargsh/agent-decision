package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-decision/internal/decision"
)

func validTestSourceScope() decision.EvidenceSourceScope {
	return decision.EvidenceSourceScope{TenantID: "tenant-a", AgentID: "agent-a", RunID: "11111111-1111-4111-8111-111111111111",
		Service: "payments", ResourceRef: "service:payments", SourceID: "source-a", Source: "sre-agent-prometheus-sli", SourceVersion: "1.0.0",
		EvidenceType: "metrics", SchemaVersion: "1.0.0", MaxAge: time.Minute, MaxLifetime: time.Minute}
}

func TestIsolatedSourceScopeAndPolicy(t *testing.T) {
	scope := validTestSourceScope()
	c := sourceSLIConfig{Binary: "/absolute/sre-agent", BinarySHA256: strings.Repeat("a", 64), SigningKey: "/absolute/key", Reference: "evidence-1",
		ReferenceOut: "/absolute/ref.json", Prometheus: "http://127.0.0.1:9090", LatencyQuery: "latency", TrafficQuery: "traffic", AgeQuery: "age",
		MaxLatency: 0.5, MinTraffic: 1, MaxAge: 10, WindowSecs: 4, StepSecs: 1}
	if !isolatedSourceScope(scope) || !validateSLI(c, scope) {
		t.Fatal("valid local source configuration rejected")
	}
	for _, change := range []func(*sourceSLIConfig){
		func(x *sourceSLIConfig) { x.Prometheus = "http://localhost:9090" },
		func(x *sourceSLIConfig) { x.Prometheus = "http://127.0.0.1:9090/" },
		func(x *sourceSLIConfig) { x.Prometheus = "http://127.0.0.1:9090?forward=other" },
		func(x *sourceSLIConfig) { x.MaxLatency = math.NaN() },
		func(x *sourceSLIConfig) { x.TrafficQuery = x.LatencyQuery },
		func(x *sourceSLIConfig) { x.WindowSecs = 0; x.StepSecs = math.MaxInt },
		func(x *sourceSLIConfig) { x.Reference = "other / reference" },
		func(x *sourceSLIConfig) { x.MaxAge = 121 },
	} {
		bad := c
		change(&bad)
		if validateSLI(bad, scope) {
			t.Fatal("unsafe source policy accepted")
		}
	}
	for _, change := range []func(*decision.EvidenceSourceScope){
		func(x *decision.EvidenceSourceScope) { x.RunID = "not-a-run" },
		func(x *decision.EvidenceSourceScope) { x.EvidenceType = "logs" },
		func(x *decision.EvidenceSourceScope) { x.ResourceRef = "service:foreign" },
		func(x *decision.EvidenceSourceScope) { x.Source = "untrusted" },
		func(x *decision.EvidenceSourceScope) { x.MaxLifetime = time.Hour },
	} {
		bad := scope
		change(&bad)
		if isolatedSourceScope(bad) {
			t.Fatal("unsafe source scope accepted")
		}
	}
}

func TestVerifySLIExactReceiptAndLimits(t *testing.T) {
	c := sourceSLIConfig{LatencyQuery: "latency", TrafficQuery: "traffic", AgeQuery: "age", MaxLatency: 0.5, MinTraffic: 1, MaxAge: 10, WindowSecs: 4, StepSecs: 1}
	now := time.Now().UTC()
	var report sliReport
	report.Status = "UNHEALTHY"
	report.Reason = "synthetic unit"
	report.Start = now.Add(-4 * time.Second)
	report.End = now
	report.Step = 1
	report.Latency = .5
	report.Traffic = 1
	report.Age = 10
	raw := []byte("synthetic-unit-no-live-claim")
	h := sha256.Sum256(raw)
	for _, q := range []string{"latency", "traffic", "age"} {
		report.Evidence = append(report.Evidence, struct {
			Query   string `json:"query"`
			SHA256  string `json:"response_sha256"`
			Raw     []byte `json:"raw_response_base64"`
			Series  int    `json:"series"`
			Samples int    `json:"samples"`
		}{q, hex.EncodeToString(h[:]), raw, 1, 5})
	}
	toJSON := func(r sliReport) []byte {
		b, e := json.Marshal(r)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	if _, err := verifySLIReport(toJSON(report), c, 4, now); err != nil {
		t.Fatal("valid pinned unit receipt refused")
	}
	for _, edit := range []func(*sliReport){
		func(r *sliReport) { r.Status = "UNKNOWN" },
		func(r *sliReport) { r.Latency = .6 },
		func(r *sliReport) { r.Evidence[0].Query = "other" },
		func(r *sliReport) { r.Evidence[1].SHA256 = strings.Repeat("b", 64) },
		func(r *sliReport) { r.Evidence[2].Samples = 4 },
		func(r *sliReport) { r.End = now.Add(time.Second) },
	} {
		bad := report
		bad.Evidence = append(bad.Evidence[:0:0], report.Evidence...)
		edit(&bad)
		if _, err := verifySLIReport(toJSON(bad), c, 4, now); err == nil {
			t.Fatal("invalid source receipt accepted")
		}
	}
	if _, err := verifySLIReport(toJSON(report), c, 0, now); err == nil {
		t.Fatal("collector exit/status mismatch accepted")
	}
	var out boundedSourceOutput
	if n, err := out.Write(bytes.Repeat([]byte{'x'}, maxSLIBytes)); n != maxSLIBytes || err != nil {
		t.Fatal("bounded receipt rejected")
	}
	if _, err := out.Write([]byte("x")); err == nil {
		t.Fatal("oversized receipt accepted")
	}
	// io.Copy must not discover a promoted Buffer.ReadFrom that bypasses Write.
	var other boundedSourceOutput
	if _, err := io.Copy(&other, bytes.NewReader(bytes.Repeat([]byte{'x'}, maxSLIBytes+1))); err == nil {
		t.Fatal("oversized single write accepted")
	}
}

func TestSourceEvidenceReservationNoOverwrite(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "ref.json")
	if !privateSourceOut(path) {
		t.Fatal("private output rejected")
	}
	marker := path + ".attempt"
	if err := writeSourceFile(marker, []byte("reserved")); err != nil {
		t.Fatal(err)
	}
	if err := writeSourceFile(marker, []byte("replacement")); err == nil {
		t.Fatal("duplicate reserved")
	}
	if err := writeSourceFile(path, []byte("original")); err != nil {
		t.Fatal(err)
	}
	if privateSourceOut(path) {
		t.Fatal("existing output offered for replacement")
	}
	if b, err := os.ReadFile(marker); err != nil || string(b) != "reserved" {
		t.Fatal("reservation overwritten")
	}
}
