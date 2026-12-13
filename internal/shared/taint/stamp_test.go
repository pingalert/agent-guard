package taint

import (
	"errors"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

func envelope() *platformv1.ActionEnvelopeV1 {
	score := uint32(0)
	return &platformv1.ActionEnvelopeV1{
		Version: "1", ActionId: "01999999-0000-7000-8000-0000000000a1", TenantId: "01999999-0000-7000-8000-000000000001",
		Principal:   &platformv1.PrincipalRefV1{Id: "01999999-0000-7000-8000-0000000000a2", Type: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT},
		Purpose:     "support.answer",
		Capability:  "context.retrieve",
		Resource:    &platformv1.ResourceRefV1{Type: "context_source", Id: "01999999-0000-7000-8000-0000000000a3"},
		Environment: "staging", Classification: []string{"internal"},
		Risk:           &platformv1.RiskRefV1{Level: platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW, Score: &score},
		Policy:         &platformv1.PolicyRefV1{BundleId: "b", Version: "1", Digest: "sha256:00"},
		Trace:          &platformv1.TraceContextV1{TraceId: "0123456789abcdef0123456789abcdef", SpanId: "0123456789abcdef"},
		OccurredAt:     "2026-09-30T12:00:00Z",
		IdempotencyKey: "k1",
	}
}

// valid proves the stamped envelope still satisfies the published ActionEnvelopeV1 rules.
func valid(t *testing.T, env *platformv1.ActionEnvelopeV1) {
	t.Helper()
	raw, err := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = contracts.ParseActionEnvelopeJSON(raw); err != nil {
		t.Fatalf("stamped envelope violates ActionEnvelopeV1: %v", err)
	}
}

// TestStampWritesTaintOnEnvelope is the DoD proof at the unit level: after Stamp the
// envelope carries the chunk's taint in labels["taint"] and its classification in
// classification[], and the envelope remains a valid ActionEnvelopeV1.
func TestStampWritesTaintOnEnvelope(t *testing.T) {
	env := envelope()
	if err := Stamp(env, []string{"retrieved", "PII"}, "CONFIDENTIAL"); err != nil {
		t.Fatal(err)
	}
	if got := env.Labels[LabelKey]; got != "pii,retrieved" {
		t.Fatalf("labels[%s] = %q, want pii,retrieved", LabelKey, got)
	}
	if !slices.Equal(env.Classification, []string{"internal", "confidential"}) {
		t.Fatalf("classification = %v", env.Classification)
	}
	labels, err := Labels(env)
	if err != nil || !slices.Equal(labels, []Label{"pii", "retrieved"}) {
		t.Fatalf("Labels = %v %v", labels, err)
	}
	if !Covers(env, []string{"pii"}, "confidential") || Covers(env, []string{"phi"}, "confidential") || Covers(env, nil, "secret") {
		t.Fatal("Covers does not reflect the stamp")
	}
	if !LabeledPII(env) {
		t.Fatal("pii-stamped envelope not reported as labeled PII")
	}
	valid(t, env)
	// Classification alone (no taint labels) still records classification.
	env2 := envelope()
	if err := Stamp(env2, nil, "secret"); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(env2.Classification, "secret") || !LabeledPII(env2) {
		t.Fatalf("secret classification not stamped: %v", env2.Classification)
	}
	valid(t, env2)
}

// TestStampNeverClearsExistingTaint: stamping is a monotonic union. A later, lower or
// empty stamp never removes a label or a classification, and a failed stamp leaves the
// envelope untouched (no partial write).
func TestStampNeverClearsExistingTaint(t *testing.T) {
	env := envelope()
	if err := Stamp(env, []string{"pii"}, "secret"); err != nil {
		t.Fatal(err)
	}
	if err := Stamp(env, []string{"retrieved"}, "public"); err != nil {
		t.Fatal(err)
	}
	if err := Stamp(env, nil); err != nil {
		t.Fatal(err)
	}
	if got := env.Labels[LabelKey]; got != "pii,retrieved" {
		t.Fatalf("taint cleared or reordered: %q", got)
	}
	for _, want := range []string{"internal", "secret", "public"} {
		if !slices.Contains(env.Classification, want) {
			t.Fatalf("classification %q cleared: %v", want, env.Classification)
		}
	}
	before := proto.Clone(env).(*platformv1.ActionEnvelopeV1)
	for name, call := range map[string]func() error{
		"unknown classification": func() error { return Stamp(env, []string{"phi"}, "top-secret") },
		"empty classification":   func() error { return Stamp(env, []string{"phi"}, "") },
		"bad label":              func() error { return Stamp(env, []string{"phi", "Bad Label"}, "internal") },
		"sensitive label":        func() error { return Stamp(env, []string{"token"}, "internal") },
		"empty label":            func() error { return Stamp(env, []string{""}, "internal") },
	} {
		if err := call(); !errors.Is(err, ErrInvalidTaint) {
			t.Fatalf("%s: err = %v, want ErrInvalidTaint", name, err)
		}
		if !proto.Equal(before, env) {
			t.Fatalf("%s: failed stamp mutated the envelope", name)
		}
	}
	if err := Stamp(nil, []string{"pii"}, "internal"); !errors.Is(err, ErrInvalidTaint) {
		t.Fatalf("nil envelope: %v", err)
	}
	// A malformed existing taint label is unclassifiable: fail closed, never overwrite it.
	env.Labels[LabelKey] = "pii,,Bad"
	if err := Stamp(env, []string{"retrieved"}, "internal"); !errors.Is(err, ErrInvalidTaint) {
		t.Fatalf("malformed existing taint: %v", err)
	}
	if env.Labels[LabelKey] != "pii,,Bad" {
		t.Fatal("malformed existing taint was overwritten")
	}
	if !LabeledPII(env) {
		t.Fatal("unparseable taint must be treated as labeled PII (fail closed)")
	}
}

// TestStampTaintSetBounded: a taint set that no longer fits the public label bound is
// refused rather than truncated.
func TestStampTaintSetBounded(t *testing.T) {
	env := envelope()
	var labels []string
	for i := 0; i < 40; i++ {
		labels = append(labels, "label-"+string(rune('a'+i%26))+string(rune('a'+i/26))+"-xxxxxxxx")
	}
	if err := Stamp(env, labels, "internal"); !errors.Is(err, ErrInvalidTaint) {
		t.Fatalf("oversized taint set: %v", err)
	}
	if _, ok := env.Labels[LabelKey]; ok {
		t.Fatal("oversized taint set partially written")
	}
}

// TestParseClassificationFailsClosed: only the four canonical levels parse; the rank is
// ordered public < internal < confidential < secret.
func TestParseClassificationFailsClosed(t *testing.T) {
	for _, bad := range []string{"", "restricted", "top secret", "SECRET ", "pii"} {
		if _, err := ParseClassification(bad); !errors.Is(err, ErrInvalidTaint) {
			t.Fatalf("%q parsed", bad)
		}
	}
	levels := []Classification{Public, Internal, Confidential, Secret}
	for i := 1; i < len(levels); i++ {
		if levels[i-1].Rank() >= levels[i].Rank() {
			t.Fatal("classification ranks out of order")
		}
	}
	if c, err := ParseClassification("Confidential"); err != nil || c != Confidential {
		t.Fatalf("case-insensitive parse: %v %v", c, err)
	}
	if !IsPII([]Classification{Internal}, []Label{"pii"}) || !IsPII([]Classification{Confidential}, nil) || IsPII([]Classification{Internal}, []Label{"retrieved"}) {
		t.Fatal("IsPII rule mismatch")
	}
}

// TestTaintImportsNoExecOrModules: internal/shared/taint never imports internal/exec or
// internal/modules (the spec's import-boundary failure mode; tools/importcheck enforces
// the same rule repository-wide).
func TestTaintImportsNoExecOrModules(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), e.Name(), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if strings.HasPrefix(path, "github.com/pingalert/agent-guard/internal/exec") || strings.HasPrefix(path, "github.com/pingalert/agent-guard/internal/modules") {
				t.Fatalf("%s imports %s", e.Name(), path)
			}
		}
		checked++
	}
	if checked < 3 {
		t.Fatalf("checked %d files", checked)
	}
}
