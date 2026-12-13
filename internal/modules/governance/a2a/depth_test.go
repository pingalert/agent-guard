package a2a

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"

	shared "github.com/pingalert/agent-guard/internal/shared/delegation"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

// TestDepthPolicyCapsAtThree (unit "Depth policy"): a PeerCall records the callee's hop depth
// counted like a P4 Delegation (Alice->A is 1, A->B is 2). The hard cap is the P4 cap (3):
// a peer call that would sit at depth 4 is FAILED_PRECONDITION (412) and never produced;
// malformed depths (zero, negative, overflow) fail closed; the Go policy and the OPA bundle
// policies/governance/a2a_depth.rego agree on every depth.
func TestDepthPolicyCapsAtThree(t *testing.T) {
	if cap, p4 := MaxChainDepth, shared.MaxChainDepth; cap != 3 || cap != p4 {
		t.Fatalf("MaxChainDepth = %d, want 3 and the P4 cap %d", cap, p4)
	}
	cases := []struct {
		caller int
		want   int
		err    error
	}{
		{caller: 1, want: 2},
		{caller: 2, want: 3},
		{caller: 3, err: ErrDepthExceeded},
		{caller: 4, err: ErrDepthExceeded},
		{caller: math.MaxInt, err: ErrDepthExceeded},
		{caller: 0, err: ErrInvalid},
		{caller: -1, err: ErrInvalid},
		{caller: math.MinInt, err: ErrInvalid},
	}
	for _, tc := range cases {
		got, err := PeerDepth(tc.caller)
		if !errors.Is(err, tc.err) || (tc.err == nil && got != tc.want) || (tc.err != nil && got != 0) {
			t.Fatalf("PeerDepth(%d) = %d, %v; want %d, %v", tc.caller, got, err, tc.want, tc.err)
		}
	}
	for depth, want := range map[int]error{2: nil, 3: nil, 4: ErrDepthExceeded, 5: ErrDepthExceeded, 1: ErrInvalid, 0: ErrInvalid, -3: ErrInvalid} {
		if err := CheckDepth(depth); !errors.Is(err, want) {
			t.Fatalf("CheckDepth(%d) = %v, want %v", depth, err, want)
		}
	}
	// Depth 4 is 412 FAILED_PRECONDITION on the wire, never 403 or 400.
	if status, code := StatusOf(ErrDepthExceeded); status != 412 || code != "ERROR_CODE_V1_FAILED_PRECONDITION" {
		t.Fatalf("depth exceeded maps to %d %s", status, code)
	}
	if !errors.Is(ErrDepthExceeded, ErrPrecondition) {
		t.Fatal("ErrDepthExceeded is not a precondition error")
	}

	// Parity with the OPA bundle for every depth the Go policy classifies.
	query := regoDepthQuery(t)
	for depth := -1; depth <= 6; depth++ {
		outcome := evalDepth(t, query, depth)
		goErr := CheckDepth(depth)
		want := "allow"
		switch {
		case errors.Is(goErr, ErrDepthExceeded):
			want = "failed_precondition"
		case goErr != nil:
			want = "invalid"
		}
		if outcome != want {
			t.Fatalf("depth %d: rego=%s go=%s", depth, outcome, want)
		}
	}
	for _, bad := range []any{"3", nil, 2.5, true} {
		if outcome := evalDepthInput(t, query, map[string]any{"chain_depth": bad}); outcome != "invalid" {
			t.Fatalf("rego depth %v = %s, want invalid (fail closed)", bad, outcome)
		}
	}
	if outcome := evalDepthInput(t, query, map[string]any{}); outcome != "invalid" {
		t.Fatalf("rego missing depth = %s", outcome)
	}
	results, err := policy.RunRegoTests(context.Background(), regoPath(t, "a2a_depth.rego"), regoPath(t, "a2a_depth_test.rego"))
	if err != nil || len(results) == 0 {
		t.Fatalf("rego tests: %v %d", err, len(results))
	}
	for _, r := range results {
		if !r.Pass {
			t.Fatalf("rego test %s failed", r.Name)
		}
	}
}

func regoPath(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join("..", "..", "..", "..", "policies", "governance", name)
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	return path
}

func regoDepthQuery(t *testing.T) rego.PreparedEvalQuery {
	t.Helper()
	raw, err := os.ReadFile(regoPath(t, "a2a_depth.rego"))
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := rego.New(rego.Query("data.governance.a2a_depth.decision.outcome"), rego.SetRegoVersion(ast.RegoV1),
		rego.Module("a2a_depth.rego", string(raw))).PrepareForEval(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return prepared
}

func evalDepth(t *testing.T, query rego.PreparedEvalQuery, depth int) string {
	t.Helper()
	return evalDepthInput(t, query, map[string]any{"chain_depth": depth})
}

func evalDepthInput(t *testing.T, query rego.PreparedEvalQuery, input map[string]any) string {
	t.Helper()
	rs, err := query.Eval(context.Background(), rego.EvalInput(input))
	if err != nil || len(rs) != 1 || len(rs[0].Expressions) != 1 {
		t.Fatalf("rego eval %v: %v %v", input, rs, err)
	}
	outcome, _ := rs[0].Expressions[0].Value.(string)
	return outcome
}
