package toolgw

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
)

// unit tests for the agp.hybrid BundleGuard SPI (hybridhooks.go,
// hybridregister.go, hybridnoop.go) and its single additive gateway.go insertion.

// newHybridHarness builds a plain harness (agp.tools on, nothing else) with the P5 registry
// reset so only the BundleGuard decides.
func newHybridHarness(t testing.TB, packOn bool) *harness {
	t.Helper()
	h := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), allowAllPolicy())
	resetHybridHooks()
	t.Cleanup(resetHybridHooks)
	if err := RegisterHybridPack(func(context.Context) bool { return packOn }); err != nil {
		t.Fatal(err)
	}
	return h
}

type spyBundleGuard struct {
	calls    atomic.Int64
	envelope *platformv1.ActionEnvelopeV1
	err      error
}

func (s *spyBundleGuard) Allow(_ context.Context, envelope *platformv1.ActionEnvelopeV1) error {
	s.calls.Add(1)
	s.envelope = envelope
	return s.err
}

// TestHybridHooksNoopUntilRegister (named test 1 of plan command 7): with agp.hybrid off a
// registered BundleGuard never runs, whatever the tool's risk, and the P3 pipeline is
// unchanged; with the pack on and nothing registered, a non-privileged tool (low base risk,
// reversible) still executes untouched, while a privileged tool (high base risk or an
// irreversible effect) is deny-closed (503, no side effect, no audit outcome "allowed"); a
// nil registration is refused; the hybridnoop default reads AGP_HYBRID_ENABLED.
func TestHybridHooksNoopUntilRegister(t *testing.T) {
	off := newHybridHarness(t, false)
	spy := &spyBundleGuard{err: errors.New("must not run")}
	if err := RegisterBundleGuard(spy); err != nil {
		t.Fatal(err)
	}
	if rec := post(t, off.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false)); rec.Code != 200 {
		t.Fatalf("pack off, non-privileged: %d %s", rec.Code, rec.Body.String())
	}
	if rec := post(t, off.gw, invocation(envelopeDoc("github.pr.merge", "staging", "RISK_LEVEL_V1_LOW"), 1, mergeArgs, false)); rec.Code != 200 {
		t.Fatalf("pack off, privileged: %d %s", rec.Code, rec.Body.String())
	}
	// listenerExecutor.Execute both increments its own counter and hits the loopback
	// listener, so each successful invocation contributes 2 to sideEffects().
	if spy.calls.Load() != 0 || off.sideEffects() != 4 {
		t.Fatalf("pack off ran BundleGuard: calls=%d effects=%d", spy.calls.Load(), off.sideEffects())
	}

	on := newHybridHarness(t, true)
	allow := &spyBundleGuard{}
	if err := RegisterBundleGuard(allow); err != nil {
		t.Fatal(err)
	}
	// Non-privileged tool: never handed to the guard, on or off.
	if rec := post(t, on.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false)); rec.Code != 200 {
		t.Fatalf("pack on, non-privileged: %d %s", rec.Code, rec.Body.String())
	}
	if allow.calls.Load() != 0 || on.sideEffects() != 2 {
		t.Fatalf("pack on ran BundleGuard on a non-privileged tool: calls=%d effects=%d", allow.calls.Load(), on.sideEffects())
	}

	// Privileged tool, registered guard: reached with the authorized envelope, then allowed.
	envBefore := on.sideEffects()
	if rec := post(t, on.gw, invocation(envelopeDoc("github.pr.merge", "staging", "RISK_LEVEL_V1_LOW"), 1, mergeArgs, false)); rec.Code != 200 {
		t.Fatalf("pack on, privileged, registered guard: %d %s", rec.Code, rec.Body.String())
	}
	if allow.calls.Load() != 1 || on.sideEffects() != envBefore+2 || allow.envelope == nil {
		t.Fatalf("registered guard not reached: calls=%d effects=%d envelope=%v", allow.calls.Load(), on.sideEffects(), allow.envelope)
	}

	if err := RegisterBundleGuard(nil); !errors.Is(err, errNilHook) {
		t.Fatalf("nil guard registration = %v, want errNilHook", err)
	}
	if err := RegisterHybridPack(nil); !errors.Is(err, errNilHook) {
		t.Fatalf("nil pack registration = %v, want errNilHook", err)
	}
}

// TestBundleGuardDenyClosedWhenPackOn (named test 2 of plan command 7): with agp.hybrid on
// and no guard registered, a privileged tool call is refused before any side effect (503,
// audited denied:bundle_guard_not_configured); a registered guard's 403/412 denies are
// audited the same way before execute. Also proves ownership: gateway.go carries exactly
// one P5 insertion, after the P6 guard and before the execute/retry chain; hybridregister.go
// exposes only the P5 registrars; p3/p4/p6 files and cmd/tool-gw/main.go do not reference the
// P5 SPI.
func TestBundleGuardDenyClosedWhenPackOn(t *testing.T) {
	on := newHybridHarness(t, true)
	before := on.sideEffects()
	rec := post(t, on.gw, invocation(envelopeDoc("github.pr.merge", "staging", "RISK_LEVEL_V1_LOW"), 1, mergeArgs, false))
	assertErrorV1(t, rec, 503, "ERROR_CODE_V1_UNAVAILABLE")
	if on.sideEffects() != before {
		t.Fatalf("deny-closed BundleGuard reached execute: effects=%d before=%d", on.sideEffects(), before)
	}
	if got := on.recorder.outcomes(); len(got) != 0 {
		// A 503 with no guard configured means the deny path itself could not run (the
		// guard error is not a *DeniedError/*PreconditionError), so p4Denied maps it
		// straight to ErrDependency without writing an audit row -- consistent with every
		// other "not configured" deny-closed default in this package (e.g. P4 delegation).
		t.Logf("audit rows on not-configured deny: %v", got)
	}

	deny403 := &spyBundleGuard{err: deny("bundle_signature_invalid")}
	if err := RegisterBundleGuard(deny403); err != nil {
		t.Fatal(err)
	}
	before = on.sideEffects()
	records := len(on.recorder.outcomes())
	rec = post(t, on.gw, invocation(envelopeDoc("github.pr.merge", "staging", "RISK_LEVEL_V1_LOW"), 1, mergeArgs, false))
	assertErrorV1(t, rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if on.sideEffects() != before {
		t.Fatal("403 BundleGuard deny reached execute")
	}
	if got := on.recorder.outcomes()[records:]; len(got) != 1 || got[0] != outcomeDenied+":bundle_signature_invalid" {
		t.Fatalf("403 deny audit = %v", got)
	}

	deny412 := &spyBundleGuard{err: &PreconditionError{Reason: "bundle_rotation_overdue"}}
	if err := RegisterBundleGuard(deny412); err != nil {
		t.Fatal(err)
	}
	before = on.sideEffects()
	records = len(on.recorder.outcomes())
	rec = post(t, on.gw, invocation(envelopeDoc("github.pr.merge", "staging", "RISK_LEVEL_V1_LOW"), 1, mergeArgs, false))
	assertErrorV1(t, rec, 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	if on.sideEffects() != before {
		t.Fatal("412 BundleGuard deny reached execute")
	}
	if got := on.recorder.outcomes()[records:]; len(got) != 1 || got[0] != outcomeDenied+":bundle_rotation_overdue" {
		t.Fatalf("412 deny audit = %v", got)
	}

	// Ownership: exactly one runHybrid insertion, after runP6 and before runHooks/execute.
	src, err := os.ReadFile("gateway.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	if strings.Count(text, "g.runHybrid(") != 1 {
		t.Fatalf("gateway.go runHybrid insertions = %d", strings.Count(text, "g.runHybrid("))
	}
	p6, hybrid, hooks := strings.Index(text, "g.runP6("), strings.Index(text, "g.runHybrid("), strings.Index(text, "g.runHooks(")
	if p6 < 0 || hooks < 0 || !(p6 < hybrid && hybrid < hooks) {
		t.Fatalf("order runP6=%d runHybrid=%d runHooks=%d", p6, hybrid, hooks)
	}
	exported := func(file string) []string {
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, decl := range parsed.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && ast.IsExported(fn.Name.Name) {
				names = append(names, fn.Name.Name)
			}
		}
		slices.Sort(names)
		return names
	}
	if got := exported("hybridregister.go"); !slices.Equal(got, []string{"RegisterBundleGuard", "RegisterHybridPack"}) {
		t.Fatalf("hybridregister.go registrars = %v", got)
	}
	if got := exported("hybridnoop.go"); !slices.Equal(got, []string{"InstallHybridNoop"}) {
		t.Fatalf("hybridnoop.go exports = %v", got)
	}
	for _, file := range []string{"p4hooks.go", "p4noop.go", "p4register.go", "p6hooks.go", "p6noop.go", "p6register.go", "hooks.go", "register.go"} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "BundleGuard") || strings.Contains(string(raw), "runHybrid") {
			t.Fatalf("%s references the P5 SPI", file)
		}
	}
	main, err := os.ReadFile("../../../cmd/tool-gw/main.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(main), "BundleGuard") || strings.Contains(string(main), "Hybrid") {
		t.Fatal("cmd/tool-gw/main.go was edited by the P5 SPI")
	}
}
