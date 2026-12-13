package contextfw

import (
	"errors"
	"testing"
)

// TestP5HooksNoopWhenPackOff: with agp.context off, Retrieve and Deliver are the same
// ErrNotFound as an unknown route, and neither the control plane, the source, nor any
// registered P5 hook (scanner, stamper, destination guard) is consulted.
func TestP5HooksNoopWhenPackOff(t *testing.T) {
	resetP5Hooks()
	t.Cleanup(resetP5Hooks)
	scanner, stamper, guard := &countingScanner{}, &countingStamper{}, &countingGuard{}
	for _, err := range []error{RegisterInjectionScanner(scanner), RegisterTaintStamper(stamper), RegisterDestinationGuard(guard)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	authz, src, sink := &fakeAuthz{auth: allowAuth()}, &fakeSource{chunks: []RawChunk{benignChunk()}}, &recordingSink{}
	m := newTestMediator(authz, src, false)
	env := testEnvelope(tenantA)
	got, err := m.Retrieve(tenantCtx(t, tenantA), baseRequest(), env)
	if !errors.Is(err, ErrNotFound) || len(got.Chunks) != 0 {
		t.Fatalf("pack off retrieve: %v", err)
	}
	forged := Retrieval{Authorization: allowAuth(), Chunks: []ContextChunk{{ID: "x", Content: "hi", Classification: "internal"}}}
	if err = m.Deliver(tenantCtx(t, tenantA), env, forged, allowAuth().Destination, sink); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pack off deliver: %v", err)
	}
	if authz.calls+src.calls+sink.calls+scanner.calls+stamper.calls+guard.calls != 0 {
		t.Fatalf("pack off reached authz=%d source=%d sink=%d scanner=%d stamper=%d guard=%d",
			authz.calls, src.calls, sink.calls, scanner.calls, stamper.calls, guard.calls)
	}
	if env.Labels != nil {
		t.Fatal("pack off stamped the envelope")
	}
	// A mediator with no pack function at all is off (deny-closed wiring).
	if _, err = NewMediator(authz, src).Retrieve(tenantCtx(t, tenantA), baseRequest(), env); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no pack option: %v", err)
	}
	// Pack on: the registered hooks run.
	if _, err = newTestMediator(authz, src, true).Retrieve(tenantCtx(t, tenantA), baseRequest(), env); err != nil {
		t.Fatal(err)
	}
	if scanner.calls != 1 || stamper.calls != 1 {
		t.Fatalf("pack on hooks scanner=%d stamper=%d", scanner.calls, stamper.calls)
	}
}

// TestDestinationGuardNoopUntilRegister: until a DestinationGuard is registered, the
// p5noop default is deny-closed: with agp.context on nothing is forwarded. The default
// scanner is deny-closed too until Install registers the literal scanner. Registration
// replaces the default; nil is rejected.
func TestDestinationGuardNoopUntilRegister(t *testing.T) {
	resetP5Hooks()
	t.Cleanup(resetP5Hooks)
	authz, src := &fakeAuthz{auth: allowAuth()}, &fakeSource{chunks: []RawChunk{benignChunk()}}
	m := newTestMediator(authz, src, true)

	// Default scanner: deny-closed.
	if _, err := m.Retrieve(tenantCtx(t, tenantA), baseRequest(), testEnvelope(tenantA)); !errors.Is(err, ErrScannerNotConfigured) || !errors.Is(err, ErrDenied) {
		t.Fatalf("default scanner: %v", err)
	}
	if err := Install(); err != nil {
		t.Fatal(err)
	}
	env := testEnvelope(tenantA)
	got, err := m.Retrieve(tenantCtx(t, tenantA), baseRequest(), env)
	if err != nil {
		t.Fatal(err)
	}
	sink := &recordingSink{}
	// Default destination guard: deny-closed.
	err = m.Deliver(tenantCtx(t, tenantA), env, got, allowAuth().Destination, sink)
	if !errors.Is(err, ErrDestinationGuardNotConfigured) || !errors.Is(err, ErrDestinationDenied) || sink.calls != 0 {
		t.Fatalf("default guard: %v sink=%d", err, sink.calls)
	}
	// Registered guard replaces the default and receives the destination.
	guard := &countingGuard{}
	if err = RegisterDestinationGuard(guard); err != nil {
		t.Fatal(err)
	}
	if err = m.Deliver(tenantCtx(t, tenantA), env, got, allowAuth().Destination, sink); err != nil {
		t.Fatal(err)
	}
	if guard.calls != 1 || guard.last != allowAuth().Destination || sink.calls != 1 {
		t.Fatalf("guard=%d last=%+v sink=%d", guard.calls, guard.last, sink.calls)
	}
	// A registered guard's deny is a deny, and nothing is sent.
	guard.err = errors.New("ifc: flow not allowed")
	if err = m.Deliver(tenantCtx(t, tenantA), env, got, allowAuth().Destination, sink); !errors.Is(err, ErrDestinationDenied) || sink.calls != 1 {
		t.Fatalf("guard deny: %v sink=%d", err, sink.calls)
	}
	for _, err := range []error{RegisterInjectionScanner(nil), RegisterTaintStamper(nil), RegisterDestinationGuard(nil)} {
		if !errors.Is(err, ErrNilHook) {
			t.Fatalf("nil hook: %v", err)
		}
	}
}
