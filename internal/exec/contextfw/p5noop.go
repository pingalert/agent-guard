package contextfw

import (
	"context"
	"errors"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/taint"
)

// P5 defaults (frozen) used until a hook is registered. They only run
// when agp.context is on: with the pack off the mediator returns ErrNotFound before any
// hook (skip-when-off). The scanner and the destination guard are deny-closed; the taint
// stamper default is the shared stamper, because an envelope must never leave retrieval
// untainted.

// ErrScannerNotConfigured: agp.context on and no InjectionScanner registered.
var ErrScannerNotConfigured = errors.New("contextfw: injection scanner not configured")

// ErrDestinationGuardNotConfigured: agp.context on and no DestinationGuard registered.
var ErrDestinationGuardNotConfigured = errors.New("contextfw: destination guard not configured")

const reasonScannerNotConfigured = "scanner_not_configured"

type denyClosedScanner struct{}

func (denyClosedScanner) Scan(ContextChunk) ScanResult {
	return ScanResult{Deny: true, Reason: reasonScannerNotConfigured}
}

type sharedStamper struct{}

func (sharedStamper) Stamp(envelope *platformv1.ActionEnvelopeV1, chunk ContextChunk) error {
	return taint.Stamp(envelope, chunk.Taint, chunk.Classification)
}

type denyClosedGuard struct{}

func (denyClosedGuard) Allow(context.Context, *platformv1.ActionEnvelopeV1, Destination) error {
	return ErrDestinationGuardNotConfigured
}

// resetP5Hooks restores every default. Tests use it; production never unregisters.
func resetP5Hooks() {
	p5registry.Lock()
	defer p5registry.Unlock()
	p5registry.scanner, p5registry.stamper, p5registry.guard = nil, nil, nil
}
