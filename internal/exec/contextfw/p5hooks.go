package contextfw

import (
	"context"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
)

// P5 extension SPI. This file, p5register.go and p5noop.go are frozen
// SPI files: later code changes context-firewall behavior only by calling the
// registrars in p5register.go from their own files and never edit these three.
//
//   - InjectionScanner: the hooks register the literal-probe scanner (scanner.go, via
//     register.go Install). Default (p5noop.go): deny-closed.
//   - TaintStamper: the hooks register the internal/shared/taint stamper. Default: the same
//     shared stamper (a no-op stamper would break "taint on envelope after retrieval").
//   - DestinationGuard: registers the IFC implementation. Default:
//     deny-closed, so with agp.context on nothing is forwarded until it is registered.
//
// Order inside the mediator: pack (off: ErrNotFound, no hook runs) -> tenant/envelope
// binding -> control-plane ACL authorization (POST /v1/context/retrievals) -> source
// fetch -> per chunk: classification/purpose/taint checks -> InjectionScanner.Scan ->
// provenance stamp -> TaintStamper.Stamp onto the envelope (all chunks or none). Deliver:
// pack -> tenant -> authorized destination -> re-scan -> envelope covers every chunk's
// taint -> labeled-PII region allowlist -> DestinationGuard.Allow -> sink (model/tool).
// Every hook error or unreadable input fails closed before anything is forwarded.

// ScanResult is an InjectionScanner verdict. Reason is a fixed, content-free string.
type ScanResult struct {
	Deny   bool
	Reason string
}

// InjectionScanner inspects one retrieved chunk before it can reach a model or tool.
type InjectionScanner interface {
	Scan(chunk ContextChunk) ScanResult
}

// TaintStamper writes a chunk's taint labels and classification onto the envelope. It
// must never clear existing taint.
type TaintStamper interface {
	Stamp(envelope *platformv1.ActionEnvelopeV1, chunk ContextChunk) error
}

// Destination is where retrieved context would be sent: kind model|tool, the model or
// tool id, its visibility (consumed by the IFC guard) and its region.
type Destination struct {
	Kind       string `json:"kind"`
	ID         string `json:"id"`
	Visibility string `json:"visibility,omitempty"`
	Region     string `json:"region"`
}

// DestinationGuard decides whether the tainted envelope may flow to the destination; a
// non-nil error is a deny.
type DestinationGuard interface {
	Allow(ctx context.Context, envelope *platformv1.ActionEnvelopeV1, dest Destination) error
}
