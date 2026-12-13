package ratelimit

import "net/http"

// Route is one control-api mux registration: an exact net/http pattern (as
// passed to http.ServeMux.Handle, e.g. "POST /api/v1/datasets/{id}/records")
// and the handler that pattern currently serves.
//
// RegisterIngestEval does not invent the ingest/eval HTTP contract itself —
// those routes are defined elsewhere and do not exist in this
// codebase yet. The change that adds one wires its real mux pattern and handler
// through Route so this shared limiter can wrap it; nothing here guesses a
// path.
type Route struct {
	Pattern string
	Handler http.Handler
}

// RegisterIngestEval mounts checker-backed rate-limit middleware in front of
// the caller-supplied ingest and eval routes on mux, using DimensionIngest
// and DimensionEval respectively. deny may be nil (denials are then not
// durably recorded, which is only acceptable outside production; production
// callers pass an AuditDenyRecorder). Passing a zero-value Route (empty
// Pattern) for either dimension skips mounting it, so a caller that only has
// one of the two routes ready need not fabricate the other.
func RegisterIngestEval(mux *http.ServeMux, checker Checker, deny DenyRecorder, ingest, eval Route) {
	if mux == nil || checker == nil {
		return
	}
	if ingest.Pattern != "" && ingest.Handler != nil {
		mux.Handle(ingest.Pattern, Middleware(DimensionIngest, checker, deny)(ingest.Handler))
	}
	if eval.Pattern != "" && eval.Handler != nil {
		mux.Handle(eval.Pattern, Middleware(DimensionEval, checker, deny)(eval.Handler))
	}
}
