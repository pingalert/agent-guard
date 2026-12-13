package kill

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/valkey"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

// enforcement coverage. Each enforcement point notes the last time it read the kills while deciding
// for a tenant; GET /v1/kill/{id} reports that per point. Coverage is informational and unsigned: it never
// feeds a kill decision, and a failed report never changes one.

// The enforcement points, in the order GET /v1/kill/{id} lists them.
const (
	PointToolGW    = "toolgw"
	PointModelGW   = "modelgw"
	PointContextFW = "contextfw"
	PointA2A       = "a2a"
	PointRunStart  = "run_start"
	PointRuntime   = "runtime"
	PointHITL      = "hitl"
)

var enforcementPoints = []string{PointToolGW, PointModelGW, PointContextFW, PointA2A, PointRunStart, PointRuntime, PointHITL}

// EnforcementPoints returns the closed, ordered set of points a kill view reports.
func EnforcementPoints() []string { return slices.Clone(enforcementPoints) }

func knownPoint(point string) bool { return slices.Contains(enforcementPoints, point) }

// notEnforcedAt names, per kill scope, the points that never enforce a kill of that scope: the point lists
// the scope in its Subject.NotApplicable and no other rule reaches it. agent_version is never
// listed: where a point has no version, an owned version kill still denies the agent (Unproven).
var notEnforcedAt = map[Scope][]string{
	ScopeTool:    {PointModelGW, PointRunStart, PointRuntime},
	ScopePurpose: {PointA2A},
}

// CoverageApplies reports whether point enforces a kill of scope.
func CoverageApplies(scope Scope, point string) bool {
	return knownPoint(point) && !slices.Contains(notEnforcedAt[scope], point)
}

// The statuses of one point.
const (
	CoverageCurrent = "current"        // read the kills within CoverageFreshness
	CoverageStale   = "stale"          // reported, but longer ago
	CoverageNever   = "never_reported" // no usable report
	CoverageUnknown = "unknown"        // the reports could not be read, or no source is configured
)

const (
	// CoverageReportInterval is the least time between two reports of one tenant and point.
	CoverageReportInterval = 10 * time.Second
	// CoverageFreshness is how recent a report must be to read current: six report intervals.
	CoverageFreshness = 60 * time.Second
	// CoverageKeyTTLSeconds is the expiry of a report key.
	CoverageKeyTTLSeconds = 24 * 60 * 60
	// CoverageIOTimeout bounds one report write and the coverage read.
	CoverageIOTimeout = time.Second

	maxCoverageKeys = 4096
	// maxCoverageInFlight bounds the pooled Valkey connections reports hold at once: a report never takes
	// more than two of the binary's shared pool, so the kill poller and the other clients keep theirs.
	maxCoverageInFlight = 2
)

// EnforcementPointV1 is one entry of enforced_at. Applies is false where the point never enforces a kill
// of the viewed kill's scope; Status and LastPollAt are the tenant's coverage either way.
type EnforcementPointV1 struct {
	Point      string     `json:"point"`
	Applies    bool       `json:"applies"`
	Status     string     `json:"status"`
	LastPollAt *time.Time `json:"last_poll_at"`
}

// KillDetailV1 is what GET /v1/kill/{id} returns: the recovery view and the tenant's per-point coverage,
// whatever the kill's scope (Applies marks the points that enforce it).
type KillDetailV1 struct {
	KillRecoveryViewV1
	EnforcedAt []EnforcementPointV1 `json:"enforced_at"`
}

// CoverageSink stores the time a point last read a tenant's kills.
type CoverageSink interface {
	Report(ctx context.Context, tenantID, point string, at time.Time) error
}

// CoverageSource reads every point's last report for a tenant; a point with none is absent from the map.
type CoverageSource interface {
	Coverage(ctx context.Context, tenantID string) (map[string]time.Time, error)
}

var (
	_ CoverageSink   = (*ValkeyStore)(nil)
	_ CoverageSource = (*ValkeyStore)(nil)
)

// CoverageKey is the Valkey key of one tenant's report of one point.
func CoverageKey(tenantID, point string) string { return "killcov:" + tenantID + ":" + point }

// Report SETs the report as Unix milliseconds with an expiry. A malformed tenant or an unknown point is
// refused before anything is sent.
func (v *ValkeyStore) Report(ctx context.Context, tenantID, point string, at time.Time) error {
	if !uuidV7.MatchString(tenantID) || !knownPoint(point) || at.IsZero() {
		return ErrStoreUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, CoverageIOTimeout)
	defer cancel()
	value, _, err := v.call(ctx, "SET", CoverageKey(tenantID, point), strconv.FormatInt(at.UnixMilli(), 10), "EX", strconv.Itoa(CoverageKeyTTLSeconds))
	if err != nil || value != "OK" {
		return ErrStoreUnavailable
	}
	return nil
}

// Coverage reads the tenant's seven keys with one MGET. A reply that is not an array of seven is an error.
func (v *ValkeyStore) Coverage(ctx context.Context, tenantID string) (map[string]time.Time, error) {
	if !uuidV7.MatchString(tenantID) {
		return nil, ErrStoreUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, CoverageIOTimeout)
	defer cancel()
	args := make([]string, 0, len(enforcementPoints)+1)
	args = append(args, "MGET")
	for _, point := range enforcementPoints {
		args = append(args, CoverageKey(tenantID, point))
	}
	reply, err := v.client.Do(ctx, args...)
	if err != nil || reply.Kind != valkey.KindArray || len(reply.Items) != len(enforcementPoints) {
		return nil, ErrStoreUnavailable
	}
	out := make(map[string]time.Time, len(enforcementPoints))
	for i, item := range reply.Items {
		if item.Kind != valkey.KindBulk || item.Null {
			continue
		}
		if at, ok := parseCoverageValue(item.Str); ok {
			out[enforcementPoints[i]] = at
		}
	}
	return out, nil
}

// parseCoverageValue accepts only 1 to 13 decimal digits (Unix milliseconds up to the year 2286, so a time
// always marshals), never zero.
func parseCoverageValue(s string) (time.Time, bool) {
	if s == "" || len(s) > 13 {
		return time.Time{}, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return time.Time{}, false
		}
	}
	ms, err := strconv.ParseInt(s, 10, 64)
	if err != nil || ms <= 0 {
		return time.Time{}, false
	}
	return time.UnixMilli(ms).UTC(), true
}

// coverageView turns the reports into the fixed list for a kill of scope. readErr non-nil: every point is
// unknown.
func coverageView(scope Scope, read map[string]time.Time, readErr error, now time.Time) []EnforcementPointV1 {
	out := make([]EnforcementPointV1, 0, len(enforcementPoints))
	for _, point := range enforcementPoints {
		entry := EnforcementPointV1{Point: point, Status: CoverageNever}
		entry.Applies = CoverageApplies(scope, point)
		at, ok := read[point]
		switch {
		case readErr != nil:
			entry.Status = CoverageUnknown
		case !ok:
		case at.After(now.Add(DefaultSkew)):
			// a time from the future is ignored, never trusted
		case now.Sub(at) <= CoverageFreshness:
			entry.Status, entry.LastPollAt = CoverageCurrent, &at
		default:
			entry.Status, entry.LastPollAt = CoverageStale, &at
		}
		out = append(out, entry)
	}
	return out
}

// WithCoverage gives the service the source its kill view reads coverage from.
func WithCoverage(src CoverageSource) Option { return func(s *Service) { s.coverage = src } }

// CoverageConfigured reports whether the kill view reads coverage.
func (s *Service) CoverageConfigured() bool { return s != nil && s.coverage != nil }

// ViewDetail is View plus the tenant's coverage. View (its authorization, its 404 and its audit row) runs
// first; a coverage that cannot be read never fails the view.
func (s *Service) ViewDetail(ctx context.Context, id string) (KillDetailV1, error) {
	view, err := s.View(ctx, id)
	if err != nil {
		return KillDetailV1{}, err
	}
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return KillDetailV1{}, ErrUnauthenticated
	}
	var read map[string]time.Time
	var readErr error = ErrStoreUnavailable // no source configured
	if s.coverage != nil {
		if read, readErr = s.coverage.Coverage(ctx, scope.TenantID); readErr != nil {
			s.logger.WarnContext(ctx, "kill.coverage_read_failed")
		}
	}
	return KillDetailV1{KillRecoveryViewV1: view, EnforcedAt: coverageView(view.Scope, read, readErr, s.now().UTC())}, nil
}

// detailHandler serves GET /v1/kill/{id} with the span and error mapping of the other kill reads.
func detailHandler(svc *Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, span := otel.Tracer("github.com/pingalert/agent-guard/internal/shared/kill").Start(r.Context(), "kill.view")
		defer span.End()
		detail, err := svc.ViewDetail(ctx, pathID(r))
		if err != nil {
			status, _ := StatusOf(err)
			span.SetAttributes(attribute.Int("http.status_code", status))
			span.SetStatus(codes.Error, publicMessage(err))
			writeError(w, r, err)
			return
		}
		span.SetAttributes(attribute.String("kill.scope", string(detail.Scope)))
		writeJSON(w, http.StatusOK, detail)
	})
}

type coverageKey struct{ tenant, point string }

// CoverageRecorder notes the time a point decided for a tenant and reports it, off the decision path. A nil
// recorder does nothing.
type CoverageRecorder struct {
	sink     CoverageSink
	now      func() time.Time
	logger   *slog.Logger
	maxKeys  int
	failures atomic.Int64
	skipped  atomic.Int64

	mu           sync.Mutex
	last         map[coverageKey]time.Time
	inflight     int
	warnedAt     time.Time
	sweptAt      time.Time
	skipLoggedAt time.Time
	wg           sync.WaitGroup
}

// NewCoverageRecorder returns nil for a nil sink. now nil means time.Now; logger nil means slog.Default().
func NewCoverageRecorder(sink CoverageSink, now func() time.Time, logger *slog.Logger) *CoverageRecorder {
	if sink == nil {
		return nil
	}
	if now == nil {
		now = time.Now
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &CoverageRecorder{sink: sink, now: now, logger: logger, maxKeys: maxCoverageKeys, last: map[coverageKey]time.Time{}}
}

// Note records that point decided for tenantID just now (an allow or a deny, never a failed read). It never
// blocks and never fails.
func (r *CoverageRecorder) Note(point, tenantID string) {
	if r == nil || !knownPoint(point) || !uuidV7.MatchString(tenantID) {
		return
	}
	now := r.now()
	k := coverageKey{tenant: tenantID, point: point}
	r.mu.Lock()
	last, seen := r.last[k]
	if seen && now.Sub(last) < CoverageReportInterval {
		r.mu.Unlock()
		return
	}
	if !seen && len(r.last) >= r.maxKeys && now.Sub(r.sweptAt) >= CoverageReportInterval {
		r.sweptAt = now // at most one sweep per interval: entries older than it no longer limit a report
		for key, at := range r.last {
			if now.Sub(at) >= CoverageReportInterval {
				delete(r.last, key)
			}
		}
	}
	if !seen && len(r.last) >= r.maxKeys {
		r.skipped.Add(1)
		logSkip := now.Sub(r.skipLoggedAt) >= time.Minute
		if logSkip {
			r.skipLoggedAt = now
		}
		r.mu.Unlock()
		if logSkip {
			r.logger.Warn("kill.coverage_report_skipped")
		}
		return
	}
	if r.inflight >= maxCoverageInFlight {
		r.mu.Unlock()
		return
	}
	r.last[k] = now
	r.inflight++
	r.wg.Add(1)
	r.mu.Unlock()
	go r.send(k, now)
}

func (r *CoverageRecorder) send(k coverageKey, at time.Time) {
	defer r.wg.Done()
	ctx, cancel := context.WithTimeout(context.Background(), CoverageIOTimeout)
	defer cancel()
	err := r.sink.Report(ctx, k.tenant, k.point, at)
	r.mu.Lock()
	r.inflight--
	warn := false
	if err != nil {
		r.failures.Add(1)
		if now := r.now(); now.Sub(r.warnedAt) >= time.Minute {
			r.warnedAt, warn = now, true
		}
	}
	r.mu.Unlock()
	if warn {
		r.logger.Warn("kill.coverage_report_failed", "point", k.point)
	}
}

// Failures is the number of reports that failed.
func (r *CoverageRecorder) Failures() int64 {
	if r == nil {
		return 0
	}
	return r.failures.Load()
}

// Skipped is the number of new tenant and point keys refused because the recorder was still full after its
// sweep.
func (r *CoverageRecorder) Skipped() int64 {
	if r == nil {
		return 0
	}
	return r.skipped.Load()
}

// Drain waits for the reports in flight, or for ctx. It is for tests and shutdown only, after the Note
// callers have stopped.
func (r *CoverageRecorder) Drain(ctx context.Context) error {
	if r == nil {
		return nil
	}
	done := make(chan struct{})
	go func() { r.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
