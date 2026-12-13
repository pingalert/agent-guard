package taint

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/pingalert/agent-guard/internal/shared/valkey"
)

// Run-taint propagation. Every step of an AgentRun joins its envelope's
// taint into the run taint and is stamped with the result, so a later step that carries
// only public data still carries every level and label the run has seen. The run taint
// lives in Valkey under taint:run:{agent_run_id} with a TTL of the remaining run lease
// plus RunTaintGrace (set relative to Valkey's clock) and is mirrored on
// ActionEnvelopeV1.classification[] and labels["taint"] (Stamp).
//
// Valkey is ephemeral, so the key can disappear before the run ends (eviction, restart or
// failover, a lease renewed after the key expired, clock skew beyond the grace margin).
// Only the trusted run-start call (RunStore.Start, made once by the runtime that creates
// the run) creates the key; Merge and Renew never recreate it. A missing key is ErrRunTaintLost and
// callers deny: the run's earlier taint is unknown, so nothing may flow. An unreachable
// store is an error too.

var (
	// ErrRunTenantMismatch: the run key belongs to another tenant (fail closed; the other
	// tenant's taint is never returned).
	ErrRunTenantMismatch = errors.New("taint: run belongs to another tenant")
	// ErrRunStoreUnavailable: the run-taint store could not be reached or answered badly.
	ErrRunStoreUnavailable = errors.New("taint: run taint store unavailable")
	// ErrRunTaintLost: the run was never started or its taint key is gone; its earlier
	// taint is unknown (fail closed, never an empty set).
	ErrRunTaintLost = errors.New("taint: run taint lost or run not started")
)

// RunTaintGrace is added to the remaining lease when setting the run-taint TTL, to absorb
// clock skew between the application and Valkey. A lease is renewed through Renew (Lease,
// lease.go), which extends the TTL of a live key only: a key that expired before its renewal
// stays lost.
const RunTaintGrace = 2 * time.Minute

// Run identifies the AgentRun whose taint an action joins, and the end of its lease (the
// run-taint TTL).
type Run struct {
	ID         string
	LeaseUntil time.Time
}

type runKey struct{}

// WithRun binds the current AgentRun to the context with a fixed lease. Only the trusted
// runtime that holds the run lease binds it; it never comes from the envelope or a request
// body. A runtime that renews the lease binds a *Lease instead (WithLease).
func WithRun(ctx context.Context, run Run) context.Context {
	return context.WithValue(ctx, runKey{}, run)
}

// RunFrom returns the AgentRun bound to the context; for a renewable binding (WithLease) the
// lease end is the one current at the call.
func RunFrom(ctx context.Context) (Run, bool) {
	switch bound := ctx.Value(runKey{}).(type) {
	case Run:
		return bound, true
	case *Lease:
		if bound == nil {
			return Run{}, false
		}
		return bound.Run(), true
	}
	return Run{}, false
}

// RunKey is the Valkey key of a run's taint.
func RunKey(runID string) string { return "taint:run:" + runID }

// RunStore holds run taint. Start is the trusted run-start operation: it creates the
// run's key with its owner tenant and a started marker (idempotent for the same tenant,
// ErrRunTenantMismatch for another). Merge is a set union that never removes a level or
// a label, and fails with ErrRunTaintLost when the run's key is absent: it never
// recreates it. Renew extends the TTL of a started run's key to run's lease plus
// RunTaintGrace (never shortening it) and, like Merge, fails with ErrRunTaintLost when the
// key is absent or not started and ErrRunTenantMismatch when another tenant owns it: a
// renewal never recreates a lost key, so it can never launder the run's earlier taint.
type RunStore interface {
	Start(ctx context.Context, tenantID string, run Run) error
	Merge(ctx context.Context, tenantID string, run Run, add Taint) (Taint, error)
	Renew(ctx context.Context, tenantID string, run Run) error
}

// RunReader reads a started run's taint without changing it (: the Tool Gateway's run-taint
// stage). Get fails with ErrRunTaintLost when the run's key is absent or not started,
// ErrRunTenantMismatch when another tenant owns it, ErrRunStoreUnavailable when the store cannot be
// read and ErrInvalidTaint for an invalid tenant or run id or a member it cannot parse. A started run
// nothing has been merged into has the empty taint: no level and no label.
type RunReader interface {
	Get(ctx context.Context, tenantID, runID string) (Taint, error)
}

// RunMerger joins taint into a started run without touching the run's TTL (: the Tool Gateway's
// output stamp). Add is a set union that never removes a level or a label and never recreates, starts,
// renews or shortens the key: it fails with ErrRunTaintLost when the key is absent or not started,
// ErrRunTenantMismatch when another tenant owns it (writing nothing), ErrRunStoreUnavailable when the
// store cannot be reached and ErrInvalidTaint for an invalid tenant or run id or a taint without a level.
// It returns the run's taint after the join.
type RunMerger interface {
	Add(ctx context.Context, tenantID, runID string, add Taint) (Taint, error)
}

// Propagate joins the envelope's taint into the run and stamps the joined run taint onto
// the envelope. It fails closed: invalid tenant, run or lease, an unclassifiable
// envelope, an unavailable store, a store answer that does not cover the envelope's own
// taint (monotonicity) or a stamp that cannot be written is an error, and on any error
// the envelope is unchanged.
func Propagate(ctx context.Context, store RunStore, tenantID string, run Run, envelope *platformv1.ActionEnvelopeV1) (Taint, error) {
	if store == nil || !types.Valid(types.TenantID(tenantID)) || !types.Valid(types.AgentRunID(run.ID)) || !run.LeaseUntil.After(time.Now()) {
		return Taint{}, ErrInvalidTaint
	}
	current, err := FromEnvelope(envelope)
	if err != nil {
		return Taint{}, err
	}
	joined, err := store.Merge(ctx, tenantID, run, current)
	if err != nil {
		return Taint{}, err
	}
	if joined.validReason() != "" || !current.Leq(joined) {
		return Taint{}, ErrInvalidTaint
	}
	labels := make([]string, len(joined.Labels))
	for i, l := range joined.Labels {
		labels[i] = string(l)
	}
	classes := make([]string, len(joined.Classes))
	for i, c := range joined.Classes {
		classes[i] = string(c)
	}
	if err = Stamp(envelope, labels, classes...); err != nil {
		return Taint{}, err
	}
	return joined, nil
}

// ValkeyRunStore keeps each run's taint as a Valkey set under RunKey: one owner member
// o:{tenant_id}, the marker s:started, levels c:{level} and labels l:{label}. Both
// operations are single Lua scripts, so the existence and owner checks and the writes
// are atomic: another tenant never writes into a run it does not own, and a missing key
// is never recreated by Merge. SADD is a union, so concurrent steps can never lose each
// other's taint. The TTL is PEXPIREd (relative to Valkey's clock) to the remaining lease
// plus RunTaintGrace and never shortened. It runs on the shared Valkey client.
type ValkeyRunStore struct {
	client *valkey.Client
}

// NewValkeyRunStore requires an address and the AUTH password; it builds a plain-TCP client
// (tests and local tools). Binaries use NewValkeyRunStoreWithClient with their TLS and AUTH settings.
func NewValkeyRunStore(addr, password string) (*ValkeyRunStore, error) {
	if addr == "" || password == "" {
		return nil, errors.New("taint: valkey address and password are required")
	}
	client, err := valkey.New(valkey.Config{Addr: addr, Password: password})
	if err != nil {
		return nil, errors.New("taint: valkey address and password are required")
	}
	return NewValkeyRunStoreWithClient(client)
}

// NewValkeyRunStoreWithClient requires a client that authenticates.
func NewValkeyRunStoreWithClient(client *valkey.Client) (*ValkeyRunStore, error) {
	if !client.Authenticated() {
		return nil, errors.New("taint: valkey client with AUTH is required")
	}
	return &ValkeyRunStore{client: client}, nil
}

const (
	ownerPrefix   = "o:"
	startedMember = "s:started"
	levelPrefix   = "c:"
	labelPrefix   = "l:"
	maxMembers    = 128
	maxBulk       = 512
)

// startScript: KEYS[1] run key, ARGV[1] owner member, ARGV[2] TTL ms.
const startScript = `local key = KEYS[1]
if redis.call('EXISTS', key) == 1 then
  if redis.call('SISMEMBER', key, ARGV[1]) == 0 then return redis.error_reply('TAINT_OWNER run owned by another tenant') end
else
  redis.call('SADD', key, ARGV[1], 's:started')
end
local ttl = tonumber(ARGV[2])
if redis.call('PTTL', key) < ttl then redis.call('PEXPIRE', key, ttl) end
return redis.status_reply('OK')`

// mergeScript: KEYS[1] run key, ARGV[1] owner member, ARGV[2] TTL ms, ARGV[3..] members.
const mergeScript = `local key = KEYS[1]
if redis.call('EXISTS', key) == 0 then return redis.error_reply('TAINT_LOST run taint key missing') end
if redis.call('SISMEMBER', key, ARGV[1]) == 0 then return redis.error_reply('TAINT_OWNER run owned by another tenant') end
if redis.call('SISMEMBER', key, 's:started') == 0 then return redis.error_reply('TAINT_LOST run not started') end
for i = 3, #ARGV do redis.call('SADD', key, ARGV[i]) end
local ttl = tonumber(ARGV[2])
if redis.call('PTTL', key) < ttl then redis.call('PEXPIRE', key, ttl) end
return redis.call('SMEMBERS', key)`

// renewScript: KEYS[1] run key, ARGV[1] owner member, ARGV[2] TTL ms.
const renewScript = `local key = KEYS[1]
if redis.call('EXISTS', key) == 0 then return redis.error_reply('TAINT_LOST run taint key missing') end
if redis.call('SISMEMBER', key, ARGV[1]) == 0 then return redis.error_reply('TAINT_OWNER run owned by another tenant') end
if redis.call('SISMEMBER', key, 's:started') == 0 then return redis.error_reply('TAINT_LOST run not started') end
local ttl = tonumber(ARGV[2])
if redis.call('PTTL', key) < ttl then redis.call('PEXPIRE', key, ttl) end
return redis.status_reply('OK')`

// getScript: KEYS[1] run key, ARGV[1] owner member. It only reads: no SADD, no PEXPIRE, and a missing
// key stays missing.
const getScript = `local run = KEYS[1]
if redis.call('EXISTS', run) == 0 then return redis.error_reply('TAINT_LOST run taint key missing') end
if redis.call('SISMEMBER', run, ARGV[1]) == 0 then return redis.error_reply('TAINT_OWNER run owned by another tenant') end
if redis.call('SISMEMBER', run, 's:started') == 0 then return redis.error_reply('TAINT_LOST run not started') end
return redis.call('SMEMBERS', run)`

// addScript: KEYS[1] run key, ARGV[1] owner member, ARGV[2..] members. Merge without the TTL: the
// same existence, owner and started checks before any write, then SADD and SMEMBERS; no PEXPIRE, so the
// gateway's stamp never keeps a run alive past its lease.
const addScript = `local k = KEYS[1]
if redis.call('EXISTS', k) == 0 then return redis.error_reply('TAINT_LOST run taint key missing') end
if redis.call('SISMEMBER', k, ARGV[1]) == 0 then return redis.error_reply('TAINT_OWNER run owned by another tenant') end
if redis.call('SISMEMBER', k, 's:started') == 0 then return redis.error_reply('TAINT_LOST run not started') end
for i = 2, #ARGV do redis.call('SADD', k, ARGV[i]) end
return redis.call('SMEMBERS', k)`

func ttlMillis(run Run) (string, bool) {
	remaining := time.Until(run.LeaseUntil)
	if remaining <= 0 {
		return "", false
	}
	return strconv.FormatInt((remaining + RunTaintGrace).Milliseconds(), 10), true
}

// scriptErr maps a script error reply to the domain error.
func scriptErr(v valkey.Value) error {
	switch {
	case strings.HasPrefix(v.Str, "TAINT_LOST"):
		return ErrRunTaintLost
	case strings.HasPrefix(v.Str, "TAINT_OWNER"):
		return ErrRunTenantMismatch
	}
	return ErrRunStoreUnavailable
}

// Start implements RunStore: it creates the run key (owner and started marker) or, for the
// same tenant, only extends its TTL.
func (v *ValkeyRunStore) Start(ctx context.Context, tenantID string, run Run) error {
	ttl, ok := ttlMillis(run)
	if !ok || !types.Valid(types.TenantID(tenantID)) || !types.Valid(types.AgentRunID(run.ID)) {
		return ErrInvalidTaint
	}
	reply, err := v.eval(ctx, []string{"EVAL", startScript, "1", RunKey(run.ID), ownerPrefix + tenantID, ttl})
	if err != nil {
		return ErrRunStoreUnavailable
	}
	if reply.Kind == valkey.KindError {
		return scriptErr(reply)
	}
	if reply.Kind != valkey.KindSimple || reply.Str != "OK" {
		return ErrRunStoreUnavailable
	}
	return nil
}

// Renew implements RunStore: one atomic script that extends a live, started, owned key's TTL.
func (v *ValkeyRunStore) Renew(ctx context.Context, tenantID string, run Run) error {
	ttl, ok := ttlMillis(run)
	if !ok || !types.Valid(types.TenantID(tenantID)) || !types.Valid(types.AgentRunID(run.ID)) {
		return ErrInvalidTaint
	}
	reply, err := v.eval(ctx, []string{"EVAL", renewScript, "1", RunKey(run.ID), ownerPrefix + tenantID, ttl})
	if err != nil {
		return ErrRunStoreUnavailable
	}
	if reply.Kind == valkey.KindError {
		return scriptErr(reply)
	}
	if reply.Kind != valkey.KindSimple || reply.Str != "OK" {
		return ErrRunStoreUnavailable
	}
	return nil
}

// Merge implements RunStore in one atomic script.
func (v *ValkeyRunStore) Merge(ctx context.Context, tenantID string, run Run, add Taint) (Taint, error) {
	ttl, ok := ttlMillis(run)
	if !ok || !types.Valid(types.TenantID(tenantID)) || !types.Valid(types.AgentRunID(run.ID)) || add.validReason() != "" {
		return Taint{}, ErrInvalidTaint
	}
	args := []string{"EVAL", mergeScript, "1", RunKey(run.ID), ownerPrefix + tenantID, ttl}
	for _, c := range add.Classes {
		args = append(args, levelPrefix+string(c))
	}
	for _, l := range add.Labels {
		args = append(args, labelPrefix+string(l))
	}
	reply, err := v.eval(ctx, args)
	if err != nil {
		return Taint{}, ErrRunStoreUnavailable
	}
	if reply.Kind == valkey.KindError {
		return Taint{}, scriptErr(reply)
	}
	if reply.Kind != valkey.KindArray || reply.Null {
		return Taint{}, ErrRunStoreUnavailable
	}
	return decodeMembers(tenantID, reply.Items, false)
}

// Get implements RunReader in one atomic read-only script.
func (v *ValkeyRunStore) Get(ctx context.Context, tenantID, runID string) (Taint, error) {
	if !types.Valid(types.TenantID(tenantID)) || !types.Valid(types.AgentRunID(runID)) {
		return Taint{}, ErrInvalidTaint
	}
	reply, err := v.eval(ctx, []string{"EVAL", getScript, "1", RunKey(runID), ownerPrefix + tenantID})
	if err != nil {
		return Taint{}, ErrRunStoreUnavailable
	}
	if reply.Kind == valkey.KindError {
		return Taint{}, scriptErr(reply)
	}
	if reply.Kind != valkey.KindArray || reply.Null {
		return Taint{}, ErrRunStoreUnavailable
	}
	return decodeMembers(tenantID, reply.Items, true)
}

// Add implements RunMerger in one atomic script that leaves the key's TTL alone.
func (v *ValkeyRunStore) Add(ctx context.Context, tenantID, runID string, add Taint) (Taint, error) {
	if !types.Valid(types.TenantID(tenantID)) || !types.Valid(types.AgentRunID(runID)) || add.validReason() != "" {
		return Taint{}, ErrInvalidTaint
	}
	args := []string{"EVAL", addScript, "1", RunKey(runID), ownerPrefix + tenantID}
	for _, c := range add.Classes {
		args = append(args, levelPrefix+string(c))
	}
	for _, l := range add.Labels {
		args = append(args, labelPrefix+string(l))
	}
	reply, err := v.eval(ctx, args)
	if err != nil {
		return Taint{}, ErrRunStoreUnavailable
	}
	if reply.Kind == valkey.KindError {
		return Taint{}, scriptErr(reply)
	}
	if reply.Kind != valkey.KindArray || reply.Null {
		return Taint{}, ErrRunStoreUnavailable
	}
	return decodeMembers(tenantID, reply.Items, false)
}

// decodeMembers rebuilds the run taint; a foreign or missing owner, a missing started
// marker, an unknown prefix or a non-canonical level or label fails closed. A run without a level
// fails too unless allowUnclassified: Get reads a started run nothing has been merged into yet.
func decodeMembers(tenantID string, items []valkey.Value, allowUnclassified bool) (Taint, error) {
	owned, started := false, false
	var classes []Classification
	var labels []Label
	for _, item := range items {
		if item.Kind != valkey.KindBulk || item.Null {
			return Taint{}, ErrRunStoreUnavailable
		}
		switch m := item.Str; {
		case m == startedMember:
			started = true
		case strings.HasPrefix(m, ownerPrefix):
			if m[len(ownerPrefix):] != tenantID {
				return Taint{}, ErrRunTenantMismatch
			}
			owned = true
		case strings.HasPrefix(m, levelPrefix):
			c, err := ParseClassification(m[len(levelPrefix):])
			if err != nil || string(c) != m[len(levelPrefix):] {
				return Taint{}, ErrInvalidTaint
			}
			classes = append(classes, c)
		case strings.HasPrefix(m, labelPrefix):
			l, err := ParseLabel(m[len(labelPrefix):])
			if err != nil || string(l) != m[len(labelPrefix):] {
				return Taint{}, ErrInvalidTaint
			}
			labels = append(labels, l)
		default:
			return Taint{}, ErrInvalidTaint
		}
	}
	if !owned || (len(classes) == 0 && !allowUnclassified) {
		return Taint{}, ErrInvalidTaint
	}
	if !started {
		return Taint{}, ErrRunTaintLost
	}
	return canonical(classes, labels), nil
}

// eval sends one script on the shared client, once: a script whose reply was lost is never replayed
// (the caller fails closed). A script's error reply comes back as a KindError value for scriptErr; a
// reply beyond the run-taint bounds (maxMembers members of at most maxBulk bytes) is malformed.
func (v *ValkeyRunStore) eval(ctx context.Context, args []string) (valkey.Value, error) {
	reply, err := v.client.Do(ctx, args...)
	var refused *valkey.ReplyError
	if errors.As(err, &refused) {
		return valkey.Value{Kind: valkey.KindError, Str: refused.Msg}, nil
	}
	if err != nil {
		return valkey.Value{}, err
	}
	if len(reply.Str) > maxBulk || len(reply.Items) > maxMembers {
		return valkey.Value{}, errMalformed
	}
	for _, item := range reply.Items {
		if len(item.Str) > maxBulk || len(item.Items) > 0 {
			return valkey.Value{}, errMalformed
		}
	}
	return reply, nil
}

var errMalformed = errors.New("taint: malformed valkey reply")
