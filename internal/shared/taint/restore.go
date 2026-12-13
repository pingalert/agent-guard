package taint

import (
	"context"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/pingalert/agent-guard/internal/shared/valkey"
)

// Restoring a lost run taint. A run whose taint key is lost is shown as run state taint_lost
// (internal/exec/runtime/taintwatch.go) and resumed only by a person, who declares the taint it carries
// from then on. The restore takes two steps, so no call is admitted before the resume commits: Stage writes
// the restored taint into the run's key without the started marker (Merge, Renew and Get keep answering
// ErrRunTaintLost), inside the resume's transaction; Arm adds the marker afterwards, from the run's
// supervisor, once it has read the committed resume. Neither ever removes a member or shortens the TTL.

// Restored is the label every restored run taint carries: later envelopes, decisions and policies can tell
// that the run's taint before its loss is unknown and a person declared what it carries.
const Restored Label = "restored"

// RunRestorer restores the taint key of a run whose taint was lost (ValkeyRunStore implements it). Stage
// creates the key with tenantID's owner member when it is absent and adds restored's levels and labels (a
// union), with the TTL of run's lease plus RunTaintGrace; it never adds the started marker, another tenant's
// key is ErrRunTenantMismatch, and a union that would take the key past maxMembers is ErrInvalidTaint with
// nothing added. Arm adds the started marker to tenantID's key and extends its TTL the
// same way; a missing key is ErrRunTaintLost and another tenant's ErrRunTenantMismatch.
type RunRestorer interface {
	Stage(ctx context.Context, tenantID string, run Run, restored Taint) error
	Arm(ctx context.Context, tenantID string, run Run) error
}

var _ RunRestorer = (*ValkeyRunStore)(nil)

// stageScript: KEYS[1] run key, ARGV[1] owner member, ARGV[2] TTL ms, ARGV[3..] members. It never adds
// s:started. Before any SADD it counts the members the union would hold (the existing ones, the owner of a new
// key and each member not yet present); above maxMembers (128) it answers TAINT_FULL and adds nothing, so no
// later Merge or Get reply exceeds the run-taint bound. The TTL is raised to the lease only on an unarmed key: an armed key
// (one holding s:started) is live and its TTL is not extended.
const stageScript = `local key = KEYS[1]
local have = redis.call('SCARD', key)
if have > 0 then
  if redis.call('SISMEMBER', key, ARGV[1]) == 0 then return redis.error_reply('TAINT_OWNER run owned by another tenant') end
else
  have = 1
end
for i = 3, #ARGV do
  if redis.call('SISMEMBER', key, ARGV[i]) == 0 then have = have + 1 end
end
if have > 128 then return redis.error_reply('TAINT_FULL run taint key would exceed its member bound') end
redis.call('SADD', key, ARGV[1])
for i = 3, #ARGV do redis.call('SADD', key, ARGV[i]) end
local ttl = tonumber(ARGV[2])
if redis.call('SISMEMBER', key, 's:started') == 0 and redis.call('PTTL', key) < ttl then redis.call('PEXPIRE', key, ttl) end
return redis.status_reply('OK')`

// armScript: KEYS[1] run key, ARGV[1] owner member, ARGV[2] TTL ms. It never creates the key.
const armScript = `local run = KEYS[1]
if redis.call('EXISTS', run) == 0 then return redis.error_reply('TAINT_LOST run taint key missing') end
if redis.call('SISMEMBER', run, ARGV[1]) == 0 then return redis.error_reply('TAINT_OWNER run owned by another tenant') end
redis.call('SADD', run, 's:started')
local ttl = tonumber(ARGV[2])
if redis.call('PTTL', run) < ttl then redis.call('PEXPIRE', run, ttl) end
return redis.status_reply('OK')`

// Stage implements RunRestorer in one atomic script. An invalid tenant, run or lease, a taint without a
// known level or with a malformed label, or more members than a key holds, is ErrInvalidTaint before any
// command.
func (v *ValkeyRunStore) Stage(ctx context.Context, tenantID string, run Run, restored Taint) error {
	ttl, ok := ttlMillis(run)
	if !ok || !types.Valid(types.TenantID(tenantID)) || !types.Valid(types.AgentRunID(run.ID)) {
		return ErrInvalidTaint
	}
	if restored.validReason() != "" || len(restored.Classes)+len(restored.Labels) > maxMembers-2 {
		return ErrInvalidTaint // nothing unclassified, malformed or beyond the key's bound is staged
	}
	args := []string{"EVAL", stageScript, "1", RunKey(run.ID), ownerPrefix + tenantID, ttl}
	for _, c := range restored.Classes {
		args = append(args, levelPrefix+string(c))
	}
	for _, l := range restored.Labels {
		args = append(args, labelPrefix+string(l))
	}
	return v.status(ctx, args)
}

// Arm implements RunRestorer in one atomic script.
func (v *ValkeyRunStore) Arm(ctx context.Context, tenantID string, run Run) error {
	ttl, ok := ttlMillis(run)
	if !ok || !types.Valid(types.TenantID(tenantID)) || !types.Valid(types.AgentRunID(run.ID)) {
		return ErrInvalidTaint
	}
	return v.status(ctx, []string{"EVAL", armScript, "1", RunKey(run.ID), ownerPrefix + tenantID, ttl})
}

// status sends a script that answers OK: TAINT_FULL is ErrInvalidTaint, any other error reply its domain
// error (scriptErr), any other answer or a failed send ErrRunStoreUnavailable.
func (v *ValkeyRunStore) status(ctx context.Context, args []string) error {
	reply, err := v.eval(ctx, args)
	if err != nil {
		return ErrRunStoreUnavailable
	}
	if reply.Kind == valkey.KindError {
		if strings.HasPrefix(reply.Str, "TAINT_FULL") {
			return ErrInvalidTaint // the union would exceed the key's member bound
		}
		return scriptErr(reply)
	}
	if reply.Kind != valkey.KindSimple || reply.Str != "OK" {
		return ErrRunStoreUnavailable
	}
	return nil
}

// Arm arms the run's staged key through r and, when r accepts, moves the lease end to until (never
// backwards), under the lease's renewal lock. It is one Valkey step: armScript adds the started
// marker and extends the key's TTL to until plus RunTaintGrace in one script, so the key is never armed
// without the TTL of the lease it is armed for. An error leaves the lease as it was; a nil restorer is
// ErrLeaseConfig.
func (l *Lease) Arm(ctx context.Context, r RunRestorer, until time.Time) error {
	if r == nil {
		return ErrLeaseConfig
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := r.Arm(ctx, l.tenantID, Run{ID: l.id, LeaseUntil: until}); err != nil {
		return err
	}
	if n := until.UnixNano(); n > l.until.Load() {
		l.until.Store(n)
	}
	return nil
}
