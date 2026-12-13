package runtime

// Reclaim. Every control-api replica sweeps for runs whose supervision lease
// expired (lease.go): their supervisor's process exited, hung or lost the database for longer than
// the lease, or their hand-off was lost before any replica adopted them (the adoption deadline of
// governance 0037). The sweeper claims each such run in its tenant (a new epoch, so the old
// supervisor's next renewal finds the lease lost) and ends it, as the reclaim principal: with the
// terminal event its record holds (contract: the supervisor died after recording it and
// before its end committed), otherwise failed, after recording run.failed with reason
// supervisor_lost after the last recorded seq. It never starts the run again: the adapters keep a
// run's progress in process, so a run whose supervisor is gone cannot be continued; Temporal-per-run
// is the later option. Concurrent sweepers are safe: the claim is a compare-and-set under the
// row lock, so one replica ends each run.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Reclaim results reported to the reclaim observer (control_api_runtime_reclaims_total{result}).
const (
	ReclaimEndedFailed     = "ended_failed"
	ReclaimEndedFromRecord = "ended_from_record"
	ReclaimTaken           = "taken"
	ReclaimError           = "error"
)

// ReclaimResults is the closed reclaim observer result set.
var ReclaimResults = []string{ReclaimEndedFailed, ReclaimEndedFromRecord, ReclaimTaken, ReclaimError}

// ReasonSupervisorLost is the reason of the run.failed event recorded for a run ended by reclaim.
const ReasonSupervisorLost = "supervisor_lost"

const (
	// maxReclaimBatch bounds the runs one sweep reclaims.
	maxReclaimBatch = 100
	// reclaimRunTimeout bounds the reclaim of one run.
	reclaimRunTimeout = 10 * time.Second
	// reclaimPrincipal is the fixed principal of the reclaim's audit rows and CloudEvents (beside
	// hitl's ...4171, sod's ...4172, the sod executor's ...4173 and the cascade principal ...4174).
	reclaimPrincipal = "00000000-0000-7000-8000-000000004175"
	reclaimRole      = "system"
)

// RunReclaimer sweeps at once and then every interval until ctx ends (ReclaimOnce).
func (m *Manager) RunReclaimer(ctx context.Context, interval time.Duration, observe func(result string)) {
	for {
		m.ReclaimOnce(ctx, observe)
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// ReclaimOnce reclaims at most maxReclaimBatch runs whose lease expired and returns how many it
// ended. observe, when set, receives one ReclaimResults value per run tried, and ReclaimError once
// for a failed list. Without a lease store it does nothing.
func (m *Manager) ReclaimOnce(ctx context.Context, observe func(result string)) int {
	if m.leases == nil {
		return 0
	}
	report := func(result string) {
		if observe != nil {
			observe(result)
		}
	}
	lctx, cancel := context.WithTimeout(ctx, endWatchReadTimeout)
	expired, err := m.leases.Expired(lctx, maxReclaimBatch)
	cancel()
	if err != nil {
		report(ReclaimError)
		return 0
	}
	ended := 0
	for _, e := range expired {
		if ctx.Err() != nil {
			break
		}
		result := m.reclaim(ctx, e)
		report(result)
		if result == ReclaimEndedFailed || result == ReclaimEndedFromRecord {
			ended++
		}
	}
	return ended
}

// reclaim claims one expired run in its tenant as the reclaim principal and ends it.
func (m *Manager) reclaim(ctx context.Context, e ExpiredRun) string {
	rctx, cancel := context.WithTimeout(ctx, reclaimRunTimeout)
	defer cancel()
	sctx, err := reclaimContext(rctx, e.TenantID)
	if err != nil {
		return ReclaimError
	}
	if _, err = m.leases.Claim(sctx, e.RunID, m.supervisor, m.leaseTTL); err != nil {
		if errors.Is(err, ErrPrecondition) || errors.Is(err, ErrNotFound) {
			return ReclaimTaken // adopted, renewed, ended or claimed by another replica meanwhile
		}
		return ReclaimError
	}
	state, fromRecord := RunFailed, false
	if m.events != nil {
		recorded, err := m.events.List(sctx, e.RunID, MaxReplayEvents)
		if err != nil {
			return ReclaimError // the lease just taken expires and the run is tried again
		}
		last := 0
		if n := len(recorded); n > 0 {
			last = recorded[n-1].Seq
			if s := terminalState(recorded[n-1].Type); s != "" {
				state, fromRecord = s, true
			}
		}
		if !fromRecord && last < MaxRunEventSeq {
			m.record(sctx, RuntimeEvent{RunID: e.RunID, Seq: last + 1, Type: EventFailed,
				Data: map[string]string{"reason": ReasonSupervisorLost}, At: time.Now().UTC()})
		}
	}
	_, changed, err := m.store.End(sctx, e.RunID, state, reclaimKey(e.RunID), nil)
	switch {
	case err != nil:
		return ReclaimError
	case !changed:
		return ReclaimTaken // ended meanwhile: the first committed end stands
	case fromRecord:
		return ReclaimEndedFromRecord
	}
	return ReclaimEndedFailed
}

// terminalState is the run state a terminal event records ("" for any other event).
func terminalState(t EventType) string {
	switch t {
	case EventSucceeded:
		return RunSucceeded
	case EventFailed:
		return RunFailed
	case EventCancelled:
		return RunCancelled
	}
	return ""
}

// reclaimKey is the idempotency key of a reclaim's end.
func reclaimKey(id types.AgentRunID) string {
	return "runtime/reclaim/" + string(id)
}

// reclaimContext binds ctx to the run's tenant and the reclaim principal, with fresh request,
// trace and span ids.
func reclaimContext(ctx context.Context, tenant types.TenantID) (context.Context, error) {
	tctx, err := tenancy.WithTenant(ctx, string(tenant))
	if err != nil {
		return nil, ErrInvalid
	}
	request, err := types.NewUUIDv7()
	if err != nil {
		return nil, ErrUnavailable
	}
	var raw [24]byte
	if _, err = rand.Read(raw[:]); err != nil {
		return nil, ErrUnavailable
	}
	actx := WithActor(tctx, Actor{PrincipalID: reclaimPrincipal, Role: reclaimRole, RequestID: request,
		TraceID: hex.EncodeToString(raw[:16]), SpanID: hex.EncodeToString(raw[16:])})
	if _, ok := actorFrom(actx); !ok {
		return nil, ErrUnavailable // an all-zero trace or span id
	}
	return actx, nil
}
