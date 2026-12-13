package hybrid

import (
	"context"
	"errors"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/temporal/hybridretention"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

var _ hybridretention.Pruner = (*Service)(nil)

// Prune implements hybridretention.Pruner (the module implements the exec port). It is the
// retention job's pruner (cmd/worker-temporal). In one transaction bound to tenantID it deletes
// that data plane's work items issued more than HYBRID_WORK_RETENTION before now and its
// request records older than 24h, and runs the expiry sweep: the data plane's
// production-ledger rows whose lease has ended move to expired once each, with one audit row and
// one agp.hybrid.work.expired event each. Nothing of any other data plane or tenant is touched. A retired data
// plane is pruned too (its schedule is kept for exactly that). agp.hybrid off is
// hybridretention.ErrPackOff and writes nothing.
func (s *Service) Prune(ctx context.Context, tenantID, dataplaneID string, now time.Time) (int, int, error) {
	if !uuidV7.MatchString(tenantID) || !ValidDataplaneID(dataplaneID) || now.IsZero() {
		return 0, 0, hybridretention.ErrInvalid
	}
	scope, ok := tenancy.FromContext(ctx)
	if !ok || scope.TenantID != tenantID {
		return 0, 0, hybridretention.ErrInvalid
	}
	if !s.enabled(ctx) {
		return 0, 0, hybridretention.ErrPackOff
	}
	now = now.UTC()
	items, requests, expired, err := s.st.prune(ctx, tenantID, dataplaneID, now.Add(-s.cfg.WorkRetention), now.Add(-RequestRetention), now)
	if err != nil {
		if errors.Is(err, ErrInvalid) {
			return 0, 0, hybridretention.ErrInvalid
		}
		return 0, 0, ErrUnavailable
	}
	if s.metrics != nil && expired > 0 {
		s.metrics.Expired.Add(float64(expired))
	}
	return items, requests, nil
}
