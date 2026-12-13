package main

// a tenant lifecycle transition republishes the tenant's kill snapshot. The snapshot carries the
// tenant's lifecycle entry while the tenant is not active (internal/shared/kill, lifecycle.go), so the
// gateways refuse a suspended tenant's calls at their next refresh instead of after the next heartbeat
// round; control-api's own points read the state on every decision and need no publish. The publish runs
// after the transition commits and before the route answers, bounded by lifecyclePublishTimeout; a failed
// publish is logged as control-api.tenant_lifecycle_publish_failed and the heartbeat publishes the same
// snapshot within TTL/3. Nothing is logged on success; no tenant id is ever logged.

import (
	"context"
	"log/slog"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// lifecyclePublishTimeout bounds the publish after a lifecycle transition.
const lifecyclePublishTimeout = 5 * time.Second

// snapshotPublisher is the part of kill.Publisher a lifecycle transition drives.
type snapshotPublisher interface {
	Publish(ctx context.Context, tenantID string) (kill.KillSnapshotV1, error)
}

// lifecyclePublisher is the publisher lifecycle transitions republish through: d.lifecyclePub in tests,
// otherwise the composed kill publisher; nil when kill is not composed.
func (d *deps) lifecyclePublisher() snapshotPublisher {
	if d.lifecyclePub != nil {
		return d.lifecyclePub
	}
	if d.kill != nil && d.kill.pub != nil {
		return d.kill.pub
	}
	return nil
}

// lifecycleOptions are the tenant lifecycle's options: the environment, and the republish after each
// transition when a publisher is composed.
func (d *deps) lifecycleOptions() []tenancy.LifecycleOption {
	opts := []tenancy.LifecycleOption{tenancy.WithLifecycleEnvironment(d.cfg.environment)}
	if pub := d.lifecyclePublisher(); pub != nil {
		opts = append(opts, tenancy.WithLifecycleNotify(lifecycleRepublish(pub, slog.Default())))
	}
	return opts
}

// lifecycleRepublish publishes the tenant's snapshot, on a context that outlives the request's
// cancellation and is bounded by lifecyclePublishTimeout, and logs a failure.
func lifecycleRepublish(pub snapshotPublisher, logger *slog.Logger) func(context.Context, string) {
	return func(ctx context.Context, tenantID string) {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), lifecyclePublishTimeout)
		defer cancel()
		if _, err := pub.Publish(ctx, tenantID); err != nil {
			logger.WarnContext(ctx, "control-api.tenant_lifecycle_publish_failed")
		}
	}
}
