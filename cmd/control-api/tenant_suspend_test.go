package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kill"
)

// fakeSnapshotPublisher records each publish: the tenant and whether its context was live and bounded.
type fakeSnapshotPublisher struct {
	mu      sync.Mutex
	tenants []string
	live    []bool
	err     error
}

func (p *fakeSnapshotPublisher) Publish(ctx context.Context, tenantID string) (kill.KillSnapshotV1, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	deadline, bounded := ctx.Deadline()
	p.tenants = append(p.tenants, tenantID)
	p.live = append(p.live, ctx.Err() == nil && bounded && time.Until(deadline) <= lifecyclePublishTimeout)
	return kill.KillSnapshotV1{}, p.err
}

func (p *fakeSnapshotPublisher) published() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.tenants...)
}

// TestLifecycleRepublish: a lifecycle transition republishes its tenant's snapshot on a
// context that survives the request's cancellation and is bounded by lifecyclePublishTimeout; a failed publish
// logs control-api.tenant_lifecycle_publish_failed without the tenant id and a successful one logs nothing.
// The publisher is the test override, else the composed kill publisher, else none (no notify option).
func TestLifecycleRepublish(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	pub := &fakeSnapshotPublisher{}
	notify := lifecycleRepublish(pub, logger)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	notify(cancelled, tenantA)
	if got := pub.published(); len(got) != 1 || got[0] != tenantA || !pub.live[0] {
		t.Fatalf("publishes = %v live = %v, want tenant A on a live bounded context", got, pub.live)
	}
	if buf.Len() != 0 {
		t.Fatalf("a successful publish logged: %s", buf.String())
	}
	pub.err = errors.New("valkey and fallback down")
	notify(context.Background(), tenantA)
	if !strings.Contains(buf.String(), "control-api.tenant_lifecycle_publish_failed") || strings.Contains(buf.String(), tenantA) ||
		strings.Contains(buf.String(), "valkey") {
		t.Fatalf("failed publish log = %q", buf.String())
	}

	if (&deps{}).lifecyclePublisher() != nil || len((&deps{}).lifecycleOptions()) != 1 {
		t.Fatal("without kill a lifecycle notifies")
	}
	d := &deps{lifecyclePub: pub}
	if d.lifecyclePublisher() != snapshotPublisher(pub) || len(d.lifecycleOptions()) != 2 {
		t.Fatal("the test publisher is not composed")
	}
	composed := &kill.Publisher{}
	d = &deps{kill: &killComposition{pub: composed}}
	if d.lifecyclePublisher() != snapshotPublisher(composed) || len(d.lifecycleOptions()) != 2 {
		t.Fatal("the composed kill publisher is not used")
	}
}
