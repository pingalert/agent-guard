package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	_ "github.com/lib/pq"
	"google.golang.org/protobuf/encoding/protojson"
)

// Projected Kubernetes Secret files are the publisher's SecretProvider boundary.
type projectedSecrets struct{ dir string }

var _ secrets.SecretProvider = projectedSecrets{}

func (s projectedSecrets) Get(_ context.Context, name string) ([]byte, error) {
	if name != "database-url" && name != "sink-token" {
		return nil, errors.New("secret unavailable")
	}
	b, err := os.ReadFile(filepath.Join(s.dir, name)) // #nosec G304 -- name is one of the constants database-url/sink-token (checked above) under the configured secret dir
	if err != nil || len(b) == 0 {
		return nil, errors.New("secret unavailable")
	}
	return bytes.TrimSpace(b), nil
}

type httpSink struct {
	endpoint string
	token    []byte
	client   *http.Client
}

func (s httpSink) Publish(ctx context.Context, e *platformv1.PlatformCloudEventV1) error {
	body, err := protojson.Marshal(e)
	if err != nil {
		return errors.New("event serialization failed")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("sink request failed")
	}
	req.Header.Set("Content-Type", "application/cloudevents+json")
	req.Header.Set("Authorization", "Bearer "+string(s.token))
	response, err := s.client.Do(req)
	if err != nil {
		return errors.New("sink request failed")
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return errors.New("sink rejected event")
	}
	return nil
}

func run(ctx context.Context) error {
	if os.Getenv("OUTBOX_ENABLED") != "true" {
		return errors.New("publisher disabled")
	}
	ctx, err := tenancy.WithTenant(ctx, os.Getenv("OUTBOX_TENANT_ID"))
	if err != nil {
		return errors.New("invalid tenant scope")
	}
	u, err := url.Parse(os.Getenv("OUTBOX_SINK_URL"))
	if err != nil || u == nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.Hostname() != os.Getenv("OUTBOX_SINK_ALLOWED_HOST") || net.ParseIP(u.Hostname()) != nil || strings.HasSuffix(u.Hostname(), ".local") {
		return errors.New("sink endpoint not allowlisted")
	}
	webhooks, err := loadWebhookConfig(os.Getenv)
	if err != nil {
		return errors.New("webhook configuration invalid")
	}
	provider := projectedSecrets{dir: os.Getenv("OUTBOX_SECRET_DIR")}
	dsn, err := provider.Get(ctx, "database-url")
	if err != nil {
		return errors.New("database credential unavailable")
	}
	token, err := provider.Get(ctx, "sink-token")
	if err != nil {
		return errors.New("sink credential unavailable")
	}
	db, err := sql.Open("postgres", string(dsn))
	if err != nil {
		return errors.New("database unavailable")
	}
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		return errors.New("database unavailable")
	}
	client := newSinkClient(u.Hostname(), net.DefaultResolver, (&net.Dialer{Timeout: 5 * time.Second}).DialContext, nil)
	p := events.Publisher{DB: db, Sink: httpSink{endpoint: u.String(), token: token, client: client}, SinkTimeout: 5 * time.Second, MaxAttempts: 5}
	var loops sync.WaitGroup
	defer loops.Wait()
	if webhooks != nil {
		scope, _ := tenancy.FromContext(ctx)
		deliverer := webhookDeliverer(webhooks, db, scope.TenantID, net.DefaultResolver, (&net.Dialer{Timeout: 5 * time.Second}).DialContext)
		loops.Go(func() { runWebhooks(ctx, deliverer, time.Second) })
		loops.Go(func() { runStreams(ctx, deliverer, time.Second) })
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return nil
		}
		if err := p.PollOnce(ctx); err != nil && ctx.Err() == nil {
			log.Print("publisher cycle failed")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		log.Fatal("outbox publisher unavailable")
	}
}
