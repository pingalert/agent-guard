package main

// the publisher's second loop, signed delivery to the tenant's event
// subscriptions. It is off unless OUTBOX_WEBHOOKS_ENABLED is "true"; then OUTBOX_WEBHOOK_ALLOWED_HOSTS (the
// netutil allow-list, https only) and OUTBOX_WEBHOOK_SECRET_DIR (the projected signing secrets, named
// tenants/<tenant>/event-subscriptions/<name>) are required, and a bad value stops the boot.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/adapters/siemsink"
	"github.com/pingalert/agent-guard/internal/modules/governance/eventsub"
	"github.com/pingalert/agent-guard/internal/shared/netutil"
)

type webhookConfig struct {
	egress    *netutil.AllowList
	secretDir string
}

// loadWebhookConfig returns nil when delivery is off. The allow-list never admits http.
func loadWebhookConfig(getenv func(string) string) (*webhookConfig, error) {
	if getenv("OUTBOX_WEBHOOKS_ENABLED") != "true" {
		return nil, nil
	}
	var hosts []string
	for _, entry := range strings.Split(getenv("OUTBOX_WEBHOOK_ALLOWED_HOSTS"), ",") {
		if entry = strings.TrimSpace(entry); entry != "" {
			hosts = append(hosts, entry)
		}
	}
	if len(hosts) == 0 {
		return nil, errors.New("OUTBOX_WEBHOOK_ALLOWED_HOSTS is required when OUTBOX_WEBHOOKS_ENABLED is true")
	}
	egress, err := netutil.New(netutil.Config{AllowedHosts: hosts})
	if err != nil {
		return nil, errors.New("OUTBOX_WEBHOOK_ALLOWED_HOSTS: each entry must be a public lowercase host:port")
	}
	dir := getenv("OUTBOX_WEBHOOK_SECRET_DIR")
	if !filepath.IsAbs(dir) {
		return nil, errors.New("OUTBOX_WEBHOOK_SECRET_DIR must be an absolute path")
	}
	return &webhookConfig{egress: egress, secretDir: dir}, nil
}

// tenantSecrets resolves the bound tenant's signing secrets only: a name must be a ValidSecretRef of
// tenant, and it is read through os.Root, which refuses a path or symbolic link that leads outside dir
// and follows one that stays inside it (a Kubernetes projected volume links each item through ..data/).
// Each read is fresh, so a secret replaced in place is used from the next attempt on.
type tenantSecrets struct {
	dir    string
	tenant string
}

var _ secrets.SecretProvider = tenantSecrets{}

var errSecretUnavailable = errors.New("secret unavailable")

func (s tenantSecrets) Get(_ context.Context, name string) ([]byte, error) {
	if !eventsub.ValidSecretRef(s.tenant, name) {
		return nil, errSecretUnavailable
	}
	root, err := os.OpenRoot(s.dir)
	if err != nil {
		return nil, errSecretUnavailable
	}
	defer root.Close()
	b, err := root.ReadFile(name)
	if err != nil {
		return nil, errSecretUnavailable
	}
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return nil, errSecretUnavailable
	}
	return b, nil
}

// newWebhookClient dials only what netutil admits: the host:port must pass the allow-list, every address
// the name resolves to must pass DialControl (no private, loopback, link-local or metadata target), and
// only the first checked address is dialed, once per connection. Either refusal is eventsub's
// ErrAddressRefused. No proxy, TLS 1.2 or later, and redirects are returned, never followed.
func newWebhookClient(egress *netutil.AllowList, resolver dnsResolver, dial sinkDialer, roots *x509.CertPool) *http.Client {
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil || egress.Permit("https://"+address+"/") != nil {
			return nil, eventsub.ErrAddressRefused
		}
		addresses, err := resolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(addresses) == 0 {
			return nil, errors.New("webhook DNS unavailable")
		}
		for _, a := range addresses {
			if egress.DialControl("tcp", net.JoinHostPort(a.Unmap().String(), port), nil) != nil {
				return nil, eventsub.ErrAddressRefused
			}
		}
		return dial(ctx, network, net.JoinHostPort(addresses[0].Unmap().String(), port))
	}
	return &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: transport}
}

// webhookDeliverer builds the tenant's Deliverer from the configuration, over the egress-checked client:
// every connection is resolved with resolver and dialed with dial only after newWebhookClient's checks. The
// vendor sinks reach the public clouds' token endpoints through the same client and allow-list,
// and keep their access tokens in one in-memory cache shared by the publisher's loops.
func webhookDeliverer(cfg *webhookConfig, db *sql.DB, tenant string, resolver dnsResolver, dial sinkDialer) eventsub.Deliverer {
	return eventsub.Deliverer{DB: db, Client: newWebhookClient(cfg.egress, resolver, dial, nil),
		Secrets: tenantSecrets{dir: cfg.secretDir, tenant: tenant}, Egress: cfg.egress,
		Sinks: siemsink.Options{Tokens: siemsink.NewTokens()}}
}

// runWebhooks runs a delivery cycle every interval until ctx ends. A failed cycle logs a fixed line,
// never the error, an endpoint or a secret.
func runWebhooks(ctx context.Context, d eventsub.Deliverer, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if _, err := d.Cycle(ctx); err != nil && ctx.Err() == nil {
			log.Print("webhook delivery cycle failed")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// runStreams runs an audit stream cycle (the tenant's ocsf subscriptions) every interval until ctx
// ends, in its own loop so a slow stream receiver never delays webhook delivery. A failed cycle logs a fixed
// line, never the error, an endpoint or a secret.
func runStreams(ctx context.Context, d eventsub.Deliverer, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if _, err := d.Stream(ctx); err != nil && ctx.Err() == nil {
			log.Print("audit stream cycle failed")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
