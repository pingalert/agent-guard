package main

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/spireentries"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	seTenant = "01999999-0000-7000-8000-00000000a001"
	seAgent  = "01999999-0000-7000-8000-00000000a101"
)

func spireEntriesEnv(t *testing.T) {
	t.Helper()
	for k, v := range map[string]string{
		"SPIRE_ENTRIES_ENABLED":                "true",
		"SPIRE_ENTRIES_TENANT_NAMESPACES_FILE": secretFile(t, "tenant-namespaces.json", `{"`+seTenant+`":"tenant-a-agents"}`),
		"SPIRE_ENTRIES_RELEASE_NAMESPACE":      "platform-staging",
		"SPIRE_ENTRIES_INTERVAL":               "",
		"SPIRE_ENTRIES_KUBE_CA_FILE":           "",
		"SPIRE_ENTRIES_KUBE_TOKEN_FILE":        "",
		"WORKER_DATABASE_URL_FILE":             secretFile(t, "database-url", "postgres://tenancy_app:pw@127.0.0.1:5432/platform?sslmode=disable\n"),
	} {
		t.Setenv(k, v)
	}
}

func TestSpireEntriesConfig(t *testing.T) {
	t.Run("off by default: no writer", func(t *testing.T) {
		t.Setenv("SPIRE_ENTRIES_ENABLED", "")
		got, err := loadSpireEntriesConfig()
		if err != nil || got.enabled {
			t.Fatalf("%+v %v", got, err)
		}
		t.Setenv("SPIRE_ENTRIES_ENABLED", "false")
		if got, err := loadSpireEntriesConfig(); err != nil || got.enabled {
			t.Fatalf("%+v %v", got, err)
		}
	})
	t.Run("valid", func(t *testing.T) {
		spireEntriesEnv(t)
		got, err := loadSpireEntriesConfig()
		if err != nil || !got.enabled || got.interval != 60*time.Second || got.namespaces["01999999-0000-7000-8000-00000000a001"] != "tenant-a-agents" {
			t.Fatalf("%+v %v", got, err)
		}
		if got.caFile != "/var/run/agent-guard/kube-ca/ca.crt" || got.tokenFile != "/var/run/agent-guard/kube-token/token" {
			t.Fatalf("default paths: %+v", got)
		}
	})
	for name, set := range map[string]map[string]string{
		"unknown enabled value":  {"SPIRE_ENTRIES_ENABLED": "yes"},
		"no namespace map":       {"SPIRE_ENTRIES_TENANT_NAMESPACES_FILE": ""},
		"unreadable map":         {"SPIRE_ENTRIES_TENANT_NAMESPACES_FILE": "/nonexistent/map.json"},
		"no release namespace":   {"SPIRE_ENTRIES_RELEASE_NAMESPACE": ""},
		"interval too short":     {"SPIRE_ENTRIES_INTERVAL": "14s"},
		"interval too long":      {"SPIRE_ENTRIES_INTERVAL": "11m"},
		"interval malformed":     {"SPIRE_ENTRIES_INTERVAL": "soon"},
		"no database":            {"WORKER_DATABASE_URL_FILE": ""},
		"relative token path":    {"SPIRE_ENTRIES_KUBE_TOKEN_FILE": "token"},
		"default token path":     {"SPIRE_ENTRIES_KUBE_TOKEN_FILE": "/var/run/secrets/kubernetes.io/serviceaccount/token"},
		"relative CA path":       {"SPIRE_ENTRIES_KUBE_CA_FILE": "ca.crt"},
		"shared namespace (map)": {"SPIRE_ENTRIES_TENANT_NAMESPACES_FILE": "SHARED"},
		"release namespace (map)": {
			"SPIRE_ENTRIES_TENANT_NAMESPACES_FILE": "RELEASE",
		},
	} {
		t.Run(name, func(t *testing.T) {
			spireEntriesEnv(t)
			for k, v := range set {
				switch v {
				case "SHARED":
					v = secretFile(t, "m.json", `{"`+seTenant+`":"shared","01999999-0000-7000-8000-00000000b001":"shared"}`)
				case "RELEASE":
					v = secretFile(t, "m.json", `{"`+seTenant+`":"platform-staging"}`)
				}
				t.Setenv(k, v)
			}
			if _, err := loadSpireEntriesConfig(); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	t.Run("bounds accepted", func(t *testing.T) {
		for _, v := range []string{"15s", "10m"} {
			spireEntriesEnv(t)
			t.Setenv("SPIRE_ENTRIES_INTERVAL", v)
			if _, err := loadSpireEntriesConfig(); err != nil {
				t.Fatalf("%s: %v", v, err)
			}
		}
	})
	t.Run("start fails closed without the in-cluster API", func(t *testing.T) {
		spireEntriesEnv(t)
		t.Setenv("KUBERNETES_SERVICE_HOST", "")
		c, err := loadSpireEntriesConfig()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := startSpireEntries(context.Background(), c, slog.New(slog.DiscardHandler), prometheus.NewRegistry()); err == nil {
			t.Fatal("writer started without an API server")
		}
	})
}

// countingStore records ticks through List.
type countingStore struct {
	mu    sync.Mutex
	lists int
	err   error
}

func (s *countingStore) List(context.Context) ([]spireentries.ClusterSPIFFEID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lists++
	return nil, s.err
}
func (s *countingStore) Create(context.Context, spireentries.ClusterSPIFFEID) error { return nil }
func (s *countingStore) Update(context.Context, spireentries.ClusterSPIFFEID) error { return nil }
func (s *countingStore) Delete(context.Context, spireentries.ClusterSPIFFEID) error { return nil }

type noAgents struct{}

func (noAgents) ActiveAgents(context.Context, string) ([]spireentries.AgentRef, error) {
	return nil, nil
}

func TestSpireEntriesLoop(t *testing.T) {
	store := &countingStore{err: errors.New("api down")}
	r := &spireentries.Reconciler{Registry: noAgents{}, Store: store, Namespaces: spireentries.NamespaceMap{}, Metrics: spireentries.NewMetrics(prometheus.NewRegistry())}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runSpireEntriesLoop(ctx, r, 5*time.Millisecond, slog.New(slog.DiscardHandler))
		close(done)
	}()
	deadline := time.After(5 * time.Second)
	for {
		store.mu.Lock()
		n := store.lists
		store.mu.Unlock()
		if n >= 3 {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("loop ticked %d times; a failing tick must not stop the loop", n)
		case <-time.After(time.Millisecond):
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("loop did not stop on context cancel")
	}
}
