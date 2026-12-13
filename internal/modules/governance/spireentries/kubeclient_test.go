package spireentries

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestKubeClientFailsClosed(t *testing.T) {
	ctx := context.Background()

	t.Run("happy path request shape", func(t *testing.T) {
		f := newFakeAPI(t)
		c := newTestClient(t, f)
		if _, err := c.List(ctx); err != nil {
			t.Fatal(err)
		}
		want := "GET " + collectionPath + "?labelSelector=agentguard.pingalert.io%2Fmanaged-by%3Dagent-spire-entries"
		if f.requests[0] != want {
			t.Fatalf("list request %q, want %q", f.requests[0], want)
		}
		obj := build(tenantA, agentA1, nsA)
		if err := c.Create(ctx, obj); err != nil {
			t.Fatal(err)
		}
		got, err := c.Get(ctx, obj.Metadata.Name)
		if err != nil || got.Metadata.ResourceVersion == "" || !SpecEqual(got.Spec, obj.Spec) {
			t.Fatalf("get: %+v %v", got, err)
		}
	})

	failures := map[string]struct {
		status int
		body   string
		want   error
	}{
		"server error":             {500, `{"kind":"Status","code":500}`, ErrUnavailable},
		"forbidden":                {403, `{"kind":"Status","code":403}`, ErrUnavailable},
		"redirect":                 {302, ``, ErrUnavailable},
		"malformed body":           {200, `{"items":[`, ErrUnavailable},
		"unknown field":            {200, `{"apiVersion":"spire.spiffe.io/v1alpha1","kind":"ClusterSPIFFEIDList","metadata":{},"items":[],"surprise":1}`, ErrUnavailable},
		"unknown spec field":       {200, `{"kind":"ClusterSPIFFEIDList","metadata":{},"items":[{"apiVersion":"spire.spiffe.io/v1alpha1","kind":"ClusterSPIFFEID","metadata":{"name":"agent-guard-agent-x"},"spec":{"spiffeIDTemplate":"x","newField":true}}]}`, ErrUnavailable},
		"paginated list":           {200, `{"kind":"ClusterSPIFFEIDList","metadata":{"continue":"abc"},"items":[]}`, ErrUnavailable},
		"wrong list kind":          {200, `{"kind":"SecretList","metadata":{},"items":[]}`, ErrUnavailable},
		"trailing data":            {200, `{"kind":"ClusterSPIFFEIDList","metadata":{},"items":[]}{}`, ErrUnavailable},
		"oversize body (> 4 MiB)":  {200, `{"kind":"ClusterSPIFFEIDList","metadata":{},"items":[],"pad":"` + strings.Repeat("a", 4<<20) + `"}`, ErrUnavailable},
		"duplicate key, case fold": {200, `{"kind":"ClusterSPIFFEIDList","Kind":"x","metadata":{},"items":[]}`, ErrUnavailable},
	}
	for name, tc := range failures {
		t.Run(name, func(t *testing.T) {
			var redirected atomic.Bool
			target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected.Store(true) }))
			defer target.Close()
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.status == 302 {
					http.Redirect(w, r, target.URL+"/apis", http.StatusFound)
					return
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			c, err := NewKubeClient(srv.URL, pemOf(srv), tokenFile(t, "test-token"))
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.List(ctx)
			if !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
			// The size bound is its own check, not a side effect of truncated JSON.
			if strings.HasPrefix(name, "oversize") && !strings.Contains(err.Error(), "exceeds 4 MiB") {
				t.Fatalf("oversize body not refused by the size bound: %v", err)
			}
			if redirected.Load() {
				t.Fatal("redirect followed")
			}
		})
	}

	t.Run("token unreadable or empty: no request, unavailable", func(t *testing.T) {
		f := newFakeAPI(t)
		for name, path := range map[string]string{"missing": filepath.Join(t.TempDir(), "absent"), "empty": tokenFile(t, "  ")} {
			c, err := NewKubeClient(f.srv.URL, f.caPEM(), path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.List(ctx); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("%s token: %v", name, err)
			}
			if err := c.Create(ctx, build(tenantA, agentA1, nsA)); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("%s token create: %v", name, err)
			}
		}
		if len(f.requests) != 0 {
			t.Fatalf("requests without a token: %v", f.requests)
		}
	})

	t.Run("token re-read on every request", func(t *testing.T) {
		f := newFakeAPI(t)
		path := tokenFile(t, "stale-token")
		c, err := NewKubeClient(f.srv.URL, f.caPEM(), path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.List(ctx); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("stale token accepted: %v", err)
		}
		writeFile(t, path, "test-token")
		if _, err := c.List(ctx); err != nil {
			t.Fatalf("rotated token not re-read: %v", err)
		}
	})

	t.Run("untrusted API server certificate", func(t *testing.T) {
		f := newFakeAPI(t)
		c, err := NewKubeClient(f.srv.URL, otherCA(t), tokenFile(t, "test-token"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.List(ctx); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("untrusted certificate accepted: %v", err)
		}
	})

	t.Run("construction refuses insecure configuration", func(t *testing.T) {
		f := newFakeAPI(t)
		tok := tokenFile(t, "test-token")
		for name, args := range map[string][3]string{
			"plain http":  {"http://127.0.0.1:1", string(f.caPEM()), tok},
			"no CA":       {f.srv.URL, "", tok},
			"garbage CA":  {f.srv.URL, "not pem", tok},
			"no token":    {f.srv.URL, string(f.caPEM()), ""},
			"path in URL": {f.srv.URL + "/proxy", string(f.caPEM()), tok},
		} {
			if _, err := NewKubeClient(args[0], []byte(args[1]), args[2]); err == nil {
				t.Fatalf("%s accepted", name)
			}
		}
	})

	t.Run("reconcile: API unavailable skips the tick, counts it, deletes nothing", func(t *testing.T) {
		f := newFakeAPI(t)
		reg := &fakeRegistry{agents: map[string][]string{tenantA: {agentA1}}}
		r, _ := newReconciler(t, f, reg)
		if _, err := r.Tick(ctx); err != nil {
			t.Fatal(err)
		}
		reg.agents[tenantA] = nil // retired, but the API server is down
		f.hook = func(*http.Request) (int, string) { return 503, `{"kind":"Status","code":503}` }
		before := len(f.writes())
		res, err := r.Tick(ctx)
		if !errors.Is(err, ErrUnavailable) || !res.Skipped || res.Deleted != 0 {
			t.Fatalf("tick: %+v %v", res, err)
		}
		if reconcileCount(t, r, "skipped") != 1 {
			t.Fatal("skipped tick not counted")
		}
		f.hook = nil
		if len(f.writes()) != before {
			t.Fatalf("writes during an unavailable tick: %v", f.writes()[before:])
		}
		if _, ok := f.get(NamePrefix + agentA1); !ok {
			t.Fatal("object deleted while the API server was unavailable")
		}
		// Token unreadable: same.
		r.Store, _ = NewKubeClient(f.srv.URL, f.caPEM(), filepath.Join(t.TempDir(), "absent"))
		if res, err := r.Tick(ctx); !errors.Is(err, ErrUnavailable) || !res.Skipped {
			t.Fatalf("token tick: %+v %v", res, err)
		}
		if reconcileCount(t, r, "skipped") != 2 {
			t.Fatal("token failure not counted")
		}
	})
}

func pemOf(s *httptest.Server) []byte {
	f := &fakeAPI{srv: s}
	return f.caPEM()
}

func writeFile(t *testing.T, path, value string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
}

// otherCA is a self-signed CA unrelated to httptest's built-in certificate.
func otherCA(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "other"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
