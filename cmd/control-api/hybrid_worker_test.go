package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/hybrid"
	"github.com/pingalert/agent-guard/internal/exec/hybrid/executor"
	hybridgov "github.com/pingalert/agent-guard/internal/modules/governance/hybrid"
)

type hybridPKI struct {
	caPEM, certPEM, keyPEM []byte
	serverCert             tls.Certificate
	pool                   *x509.CertPool
}

func newHybridPKI(t *testing.T) hybridPKI {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "hybrid-ca"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	leaf := func(eku x509.ExtKeyUsage) ([]byte, []byte) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "leaf"}, NotBefore: time.Now().Add(-time.Hour),
			NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{eku},
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		kder, _ := x509.MarshalECPrivateKey(k)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC " + "PRIVATE KEY", Bytes: kder})
	}
	p := hybridPKI{caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), pool: x509.NewCertPool()}
	p.pool.AddCert(ca)
	p.certPEM, p.keyPEM = leaf(x509.ExtKeyUsageClientAuth)
	sc, sk := leaf(x509.ExtKeyUsageServerAuth)
	p.serverCert, _ = tls.X509KeyPair(sc, sk)
	return p
}

// hybridEnv writes the mTLS files and returns a complete, valid environment.
func hybridEnv(t *testing.T, p hybridPKI, control string) map[string]string {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	return map[string]string{
		"HYBRID_DATAPLANE_ID":       "dp-eu-1",
		"HYBRID_TENANT_ID":          "01910000-0000-7000-8000-000000000001",
		"HYBRID_CONTROL_ENDPOINT":   control,
		"HYBRID_PAYLOAD_LOCAL":      "true",
		"HYBRID_MTLS_CA_FILE":       write("ca.crt", p.caPEM),
		"HYBRID_MTLS_CERT_FILE":     write("tls.crt", p.certPEM),
		"HYBRID_MTLS_KEY_FILE":      write("tls.key", p.keyPEM),
		"HYBRID_EXECUTOR_STATE_DIR": filepath.Join(dir, "state"),
	}
}

func getter(env map[string]string) func(string) string {
	return func(k string) string { return env[k] }
}

func TestHybridWorkerConfig(t *testing.T) {
	p := newHybridPKI(t)
	base := hybridEnv(t, p, "https://control.example.invalid:8443")
	cfg, err := loadHybridWorkerConfig(getter(base))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.concurrency != 4 || cfg.probeAddr != ":8080" || cfg.bundleDigest != "" || cfg.controlEndpoint != "https://control.example.invalid:8443" {
		t.Fatalf("defaults %+v", cfg)
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	cases := map[string]map[string]string{
		"payload_local_false":   {"HYBRID_PAYLOAD_LOCAL": "false"},
		"payload_local_TRUE":    {"HYBRID_PAYLOAD_LOCAL": "TRUE"},
		"payload_local_missing": {"HYBRID_PAYLOAD_LOCAL": ""},
		"http_control":          {"HYBRID_CONTROL_ENDPOINT": "http://control.example.invalid:8443"},
		"control_with_path":     {"HYBRID_CONTROL_ENDPOINT": "https://control.example.invalid/v1"},
		"control_userinfo":      {"HYBRID_CONTROL_ENDPOINT": "https://u:p@control.example.invalid"},
		"control_missing":       {"HYBRID_CONTROL_ENDPOINT": ""},
		"dataplane_missing":     {"HYBRID_DATAPLANE_ID": ""},
		"dataplane_slash":       {"HYBRID_DATAPLANE_ID": "a/b"},
		"tenant_not_uuid":       {"HYBRID_TENANT_ID": "tenant-a"},
		"tenant_missing":        {"HYBRID_TENANT_ID": ""},
		"ca_missing":            {"HYBRID_MTLS_CA_FILE": ""},
		"cert_relative":         {"HYBRID_MTLS_CERT_FILE": "tls.crt"},
		"key_absent_file":       {"HYBRID_MTLS_KEY_FILE": "/nonexistent/tls.key"},
		"state_missing":         {"HYBRID_EXECUTOR_STATE_DIR": ""},
		"state_relative":        {"HYBRID_EXECUTOR_STATE_DIR": "state"},
		"concurrency_zero":      {"HYBRID_EXECUTOR_CONCURRENCY": "0"},
		"concurrency_33":        {"HYBRID_EXECUTOR_CONCURRENCY": "33"},
		"concurrency_padded":    {"HYBRID_EXECUTOR_CONCURRENCY": "04"},
		"probe_addr":            {"HYBRID_PROBE_ADDR": "localhost"},
		"bundle_without_kill":   {"HYBRID_BUNDLE_DIGEST": digest},
		"kill_without_bundle":   {"HYBRID_KILL_SNAPSHOT_DIGEST": digest},
		"bundle_malformed":      {"HYBRID_BUNDLE_DIGEST": "sha256:abc", "HYBRID_KILL_SNAPSHOT_DIGEST": digest},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			env := map[string]string{}
			for k, v := range base {
				env[k] = v
			}
			for k, v := range change {
				env[k] = v
			}
			if _, err := loadHybridWorkerConfig(getter(env)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	ok := map[string]string{}
	for k, v := range base {
		ok[k] = v
	}
	ok["HYBRID_EXECUTOR_CONCURRENCY"], ok["HYBRID_BUNDLE_DIGEST"], ok["HYBRID_KILL_SNAPSHOT_DIGEST"] = "32", digest, digest
	if cfg, err = loadHybridWorkerConfig(getter(ok)); err != nil || cfg.concurrency != 32 || cfg.killDigest != digest {
		t.Fatalf("valid optional values refused: %v", err)
	}
}

// TestHybridWorkerRefusesDataPlaneVariables: every data-plane hybrid-worker
// setting (the sandbox, its SPIFFE socket and ID, the data plane's object store), when set on an
// otherwise complete configuration, fails start naming it.
func TestHybridWorkerRefusesDataPlaneVariables(t *testing.T) {
	base := hybridEnv(t, newHybridPKI(t), "https://control.example.invalid:8443")
	if _, err := loadHybridWorkerConfig(getter(base)); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	for _, name := range []string{"HYBRID_SANDBOX_URL", "HYBRID_SPIFFE_SOCKET", "HYBRID_SANDBOX_SPIFFE_ID", "HYBRID_OBJECT_STORE_ENDPOINT",
		"HYBRID_OBJECT_STORE_BUCKET", "HYBRID_OBJECT_STORE_ACCESS_KEY_FILE", "HYBRID_OBJECT_STORE_SECRET_KEY_FILE"} {
		t.Run(name, func(t *testing.T) {
			env := map[string]string{}
			for k, v := range base {
				env[k] = v
			}
			env[name] = "/run/x"
			_, err := loadHybridWorkerConfig(getter(env))
			if err == nil || !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "data plane is not in this build") {
				t.Fatalf("%s set: %v", name, err)
			}
		})
	}
}

func TestHybridWorkerProcessMode(t *testing.T) {
	if processMode([]string{"--mode=hybrid-worker"}) != modeHybridWorker {
		t.Fatal("hybrid-worker mode not selected")
	}
	for _, args := range [][]string{nil, {"--mode=context-fw"}, {"--mode=hybrid-worker", "x"}, {"--mode", "hybrid-worker"}} {
		if processMode(args) != "" {
			t.Fatalf("%v selected hybrid-worker", args)
		}
	}
}

func TestHybridWorkerRefusesWithoutMTLS(t *testing.T) {
	p := newHybridPKI(t)
	var hits atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1) }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{p.serverCert}, ClientCAs: p.pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	base := hybridEnv(t, p, srv.URL)
	other := newHybridPKI(t)
	dir := t.TempDir()
	garbage := filepath.Join(dir, "garbage")
	if err := os.WriteFile(garbage, []byte("not a pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	mismatched := filepath.Join(dir, "other.key")
	if err := os.WriteFile(mismatched, other.keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]map[string]string{
		"cert_missing":   {"HYBRID_MTLS_CERT_FILE": ""},
		"key_missing":    {"HYBRID_MTLS_KEY_FILE": ""},
		"ca_missing":     {"HYBRID_MTLS_CA_FILE": ""},
		"cert_garbage":   {"HYBRID_MTLS_CERT_FILE": garbage},
		"ca_garbage":     {"HYBRID_MTLS_CA_FILE": garbage},
		"key_mismatched": {"HYBRID_MTLS_KEY_FILE": mismatched},
	} {
		t.Run(name, func(t *testing.T) {
			env := map[string]string{}
			for k, v := range base {
				env[k] = v
			}
			for k, v := range change {
				env[k] = v
			}
			cfg, err := loadHybridWorkerConfig(getter(env))
			if err == nil {
				_, err = newHybridWorker(cfg)
			}
			if err == nil {
				t.Fatal("started without a valid mTLS identity")
			}
			if strings.HasSuffix(name, "garbage") || name == "key_mismatched" {
				if !errors.Is(err, hybrid.ErrMTLSRequired) {
					t.Fatalf("not refused as mTLS: %v", err)
				}
			}
		})
	}
	if hits.Load() != 0 {
		t.Fatal("a request was sent without a valid mTLS identity")
	}
	// The complete identity composes, still without sending anything; probes are the only routes.
	cfg, err := loadHybridWorkerConfig(getter(base))
	if err != nil {
		t.Fatal(err)
	}
	w, err := newHybridWorker(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer w.journal.Close()
	h := w.probeHandler()
	for path, want := range map[string]int{"/healthz": 200, "/readyz": 200, "/metrics": 200, "/v1/hybrid/work-pull": 404, "/v1/evaluations": 404} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != want {
			t.Fatalf("%s = %d, want %d", path, rec.Code, want)
		}
	}
	if hits.Load() != 0 {
		t.Fatal("composition sent a request")
	}
}

// ---- NT6 follow-up: the executor's result against NT7's real decoder and bound ----

type sizeReporter struct{ body []byte }

func (r *sizeReporter) Report(_ context.Context, _ string, b []byte) error {
	r.body = append([]byte(nil), b...)
	return nil
}

// TestHybridResultFitsRouteBound: the executor's bound is NT7's, and the one result it sends
// (failed invalid_item) is accepted by NT7's strict decoder.
func TestHybridResultFitsRouteBound(t *testing.T) {
	if executor.MaxResultBytes != hybridgov.MaxResultBody {
		t.Fatalf("executor bound %d drifted from NT7 MaxResultBody %d", executor.MaxResultBytes, hybridgov.MaxResultBody)
	}
	j, err := executor.OpenJournal(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	rep := &sizeReporter{}
	x, err := executor.New(executor.Config{TenantID: "01910000-0000-7000-8000-000000000001", DataplaneID: "dp-eu-1", Reporter: rep, Journal: j})
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(time.Hour)
	item := hybrid.WorkItem{ID: "01910000-0000-8000-8000-000000000009", Capability: "crm.contacts.lookup", Environment: "hybrid-dp", ExpiresAt: &exp}
	if err = x.Execute(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	in, err := hybridgov.DecodeResult(rep.body)
	if err != nil {
		t.Fatalf("NT7 decoder refused the executor's result: %v", err)
	}
	if in.Outcome != hybridgov.OutcomeFailed || in.FailureReason != "invalid_item" || len(in.Scores) != 0 || in.ItemID != item.ID {
		t.Fatalf("result %+v", in)
	}
}
