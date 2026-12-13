package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/policy/injection"
	"github.com/pingalert/agent-guard/internal/shared/svidauth"
	"github.com/pingalert/agent-guard/internal/shared/svidauth/testsvid"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
)

// mtlsClassifyServer is a fake control-api service listener over real generated certificates: it
// requires a client X.509-SVID of the trust domain's CA with exactly clientID, serves the classify
// route, and records what it saw of each authenticated request.
type mtlsClassifyServer struct {
	URL string

	mu      sync.Mutex
	peers   [][]string
	tls     []uint16
	tenants []string
	logs    strings.Builder // the server's own TLS handshake error log: why a negative case was refused
}

// Write collects http.Server.ErrorLog output.
func (s *mtlsClassifyServer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.logs.Write(p)
}

// wantRefusedBecause waits for the server's handshake log to name the reason (the client error is
// deliberately opaque) and checks the shared context is still live, so a negative case cannot
// pass because the context expired or because it failed at a different layer.
func (s *mtlsClassifyServer) wantRefusedBecause(t *testing.T, ctx context.Context, reason string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		s.mu.Lock()
		log := s.logs.String()
		s.mu.Unlock()
		if strings.Contains(log, reason) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("server handshake log does not name %q:\n%s", reason, log)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := ctx.Err(); err != nil {
		t.Fatalf("shared context ended before the case finished: %v", err)
	}
}

func startMTLSClassifyServer(t *testing.T, ca *testsvid.CA, serverID, clientID string) *mtlsClassifyServer {
	t.Helper()
	leaf, err := ca.Mint(testsvid.Leaf{ID: serverID})
	if err != nil {
		t.Fatal(err)
	}
	svid, err := leaf.SVID()
	if err != nil {
		t.Fatal(err)
	}
	src := testsvid.NewSource(svid, ca)
	id, err := spiffeid.FromString(clientID)
	if err != nil {
		t.Fatal(err)
	}
	cfg := tlsconfig.MTLSServerConfig(src, src, tlsconfig.AuthorizeID(id))
	cfg.MinVersion = tls.VersionTLS13
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := &mtlsClassifyServer{URL: "https://" + ln.Addr().String()}
	srv := &http.Server{ErrorLog: log.New(s, "", 0), ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != toolgw.InjectionClassifyPath || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.NotFound(w, r)
			return
		}
		var uris []string
		for _, u := range r.TLS.PeerCertificates[0].URIs {
			uris = append(uris, u.String())
		}
		s.mu.Lock()
		s.peers, s.tls, s.tenants = append(s.peers, uris), append(s.tls, r.TLS.Version), append(s.tenants, r.Header.Get("X-Ent-Service-Tenant"))
		s.mu.Unlock()
		var body struct {
			Segments []string `json:"segments"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Header.Get("X-Ent-Service-Tenant") == "" {
			w.WriteHeader(http.StatusUnauthorized) // the probe: no tenant
			return
		}
		scores := make([]int, len(body.Segments))
		for i := range scores {
			scores[i] = 40 + i
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"model": "classifier-small", "prompt_version": injection.ModelPromptVersion, "scores": scores})
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return s
}

func (s *mtlsClassifyServer) seen() (peers [][]string, versions []uint16, tenants []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.peers), slices.Clone(s.tls), slices.Clone(s.tenants)
}

// TestInjectionMTLSClassifyRealCertificates (S3): the classify client of the production
// path (injectionMTLSClient + serviceTenantHeader + toolgw.ClassifierClient) against a server that
// verifies client certificates, over a generated CA and X.509-SVIDs. It proves what the fakes could
// not: the handshake succeeds with tool-gw's own SVID under TLS 1.3 and the pinned server ID, the
// server sees exactly that identity and the call's tenant header, and the call fails closed for a
// server with another ID, a client SVID the server's CA did not sign, a client with no SVID yet, and
// a client that presents no certificate at all.
func TestInjectionMTLSClassifyRealCertificates(t *testing.T) {
	const td = "local.agent-guard.invalid"
	serverID := "spiffe://" + td + "/ns/platform/sa/control-api"
	clientID := "spiffe://" + td + "/ns/platform/sa/tool-gw"
	ca, err := testsvid.NewCA(td)
	if err != nil {
		t.Fatal(err)
	}
	clientSource := func(t *testing.T, signer *testsvid.CA, id string, trusted ...*testsvid.CA) *svidauth.LazySource {
		t.Helper()
		leaf, err := signer.Mint(testsvid.Leaf{ID: id})
		if err != nil {
			t.Fatal(err)
		}
		svid, err := leaf.SVID()
		if err != nil {
			t.Fatal(err)
		}
		src := &svidauth.LazySource{}
		both := testsvid.NewSource(svid, trusted...)
		src.Set(both, both)
		return src
	}
	pinned, err := spiffeid.FromString(serverID)
	if err != nil {
		t.Fatal(err)
	}
	classifier := func(url string, src *svidauth.LazySource, server spiffeid.ID) toolgw.ClassifierClient {
		return toolgw.ClassifierClient{URL: url + toolgw.InjectionClassifyPath, Client: injectionMTLSClient(src, server), Header: serviceTenantHeader}
	}
	ctx, err := tenancy.WithTenant(context.Background(), injectionTenant)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	t.Run("handshake with the SVID, the pinned server and TLS 1.3", func(t *testing.T) {
		server := startMTLSClassifyServer(t, ca, serverID, clientID)
		c := classifier(server.URL, clientSource(t, ca, clientID, ca), pinned)
		if err := c.Probe(ctx); err != nil {
			t.Fatalf("probe: %v", err)
		}
		scores, err := c.Score(ctx, []string{"first", "second"})
		if err != nil || len(scores) != 2 || scores[0] != 0.40 || scores[1] != 0.41 {
			t.Fatalf("scores %v err %v", scores, err)
		}
		peers, versions, tenants := server.seen()
		if len(peers) != 2 || !slices.Equal(peers[1], []string{clientID}) || versions[1] != tls.VersionTLS13 || tenants[0] != "" || tenants[1] != injectionTenant {
			t.Fatalf("server saw peers %v versions %v tenants %v", peers, versions, tenants)
		}
		// toolgw's boot probe over the same client answers: the 401 of the missing tenant is a reachable route.
		if _, err := probeInjectionModel(c, 2*time.Second); err != nil {
			t.Fatalf("boot probe: %v", err)
		}
	})
	t.Run("another server ID is refused", func(t *testing.T) {
		server := startMTLSClassifyServer(t, ca, "spiffe://"+td+"/ns/platform/sa/imposter", clientID)
		c := classifier(server.URL, clientSource(t, ca, clientID, ca), pinned)
		if _, err := c.Score(ctx, []string{"x"}); err == nil {
			t.Fatal("scored through a server with another SPIFFE ID")
		}
		if c.Probe(ctx) == nil {
			t.Fatal("probe reached a server with another SPIFFE ID")
		}
		server.wantRefusedBecause(t, ctx, "remote error: tls: bad certificate")
		if peers, _, _ := server.seen(); len(peers) != 0 {
			t.Fatalf("a request got through: %v", peers)
		}
	})
	t.Run("a client SVID of another CA is refused", func(t *testing.T) {
		other, err := testsvid.NewCA(td)
		if err != nil {
			t.Fatal(err)
		}
		server := startMTLSClassifyServer(t, ca, serverID, clientID)
		c := classifier(server.URL, clientSource(t, other, clientID, ca), pinned)
		if _, err := c.Score(ctx, []string{"x"}); err == nil {
			t.Fatal("scored with an SVID the server's CA did not sign")
		}
		server.wantRefusedBecause(t, ctx, "certificate signed by unknown authority")
		if peers, _, _ := server.seen(); len(peers) != 0 {
			t.Fatalf("a request got through: %v", peers)
		}
	})
	t.Run("another workload's SVID is refused", func(t *testing.T) {
		server := startMTLSClassifyServer(t, ca, serverID, clientID)
		c := classifier(server.URL, clientSource(t, ca, "spiffe://"+td+"/ns/platform/sa/worker-temporal", ca), pinned)
		if _, err := c.Score(ctx, []string{"x"}); err == nil {
			t.Fatal("scored with another workload's SVID")
		}
		server.wantRefusedBecause(t, ctx, "unexpected ID")
		if peers, _, _ := server.seen(); len(peers) != 0 {
			t.Fatalf("a request got through: %v", peers)
		}
	})
	t.Run("no SVID yet fails closed", func(t *testing.T) {
		server := startMTLSClassifyServer(t, ca, serverID, clientID)
		c := classifier(server.URL, &svidauth.LazySource{}, pinned)
		if _, err := c.Score(ctx, []string{"x"}); err == nil || c.Probe(ctx) == nil {
			t.Fatal("scored before the Workload API delivered an SVID")
		}
		server.wantRefusedBecause(t, ctx, "remote error: tls: bad certificate")
	})
	t.Run("a client with no certificate is refused", func(t *testing.T) {
		server := startMTLSClassifyServer(t, ca, serverID, clientID)
		pool := x509.NewCertPool()
		pool.AddCert(ca.Cert)
		bare := toolgw.ClassifierClient{URL: server.URL + toolgw.InjectionClassifyPath,
			Client: injectionHTTPClient(&tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, InsecureSkipVerify: true}), // #nosec G402 -- the test client skips server verification to prove the server's own client-certificate rule
			Header: serviceTenantHeader}
		if _, err := bare.Score(ctx, []string{"x"}); err == nil {
			t.Fatal("the server served a client without a certificate")
		}
		server.wantRefusedBecause(t, ctx, "client didn't provide a certificate")
		if peers, _, _ := server.seen(); len(peers) != 0 {
			t.Fatalf("a request got through: %v", peers)
		}
	})
	t.Run("a closed port is unreachable", func(t *testing.T) {
		c := classifier("https://127.0.0.1:1", clientSource(t, ca, clientID, ca), pinned)
		if c.Probe(ctx) == nil {
			t.Fatal("probe reached a closed port")
		}
	})
}
