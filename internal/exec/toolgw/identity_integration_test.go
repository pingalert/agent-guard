//go:build integration

package toolgw

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/wim"
	"github.com/spiffe/go-spiffe/v2/bundle/spiffebundle"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
	"github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"
)

// integration tests against a real SPIRE 1.15.3 server and agent (the
// digest-pinned images of deploy/images.lock) run locally in Docker: join_token node
// attestation, unix workload attestor, a 20s X.509-SVID entry so the agent rotates within
// the test. SVIDs are fetched through the agent's Workload API (spire-agent api fetch, run
// inside the agent container as the attested uid) and presented to the Tool Gateway:
// the current SVID executes, an expired one is rejected before execute, and a rotation
// yields a new SVID accepted while the old one expires. Containers and the network carry
// unique names and are removed by exact reference.
//
// TestSpireTopologyMaterial verifies SVID material fetched from a real cluster by
// scripts/e2e/spire_runtime.sh (SPIRE_TOPOLOGY_MATERIAL); it is skipped otherwise.

const (
	spireTenant = tenantA
	spireAgent  = agentP4
	spireSocket = "/tmp/spire-agent/public/api.sock"
)

const spireServerConf = `server {
  bind_address = "0.0.0.0"
  bind_port = "8081"
  trust_domain = "platform.local"
  data_dir = "/tmp/spire-server/data"
  socket_path = "/tmp/spire-server/private/api.sock"
  log_level = "INFO"
  ca_key_type = "ec-p256"
  ca_ttl = "24h"
  default_x509_svid_ttl = "10m"
  default_jwt_svid_ttl = "5m"
  jwt_issuer = "https://spire.platform.local"
}
plugins {
  DataStore "sql" {
    plugin_data {
      database_type = "sqlite3"
      connection_string = "/tmp/spire-server/data/datastore.sqlite3"
    }
  }
  NodeAttestor "join_token" {
    plugin_data {}
  }
  KeyManager "memory" {
    plugin_data {}
  }
}
`

const spireAgentConf = `agent {
  data_dir = "/tmp/spire-agent/data"
  log_level = "INFO"
  server_address = "spire-server"
  server_port = "8081"
  socket_path = "/tmp/spire-agent/public/api.sock"
  trust_domain = "platform.local"
  insecure_bootstrap = true
}
plugins {
  NodeAttestor "join_token" {
    plugin_data {}
  }
  KeyManager "memory" {
    plugin_data {}
  }
  WorkloadAttestor "unix" {
    plugin_data {}
  }
}
`

// localSpire is one SPIRE server + agent pair shared by the tests of this file.
type localSpire struct {
	server, agent testcontainers.Container
	bundle        *spiffebundle.Bundle
}

var (
	spireOnce sync.Once
	spireEnv  *localSpire
	spireErr  error
)

func startLocalSpire(t *testing.T) *localSpire {
	t.Helper()
	spireOnce.Do(func() { spireEnv, spireErr = bootLocalSpire() })
	if spireErr != nil {
		t.Fatalf("SPIRE 1.15.3 local run: %v", spireErr)
	}
	return spireEnv
}

// TestMain terminates the shared SPIRE containers after the package's tests.
func TestMain(m *testing.M) {
	code := m.Run()
	if spireEnv != nil {
		ctx := context.Background()
		_ = spireEnv.agent.Terminate(ctx)
		_ = spireEnv.server.Terminate(ctx)
	}
	if spireNetwork != nil {
		_ = spireNetwork.Remove(context.Background())
	}
	os.Exit(code)
}

var spireNetwork *testcontainers.DockerNetwork

func bootLocalSpire() (*localSpire, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	suffix := make([]byte, 4)
	if _, err := rand.Read(suffix); err != nil {
		return nil, err
	}
	name := "p4wim-" + hex.EncodeToString(suffix)
	var err error
	if spireNetwork, err = network.New(ctx); err != nil {
		return nil, err
	}
	server, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Name: name + "-spire-server", Image: spireServerImage,
			Cmd:            []string{"-config", "/etc/spire/server.conf"},
			Files:          []testcontainers.ContainerFile{{Reader: strings.NewReader(spireServerConf), ContainerFilePath: "/etc/spire/server.conf", FileMode: 0o644}},
			Networks:       []string{spireNetwork.Name},
			NetworkAliases: map[string][]string{spireNetwork.Name: {"spire-server"}},
			WaitingFor:     wait.ForLog("Starting Server APIs").WithStartupTimeout(90 * time.Second),
		},
		Started: true,
	})
	if err != nil {
		return nil, err
	}
	env := &localSpire{server: server}
	token, err := serverCLI(ctx, server, "token", "generate", "-spiffeID", "spiffe://platform.local/node/local-agent")
	if err != nil {
		return env, err
	}
	fields := strings.Fields(token)
	if len(fields) != 2 || fields[0] != "Token:" {
		return env, errors.New("unexpected token output")
	}
	if _, err = serverCLI(ctx, server, "entry", "create", "-parentID", "spiffe://platform.local/node/local-agent",
		"-spiffeID", spiffeURI(spireTenant, spireAgent), "-selector", "unix:uid:1000", "-x509SVIDTTL", "20", "-jwtSVIDTTL", "60"); err != nil {
		return env, err
	}
	agent, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Name: name + "-spire-agent", Image: spireAgentImage,
			Cmd:        []string{"-config", "/etc/spire/agent.conf", "-joinToken", fields[1]},
			Files:      []testcontainers.ContainerFile{{Reader: strings.NewReader(spireAgentConf), ContainerFilePath: "/etc/spire/agent.conf", FileMode: 0o644}},
			Networks:   []string{spireNetwork.Name},
			WaitingFor: wait.ForLog("Starting agent APIs").WithStartupTimeout(90 * time.Second),
		},
		Started: true,
	})
	if err != nil {
		return env, err
	}
	env.agent = agent
	raw, err := serverCLI(ctx, server, "bundle", "show", "-format", "spiffe")
	if err != nil {
		return env, err
	}
	if env.bundle, err = spiffebundle.Parse(platformTrustDomain, []byte(raw)); err != nil {
		return env, err
	}
	return env, nil
}

func run(ctx context.Context, c testcontainers.Container, cmd []string, opts ...tcexec.ProcessOption) (string, error) {
	code, reader, err := c.Exec(ctx, cmd, append(opts, tcexec.Multiplexed())...)
	if err != nil {
		return "", err
	}
	out, _ := io.ReadAll(reader)
	if code != 0 {
		return string(out), fmt.Errorf("exit %d: %s", code, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func serverCLI(ctx context.Context, server testcontainers.Container, args ...string) (string, error) {
	cmd := append([]string{"/opt/spire/bin/spire-server"}, args...)
	return run(ctx, server, append(cmd, "-socketPath", "/tmp/spire-server/private/api.sock"))
}

// fetchX509 fetches the workload's current X.509-SVID chain through the Workload API as
// the attested uid 1000, retrying while the agent is still syncing its entries.
func (s *localSpire) fetchX509(t *testing.T) []*x509.Certificate {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for {
		out, err := run(ctx, s.agent, []string{"/opt/spire/bin/spire-agent", "api", "fetch", "x509", "-socketPath", spireSocket, "-output", "json"}, tcexec.WithUser("1000:1000"))
		if err == nil {
			chain, perr := parseX509Fetch([]byte(out))
			if perr != nil {
				t.Fatal(perr)
			}
			return chain
		}
		select {
		case <-ctx.Done():
			t.Fatalf("no X.509-SVID from the SPIRE agent: %v", err)
		case <-time.After(time.Second):
		}
	}
}

func (s *localSpire) fetchJWT(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := run(ctx, s.agent, []string{"/opt/spire/bin/spire-agent", "api", "fetch", "jwt", "-audience", "tool-gw", "-socketPath", spireSocket, "-output", "json"}, tcexec.WithUser("1000:1000"))
	if err != nil {
		t.Fatal(err)
	}
	token, err := parseJWTFetch([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// parseX509Fetch reads `spire-agent api fetch x509 -output json` (the Multiplexed exec
// output may carry a leading log line, so the JSON object is located first).
func parseX509Fetch(raw []byte) ([]*x509.Certificate, error) {
	var doc struct {
		SVIDs []struct {
			SPIFFEID string `json:"spiffe_id"`
			X509SVID string `json:"x509_svid"`
		} `json:"svids"`
	}
	if i := bytes.IndexByte(raw, '{'); i >= 0 {
		raw = raw[i:]
	}
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&doc); err != nil || len(doc.SVIDs) != 1 {
		return nil, errors.New("unexpected x509 fetch output")
	}
	der, err := base64.StdEncoding.DecodeString(doc.SVIDs[0].X509SVID)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificates(der)
}

func parseJWTFetch(raw []byte) (string, error) {
	var doc []struct {
		SVIDs []struct {
			SVID string `json:"svid"`
		} `json:"svids"`
	}
	if i := bytes.IndexByte(raw, '['); i >= 0 {
		raw = raw[i:]
	}
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&doc); err != nil || len(doc) == 0 || len(doc[0].SVIDs) != 1 {
		return "", errors.New("unexpected jwt fetch output")
	}
	return doc[0].SVIDs[0].SVID, nil
}

// spireHarness is the identity harness verifying against the live SPIRE trust bundle.
func spireHarness(t *testing.T, environment string, bundle *spiffebundle.Bundle, clock *wimClock) *identityHarness {
	t.Helper()
	verifier, err := wim.NewVerifier(wim.Policy{Environment: environment, TrustDomain: platformTrustDomain, Audience: "tool-gw",
		Issuer: spireIssuer, MaxLifetime: wim.MaxTokenLifetime, ClockSkew: wim.DefaultClockSkew, Now: clock.Now}, bundle)
	if err != nil {
		t.Fatal(err)
	}
	return newIdentityHarness(t, verifier, true)
}

func peerCert(chain []*x509.Certificate) func(*http.Request) {
	return func(r *http.Request) { r.TLS = &tls.ConnectionState{PeerCertificates: chain} }
}

// TestSpireSVIDAcceptedAtGateway: the current X.509-SVID and JWT-SVID issued by the SPIRE
// 1.15.3 agent authenticate the agent at the Tool Gateway and the call executes.
func TestSpireSVIDAcceptedAtGateway(t *testing.T) {
	spire := startLocalSpire(t)
	chain := spire.fetchX509(t)
	if got := chain[0].URIs[0].String(); got != spiffeURI(spireTenant, spireAgent) {
		t.Fatalf("SVID SPIFFE ID = %s", got)
	}
	h := spireHarness(t, wim.EnvLocal, spire.bundle, newTestClock(time.Now()))
	if rec := invokeWith(t, h.handler, agentCall(spireAgent, "spire-accept-x509"), peerCert(chain)); rec.Code != 200 {
		t.Fatalf("current X.509-SVID: %d %s", rec.Code, rec.Body.String())
	}
	if rec := invokeWith(t, h.handler, agentCall(spireAgent, "spire-accept-jwt"), bearer(spire.fetchJWT(t))); rec.Code != 200 {
		t.Fatalf("current JWT-SVID: %d %s", rec.Code, rec.Body.String())
	}
	if h.sideEffects() != 4 {
		t.Fatalf("effects=%d", h.sideEffects())
	}
}

// TestSpireSVIDRotationAndExpiry: the agent rotates the 20s X.509-SVID at half-life; the
// rotated SVID has a new serial and later validity; while both are current both are
// accepted; once the first expires it is rejected (401, no execute) and the rotated one
// is still accepted; RotationDue flags the first at the rotation point.
func TestSpireSVIDRotationAndExpiry(t *testing.T) {
	spire := startLocalSpire(t)
	first := spire.fetchX509(t)
	deadline := time.Now().Add(60 * time.Second)
	var second []*x509.Certificate
	for time.Now().Before(deadline) {
		time.Sleep(time.Second) // bounded poll for an external process's timer (SPIRE rotation)
		next := spire.fetchX509(t)
		if next[0].SerialNumber.Cmp(first[0].SerialNumber) != 0 {
			second = next
			break
		}
	}
	if second == nil {
		t.Fatal("SPIRE agent did not rotate the SVID within 60s")
	}
	if !second[0].NotBefore.After(first[0].NotBefore) || !second[0].NotAfter.After(first[0].NotAfter) {
		t.Fatalf("rotated SVID validity [%s,%s] does not follow [%s,%s]", second[0].NotBefore, second[0].NotAfter, first[0].NotBefore, first[0].NotAfter)
	}
	// Both current: the instant the rotated SVID was issued (its NotBefore + SPIRE's 10s
	// backdate). Certificate times are truncated to whole seconds and the agent rotates exactly at
	// the half-life boundary, so the bare instant can land up to a second before first's
	// half-life and make the RotationDue check below flaky; one second of margin covers the
	// truncation and still sits far inside first's validity.
	both := second[0].NotBefore.Add(10*time.Second + time.Second)
	if !both.Before(first[0].NotAfter) {
		t.Fatalf("no overlap between rotated SVIDs: %s >= %s", both, first[0].NotAfter)
	}
	clock := newTestClock(both)
	h := spireHarness(t, wim.EnvLocal, spire.bundle, clock)
	for i, chain := range [][]*x509.Certificate{first, second} {
		if rec := invokeWith(t, h.handler, agentCall(spireAgent, fmt.Sprintf("spire-rotate-both-%d", i)), peerCert(chain)); rec.Code != 200 {
			t.Fatalf("SVID %d during overlap: %d %s", i+1, rec.Code, rec.Body.String())
		}
	}
	firstID, err := h.auth.verifier.VerifyX509(first)
	if err != nil {
		t.Fatal(err)
	}
	if !firstID.RotationDue(both) {
		t.Fatal("first SVID not due for rotation when the agent rotated it")
	}
	clock.Set(first[0].NotAfter)
	assertErrorV1(t, invokeWith(t, h.handler, agentCall(spireAgent, "spire-rotate-old"), peerCert(first)), 401, "ERROR_CODE_V1_UNAUTHENTICATED")
	if rec := invokeWith(t, h.handler, agentCall(spireAgent, "spire-rotate-new"), peerCert(second)); rec.Code != 200 {
		t.Fatalf("rotated SVID after the old one expired: %d %s", rec.Code, rec.Body.String())
	}
	if h.sideEffects() != 6 {
		t.Fatalf("effects=%d", h.sideEffects())
	}
}

// TestExpiredSVIDRejectedBeforeExecute: an expired SPIRE X.509-SVID or JWT-SVID is 401 at
// authn and one that expires between authn and execute is a 403 audited
// workload_identity_expired; nothing executes in any case.
func TestExpiredSVIDRejectedBeforeExecute(t *testing.T) {
	spire := startLocalSpire(t)
	chain := spire.fetchX509(t)
	token := spire.fetchJWT(t)
	clock := newTestClock(chain[0].NotAfter)
	h := spireHarness(t, wim.EnvLocal, spire.bundle, clock)
	assertErrorV1(t, invokeWith(t, h.handler, agentCall(spireAgent, "spire-expired-x509"), peerCert(chain)), 401, "ERROR_CODE_V1_UNAUTHENTICATED")
	clock.Set(time.Now().Add(10 * time.Minute))
	assertErrorV1(t, invokeWith(t, h.handler, agentCall(spireAgent, "spire-expired-jwt"), bearer(token)), 401, "ERROR_CODE_V1_UNAUTHENTICATED")
	if h.sideEffects() != 0 || h.delegation.calls.Load() != 0 {
		t.Fatalf("expired SVID reached the pipeline: effects=%d delegation=%d", h.sideEffects(), h.delegation.calls.Load())
	}

	clock.Set(chain[0].NotAfter.Add(-2 * time.Second))
	h.delegation.hook = func() { clock.Set(chain[0].NotAfter) }
	assertErrorV1(t, invokeWith(t, h.handler, agentCall(spireAgent, "spire-expired-race"), peerCert(chain)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if h.sideEffects() != 0 || !slices.Contains(h.recorder.outcomes(), outcomeDenied+":workload_identity_expired") {
		t.Fatalf("expiry before execute: effects=%d records=%v", h.sideEffects(), h.recorder.outcomes())
	}
}

// TestSpireTopologyMaterial verifies SVIDs fetched from a cluster by spire_runtime.sh:
// x509-1.json (expired by now), x509-2.json (rotated, current), jwt-2.json and bundle.json.
func TestSpireTopologyMaterial(t *testing.T) {
	dir := os.Getenv("SPIRE_TOPOLOGY_MATERIAL")
	if dir == "" {
		t.Skip("SPIRE_TOPOLOGY_MATERIAL not set: run through scripts/e2e/spire_runtime.sh against a cluster")
	}
	environment := os.Getenv("SPIRE_TOPOLOGY")
	read := func(name string) []byte {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	bundle, err := spiffebundle.Parse(platformTrustDomain, read("bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	first, err := parseX509Fetch(read("x509-1.json"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := parseX509Fetch(read("x509-2.json"))
	if err != nil {
		t.Fatal(err)
	}
	token, err := parseJWTFetch(read("jwt-2.json"))
	if err != nil {
		t.Fatal(err)
	}
	if first[0].SerialNumber.Cmp(second[0].SerialNumber) == 0 || !second[0].NotBefore.After(first[0].NotBefore) {
		t.Fatal("material does not show an SVID rotation")
	}
	h := spireHarness(t, environment, bundle, newTestClock(time.Now()))
	if rec := invokeWith(t, h.handler, agentCall(spireAgent, "topology-current-x509"), peerCert(second)); rec.Code != 200 {
		t.Fatalf("current rotated SVID: %d %s", rec.Code, rec.Body.String())
	}
	if rec := invokeWith(t, h.handler, agentCall(spireAgent, "topology-current-jwt"), bearer(token)); rec.Code != 200 {
		t.Fatalf("current JWT-SVID: %d %s", rec.Code, rec.Body.String())
	}
	assertErrorV1(t, invokeWith(t, h.handler, agentCall(spireAgent, "topology-expired"), peerCert(first)), 401, "ERROR_CODE_V1_UNAUTHENTICATED")
	if h.sideEffects() != 4 {
		t.Fatalf("effects=%d", h.sideEffects())
	}
}
