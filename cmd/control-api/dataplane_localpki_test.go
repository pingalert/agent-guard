package main

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/hybrid"
	"github.com/pingalert/agent-guard/internal/exec/hybrid/localpki"
	"github.com/pingalert/agent-guard/internal/shared/entitlement"
)

// TestLocalPKIPassesTheDataplaneListener: the set scripts/local/demokeys hybrid mints
// is what the real data-plane listener takes, through the composition's own path (config load,
// newDataplaneServer, dataplaneMux and its guard), from the real data-plane client
// (hybrid.NewMTLSClient, as the hybrid worker and tool-gw build it). The request reaches the
// handler as the certificate's tenant and data plane; the data plane certificate of another set
// is refused at the handshake.
func TestLocalPKIPassesTheDataplaneListener(t *testing.T) {
	const dp, td = "acme-eu-west-1", "hybrid.local.agent-guard.invalid" // td: demokeys hybrid's default trust domain
	cfg := localpki.Config{TrustDomain: td, TenantID: tenantA, DataplaneID: dp, ControlHost: "control-api", Now: time.Now()}
	set, err := localpki.Mint(cfg)
	if err != nil {
		t.Fatal(err)
	}
	other, err := localpki.Mint(cfg)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	// The listener address must name a port (validListenAddr): take a free one.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	env := map[string]string{
		"CONTROL_API_DATAPLANE_ADDR":            ln.Addr().String(),
		"CONTROL_API_DATAPLANE_CA_FILE":         write("ca.pem", set.CACert),
		"CONTROL_API_DATAPLANE_CERT_FILE":       write("control.pem", set.ControlCert),
		"CONTROL_API_DATAPLANE_KEY_FILE":        write("control-key.pem", set.ControlKey),
		"CONTROL_API_DATAPLANE_REVOCATION_FILE": write("revocations.json", []byte(revocationJSON(time.Now(), nil, nil))),
		"CONTROL_API_DATAPLANE_TRUST_DOMAIN":    td,
	}
	dpCfg, err := loadDataplaneConfig(func(name string) string { return env[name] })
	if err != nil {
		t.Fatalf("loadDataplaneConfig: %v", err)
	}
	prev := dataplaneInventory
	dataplaneInventory = []inventoryEntry{{Constructor: "test.dataplane", Plane: planeDataplane, Packs: packs(packAgpHybrid), Routes: []string{dpTestRoute}}}
	t.Cleanup(func() { dataplaneInventory = prev })
	db, ents := fakeEntDB(t)
	ents.set(tenantA, string(packAgpHybrid), "enabled")
	guard := dataplaneGuard{td: dpCfg.trustDomain, revoked: newRevocationList(dpCfg.revocationFile, dpCfg.revocationAge, nil),
		ents: entitlement.NewPostgres(db, nil, nil, allInstall()), refusals: newCompositionMetrics().dpRefusals}
	echo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := dataplaneFrom(r.Context())
		_, _ = fmt.Fprintf(w, "%s|%s", id.TenantID, id.DataplaneID)
	})
	srv, err := newDataplaneServer(&deps{cfg: config{dataplane: dpCfg}}, guard, dataplaneMux(guard, map[string]http.Handler{"test.dataplane": echo}))
	if err != nil {
		t.Fatalf("newDataplaneServer: %v", err)
	}
	srv.ErrorLog = log.New(io.Discard, "", 0)
	if srv.Addr != ln.Addr().String() {
		t.Fatalf("server address %q, configured %q", srv.Addr, ln.Addr())
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	target := "https://" + ln.Addr().String() + "/v1/hybrid/test/" + tenantA + "/" + dp
	post := func(cert hybrid.ClientCertificate) (int, string, error) {
		client, err := hybrid.NewMTLSClient(cert, 5*time.Second)
		if err != nil {
			return 0, "", err
		}
		resp, err := client.Post(target, "application/json", strings.NewReader(`{}`))
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body), nil
	}
	code, body, err := post(hybrid.ClientCertificate{CACert: set.CACert, Cert: set.DataplaneCert, Key: set.DataplaneKey})
	if err != nil || code != http.StatusOK || body != tenantA+"|"+dp {
		t.Fatalf("the minted data plane: %d %q %v", code, body, err)
	}
	if _, _, err = post(hybrid.ClientCertificate{CACert: set.CACert, Cert: other.DataplaneCert, Key: other.DataplaneKey}); err == nil {
		t.Fatal("another set's data plane certificate completed the handshake")
	}
	if _, _, err = post(hybrid.ClientCertificate{CACert: other.CACert, Cert: set.DataplaneCert, Key: set.DataplaneKey}); err == nil {
		t.Fatal("the client trusted another set's authority")
	}
	block, _ := pem.Decode(set.DataplaneCert)
	if block == nil {
		t.Fatal("no data plane certificate block")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := certIdentity(leaf, dpCfg.trustDomain); err != nil || id.TenantID != tenantA || id.DataplaneID != dp {
		t.Fatalf("certIdentity = %+v %v", id, err)
	}
	if err = localpki.Check(set, cfg, time.Now()); err != nil {
		t.Fatalf("Check refused the set the listener took: %v", err)
	}
}
