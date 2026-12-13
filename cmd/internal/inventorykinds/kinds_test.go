package inventorykinds

// Builders lists the vendor kinds the edition seam (Allowed) admits and builds each through the vendor
// package with the registry runtime; and no production file of the vendor connectors or this package replaces the
// guarded client's dialer or resolver, or its transport outside the recorded mode.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/modules/governance/shadow"
	"github.com/pingalert/agent-guard/internal/shared/edition"
	"github.com/pingalert/agent-guard/internal/shared/netutil"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

const (
	testTenant      = "01999999-0000-7000-8000-0000000000a1"
	testHost        = "agent-registry-control.us-east-1.api.aws"
	googleHost      = "agentregistry.googleapis.com"
	googleTokenHost = "oauth2.googleapis.com"
)

// licensedAllowed is Allowed over a development licence carrying every feature.
func licensedAllowed(t *testing.T) func(string) bool {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	nb := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	raw, err := edition.Sign(edition.Licence{LicenceID: id, Licensee: "inventorykinds tests", Edition: edition.EditionDevelopment,
		Features: edition.Ascending(edition.Features), NotBefore: nb, ExpiresAt: nb.Add(24 * time.Hour)}, key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	lf, kf := filepath.Join(dir, "licence.json"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(lf, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kf, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	st := edition.Load(edition.LoadOptions{LicenceFile: lf, DevKeyFile: kf, AllowDevKey: true})
	if !st.Enabled(edition.InventoryCrossVendor) {
		t.Fatalf("test licence: %s %s", st.Status(), st.Reason())
	}
	return Allowed(st)
}

// TestCrossVendorKindsNeedLicence (I-11): the cross-vendor kinds are admitted only when the state enables
// inventory.cross_vendor; a nil state and the open-source edition refuse them; every other kind is always admitted.
func TestCrossVendorKindsNeedLicence(t *testing.T) {
	on := licensedAllowed(t)
	for _, k := range []string{shadow.KindAWSAgentRegistry, shadow.KindGoogleAgentRegistry} {
		if !on(k) {
			t.Fatalf("licensed refuses %s", k)
		}
		if Allowed(nil)(k) || Allowed(edition.OSS())(k) {
			t.Fatalf("nil or OSS admits %s", k)
		}
	}
	for _, off := range []func(string) bool{Allowed(nil), Allowed(edition.OSS()), on} {
		if !off("http_inventory") || !off("anything_else") {
			t.Fatal("a non-vendor kind is refused")
		}
	}
	if got := Builders(Allowed(edition.OSS()), Options{}); len(got) != 0 {
		t.Fatalf("OSS builds %+v", got)
	}
}

func awsRow(t *testing.T) shadow.ConnectorConfig {
	t.Helper()
	ref, ok := shadow.AuthRef(testTenant, "aws-registry")
	if !ok {
		t.Fatal("auth ref")
	}
	return shadow.ConnectorConfig{ID: "01999999-0000-7000-8000-0000000003a1", Kind: shadow.KindAWSAgentRegistry, Name: "AWS agents", Enabled: true,
		Config: shadow.ConnectorSettings{Endpoint: "https://" + testHost, Region: "us-east-1"}, AuthRef: ref}
}

func egress(t *testing.T) *netutil.AllowList {
	t.Helper()
	a, err := netutil.New(netutil.Config{AllowedHosts: []string{testHost + ":443", googleHost + ":443", googleTokenHost + ":443"}})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func googleRow(t *testing.T) shadow.ConnectorConfig {
	t.Helper()
	ref, ok := shadow.AuthRef(testTenant, "google-registry")
	if !ok {
		t.Fatal("auth ref")
	}
	return shadow.ConnectorConfig{ID: "01999999-0000-7000-8000-0000000003b1", Kind: shadow.KindGoogleAgentRegistry, Name: "Google agents", Enabled: true,
		Config: shadow.ConnectorSettings{Endpoint: "https://" + googleHost, Project: "acme-demo", Location: "us-central1"}, AuthRef: ref}
}

func kindsOf(got []shadow.KindBuilder) string {
	var kinds []string
	for _, b := range got {
		if b.Build == nil {
			kinds = append(kinds, b.Kind+"(no build)")
			continue
		}
		kinds = append(kinds, b.Kind)
	}
	return strings.Join(kinds, ",")
}

// TestBuildersHonourAllowed: nil admits none; an allow-all seam and a licensed Allowed admit aws_agent_registry and
// google_agent_registry; a seam refusing one kind gives the other only. A listed builder builds the row through the
// registry's own Build, and in recorded mode pulls the embedded pages without a credential.
func TestBuildersHonourAllowed(t *testing.T) {
	allowed := licensedAllowed(t)
	both := shadow.KindAWSAgentRegistry + "," + shadow.KindGoogleAgentRegistry
	if got := Builders(nil, Options{}); len(got) != 0 {
		t.Fatalf("nil allowed: %v", got)
	}
	if got := Builders(func(string) bool { return true }, Options{}); kindsOf(got) != both {
		t.Fatalf("allow-all: %s", kindsOf(got))
	}
	var asked []string
	got := Builders(func(kind string) bool { asked = append(asked, kind); return allowed(kind) }, Options{})
	if kindsOf(got) != both {
		t.Fatalf("licensed Allowed: %s", kindsOf(got))
	}
	if strings.Join(asked, ",") != both {
		t.Fatalf("the seam was asked %v", asked)
	}
	if got := Builders(func(kind string) bool { return kind != shadow.KindGoogleAgentRegistry }, Options{}); kindsOf(got) != shadow.KindAWSAgentRegistry {
		t.Fatalf("a seam refusing google: %s", kindsOf(got))
	}
	if got := Builders(func(kind string) bool { return kind != shadow.KindAWSAgentRegistry }, Options{}); kindsOf(got) != shadow.KindGoogleAgentRegistry {
		t.Fatalf("a seam refusing aws: %s", kindsOf(got))
	}
	if !allowed(shadow.KindAWSAgentRegistry) || !allowed(shadow.KindGoogleAgentRegistry) {
		t.Fatal("a licensed Allowed admits every kind")
	}

	row := awsRow(t)
	live := Builders(allowed, Options{})
	c, err := row.Build(testTenant, shadow.RegistryRuntime{Egress: egress(t), Secrets: secrets.NewLocalStub(nil), Kinds: live})
	if err != nil || c.Descriptor().Kind != shadow.KindAWSAgentRegistry || c.Descriptor().Endpoint != "https://"+testHost ||
		c.Descriptor().AuthRef != row.AuthRef || c.Descriptor().ID != row.ID {
		t.Fatalf("built %v %v", c, err)
	}
	if _, err := c.Pull(context.Background()); !errors.Is(err, shadow.ErrAuthenticationRequired) {
		t.Fatalf("live pull without a credential: %v", err)
	}
	if _, err := row.Build(testTenant, shadow.RegistryRuntime{Egress: egress(t), Secrets: secrets.NewLocalStub(nil)}); !errors.Is(err, shadow.ErrInvalid) {
		t.Fatalf("no kinds listed: %v", err)
	}
	recorded := Builders(allowed, Options{Recorded: true})
	c, err = row.Build(testTenant, shadow.RegistryRuntime{Egress: egress(t), Kinds: recorded})
	if err != nil {
		t.Fatal(err)
	}
	feed, err := c.Pull(context.Background())
	if err != nil || feed.Transport != shadow.TransportRecorded {
		t.Fatalf("recorded pull %+v %v", feed, err)
	}
	norm, err := c.Normalize(feed)
	if err != nil || len(norm.Observations) != 4 || len(norm.Quarantined) != 1 {
		t.Fatalf("recorded normalize %+v %v", norm, err)
	}

	// The Google row: built live (no credential: ErrAuthenticationRequired before any network) and recorded.
	grow := googleRow(t)
	g, err := grow.Build(testTenant, shadow.RegistryRuntime{Egress: egress(t), Secrets: secrets.NewLocalStub(nil), Kinds: live})
	if err != nil || g.Descriptor().Kind != shadow.KindGoogleAgentRegistry || g.Descriptor().Endpoint != "https://"+googleHost ||
		g.Descriptor().AuthRef != grow.AuthRef || g.Descriptor().ID != grow.ID || !g.Descriptor().ObserveOnly {
		t.Fatalf("google built %v %v", g, err)
	}
	if _, err := g.Pull(context.Background()); !errors.Is(err, shadow.ErrAuthenticationRequired) {
		t.Fatalf("google live pull without a credential: %v", err)
	}
	g, err = grow.Build(testTenant, shadow.RegistryRuntime{Egress: egress(t), Kinds: recorded})
	if err != nil {
		t.Fatal(err)
	}
	feed, err = g.Pull(context.Background())
	if err != nil || feed.Transport != shadow.TransportRecorded {
		t.Fatalf("google recorded pull %+v %v", feed, err)
	}
	norm, err = g.Normalize(feed)
	if err != nil || len(norm.Observations) != 3 || len(norm.Quarantined) != 1 {
		t.Fatalf("google recorded normalize %+v %v", norm, err)
	}
	for _, o := range norm.Observations {
		if o.Region != "us-central1" || o.Account != "acme-demo" {
			t.Fatalf("google observation %+v", o)
		}
	}
	// The token host off the allow-list: the row is not built (F16).
	awsOnly, err := netutil.New(netutil.Config{AllowedHosts: []string{testHost + ":443", googleHost + ":443"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := grow.Build(testTenant, shadow.RegistryRuntime{Egress: awsOnly, Secrets: secrets.NewLocalStub(nil), Kinds: live}); !errors.Is(err, shadow.ErrEgressNotAllowed) {
		t.Fatalf("google without the token host: %v", err)
	}
}

// TestBuildersNeverSetDial: in the non-test Go files of ee/inventory and cmd/internal, no shadow.GuardedClientConfig
// literal sets Dial, Resolve or Transport, no assignment sets Dial or Resolve, and Transport is assigned only the
// package's recordedTransport inside an if on Recorded: exactly once in each vendor package directory under
// ee/inventory/, and never outside ee/inventory.
func TestBuildersNeverSetDial(t *testing.T) {
	root := repoRoot(t)
	literals, outside := 0, 0
	perPackage := map[string]int{} // vendor package directory -> recorded Transport assignments
	for _, dir := range []string{"ee/inventory", "cmd/internal"} {
		goFiles(t, root, dir, func(path, slash string) {
			if strings.HasSuffix(path, "_test.go") {
				return
			}
			pkg, vendor := filepath.ToSlash(filepath.Dir(slash)), strings.HasPrefix(slash, "ee/inventory/")
			if vendor {
				perPackage[pkg] += 0
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				t.Fatalf("%s: %v", slash, err)
			}
			var stack []ast.Node
			guarded := map[string]bool{} // variables holding a GuardedClientConfig
			ast.Inspect(file, func(n ast.Node) bool {
				if n == nil {
					stack = stack[:len(stack)-1]
					return true
				}
				stack = append(stack, n)
				switch v := n.(type) {
				case *ast.CompositeLit:
					if isGuardedConfig(v.Type) {
						literals++
						for _, elt := range v.Elts {
							if kv, ok := elt.(*ast.KeyValueExpr); ok {
								if key, ok := kv.Key.(*ast.Ident); ok && (key.Name == "Dial" || key.Name == "Resolve" || key.Name == "Transport") {
									t.Errorf("%s: a GuardedClientConfig literal sets %s", slash, key.Name)
								}
							}
						}
					}
				case *ast.ValueSpec:
					if isGuardedConfig(v.Type) {
						for _, name := range v.Names {
							guarded[name.Name] = true
						}
					}
				case *ast.AssignStmt:
					for i, lhs := range v.Lhs {
						if id, ok := lhs.(*ast.Ident); ok && i < len(v.Rhs) {
							if lit, ok := v.Rhs[i].(*ast.CompositeLit); ok && isGuardedConfig(lit.Type) {
								guarded[id.Name] = true
							}
						}
						sel, ok := lhs.(*ast.SelectorExpr)
						if !ok {
							continue
						}
						switch sel.Sel.Name {
						case "Dial", "Resolve":
							t.Errorf("%s: assigns %s", slash, sel.Sel.Name)
						case "Transport":
							if x, ok := sel.X.(*ast.Ident); !ok || !guarded[x.Name] {
								continue // another type's Transport field (shadow.Feed's)
							}
							if vendor {
								perPackage[pkg]++
							} else {
								outside++
							}
							if !underRecorded(stack) || i >= len(v.Rhs) || !isRecordedTransport(v.Rhs[i]) {
								t.Errorf("%s: assigns Transport outside the recorded mode or to another transport", slash)
							}
						}
					}
				}
				return true
			})
		})
	}
	if literals == 0 || len(perPackage) == 0 {
		t.Fatalf("found %d GuardedClientConfig literals in %d vendor packages, want at least one of each", literals, len(perPackage))
	}
	for pkg, n := range perPackage {
		if n != 1 {
			t.Errorf("%s: %d recorded Transport assignments, want exactly one", pkg, n)
		}
	}
	if outside != 0 {
		t.Errorf("%d Transport assignments outside ee/inventory, want none", outside)
	}
}

func isGuardedConfig(e ast.Expr) bool {
	switch v := e.(type) {
	case *ast.SelectorExpr:
		return v.Sel.Name == "GuardedClientConfig"
	case *ast.Ident:
		return v.Name == "GuardedClientConfig"
	}
	return false
}

func underRecorded(stack []ast.Node) bool {
	for _, n := range stack {
		if s, ok := n.(*ast.IfStmt); ok {
			if sel, ok := s.Cond.(*ast.SelectorExpr); ok && sel.Sel.Name == "Recorded" {
				return true
			}
		}
	}
	return false
}

func isRecordedTransport(e ast.Expr) bool {
	lit, ok := e.(*ast.CompositeLit)
	if !ok {
		return false
	}
	id, ok := lit.Type.(*ast.Ident)
	return ok && id.Name == "recordedTransport" && len(lit.Elts) == 0
}
