package eventsub

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/netutil"
	"github.com/lib/pq"
)

const (
	unitTenantA = "01999999-0000-7000-8000-0000000001a1"
	unitTenantB = "01999999-0000-7000-8000-0000000001b1"
	lambdaHost  = "abcdefghij0123456789abcdefghij01.lambda-url.us-east-1.on.aws"
)

func allowList(t *testing.T, allowHTTP bool, hosts ...string) *netutil.AllowList {
	t.Helper()
	egress, err := netutil.New(netutil.Config{AllowedHosts: hosts, AllowHTTP: allowHTTP})
	if err != nil {
		t.Fatal(err)
	}
	return egress
}

func padded(prefix string, total int) string { return prefix + strings.Repeat("a", total-len(prefix)) }

// TestValidEndpoint (F3): endpoint rules on top of netutil's Permit. AllowHTTP is on so the
// https rule shown is ValidEndpoint's own.
func TestValidEndpoint(t *testing.T) {
	egress := allowList(t, true, "hooks.example.com:443", "hooks.example.com:8443", lambdaHost+":443")
	for _, raw := range []string{
		"https://hooks.example.com/ent/events",
		"https://hooks.example.com:8443/x",
		"https://hooks.example.com/ent/agent-governance-platform-events",
		"https://hooks.example.com/t/0199aaaa-0000-7000-8000-000000000001",
		padded("https://hooks.example.com/", 2048),
		// the token rule runs on the path only; an allow-listed AWS Lambda
		// function URL is accepted although its id label is a mixed 32-character run.
		"https://" + lambdaHost + "/",
	} {
		if !ValidEndpoint(egress, raw) {
			t.Errorf("ValidEndpoint(%.80q) = false, want true", raw)
		}
	}
	for _, raw := range []string{
		"http://hooks.example.com:443/x",
		"https://hooks.example.com/x?sig=abc",
		"https://hooks.example.com/x#f",
		"https://hooks.example.com/a@b",
		"https://hooks.example.com/services/T0AAAAAAA/B0BBBBBBB/abcdefgh12345678ABCDEFGH",
		"https://user@hooks.example.com/x",
		"https://hooks.example.com/secret-path",
		"https://other.example.com/x",
		"https://10.0.0.1/x",
		"https://169.254.169.254/latest",
		"https://localhost/x",
		padded("https://hooks.example.com/", 2049),
	} {
		if ValidEndpoint(egress, raw) {
			t.Errorf("ValidEndpoint(%.80q) = true, want false", raw)
		}
	}
	if ValidEndpoint(nil, "https://hooks.example.com/ent/events") {
		t.Error("a nil allow-list admitted an endpoint")
	}
}

// TestSecretRefNamespace (F5): every reference lands in the tenant's own namespace.
func TestSecretRefNamespace(t *testing.T) {
	prefixA := "tenants/" + unitTenantA + "/event-subscriptions/"
	ref, ok := SecretRef(unitTenantA, "hooks-signing")
	if !ok || ref != prefixA+"hooks-signing" {
		t.Fatalf("SecretRef = %q, %v", ref, ok)
	}
	if _, ok := SecretRef(unitTenantA, strings.Repeat("a", 63)); !ok {
		t.Error("a 63-character name was refused")
	}
	for _, name := range []string{"", "Hooks", "a/b", "../x", "a..b", ".x", strings.Repeat("a", 64), "my-secret", "api-token"} {
		if got, ok := SecretRef(unitTenantA, name); ok {
			t.Errorf("SecretRef(A, %q) = %q, true; want false", name, got)
		}
	}
	if got, ok := SecretRef("not-a-uuid", "hooks-signing"); ok {
		t.Errorf("SecretRef(not-a-uuid) = %q, true", got)
	}
	if !ValidSecretRef(unitTenantA, ref) {
		t.Error("ValidSecretRef refused the tenant's own reference")
	}
	for _, c := range []struct{ tenant, ref string }{
		{unitTenantB, ref},
		{unitTenantA, "database-url"},
		{unitTenantA, prefixA + "x/y"},
		{unitTenantA, prefixA + ".."},
	} {
		if ValidSecretRef(c.tenant, c.ref) {
			t.Errorf("ValidSecretRef(%s, %q) = true", c.tenant, c.ref)
		}
	}
}

func strp(s string) *string { return &s }

func listp(v ...string) *[]string { return &v }

func distinctTypes(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("platform.kill.t%d", i)
	}
	return out
}

// TestValidateCreateInput (F13): presence, format, type list, secret name and endpoint, in order.
func TestValidateCreateInput(t *testing.T) {
	egress := allowList(t, false, "hooks.example.com:443")
	valid := func() CreateInput {
		return CreateInput{EventTypes: listp("platform.kill.engaged"), Endpoint: strp("https://hooks.example.com/ent"), SecretRef: strp("hooks-signing")}
	}
	for name, mutate := range map[string]func(*CreateInput){
		"no event_types": func(in *CreateInput) { in.EventTypes = nil },
		"no endpoint":    func(in *CreateInput) { in.Endpoint = nil },
		"no secret_ref":  func(in *CreateInput) { in.SecretRef = nil },
		"format ocsf":    func(in *CreateInput) { in.Format = strp("ocsf") },
	} {
		in := valid()
		mutate(&in)
		if _, err := validateCreate(unitTenantA, egress, in); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
	for _, types := range [][]string{
		{},
		distinctTypes(33),
		{"platform.kill.engaged", "platform.kill.engaged"},
		{"kill.engaged"},
		{"platform.kill"},
		{"platform.Kill.engaged"},
		{"platform.kill.*"},
		{"platform.a.b.c.d.e.f.g"},
	} {
		in := valid()
		in.EventTypes = &types
		if _, err := validateCreate(unitTenantA, egress, in); !errors.Is(err, ErrInvalid) {
			t.Errorf("types %v: err = %v, want ErrInvalid", types, err)
		}
	}
	for _, types := range [][]string{distinctTypes(32), {"platform.a.b.c.d.e.f"}} {
		in := valid()
		in.EventTypes = &types
		if _, err := validateCreate(unitTenantA, egress, in); err != nil {
			t.Errorf("types %d (%s...): %v", len(types), types[0], err)
		}
	}

	in := valid()
	got, err := validateCreate(unitTenantA, egress, in)
	if err != nil {
		t.Fatal(err)
	}
	if got.Format != FormatCloudEvents || got.Endpoint != "https://hooks.example.com/ent" ||
		got.SecretRef != "tenants/"+unitTenantA+"/event-subscriptions/hooks-signing" || len(got.EventTypes) != 1 {
		t.Fatalf("valid case: %+v", got)
	}
	(*in.EventTypes)[0] = "platform.changed.after"
	if got.EventTypes[0] != "platform.kill.engaged" {
		t.Fatal("event types were not cloned")
	}

	in = valid()
	in.Endpoint = strp("https://other.example.com/x")
	if _, err := validateCreate(unitTenantA, egress, in); !errors.Is(err, ErrEndpointNotAllowed) || !errors.Is(err, ErrInvalid) {
		t.Fatalf("unlisted endpoint: err = %v", err)
	}
	in = valid()
	in.SecretRef = strp("Bad/Name")
	if _, err := validateCreate(unitTenantA, egress, in); !errors.Is(err, ErrInvalid) || errors.Is(err, ErrEndpointNotAllowed) {
		t.Fatalf("bad secret name: err = %v", err)
	}
}

// TestEventSubscriptionPermitted (F2): writes need entitlement.manage, reads it or audit.read.
func TestEventSubscriptionPermitted(t *testing.T) {
	for _, c := range []struct {
		role        string
		read, write bool
	}{
		{"admin", true, true},
		{"auditor", true, false},
		{"operator", false, false},
		{"agent-owner", false, false},
		{"reviewer", false, false},
		{"adjudicator", false, false},
		{"security-lead", false, false},
		{"change-approver", false, false},
		{"no-such-role", false, false},
	} {
		if got := permitted(c.role, false); got != c.read {
			t.Errorf("%s read = %v, want %v", c.role, got, c.read)
		}
		if got := permitted(c.role, true); got != c.write {
			t.Errorf("%s write = %v, want %v", c.role, got, c.write)
		}
	}
}

// TestStoreErrMapping (F6): the cap's SQLSTATE is a named 429, never an anonymous 503.
func TestStoreErrMapping(t *testing.T) {
	for _, c := range []struct {
		in   error
		want error
	}{
		{&pq.Error{Code: "54000"}, ErrLimit},
		{&pq.Error{Code: "23505"}, ErrConflict},
		{&pq.Error{Code: "23514"}, ErrInvalid},
		{&pq.Error{Code: "42501"}, ErrUnavailable},
		{errors.New("x"), ErrUnavailable},
		{ErrLimit, ErrLimit},
	} {
		if got := storeErr(c.in); !errors.Is(got, c.want) {
			t.Errorf("storeErr(%v) = %v, want %v", c.in, got, c.want)
		}
	}
	if status, code := StatusOf(ErrLimit); status != 429 || code != "ERROR_CODE_V1_RESOURCE_EXHAUSTED" {
		t.Errorf("StatusOf(ErrLimit) = %d %s", status, code)
	}
	if status, code := StatusOf(ErrEndpointNotAllowed); status != 400 || code != "ERROR_CODE_V1_INVALID_ARGUMENT" {
		t.Errorf("StatusOf(ErrEndpointNotAllowed) = %d %s", status, code)
	}
}
