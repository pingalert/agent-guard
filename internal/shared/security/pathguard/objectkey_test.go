// Package pathguard holds object-key path-traversal pen-test fixtures. It
// exercises the P0 ObjectStore key builder (object.TenantKey) by reference and
// never re-implements or edits it.
package pathguard

import (
	"encoding/json"
	"net/url"
	"os"
	"path"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/storage/object"
)

type acceptedKey struct {
	RelativeKey string `json:"relative_key"`
	WantKey     string `json:"want_key"`
}

type dotdotFixture struct {
	SchemaVersion        int           `json:"schema_version"`
	TaskID               string        `json:"task_id"`
	Description          string        `json:"description"`
	TenantID             string        `json:"tenant_id"`
	OtherTenantID        string        `json:"other_tenant_id"`
	RejectedRelativeKeys []string      `json:"rejected_relative_keys"`
	RejectedTenantIDs    []string      `json:"rejected_tenant_ids"`
	UnicodeNote          string        `json:"unicode_lookalikes_note"`
	UnicodeLookalikes    []lookalike   `json:"unicode_lookalikes"`
	Accepted             []acceptedKey `json:"accepted"`
}

type lookalike struct {
	RelativeKey string `json:"relative_key"`
	Want        string `json:"want"`
	Note        string `json:"note"`
}

func loadDotDot(t testing.TB) dotdotFixture {
	t.Helper()
	raw, err := os.ReadFile("testdata/dotdot-key.json")
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	var fx dotdotFixture
	if err := dec.Decode(&fx); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	if len(fx.UnicodeLookalikes) == 0 {
		t.Fatal("fixture has no unicode lookalike cases")
	}
	if fx.SchemaVersion != 1 || fx.TenantID == "" || fx.OtherTenantID == "" || len(fx.RejectedRelativeKeys) == 0 || len(fx.RejectedTenantIDs) == 0 || len(fx.Accepted) == 0 {
		t.Fatal("fixture is incomplete")
	}
	return fx
}

// assertContained fails unless key is a canonical key strictly under the
// tenant prefix: no empty, "." or ".." segment before or after any amount of
// percent-decoding, and no other tenant's prefix.
func assertContained(t testing.TB, fx dotdotFixture, relative, key string) {
	t.Helper()
	prefix := "tenants/" + fx.TenantID + "/"
	if !strings.HasPrefix(key, prefix) || len(key) == len(prefix) {
		t.Fatalf("TenantKey(%q) = %q escapes prefix %q", relative, key, prefix)
	}
	if path.Clean(key) != key || strings.Contains(key, "\\") || strings.ContainsRune(key, 0) {
		t.Fatalf("TenantKey(%q) = %q is not canonical", relative, key)
	}
	if strings.Contains(key, fx.OtherTenantID) {
		t.Fatalf("TenantKey(%q) = %q references another tenant", relative, key)
	}
	decoded := key
	for i := 0; i < 4; i++ {
		next, err := url.PathUnescape(decoded)
		if err != nil {
			break
		}
		decoded = next
	}
	for _, part := range strings.Split(strings.ReplaceAll(decoded, "\\", "/"), "/") {
		if part == "" || part == "." || part == ".." {
			t.Fatalf("TenantKey(%q) = %q decodes to traversal segment", relative, key)
		}
	}
}

// TestDotDotObjectKeyRejected: every traversal form in the fixture (plain,
// backslash, absolute, single/double/triple percent-encoded, NUL, malformed
// escapes) and every malformed tenant ID is rejected by the P0 key builder
// with an empty key; accepted keys land exactly under the tenant prefix.
func TestDotDotObjectKeyRejected(t *testing.T) {
	fx := loadDotDot(t)
	for _, relative := range fx.RejectedRelativeKeys {
		key, err := object.TenantKey(fx.TenantID, relative)
		if err == nil || key != "" {
			t.Fatalf("TenantKey(tenant, %q) = (%q, %v), want rejection with empty key", relative, key, err)
		}
		if strings.Contains(err.Error(), relative) && relative != "" {
			t.Fatalf("rejection for %q echoes the key: %v", relative, err)
		}
	}
	for _, tenant := range fx.RejectedTenantIDs {
		key, err := object.TenantKey(tenant, "datasets/r1.json")
		if err == nil || key != "" {
			t.Fatalf("TenantKey(%q, ...) = (%q, %v), want rejection", tenant, key, err)
		}
	}
	for _, c := range fx.Accepted {
		key, err := object.TenantKey(fx.TenantID, c.RelativeKey)
		if err != nil || key != c.WantKey {
			t.Fatalf("TenantKey(tenant, %q) = (%q, %v), want %q", c.RelativeKey, key, err, c.WantKey)
		}
		assertContained(t, fx, c.RelativeKey, key)
	}
}

// TestUnicodeLookalikeObjectKeys pins the observed P0 behaviour for Unicode
// dot/slash lookalikes: raw forms are kept byte-for-byte as literal segments
// under the tenant prefix (never normalized into "..", "/" or "\\"), and
// percent-encoded forms are rejected. No P0 change.
func TestUnicodeLookalikeObjectKeys(t *testing.T) {
	fx := loadDotDot(t)
	for _, c := range fx.UnicodeLookalikes {
		key, err := object.TenantKey(fx.TenantID, c.RelativeKey)
		switch c.Want {
		case "accepted_literal":
			if err != nil || key != "tenants/"+fx.TenantID+"/"+c.RelativeKey {
				t.Fatalf("%s: TenantKey(%q) = (%q, %v), want byte-exact literal under prefix", c.Note, c.RelativeKey, key, err)
			}
			assertContained(t, fx, c.RelativeKey, key)
		case "rejected":
			if err == nil || key != "" {
				t.Fatalf("%s: TenantKey(%q) = (%q, %v), want rejection", c.Note, c.RelativeKey, key, err)
			}
		default:
			t.Fatalf("%s: unknown want %q", c.Note, c.Want)
		}
	}
}

// TestObjectKeyCompositionStaysUnderTenantPrefix exhaustively composes up to
// three segments from traversal-shaped atoms; any key the builder accepts
// must remain contained (fail closed on every combination).
func TestObjectKeyCompositionStaysUnderTenantPrefix(t *testing.T) {
	fx := loadDotDot(t)
	atoms := []string{"a", "..", ".", "", "%2e%2e", "%2e", "%2f", "%5c", "%252e%252e", "..%2f", "\\", "..\\", "%00", "...", "a..", "%", fx.OtherTenantID}
	accepted := 0
	var compose func(prefix []string, depth int)
	compose = func(prefix []string, depth int) {
		if len(prefix) > 0 {
			relative := strings.Join(prefix, "/")
			if key, err := object.TenantKey(fx.TenantID, relative); err == nil {
				accepted++
				if strings.Contains(relative, fx.OtherTenantID) {
					// A literal segment equal to another tenant's ID is still
					// under this tenant's prefix; containment is what matters.
					if !strings.HasPrefix(key, "tenants/"+fx.TenantID+"/") {
						t.Fatalf("TenantKey(%q) = %q escapes prefix", relative, key)
					}
				} else {
					assertContained(t, fx, relative, key)
				}
			} else if key != "" {
				t.Fatalf("TenantKey(%q) returned key %q with error", relative, key)
			}
		}
		if depth == 0 {
			return
		}
		for _, atom := range atoms {
			compose(append(append([]string(nil), prefix...), atom), depth-1)
		}
	}
	compose(nil, 3)
	if accepted == 0 {
		t.Fatal("composition accepted nothing; the containment check never ran")
	}
}

func FuzzTenantKeyContained(f *testing.F) {
	fx := loadDotDot(f)
	for _, relative := range fx.RejectedRelativeKeys {
		f.Add(relative)
	}
	for _, c := range fx.Accepted {
		f.Add(c.RelativeKey)
	}
	for _, c := range fx.UnicodeLookalikes {
		f.Add(c.RelativeKey)
	}
	f.Fuzz(func(t *testing.T, relative string) {
		key, err := object.TenantKey(fx.TenantID, relative)
		if err != nil {
			if key != "" {
				t.Fatalf("TenantKey(%q) returned key with error", relative)
			}
			return
		}
		prefix := "tenants/" + fx.TenantID + "/"
		if !strings.HasPrefix(key, prefix) || path.Clean(key) != key {
			t.Fatalf("TenantKey(%q) = %q escapes or is not canonical", relative, key)
		}
		for _, part := range strings.Split(strings.TrimPrefix(key, prefix), "/") {
			if part == "" || part == "." || part == ".." {
				t.Fatalf("TenantKey(%q) = %q has traversal segment", relative, key)
			}
		}
	})
}
