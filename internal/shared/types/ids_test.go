package types

import (
	"errors"
	"reflect"
	"testing"
)

const canonical = "01999999-0000-7000-8000-0000000000a1"

func TestIDTypesAreDistinctStrings(t *testing.T) {
	ids := []any{TenantID(""), PrincipalID(""), AgentID(""), AgentVersionID(""), AgentRunID(""), DatasetRecordID(""),
		AnnotationID(""), BenchmarkID(""), EvaluationRunID(""), QualificationID("")}
	if len(ids) != 10 {
		t.Fatalf("published ID types = %d, want 10", len(ids))
	}
	seen := map[reflect.Type]bool{}
	for _, id := range ids {
		typ := reflect.TypeOf(id)
		if typ.Kind() != reflect.String || typ.PkgPath() != "github.com/pingalert/agent-guard/internal/shared/types" {
			t.Fatalf("%v is not a named string type of this package", typ)
		}
		if seen[typ] {
			t.Fatalf("%v published twice", typ)
		}
		seen[typ] = true
	}
}

func TestParseAcceptsOnlyCanonicalUUIDv7(t *testing.T) {
	id, err := Parse[AgentID](canonical)
	if err != nil || id != AgentID(canonical) || !Valid(id) {
		t.Fatalf("canonical UUIDv7 rejected: %q %v", id, err)
	}
	for _, raw := range []string{
		"",
		"01999999-0000-7000-8000-0000000000A1",   // uppercase
		"01999999-0000-4000-8000-0000000000a1",   // v4
		"01999999-0000-7000-c000-0000000000a1",   // wrong variant
		"00000000-0000-0000-0000-000000000000",   // nil
		"{01999999-0000-7000-8000-0000000000a1}", // braces
		"01999999000070008000000000000a1",        // no hyphens
		" 01999999-0000-7000-8000-0000000000a1",  // whitespace
		"01999999-0000-7000-8000-0000000000a1\n",
	} {
		if _, err := Parse[TenantID](raw); !errors.Is(err, ErrInvalidID) {
			t.Fatalf("Parse(%q) = %v, want ErrInvalidID", raw, err)
		}
		if Valid(AgentRunID(raw)) {
			t.Fatalf("Valid(%q) = true", raw)
		}
	}
}

func TestNewUUIDv7IsCanonicalAndUnique(t *testing.T) {
	seen := map[string]bool{}
	for range 256 {
		raw, err := NewUUIDv7()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse[AgentID](raw); err != nil {
			t.Fatalf("generated %q is not canonical: %v", raw, err)
		}
		if seen[raw] {
			t.Fatalf("duplicate %q", raw)
		}
		seen[raw] = true
	}
}
