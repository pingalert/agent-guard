package taint

import (
	"errors"
	"slices"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
)

var levels = []Classification{Public, Internal, Confidential, Secret}

// TestLatticeJoinMonotonic: Join is the least upper bound of the total order
// public < internal < confidential < secret. It is commutative, associative and
// idempotent, never lower than either input (a join that lowers classification fails
// monotonicity), and fails closed on an unknown level. The Taint join (level set plus
// label set) never removes a level or a label.
func TestLatticeJoinMonotonic(t *testing.T) {
	for _, a := range levels {
		for _, b := range levels {
			got, err := Join(a, b)
			if err != nil {
				t.Fatalf("Join(%s,%s): %v", a, b, err)
			}
			if !Leq(a, got) || !Leq(b, got) {
				t.Fatalf("Join(%s,%s)=%s lowers classification", a, b, got)
			}
			if got != a && got != b {
				t.Fatalf("Join(%s,%s)=%s is not the least upper bound of a total order", a, b, got)
			}
			if rev, _ := Join(b, a); rev != got {
				t.Fatalf("Join not commutative: %s vs %s", got, rev)
			}
			for _, c := range levels {
				left, _ := Join(got, c)
				bc, _ := Join(b, c)
				right, _ := Join(a, bc)
				if left != right {
					t.Fatalf("Join not associative for %s,%s,%s", a, b, c)
				}
			}
		}
		if self, _ := Join(a, a); self != a {
			t.Fatalf("Join not idempotent for %s", a)
		}
	}
	for _, bad := range []Classification{"", "top-secret", "PUBLIC ", "restricted"} {
		if _, err := Join(Public, bad); !errors.Is(err, ErrInvalidTaint) {
			t.Fatalf("Join(public,%q) must fail closed, got %v", bad, err)
		}
		if _, err := Join(bad, Secret); !errors.Is(err, ErrInvalidTaint) {
			t.Fatalf("Join(%q,secret) must fail closed, got %v", bad, err)
		}
		if Leq(bad, Secret) || Leq(Public, bad) {
			t.Fatalf("Leq must be false for unknown level %q", bad)
		}
	}
	got, err := JoinAll(Internal, Public, Confidential)
	if err != nil || got != Confidential {
		t.Fatalf("JoinAll = %s, %v", got, err)
	}
	if _, err = JoinAll(); !errors.Is(err, ErrInvalidTaint) {
		t.Fatalf("JoinAll() of nothing must fail closed, got %v", err)
	}

	// Taint join: union of levels and labels, canonical, never shrinking.
	a, err := NewTaint([]string{"internal"}, []string{"retrieved"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewTaint([]string{"SECRET", "public"}, []string{"pii", "retrieved"})
	if err != nil {
		t.Fatal(err)
	}
	j := a.Join(b)
	if j.Level() != Secret || !a.Leq(j) || !b.Leq(j) {
		t.Fatalf("taint join lowered: %+v", j)
	}
	if !slices.Equal(j.Classes, []Classification{Public, Internal, Secret}) || !slices.Equal(j.Labels, []Label{PII, Retrieved}) {
		t.Fatalf("taint join not canonical union: %+v", j)
	}
	if !j.Join(a).Equal(j) || !a.Join(b).Equal(b.Join(a)) {
		t.Fatal("taint join not idempotent/commutative")
	}
	if j.Leq(a) {
		t.Fatal("a join above a must not be Leq a")
	}
	for _, bad := range [][2][]string{{{"restricted"}, nil}, {{"secret"}, {"Bad Label"}}, {{"secret"}, {"api-key"}}} {
		if _, err := NewTaint(bad[0], bad[1]); !errors.Is(err, ErrInvalidTaint) {
			t.Fatalf("NewTaint(%v) must fail closed, got %v", bad, err)
		}
	}
	if _, err := NewTaint(nil, []string{"pii"}); !errors.Is(err, ErrInvalidTaint) {
		t.Fatalf("a taint without any classification must fail closed, got %v", err)
	}
}

// TestSecretDominatesPublic: secret is the top of the lattice and public the bottom; any
// join with secret is secret; CheckFlow forbids a secret (or pii-labeled) taint to a
// public destination and fails closed on unknown visibility, unclassifiable taint and a
// missing destination registration.
func TestSecretDominatesPublic(t *testing.T) {
	for _, l := range levels {
		if got, _ := Join(Secret, l); got != Secret {
			t.Fatalf("Join(secret,%s)=%s", l, got)
		}
		if got, _ := Join(Public, l); got != l {
			t.Fatalf("Join(public,%s)=%s", l, got)
		}
		if !Leq(Public, l) || !Leq(l, Secret) {
			t.Fatalf("%s outside [public,secret]", l)
		}
	}
	if Leq(Secret, Public) {
		t.Fatal("secret must not flow down to public")
	}
	mustTaint := func(classes, labels []string) Taint {
		tt, err := NewTaint(classes, labels)
		if err != nil {
			t.Fatal(err)
		}
		return tt
	}
	cases := []struct {
		name   string
		taint  Taint
		vis    string
		reason string
	}{
		{"secret to public", mustTaint([]string{"secret"}, nil), "public", ReasonSecretToPublic},
		{"secret joined with public to public", mustTaint([]string{"public", "secret"}, []string{"retrieved"}), "public", ReasonSecretToPublic},
		{"pii label to public", mustTaint([]string{"internal"}, []string{"pii"}), "public", ReasonPIIToPublic},
		{"confidential to public", mustTaint([]string{"confidential"}, []string{"retrieved"}), "public", ""},
		{"public to public", mustTaint([]string{"public"}, nil), "public", ""},
		{"secret to private", mustTaint([]string{"secret"}, []string{"pii"}), "private", ""},
		{"unknown visibility", mustTaint([]string{"public"}, nil), "partner", ReasonVisibilityUnknown},
		{"uppercase visibility", mustTaint([]string{"public"}, nil), "PUBLIC", ReasonVisibilityUnknown},
		{"unregistered destination", mustTaint([]string{"public"}, nil), "", ReasonDestinationUnknown},
		{"unclassified taint", Taint{}, "private", ReasonClassificationUnknown},
		{"forged level", Taint{Classes: []Classification{"restricted"}}, "private", ReasonClassificationUnknown},
		{"forged label", Taint{Classes: []Classification{Public}, Labels: []Label{"Bad Label"}}, "private", ReasonTaintInvalid},
	}
	for _, c := range cases {
		if got := CheckFlow(c.taint, Visibility(c.vis)); got != c.reason {
			t.Fatalf("%s: CheckFlow = %q, want %q", c.name, got, c.reason)
		}
	}
}

func TestFromEnvelopeFailsClosed(t *testing.T) {
	env := &platformv1.ActionEnvelopeV1{Classification: []string{"internal", "secret"}, Labels: map[string]string{LabelKey: "pii,retrieved"}}
	got, err := FromEnvelope(env)
	if err != nil || got.Level() != Secret || !slices.Equal(got.Labels, []Label{PII, Retrieved}) {
		t.Fatalf("FromEnvelope = %+v, %v", got, err)
	}
	for name, bad := range map[string]*platformv1.ActionEnvelopeV1{
		"nil":                nil,
		"unclassified":       {Labels: map[string]string{LabelKey: "pii"}},
		"unknown level":      {Classification: []string{"restricted"}},
		"unparseable taint":  {Classification: []string{"public"}, Labels: map[string]string{LabelKey: "pii,,x"}},
		"non-canonical list": {Classification: []string{"public"}, Labels: map[string]string{LabelKey: "retrieved,pii"}},
	} {
		if _, err := FromEnvelope(bad); !errors.Is(err, ErrInvalidTaint) {
			t.Fatalf("%s: FromEnvelope must fail closed, got %v", name, err)
		}
	}
}
