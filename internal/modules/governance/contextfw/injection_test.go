package contextfw

import (
	"errors"
	"math"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/policy/injection"
)

// the source's injection terms on the control plane.

const fixtureACLDigestV2 = "sha256:e23d74a1dc156ea9c1427ef12abbe9ac48608fed7cce697e875c948892969e92"

func validACLInput() ACLInput {
	principals := []string{"01999999-0000-7000-8000-0000000000a1"}
	purposes := []string{"support.answer"}
	max := "confidential"
	regions := []string{"eu-west-1"}
	return ACLInput{AllowPrincipals: &principals, AllowPurposes: &purposes, MaxClassification: &max, AllowRegions: &regions}
}

func TestValidateACLInjectionTerms(t *testing.T) {
	acl, err := validateACL(validACLInput())
	if err != nil || acl.InjectionThreshold != 70 || acl.OnInjection != OnInjectionDeny {
		t.Fatalf("absent terms: %+v %v", acl, err)
	}
	for _, c := range []struct {
		threshold int
		action    string
	}{{40, OnInjectionQuarantine}, {1, OnInjectionLabel}, {100, OnInjectionDeny}} {
		in := validACLInput()
		in.InjectionThreshold, in.OnInjection = &c.threshold, &c.action
		acl, err := validateACL(in)
		if err != nil || acl.InjectionThreshold != c.threshold || acl.OnInjection != c.action {
			t.Fatalf("(%d, %q): %+v %v", c.threshold, c.action, acl, err)
		}
	}
	for _, threshold := range []int{0, 101, -5} {
		in := validACLInput()
		in.InjectionThreshold = &threshold
		if _, err := validateACL(in); !errors.Is(err, ErrInvalid) {
			t.Fatalf("threshold %d: %v, want ErrInvalid", threshold, err)
		}
	}
	for _, action := range []string{"allow", "", "DENY", "Label"} {
		in := validACLInput()
		in.OnInjection = &action
		if _, err := validateACL(in); !errors.Is(err, ErrInvalid) {
			t.Fatalf("action %q: %v, want ErrInvalid", action, err)
		}
	}
}

func TestACLFailsClosedOnInvalidInjectionTerms(t *testing.T) {
	fx := loadACLFixture(t)
	if got := Evaluate(fx.ACL, fx.BaseRequest); !got.Allow {
		t.Fatalf("fixture ACL must allow the allowed request: %+v", got)
	}
	for _, mutate := range []func(*SourceACL){
		func(a *SourceACL) { a.InjectionThreshold = 0 },
		func(a *SourceACL) { a.InjectionThreshold = 101 },
		func(a *SourceACL) { a.OnInjection = "" },
		func(a *SourceACL) { a.OnInjection = "allow" },
	} {
		acl := fx.ACL
		mutate(&acl)
		if got := Evaluate(acl, fx.BaseRequest); got != (Decision{Reason: ReasonACLInvalid}) {
			t.Fatalf("(%d, %q): Evaluate = %+v, want acl_invalid", acl.InjectionThreshold, acl.OnInjection, got)
		}
	}
}

func TestACLDigestBindsInjectionTerms(t *testing.T) {
	acl := loadACLFixture(t).ACL
	acl.Version = 1
	if got := acl.Digest(); got != fixtureACLDigestV2 {
		t.Fatalf("fixture digest = %s, want %s", got, fixtureACLDigestV2)
	}
	acl.InjectionThreshold = 40
	if acl.Digest() == fixtureACLDigestV2 {
		t.Fatal("digest does not bind injection_threshold")
	}
	acl.InjectionThreshold = 70
	acl.OnInjection = OnInjectionLabel
	if acl.Digest() == fixtureACLDigestV2 {
		t.Fatal("digest does not bind on_injection")
	}
	acl.OnInjection = OnInjectionDeny
	if acl.Digest() != fixtureACLDigestV2 {
		t.Fatal("digest not restored with the terms")
	}
}

func TestDefaultInjectionThresholdIsTheDetectorDefault(t *testing.T) {
	if want := int(math.Round(injection.Threshold * 100)); DefaultInjectionThreshold != want {
		t.Fatalf("DefaultInjectionThreshold = %d, want %d", DefaultInjectionThreshold, want)
	}
}
