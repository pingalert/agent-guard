package archive

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/storage/object"
)

type lockSource struct {
	cfg object.LockConfig
	err error
}

func (l lockSource) ObjectLockConfiguration() (object.LockConfig, error) { return l.cfg, l.err }

func TestCheckObjectLock(t *testing.T) {
	good := object.LockConfig{Enabled: true, Mode: "COMPLIANCE", Days: 365}
	cases := []struct {
		name   string
		cfg    object.LockConfig
		err    error
		reason string // "" is nil, "unavailable" is ErrUnavailable
	}{
		{"compliance 365 days", good, nil, ""},
		{"compliance 400 days", object.LockConfig{Enabled: true, Mode: "COMPLIANCE", Days: 400}, nil, ""},
		{"compliance 1 year", object.LockConfig{Enabled: true, Mode: "COMPLIANCE", Years: 1}, nil, ""},
		{"compliance 364 days", object.LockConfig{Enabled: true, Mode: "COMPLIANCE", Days: 364}, nil, "retention_too_short"},
		{"governance 365 days", object.LockConfig{Enabled: true, Mode: "GOVERNANCE", Days: 365}, nil, "mode_not_compliance"},
		{"no default rule", object.LockConfig{Enabled: true}, nil, "no_default_retention"},
		{"compliance without days", object.LockConfig{Enabled: true, Mode: "COMPLIANCE"}, nil, "retention_too_short"},
		{"not enabled", object.LockConfig{Mode: "COMPLIANCE", Days: 365}, nil, "not_enabled"},
		{"no configuration", object.LockConfig{}, object.ErrObjectLockNotConfigured, "not_configured"},
		{"read failed", object.LockConfig{}, errors.New("boom"), "unavailable"},
	}
	for _, c := range cases {
		err := CheckObjectLock(lockSource{c.cfg, c.err}, ClassAuditEvents)
		var le *LockError
		switch {
		case c.reason == "":
			if err != nil {
				t.Fatalf("%s = %v, want nil", c.name, err)
			}
		case c.reason == "unavailable":
			if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrObjectLock) {
				t.Fatalf("%s = %v, want ErrUnavailable and not a lock verdict", c.name, err)
			}
		default:
			if !errors.As(err, &le) || le.Reason != c.reason || !errors.Is(err, ErrObjectLock) {
				t.Fatalf("%s = %v, want LockError %s", c.name, err, c.reason)
			}
		}
	}
	if err := CheckObjectLock(lockSource{good, nil}, RetentionClass("nope")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown class = %v, want ErrInvalid", err)
	}
	// The class period decides: agent_trail needs only 30 days.
	if err := CheckObjectLock(lockSource{object.LockConfig{Enabled: true, Mode: "COMPLIANCE", Days: 30}, nil}, ClassAgentTrail); err != nil {
		t.Fatalf("30 days for agent_trail = %v, want nil", err)
	}
}

func TestEnforceObjectLock(t *testing.T) {
	bad := lockSource{object.LockConfig{Enabled: true, Mode: "GOVERNANCE", Days: 365}, nil}
	var warn bytes.Buffer
	if err := EnforceObjectLock(bad, ClassAuditEvents, true, &warn); !errors.Is(err, ErrObjectLock) || warn.Len() != 0 {
		t.Fatalf("required = %v, warning %q; want the lock error and no warning", err, warn.String())
	}
	if err := EnforceObjectLock(bad, ClassAuditEvents, false, &warn); err != nil || !strings.Contains(warn.String(), "mode_not_compliance") {
		t.Fatalf("not required = %v, warning %q; want nil and a warning naming the reason", err, warn.String())
	}
	warn.Reset()
	down := lockSource{err: errors.New("boom")}
	if err := EnforceObjectLock(down, ClassAuditEvents, true, &warn); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("required, unreadable = %v, want ErrUnavailable", err)
	}
	if err := EnforceObjectLock(down, ClassAuditEvents, false, &warn); err != nil || !strings.Contains(warn.String(), "(unavailable)") {
		t.Fatalf("not required, unreadable = %v, warning %q", err, warn.String())
	}
	warn.Reset()
	good := lockSource{object.LockConfig{Enabled: true, Mode: "COMPLIANCE", Days: 365}, nil}
	if err := EnforceObjectLock(good, ClassAuditEvents, false, &warn); err != nil || warn.Len() != 0 {
		t.Fatalf("a compliant bucket warned %q or failed %v", warn.String(), err)
	}
}
