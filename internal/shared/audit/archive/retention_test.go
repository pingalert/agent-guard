package archive

import (
	"errors"
	"testing"
	"time"
)

func TestRetentionLegalHold(t *testing.T) {
	created := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	for _, tc := range []struct {
		class RetentionClass
		days  int
	}{{ClassAuditEvents, 365}, {ClassAgentTrail, 30}, {ClassPrivilegedReadAlert, 365}} {
		period, err := RetentionPeriod(tc.class)
		if err != nil || period != time.Duration(tc.days)*day {
			t.Fatalf("%s period = %v: %v", tc.class, period, err)
		}
		until, err := RetainUntil(tc.class, created)
		if err != nil || !until.Equal(created.Add(period)) {
			t.Fatalf("%s retain until = %v: %v", tc.class, until, err)
		}
		// Inside the retention window nothing is deletable, held or not.
		for _, held := range []bool{false, true} {
			d, err := Decide(tc.class, created, until.Add(-time.Second), Hold{Held: held})
			if err != nil || d.Expired || d.Deletable || d.Reason != "retention_active" {
				t.Fatalf("%s before expiry held=%v: %+v %v", tc.class, held, d, err)
			}
		}
		// After expiry, deletion is allowed only without a legal hold.
		d, err := Decide(tc.class, created, until.Add(time.Second), Hold{})
		if err != nil || !d.Expired || !d.Deletable || d.Reason != "retention_elapsed" {
			t.Fatalf("%s expired: %+v %v", tc.class, d, err)
		}
		d, err = Decide(tc.class, created, until.Add(1000*day), Hold{Held: true})
		if err != nil || !d.Expired || d.Deletable || d.Reason != "legal_hold" {
			t.Fatalf("%s legal hold must block deletion: %+v %v", tc.class, d, err)
		}
	}
	if _, err := RetentionPeriod("chat_logs"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown class accepted: %v", err)
	}
	if _, err := Decide(ClassAgentTrail, time.Time{}, created, Hold{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("zero creation time accepted: %v", err)
	}
	// The class list is exactly the documented retention classes.
	classes := RetentionClasses()
	if len(classes) != 3 || classes[0] != ClassAgentTrail || classes[1] != ClassAuditEvents || classes[2] != ClassPrivilegedReadAlert {
		t.Fatalf("classes = %v", classes)
	}
	// The agent trail cutoff used by the sweeper is exactly 30 days before now.
	now := created.Add(90 * day)
	if cutoff := TrailRetentionCutoff(now); !cutoff.Equal(now.Add(-30 * day)) {
		t.Fatalf("cutoff = %v", cutoff)
	}
}
