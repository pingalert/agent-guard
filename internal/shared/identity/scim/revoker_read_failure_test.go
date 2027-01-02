package scim

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/identity"
)

// TestValkeyRevokerReadFailure: records that cannot be read once are read again in a second pass, and each session is
// listed once. When they stay unreadable, Find fails: it never leaves sessions out silently.
func TestValkeyRevokerReadFailure(t *testing.T) {
	for _, c := range []struct {
		failures int32
		reply    string
	}{{1, "-ERR down\r\n"}, {99, "-ERR down\r\n"}, {99, "*0\r\n"}} {
		store := &sessionKeys{}
		for _, id := range []string{"s1", "s2"} {
			store.signIn(t, identity.Session{ID: id, TenantID: "t1", PrincipalID: "p1", Subject: "x"})
		}
		var reads atomic.Int32
		f := startStoreFake(t, func(args []string) string {
			if args[0] == "MGET" && reads.Add(1) <= c.failures {
				return c.reply
			}
			return store.reply(args)
		})
		rev, err := NewValkeyRevokerWithClient(testClient(t, f.addr(), "pw"), "ns:")
		if err != nil {
			t.Fatal(err)
		}
		found, err := rev.Find(context.Background(), "t1", func(LiveSession) bool { return true })
		if c.failures == 1 && (err != nil || len(found) != 2) || c.failures > 1 && !errors.Is(err, ErrUnavailable) {
			t.Errorf("%d failing reads answered %q: found %d, %v", c.failures, c.reply, len(found), err)
		}
	}
}
