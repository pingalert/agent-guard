package bundle

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

type failingDriver struct{}

func (failingDriver) Open(string) (driver.Conn, error) { return nil, errors.New("database down") }

func init() { sql.Register("bundle-current-digest-down", failingDriver{}) }

// TestCurrentPolicyDigestNoDatabase: a nil or unreachable database and a
// context without a bound tenant are ErrUnavailable, never a digest.
func TestCurrentPolicyDigestNoDatabase(t *testing.T) {
	ctx, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := NewService(nil).CurrentPolicyDigest(ctx); !errors.Is(err, ErrUnavailable) || got != "" {
		t.Fatalf("nil db = %q, %v", got, err)
	}
	down, err := sql.Open("bundle-current-digest-down", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = down.Close() })
	if got, err := NewService(down).CurrentPolicyDigest(ctx); !errors.Is(err, ErrUnavailable) || got != "" {
		t.Fatalf("unreachable db = %q, %v", got, err)
	}
	if got, err := NewService(down).CurrentPolicyDigest(context.Background()); !errors.Is(err, ErrUnavailable) || got != "" {
		t.Fatalf("no tenant = %q, %v", got, err)
	}
}
