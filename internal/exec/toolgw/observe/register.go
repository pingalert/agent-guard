package observe

// registers the observation fail-closed gate as the Tool Gateway's
// ObserveGate hook through toolgw.RegisterObserveGate -- the same extension seam
// internal/exec/toolgw/kill_register.go uses for the kill switch (register.go's registrars
// are the only way a later task changes gateway behavior; gateway.go and
// cmd/tool-gw/main.go are not edited here).
//
// Wiring gap (recorded in this change's evidence, not fixed here): cmd/tool-gw/main.go is
// out of this PR's boundary (spec Module Placement), and it does not import this package,
// so this file's init() does not run inside the real tool-gw binary yet. A later task adds
// a blank import (`_ "github.com/pingalert/agent-guard/internal/exec/toolgw/observe"`) to cmd/tool-gw/main.go to
// complete production wiring; until then this gate is proven by its own tests
// (TestObservationModesMissingAttrsTable, TestAttachedAgentWithoutSDKDeniedPaymentsRefundExecute)
// and is ready for that one-line wire-up.
//
//	AGP_TOOLS_ENABLED     "true" enables the agp.tools pack (mirrors cmd/tool-gw/main.go)
//	TOOLGW_DATABASE_URL   Postgres DSN for the RLS-bound application role, or
//	                      TOOLGW_DATABASE_URL_FILE naming a file that holds it (mirrors
//	                      cmd/tool-gw/main.go's build(); this package opens its own
//	                      *sql.DB rather than reusing the gateway's, exactly as
//	                      kill_register.go's poller owns its own Valkey connection)

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"os"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
)

// ErrDatabaseNotConfigured is the deny-all gate's reason: agp.tools is on but
// TOOLGW_DATABASE_URL is missing or unusable, so no agent-registry lookup is possible.
// Per the spec failure mode, missing/malformed/unknown observation state fails closed for
// a privileged tool rather than silently allowing.
var ErrDatabaseNotConfigured = errors.New("observe: TOOLGW_DATABASE_URL not configured")

// denyAllGate is installed when the registry dependency cannot be configured. It still
// allows non-privileged tools (this gate has no opinion on them); every privileged tool
// fails closed with reason.
type denyAllGate struct{ reason error }

func (d denyAllGate) AllowPrivileged(_ context.Context, call toolgw.Call) (bool, error) {
	if !Privileged(call.BaseRisk, call.Reversibility) {
		return true, nil
	}
	return false, d.reason
}

// Install registers a PostgresRegistry-backed Gate against db. A nil db installs the
// deny-all gate instead of silently falling back to the toolgw default (which allows
// everything) -- an explicit call to Install always fails closed on a bad dependency.
func Install(db *sql.DB) error {
	if db == nil {
		return toolgw.RegisterObserveGate(denyAllGate{reason: ErrDatabaseNotConfigured})
	}
	return toolgw.RegisterObserveGate(Gate{Registry: PostgresRegistry{DB: db}})
}

func init() {
	if err := installFromEnv(os.Getenv); err != nil {
		slog.Default().Error("toolgw.observe.config_invalid", "deny_all", true, "reason", err.Error())
	}
}

// installFromEnv mirrors kill_register.go's installKillFromEnv pattern: agp.tools off
// registers nothing (no route exists, so nothing can be denied or allowed). With it on, a
// missing TOOLGW_DATABASE_URL or an unopenable DSN installs the deny-all gate and reports
// why; only a usable DSN installs the real registry-backed gate.
func installFromEnv(getenv func(string) string) error {
	if getenv("AGP_TOOLS_ENABLED") != "true" {
		return nil
	}
	// the DSN may come from TOOLGW_DATABASE_URL_FILE (toolgw.CredentialFromEnv). An
	// invalid *_FILE setting installs the deny-all gate here; cmd/tool-gw refuses to boot on it.
	dsn, err := toolgw.CredentialFromEnv(getenv, "TOOLGW_DATABASE_URL")
	if err != nil {
		if regErr := toolgw.RegisterObserveGate(denyAllGate{reason: err}); regErr != nil {
			return regErr
		}
		return err
	}
	if dsn == "" {
		if regErr := toolgw.RegisterObserveGate(denyAllGate{reason: ErrDatabaseNotConfigured}); regErr != nil {
			return regErr
		}
		return ErrDatabaseNotConfigured
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		if regErr := toolgw.RegisterObserveGate(denyAllGate{reason: err}); regErr != nil {
			return regErr
		}
		return err
	}
	return Install(db)
}
