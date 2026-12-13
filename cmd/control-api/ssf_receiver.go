package main

// the SSF/CAEP receiver (internal/shared/ssf) at POST /v1/ssf/events, composed with
// CONTROL_API_SSF_RECEIVER=enabled. A Security Event Token from a tenant's trusted issuer
// that revokes one of the tenant's mapped agents engages an agent-scope kill through this process's
// kill service, so the kill is committed before the 202 and published (or, if that publish fails,
// republished by the heartbeat within TTL/3). The receiver reads its own trusted-issuer directory
// (internal/shared/wim/trustedissuers with Signals: governance 0046's function, which keeps suspended and
// offboarding tenants' registrations, granted to tenancy_app) and fetches the issuers' JWKS under the same
// egress guard as tool-gw. Enabled without the database or the kill composition, the boot fails; unset,
// the route is the mux's 404.

import (
	"context"
	"errors"

	"github.com/pingalert/agent-guard/internal/shared/ssf"
	"github.com/pingalert/agent-guard/internal/shared/wim/trustedissuers"
)

// envSSFReceiver turns the receiver on ("enabled") or leaves it off (unset).
const envSSFReceiver = "CONTROL_API_SSF_RECEIVER"

// ssfConfig is CONTROL_API_SSF_RECEIVER.
type ssfConfig struct{ enabled bool }

// loadSSFConfig reads CONTROL_API_SSF_RECEIVER: unset is off, "enabled" on, anything else a boot error.
func loadSSFConfig(c *config, getenv func(string) string) error {
	switch getenv(envSSFReceiver) {
	case "":
		return nil
	case "enabled":
		c.ssf.enabled = true
		return nil
	default:
		return errors.New(envSSFReceiver + " must be enabled or unset")
	}
}

// ssfComposition is the composed receiver and the directory it reads.
type ssfComposition struct {
	receiver  *ssf.Receiver
	directory *trustedissuers.Directory
}

// ssfDirectorySeams are the directory's test seams (RootCAs and Dial reach a test's httptest JWKS).
// Production leaves them zero: the system roots and the guarded dialer.
var ssfDirectorySeams trustedissuers.Config

// errSSFNeedsKill: the receiver is enabled without the database or the kill composition.
var errSSFNeedsKill = errors.New(envSSFReceiver + "=enabled requires the database and the kill composition (CONTROL_API_KILL_* with agp.tools or agp.hybrid enabled at install)")

// newSSFComposition builds the receiver when CONTROL_API_SSF_RECEIVER=enabled: the directory (started
// here, closed by b's cleanup; Signals: a suspended or offboarding tenant's revocations still act,
//), the kill service adapter and the receipt writer over d.db, and the receiver's metrics on
// control-api's registry. Off, it composes nothing.
func newSSFComposition(b *boot, d *deps) error {
	if !d.cfg.ssf.enabled {
		return nil
	}
	if d.db == nil || d.kill == nil || d.kill.svc == nil {
		return errSSFNeedsKill
	}
	dir, err := trustedissuers.New(trustedissuers.Config{DB: d.db, Registerer: d.metrics.registry, Signals: true,
		RootCAs: ssfDirectorySeams.RootCAs, Dial: ssfDirectorySeams.Dial, RefreshEvery: ssfDirectorySeams.RefreshEvery})
	if err != nil {
		return err
	}
	receiver, err := ssf.New(ssf.Config{Issuers: dir, Kills: ssf.KillService{Service: d.kill.svc, DB: d.db},
		Receipts: ssf.PostgresReceipts{DB: d.db}, Registerer: d.metrics.registry})
	if err != nil {
		return err
	}
	dir.Start(context.Background())
	b.cleanup = append(b.cleanup, dir.Close)
	d.ssf = &ssfComposition{receiver: receiver, directory: dir}
	return nil
}
