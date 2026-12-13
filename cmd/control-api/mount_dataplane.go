package main

// Data-plane plane group (spec §2, §6). These routes are served ONLY on the data-plane mTLS
// listener, behind dataplaneGuard (certificate identity, revocation, agp.hybrid, cross-check);
// the human listener never registers them (TestHumanListenerServesNoDataplaneRoute).

import (
	"context"
	"net/http"

	"github.com/pingalert/agent-guard/internal/modules/governance/bundle"
	"github.com/pingalert/agent-guard/internal/modules/governance/hybrid"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/kill"
)

// packAgpTools gates the kill snapshot route (the kill switch is an agp.tools feature).
const packAgpTools kernel.PackID = "agp.tools"

// dataplaneInventory is served only on the data-plane mTLS listener (§6). Every entry's packs
// must be enabled for the certificate's tenant (404 otherwise), on top of the guard's
// agp.hybrid check.
var dataplaneInventory = []inventoryEntry{
	// hybrid work-pull and heartbeat.
	{Constructor: "modules/governance/hybrid.NewDataplaneHandler", Plane: planeDataplane, Packs: packs(packAgpHybrid), Routes: []string{
		"POST /v1/hybrid/work-pull", "POST /v1/hybrid/heartbeat"}},
	// the bundle fetch route and the kill snapshot
	// route the data-plane bundle loader and kill fetcher poll.
	{Constructor: "modules/governance/bundle.NewFetchHandler", Plane: planeDataplane, Packs: packs(packAgpHybrid), Routes: []string{
		bundle.FetchRoute}},
	{Constructor: "shared/kill.NewSnapshotHandler", Plane: planeDataplane, Packs: packs(packAgpHybrid, packAgpTools), Routes: []string{
		kill.SnapshotRoute}},
	// the hybrid work-result route the data-plane executor
	// reports each leased item's outcome through. Its only kinds left with the
	// data plane: it stays mounted and refuses every item (refusingCompleter).
	{Constructor: "modules/governance/hybrid.NewResultHandler", Plane: planeDataplane, Packs: packs(packAgpHybrid), Routes: []string{
		hybrid.ResultRoute}},
}

// mountDataplane builds the data-plane handlers. Without a database the database-backed
// routes answer 503 behind the guard; without the Valkey the kill snapshot route answers 503.
func mountDataplane(d *deps, h map[string]http.Handler) error {
	// The snapshot source is the control plane's Valkey (the same Valkey holding kill:{tenant_id}
	// that the platform tool-gw polls). With the kill publisher composed it is
	// the publisher's own store, kept fresh by its heartbeat; without it a tenant's snapshot is
	// served only if another process published it (otherwise 503).
	if d.kill != nil {
		h["shared/kill.NewSnapshotHandler"] = kill.NewSnapshotHandler(d.kill.primary)
	} else if d.cfg.valkeyAddr != "" {
		if client, err := d.cfg.valkeyClient(); err == nil {
			if src, err := kill.NewValkeyStoreWithClient(client); err == nil {
				h["shared/kill.NewSnapshotHandler"] = kill.NewSnapshotHandler(src)
			}
		}
	}
	if d.db == nil {
		return nil
	}
	hc, err := d.hybrid()
	if err != nil {
		return err
	}
	h["modules/governance/hybrid.NewDataplaneHandler"] = hybridDataplaneIdentity(hybrid.NewDataplaneHandler(hc.svc))
	results := hybrid.NewResults(d.db, refusingCompleter{}, hybrid.WithResultPack(d.packOn(packAgpHybrid)))
	h["modules/governance/hybrid.NewResultHandler"] = hybridDataplaneIdentity(hybrid.NewResultHandler(results))
	bundleOpts := []bundle.Option{bundle.WithPack(d.packOn(packAgpHybrid))}
	if d.objects != nil {
		bundleOpts = append(bundleOpts, bundle.WithObjects(d.objects))
	}
	h["modules/governance/bundle.NewFetchHandler"] = bundle.NewFetchHandler(bundle.NewService(d.db, bundleOpts...))
	return nil
}

// refusingCompleter is the result port with no kind composed: every method is
// hybrid.ErrNotFound, so no result is ever applied anywhere.
type refusingCompleter struct{}

var _ hybrid.RunCompleter = refusingCompleter{}

func (refusingCompleter) PlacedRunPins(context.Context, string, string) (string, error) {
	return "", hybrid.ErrNotFound
}

func (refusingCompleter) WritePlacedScores(context.Context, string, string, []hybrid.PlacedScore) (int, error) {
	return 0, hybrid.ErrNotFound
}

func (refusingCompleter) FinishPlaced(context.Context, string, string, string) (string, error) {
	return "", hybrid.ErrNotFound
}

// hybridDataplaneIdentity hands the guard's verified certificate identity to the hybrid
// module; the module never reads identity from anything else.
func hybridDataplaneIdentity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if id, ok := dataplaneFrom(ctx); ok {
			ctx = hybrid.WithDataplane(ctx, id.TenantID, id.DataplaneID)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// requirePacks answers the data-plane 404 unless every pack is enabled for the tenant the
// guard bound from the certificate.
func (g dataplaneGuard) requirePacks(ids []kernel.PackID, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, id := range ids {
			if g.ents == nil {
				dataplaneNotFound(w)
				return
			}
			state, err := g.ents.State(r.Context(), id)
			if err != nil || state != kernel.PackEnabled {
				dataplaneNotFound(w)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// dataplaneMux serves only the data-plane inventory behind the guard.
func dataplaneMux(guard dataplaneGuard, handlers map[string]http.Handler) http.Handler {
	mux := http.NewServeMux()
	for _, e := range dataplaneInventory {
		h := handlers[e.Constructor]
		if h == nil {
			h = unavailable()
		}
		for _, pattern := range e.Routes {
			mux.Handle(pattern, guard.wrap(guard.requirePacks(e.Packs, h)))
		}
	}
	mux.Handle("/", guard.wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { dataplaneNotFound(w) })))
	return securityHeaders(mux) // every data-plane response too
}
