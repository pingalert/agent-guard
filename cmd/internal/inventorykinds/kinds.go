// Package inventorykinds is the single registration point of the vendor registry connector kinds: the
// only OSS package that imports the module's ee/ packages, importable only by the commands under cmd/ (cmd/control-api and
// cmd/shadow-sync). Each command passes the edition seam (Allowed) to Builders and gives the result to the
// shadow registry, as RegistryRuntime.Kinds (what is built) and shadow.WithRegistryKinds (what a create accepts).
// TestOnlyRegistrationPointImportsEE holds the boundary.
package inventorykinds

import (
	"github.com/pingalert/agent-guard/ee/inventory/awsregistry"
	"github.com/pingalert/agent-guard/ee/inventory/googleregistry"
	"github.com/pingalert/agent-guard/internal/modules/governance/shadow"
	"github.com/pingalert/agent-guard/internal/shared/edition"
)

// Allowed is the edition seam (I-11): the cross-vendor kinds are admitted only when st enables
// inventory.cross_vendor (a nil st is the open-source edition); every other kind is always admitted.
func Allowed(st *edition.State) func(kind string) bool {
	return func(kind string) bool {
		switch kind {
		case shadow.KindAWSAgentRegistry, shadow.KindGoogleAgentRegistry:
			return st.Enabled(edition.InventoryCrossVendor)
		}
		return true
	}
}

// Options are the commands' switches: Recorded replays the embedded vendor pages (explicit local only).
type Options struct{ Recorded bool }

// Builders returns one shadow.KindBuilder per vendor kind this build implements that allowed admits (nil allowed
// admits none): aws_agent_registry and google_agent_registry. Each Build uses the runtime's Secrets, Egress and
// RootCAs; every Google connector of one Builders call shares one token cache (: control-api calls Builders
// once per process, shadow-sync once per run).
func Builders(allowed func(kind string) bool, o Options) []shadow.KindBuilder {
	if allowed == nil {
		return nil
	}
	var out []shadow.KindBuilder
	if allowed(shadow.KindAWSAgentRegistry) {
		out = append(out, shadow.KindBuilder{Kind: shadow.KindAWSAgentRegistry,
			Build: func(c shadow.ConnectorConfig, rt shadow.RegistryRuntime) (shadow.Connector, error) {
				desc := shadow.ShadowConnectorV1{ID: c.ID, Kind: c.Kind, Endpoint: c.Config.Endpoint, AuthRef: c.AuthRef, ObserveOnly: true}
				return awsregistry.New(desc, c.Config, awsregistry.Config{Secrets: rt.Secrets, Egress: rt.Egress, RootCAs: rt.RootCAs,
					Recorded: o.Recorded})
			}})
	}
	if allowed(shadow.KindGoogleAgentRegistry) {
		cache := googleregistry.NewTokenCache()
		out = append(out, shadow.KindBuilder{Kind: shadow.KindGoogleAgentRegistry,
			Build: func(c shadow.ConnectorConfig, rt shadow.RegistryRuntime) (shadow.Connector, error) {
				desc := shadow.ShadowConnectorV1{ID: c.ID, Kind: c.Kind, Endpoint: c.Config.Endpoint, AuthRef: c.AuthRef, ObserveOnly: true}
				return googleregistry.New(desc, c.Config, googleregistry.Config{Secrets: rt.Secrets, Egress: rt.Egress, RootCAs: rt.RootCAs,
					Tokens: cache, Recorded: o.Recorded})
			}})
	}
	return out
}
