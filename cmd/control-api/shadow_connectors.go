package main

// the shadow connector registry's install configuration. control-api resolves each tenant's
// enabled connectors from the registry (shadow.RegistryResolver), so POST /v1/shadow/connectors/{id}/sync syncs them:
//
//	CONTROL_API_SHADOW_EGRESS_ALLOWED_HOSTS comma-separated lowercase host:port entries (https, public hosts) a
//	                                        connector's endpoint must name. Unset is an empty list: every create
//	                                        is refused and no connector resolves. A malformed, private, loopback or
//	                                        metadata entry stops the boot.
//	CONTROL_API_SHADOW_AUTH_DIR             the absolute path of the mounted Secret: the reference
//	                                        tenants/<tenant>/shadow-connectors/<name> is the file <tenant>.<name>.
//	                                        Unset, no credential resolves (a sync is 412 authentication required).
//	CONTROL_API_SHADOW_VENDOR_FEEDS         live (the default when unset) or recorded: the vendor registry kinds
//	                                        (cmd/internal/inventorykinds) replay their embedded pages, with no
//	                                        credential, signature or network. recorded is accepted only when the raw
//	                                        CONTROL_API_ENVIRONMENT is local (not the unset default) and
//	                                        CONTROL_API_MODE=local; anything else stops the boot.

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/pingalert/agent-guard/cmd/internal/inventorykinds"
	"github.com/pingalert/agent-guard/internal/modules/governance/shadow"
	"github.com/pingalert/agent-guard/internal/shared/netutil"
)

const (
	envShadowEgressHosts = "CONTROL_API_SHADOW_EGRESS_ALLOWED_HOSTS"
	envShadowAuthDir     = "CONTROL_API_SHADOW_AUTH_DIR"
	envShadowVendorFeeds = "CONTROL_API_SHADOW_VENDOR_FEEDS"
)

func loadShadowConnectorConfig(c *config, getenv func(string) string) error {
	var hosts []string
	for _, h := range strings.Split(getenv(envShadowEgressHosts), ",") {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	egress, err := netutil.New(netutil.Config{AllowedHosts: hosts})
	if err != nil {
		return fmt.Errorf("%s: %w", envShadowEgressHosts, err)
	}
	c.shadowEgress = egress
	if dir := getenv(envShadowAuthDir); dir != "" {
		if !filepath.IsAbs(dir) {
			return fmt.Errorf("%s must be an absolute directory", envShadowAuthDir)
		}
		c.shadowAuthDir = filepath.Clean(dir)
	}
	switch getenv(envShadowVendorFeeds) {
	case "", "live":
	case "recorded":
		// The raw values: the unset environment's local default is not enough (as plaintextBearer).
		if getenv("CONTROL_API_ENVIRONMENT") != "local" || getenv("CONTROL_API_MODE") != "local" {
			return fmt.Errorf("%s=recorded needs CONTROL_API_ENVIRONMENT=local and CONTROL_API_MODE=local", envShadowVendorFeeds)
		}
		c.shadowVendorRecorded = true
	default:
		return fmt.Errorf("%s must be live or recorded", envShadowVendorFeeds)
	}
	return nil
}

// shadowOptions are the registry's service options: the allow-list a create checks, the vendor kinds a create
// accepts and a row is built with (the edition seam's), and the resolver the sync and the connector lists
// read, behind agp.shadow.saas_inventory for the SaaS inventory adapter only (an http_inventory connector; vendor
// kinds pass whatever its state).
func (d *deps) shadowOptions() []shadow.Option {
	kinds := inventorykinds.Builders(inventorykinds.Allowed(d.editionState()), inventorykinds.Options{Recorded: d.cfg.shadowVendorRecorded})
	resolve := shadow.RegistryResolver(shadow.RegistryRuntime{DB: d.db, Egress: d.cfg.shadowEgress,
		Secrets: shadow.AuthDir(d.cfg.shadowAuthDir), Kinds: kinds})
	return []shadow.Option{shadow.WithRegistryEgress(d.cfg.shadowEgress), shadow.WithRegistryKinds(kinds),
		shadow.WithConnectors(shadow.GateSaaSInventory(d.packOn(shadow.SaaSInventoryPack), resolve))}
}
