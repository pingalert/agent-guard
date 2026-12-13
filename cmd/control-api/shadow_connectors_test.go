package main

import (
	"strings"
	"testing"
)

// TestShadowConnectorConfig: CONTROL_API_SHADOW_EGRESS_ALLOWED_HOSTS becomes an https-only allow-list (unset
// refuses everything, a private or malformed entry stops the boot) and CONTROL_API_SHADOW_AUTH_DIR must be absolute;
// loadConfig reads both.
func TestShadowConnectorConfig(t *testing.T) {
	var c config
	if err := loadShadowConnectorConfig(&c, envMap(map[string]string{})); err != nil {
		t.Fatalf("unset: %v", err)
	}
	if c.shadowEgress.Permit("https://saas-inventory.example.com/v1/inventory/a") == nil || c.shadowAuthDir != "" {
		t.Fatalf("unset permits an endpoint or names a directory (%q)", c.shadowAuthDir)
	}
	c = config{}
	if err := loadShadowConnectorConfig(&c, envMap(map[string]string{envShadowEgressHosts: "saas-inventory.example.com:443, feeds.example.com:8443",
		envShadowAuthDir: "/var/run/shadow-auth/"})); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"https://saas-inventory.example.com/v1/inventory/a", "https://feeds.example.com:8443/a"} {
		if err := c.shadowEgress.Permit(raw); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
	}
	if c.shadowEgress.Permit("https://other.example.com/a") == nil || c.shadowAuthDir != "/var/run/shadow-auth" {
		t.Fatalf("allow-list too wide or directory %q", c.shadowAuthDir)
	}
	for _, bad := range []map[string]string{{envShadowEgressHosts: "10.0.0.1:443"}, {envShadowEgressHosts: "Feeds.example.com:443"},
		{envShadowEgressHosts: "feeds.example.com"}, {envShadowEgressHosts: "localhost:443"}, {envShadowAuthDir: "shadow-auth"},
		{envShadowAuthDir: "./shadow-auth"}} {
		c = config{}
		if err := loadShadowConnectorConfig(&c, envMap(bad)); err == nil || !strings.Contains(err.Error(), "CONTROL_API_SHADOW_") {
			t.Fatalf("%v: %v", bad, err)
		}
	}
	loaded, err := loadConfig(envMap(map[string]string{"CONTROL_API_ENVIRONMENT": "staging",
		envShadowEgressHosts: "saas-inventory.example.com:443", envShadowAuthDir: "/var/run/shadow-auth"}))
	if err != nil {
		t.Fatal(err)
	}
	if loaded.shadowEgress.Permit("https://saas-inventory.example.com/v1/inventory/a") != nil || loaded.shadowAuthDir != "/var/run/shadow-auth" {
		t.Fatalf("loadConfig did not read the shadow registry settings (%q)", loaded.shadowAuthDir)
	}
	if _, err := loadConfig(envMap(map[string]string{"CONTROL_API_ENVIRONMENT": "staging", envShadowEgressHosts: "10.0.0.1:443"})); err == nil {
		t.Fatal("loadConfig accepted a private allow-list entry")
	}
}

// TestShadowVendorFeedsConfig: CONTROL_API_SHADOW_VENDOR_FEEDS unset or live builds the vendor
// connectors live; recorded is accepted only when the raw CONTROL_API_ENVIRONMENT is local (not the unset default)
// and CONTROL_API_MODE is local; anything else stops the boot, naming the setting.
func TestShadowVendorFeedsConfig(t *testing.T) {
	for name, tc := range map[string]struct {
		env      map[string]string
		recorded bool
		refused  bool
	}{
		"unset":                {map[string]string{}, false, false},
		"live":                 {map[string]string{envShadowVendorFeeds: "live"}, false, false},
		"live in staging":      {map[string]string{envShadowVendorFeeds: "live", "CONTROL_API_ENVIRONMENT": "staging"}, false, false},
		"recorded, local":      {map[string]string{envShadowVendorFeeds: "recorded", "CONTROL_API_ENVIRONMENT": "local", "CONTROL_API_MODE": "local"}, true, false},
		"recorded, env unset":  {map[string]string{envShadowVendorFeeds: "recorded", "CONTROL_API_MODE": "local"}, false, true},
		"recorded, ci":         {map[string]string{envShadowVendorFeeds: "recorded", "CONTROL_API_ENVIRONMENT": "ci", "CONTROL_API_MODE": "local"}, false, true},
		"recorded, staging":    {map[string]string{envShadowVendorFeeds: "recorded", "CONTROL_API_ENVIRONMENT": "staging", "CONTROL_API_MODE": "local"}, false, true},
		"recorded, mode unset": {map[string]string{envShadowVendorFeeds: "recorded", "CONTROL_API_ENVIRONMENT": "local"}, false, true},
		"recorded, mode prod":  {map[string]string{envShadowVendorFeeds: "recorded", "CONTROL_API_ENVIRONMENT": "local", "CONTROL_API_MODE": "production"}, false, true},
		"Recorded":             {map[string]string{envShadowVendorFeeds: "Recorded", "CONTROL_API_ENVIRONMENT": "local", "CONTROL_API_MODE": "local"}, false, true},
		"replay":               {map[string]string{envShadowVendorFeeds: "replay", "CONTROL_API_ENVIRONMENT": "local", "CONTROL_API_MODE": "local"}, false, true},
		"empty-ish":            {map[string]string{envShadowVendorFeeds: " ", "CONTROL_API_ENVIRONMENT": "local", "CONTROL_API_MODE": "local"}, false, true},
	} {
		var c config
		err := loadShadowConnectorConfig(&c, envMap(tc.env))
		if tc.refused {
			if err == nil || !strings.Contains(err.Error(), envShadowVendorFeeds) || c.shadowVendorRecorded {
				t.Fatalf("%s: %v (recorded %t), want the boot stopped naming %s", name, err, c.shadowVendorRecorded, envShadowVendorFeeds)
			}
			continue
		}
		if err != nil || c.shadowVendorRecorded != tc.recorded {
			t.Fatalf("%s: %v recorded %t, want %t", name, err, c.shadowVendorRecorded, tc.recorded)
		}
	}
	d := &deps{cfg: config{shadowVendorRecorded: true}}
	if opts := d.shadowOptions(); len(opts) != 3 {
		t.Fatalf("shadowOptions = %d options, want the allow-list, the vendor kinds and the resolver", len(opts))
	}
}
