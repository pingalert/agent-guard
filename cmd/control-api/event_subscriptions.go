package main

// the egress allow-list tenant event-subscription endpoints must pass.

import (
	"fmt"
	"strings"

	"github.com/pingalert/agent-guard/internal/shared/netutil"
)

// envEventSubscriptionHosts holds comma-separated lowercase host:port entries (https only, public hosts
// only). Unset is an empty list: every create is refused (endpoint_not_allowed). A malformed, private,
// loopback or metadata entry stops the boot.
const envEventSubscriptionHosts = "CONTROL_API_EVENT_SUBSCRIPTION_ALLOWED_HOSTS"

func loadEventSubscriptionConfig(c *config, getenv func(string) string) error {
	var hosts []string
	for _, h := range strings.Split(getenv(envEventSubscriptionHosts), ",") {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	egress, err := netutil.New(netutil.Config{AllowedHosts: hosts})
	if err != nil {
		return fmt.Errorf("%s: %w", envEventSubscriptionHosts, err)
	}
	c.eventSubEgress = egress
	return nil
}
