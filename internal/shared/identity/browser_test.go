package identity_test

import (
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/identity"
)

// TestBrowserFamily (console P0-2): a User-Agent maps to chrome, edge, firefox, safari or other. Edge and Opera
// carry a Chrome token and Chromium browsers a Safari token, so Edge is decided before Chrome, Opera is other, and
// Safari needs its Version token. Empty is other.
func TestBrowserFamily(t *testing.T) {
	for name, tc := range map[string]struct{ ua, want string }{
		"chrome_desktop":   {"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", identity.BrowserChrome},
		"chrome_ios":       {"Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0 Mobile/15E148 Safari/604.1", identity.BrowserChrome},
		"edge_desktop":     {"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0", identity.BrowserEdge},
		"edge_android":     {"Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36 EdgA/131.0", identity.BrowserEdge},
		"edge_ios":         {"Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 EdgiOS/131.0 Mobile/15E148 Safari/605.1.15", identity.BrowserEdge},
		"firefox_desktop":  {"Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0", identity.BrowserFirefox},
		"firefox_ios":      {"Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/133.0 Mobile/15E148 Safari/605.1.15", identity.BrowserFirefox},
		"safari_desktop":   {"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15", identity.BrowserSafari},
		"webview_no_ver":   {"Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Safari/604.1", identity.BrowserOther},
		"opera":            {"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 OPR/115.0.0.0", identity.BrowserOther},
		"go_client":        {"Go-http-client/1.1", identity.BrowserOther},
		"curl":             {"curl/8.5.0", identity.BrowserOther},
		"empty":            {"", identity.BrowserOther},
		"chromium_desktop": {"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chromium/131.0.0.0 Safari/537.36", identity.BrowserChrome},
	} {
		if got := identity.BrowserFamily(tc.ua); got != tc.want {
			t.Errorf("browser family %s: BrowserFamily(%q) = %q, want %q", name, tc.ua, got, tc.want)
		}
	}
}
