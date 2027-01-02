package identity

import "strings"

// Browser families a session records at login (console P0-2). Only the family is kept, never the User-Agent
// itself, so the session list can say "Firefox" without storing a fingerprint.
const (
	BrowserChrome  = "chrome"
	BrowserEdge    = "edge"
	BrowserFirefox = "firefox"
	BrowserSafari  = "safari"
	BrowserOther   = "other"
)

// BrowserFamily names the browser family of a User-Agent header. Edge and Opera carry a Chrome token and every
// Chromium browser a Safari token, so the order is fixed: Edge, then Opera (other), then Firefox, Chrome, Safari.
// Anything else, the empty string included, is other.
func BrowserFamily(userAgent string) string {
	ua := userAgent
	switch {
	case containsAny(ua, "Edg/", "Edge/", "EdgA/", "EdgiOS/"):
		return BrowserEdge
	case containsAny(ua, "OPR/", "Opera"):
		return BrowserOther
	case containsAny(ua, "Firefox/", "FxiOS/"):
		return BrowserFirefox
	case containsAny(ua, "Chrome/", "CriOS/", "Chromium/"):
		return BrowserChrome
	case strings.Contains(ua, "Safari/") && strings.Contains(ua, "Version/"):
		return BrowserSafari
	}
	return BrowserOther
}

func containsAny(s string, tokens ...string) bool {
	for _, token := range tokens {
		if strings.Contains(s, token) {
			return true
		}
	}
	return false
}
