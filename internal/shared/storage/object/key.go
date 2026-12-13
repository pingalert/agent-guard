package object

import (
	"fmt"
	"net/url"
	"strings"
	"unicode"
)

func TenantKey(tenantID, relative string) (string, error) {
	if !canonicalTenantID(tenantID) {
		return "", fmt.Errorf("object key rejected")
	}
	normalized, err := normalizeRelative(relative)
	if err != nil {
		return "", err
	}
	return "tenants/" + tenantID + "/" + normalized, nil
}

func canonicalTenantID(id string) bool {
	if len(id) != 36 || id != strings.ToLower(id) {
		return false
	}
	for i, r := range id {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				return false
			}
		default:
			if !unicode.Is(unicode.ASCII_Hex_Digit, r) {
				return false
			}
		}
	}
	return true
}

func normalizeRelative(relative string) (string, error) {
	if relative == "" || strings.HasPrefix(relative, "/") || strings.Contains(relative, "\\") || strings.Contains(relative, "//") {
		return "", fmt.Errorf("object key rejected")
	}
	decoded := relative
	for i := 0; i < 3; i++ {
		next, err := url.PathUnescape(decoded)
		if err != nil || strings.ContainsRune(next, 0) {
			return "", fmt.Errorf("object key rejected")
		}
		if next == decoded {
			break
		}
		decoded = next
	}
	if decoded != relative && (strings.Contains(decoded, "..") || strings.Contains(decoded, "/") || strings.Contains(decoded, "\\")) {
		return "", fmt.Errorf("object key rejected")
	}
	if strings.Contains(relative, "%") {
		return "", fmt.Errorf("object key rejected")
	}
	parts := strings.Split(decoded, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("object key rejected")
		}
	}
	return decoded, nil
}
