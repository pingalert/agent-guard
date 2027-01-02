// Package rolemap is a tenant's IdP group -> RBAC role mapping (console P0-3): the document and its validation
// (the lockout guard), its resolution with the bootstrap admin group first (P0-8), the Postgres store of its
// revisions (shared migration 0031, P0-4) and the per-tenant cache (P0-5).
package rolemap

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/pingalert/agent-guard/internal/shared/rbac"
)

const (
	// AdminRole is the role the bootstrap admin group always resolves to.
	AdminRole = "admin"
	// MaxGroups and MaxGroupNameBytes bound a document.
	MaxGroups         = 200
	MaxGroupNameBytes = 256
)

var (
	// ErrInvalid is a malformed document or write: 400.
	ErrInvalid = errors.New("role mapping invalid")
	// ErrNoAdmin: without a bootstrap admin group, no group maps to admin: 412 role_mapping_no_admin.
	ErrNoAdmin = errors.New("role mapping leaves no admin")
	// ErrBootstrapGroupMapped: the document maps the bootstrap admin group: 412 role_mapping_bootstrap_group.
	ErrBootstrapGroupMapped = errors.New("role mapping maps the bootstrap admin group")
	// ErrConflict: the expected revision is not the latest: 409.
	ErrConflict = errors.New("role mapping revision conflict")
	// ErrUnavailable: the store could not answer: 503.
	ErrUnavailable = errors.New("role mapping unavailable")
)

// Document is the mapping, the same JSON as the CONTROL_API_ROLE_MAP_FILE file.
type Document struct {
	Groups     map[string]string `json:"groups"`
	Precedence []string          `json:"precedence"`
}

// Resolver resolves a session's groups to its one role in its tenant.
type Resolver interface {
	Resolve(ctx context.Context, tenantID string, groups []string) (role string, ok bool, err error)
}

// ValidGroupName: not blank, at most MaxGroupNameBytes, valid UTF-8, no control character.
func ValidGroupName(name string) bool {
	if strings.TrimSpace(name) == "" || len(name) > MaxGroupNameBytes || !utf8.ValidString(name) {
		return false
	}
	return strings.IndexFunc(name, unicode.IsControl) < 0
}

func isRole(role string) bool { return slices.Contains(rbac.Roles(), role) }

// Validate is the lockout guard, applied to every document before it is stored (a seed only may lack an admin:
// prepare). Checks run in this order: structure (ErrInvalid), then the bootstrap group
// (ErrBootstrapGroupMapped), then an admin (ErrNoAdmin). Error texts never repeat the input.
func (d Document) Validate(bootstrapGroup string) error {
	if len(d.Groups) > MaxGroups {
		return fmt.Errorf("%w: more than %d groups", ErrInvalid, MaxGroups)
	}
	admin := false
	for group, role := range d.Groups {
		if !ValidGroupName(group) {
			return fmt.Errorf("%w: invalid group name", ErrInvalid)
		}
		if !isRole(role) {
			return fmt.Errorf("%w: unknown role", ErrInvalid)
		}
		if role == AdminRole {
			admin = true
		}
	}
	seen := make(map[string]bool, len(d.Precedence))
	for _, role := range d.Precedence {
		if !isRole(role) || seen[role] {
			return fmt.Errorf("%w: precedence entries must be distinct roles", ErrInvalid)
		}
		seen[role] = true
	}
	if bootstrapGroup != "" {
		if _, mapped := d.Groups[bootstrapGroup]; mapped {
			return ErrBootstrapGroupMapped
		}
		return nil
	}
	if !admin {
		return ErrNoAdmin
	}
	return nil
}

// IsBootstrapAdmin reports whether groups hold the bootstrap admin group. With no bootstrap group configured,
// nobody is a bootstrap admin (an empty group name never matches).
func IsBootstrapAdmin(groups []string, bootstrapGroup string) bool {
	if bootstrapGroup == "" {
		return false
	}
	return slices.Contains(groups, bootstrapGroup)
}

// Resolve maps groups to exactly one role. A member of the bootstrap admin group is admin, ahead of the
// document (P0-8). Otherwise zero roles, or several distinct roles the precedence list does not order, is no
// role: there is never an implicit "highest".
func (d Document) Resolve(groups []string, bootstrapGroup string) (string, bool) {
	if IsBootstrapAdmin(groups, bootstrapGroup) {
		return AdminRole, true
	}
	found := map[string]bool{}
	for _, g := range groups {
		if role, ok := d.Groups[g]; ok {
			found[role] = true
		}
	}
	switch len(found) {
	case 0:
		return "", false
	case 1:
		for role := range found {
			return role, true
		}
	}
	ordered, winner := 0, ""
	for _, role := range d.Precedence {
		if found[role] {
			ordered++
			if winner == "" {
				winner = role
			}
		}
	}
	if ordered != len(found) {
		return "", false
	}
	return winner, true
}

// canonical is the stored JSON: json.Marshal sorts the group keys; nil groups and precedence are {} and [].
func (d Document) canonical() ([]byte, error) {
	c := Document{Groups: d.Groups, Precedence: d.Precedence}
	if c.Groups == nil {
		c.Groups = map[string]string{}
	}
	if c.Precedence == nil {
		c.Precedence = []string{}
	}
	return json.Marshal(c)
}

// Digest is the lowercase hex SHA-256 of the canonical JSON.
func (d Document) Digest() (string, error) {
	raw, err := d.canonical()
	if err != nil {
		return "", ErrInvalid
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
