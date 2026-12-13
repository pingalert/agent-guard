package binding

import (
	"errors"
	"regexp"
	"slices"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/rbac"
)

const (
	eventSource = "urn:pingalert:agentguard:platform:rbac"
	eventSchema = "https://schemas.agentguard.pingalert.io/v1/role-binding-event.json"

	// CloudEvent types are hyphenated (no underscore in a CloudEvent type); audit actions keep it.
	eventCreated = "platform.rbac.role-binding.created"
	eventRevoked = "platform.rbac.role-binding.revoked"
	actionCreate = "rbac.role_binding.create"
	actionRevoke = "rbac.role_binding.revoke"

	envelopePurpose    = "platform.rbac.role_bindings"
	envelopeCapability = rbac.EntitlementManage
	resourceType       = "role_binding"
)

// The binding vocabulary on the wire.
const (
	SubjectPrincipal = "principal"
	SubjectGroup     = "group"
	ScopeAgentSet    = "agent_set"
	StateActive      = "active"
	StateRevoked     = "revoked"
)

// Page sizes of the list, as the directory's.
const (
	DefaultPage = 100
	MaxPage     = 200
)

var (
	ErrNotFound        = errors.New("not found")
	ErrInvalid         = errors.New("invalid request")
	ErrForbidden       = errors.New("forbidden")
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrConflict        = errors.New("conflict")
	ErrUnavailable     = errors.New("unavailable")
)

var (
	safeKey = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,256}$`)
	keyLeak = regexp.MustCompile(`(?i)(password|secret|token|authorization|credential|bearer|sk_live_|ghp_|AKIA)`)
)

// SubjectRef names a binding's subject: an active SCIM user (kind principal) or an active SCIM group (kind group).
type SubjectRef struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// ScopeRef names a binding's scope: the agent set of one active SCIM owner group (kind agent_set).
type ScopeRef struct {
	Kind         string `json:"kind"`
	OwnerGroupID string `json:"owner_group_id"`
}

// CreateInput is the POST body, {"subject": {"kind", "id"}, "role", "scope": {"kind", "owner_group_id"}}; every
// part is presence-checked (validateCreate).
type CreateInput struct {
	Subject *SubjectRef `json:"subject"`
	Role    *string     `json:"role"`
	Scope   *ScopeRef   `json:"scope"`
}

// RoleBinding is a binding as POST (201), GET by id and the list return it, in its current state (active or
// revoked). revoked_by and revoked_at are present once it is revoked.
type RoleBinding struct {
	ID        string     `json:"id"`
	Subject   SubjectRef `json:"subject"`
	Role      string     `json:"role"`
	Scope     ScopeRef   `json:"scope"`
	State     string     `json:"state"`
	CreatedBy string     `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
	RevokedBy *string    `json:"revoked_by,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

// ListPage is one page of live bindings ordered by id, paged as the directory pages: next_cursor is the last id of
// a full page, else null.
type ListPage struct {
	Items      []RoleBinding `json:"items"`
	NextCursor *string       `json:"next_cursor"`
}

// StatusOf maps a domain error to its HTTP status and ErrorV1 code. There is no 429 (no cap is imposed) and no 413
// (an oversized body is ErrInvalid).
func StatusOf(err error) (int, string) {
	switch {
	case errors.Is(err, ErrInvalid):
		return 400, "ERROR_CODE_V1_INVALID_ARGUMENT"
	case errors.Is(err, ErrUnauthenticated):
		return 401, "ERROR_CODE_V1_UNAUTHENTICATED"
	case errors.Is(err, ErrForbidden):
		return 403, "ERROR_CODE_V1_PERMISSION_DENIED"
	case errors.Is(err, ErrNotFound):
		return 404, "ERROR_CODE_V1_NOT_FOUND"
	case errors.Is(err, ErrConflict):
		return 409, "ERROR_CODE_V1_ALREADY_EXISTS"
	default:
		return 503, "ERROR_CODE_V1_UNAVAILABLE"
	}
}

// permitted: a write (create, revoke) needs entitlement.manage (admin); a read needs entitlement.manage or
// audit.read (admin, auditor: an access review reads who may do what).
func permitted(role string, write bool) bool {
	admin := rbac.Allowed(role, rbac.EntitlementManage)
	if write {
		return admin
	}
	return admin || rbac.Allowed(role, rbac.AuditRead)
}

// validateCreate checks the body before the database: every part present, a known subject kind, a bindable role
// (rbac.BindableRoles: a binding never names a role without scoped actions), the agent_set scope, canonical ids.
func validateCreate(in CreateInput) (RoleBinding, error) {
	if in.Subject == nil || in.Role == nil || in.Scope == nil {
		return RoleBinding{}, ErrInvalid
	}
	if in.Subject.Kind != SubjectPrincipal && in.Subject.Kind != SubjectGroup {
		return RoleBinding{}, ErrInvalid
	}
	if !slices.Contains(rbac.BindableRoles(), *in.Role) {
		return RoleBinding{}, ErrInvalid
	}
	if in.Scope.Kind != ScopeAgentSet || !uuidPattern.MatchString(in.Subject.ID) || !uuidPattern.MatchString(in.Scope.OwnerGroupID) {
		return RoleBinding{}, ErrInvalid
	}
	return RoleBinding{Subject: *in.Subject, Role: *in.Role, Scope: *in.Scope}, nil
}

func validKey(key string) bool { return safeKey.MatchString(key) && !keyLeak.MatchString(key) }
