// Package trustedissuer serves a tenant's approved trusted issuers to its
// admins. It only reads: a registration is put or removed through a trusted_issuer change request
// (internal/modules/governance/sod), never here, and governance 0041's guard refuses any other writer.
//
//	GET /v1/trusted-issuers          the tenant's registrations, by name
//	GET /v1/trusted-issuers/{name}   one registration
//
// Both need entitlement.manage, the capability of the admin-only routes (renames it at its
// call-site inventory). With the agp.identity pack off every path is an indistinguishable 404.
package trustedissuer

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Pack gates the routes: the identity fabric (sod's pack).
const Pack kernel.PackID = "agp.identity"

// CapabilityManage is the RBAC capability both routes check (admin-only): rbac.matrix.v2's entitlement.manage.
const CapabilityManage = rbac.EntitlementManage

var (
	ErrNotFound        = errors.New("not found")
	ErrForbidden       = errors.New("forbidden")
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrInvalid         = errors.New("invalid request")
	ErrUnavailable     = errors.New("unavailable")
)

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// Issuer is one approved registration. Subjects maps an agent claim value to the tenant's agent id.
type Issuer struct {
	ID                 string            `json:"id"`
	Name               string            `json:"name"`
	Issuer             string            `json:"issuer"`
	Audience           string            `json:"audience"`
	JWKSURI            string            `json:"jwks_uri"`
	AgentClaim         string            `json:"agent_claim"`
	MaxLifetimeSeconds int               `json:"max_lifetime_seconds"`
	Subjects           map[string]string `json:"subjects"`
	Revision           int               `json:"revision"`
	ChangeRequestID    string            `json:"change_request_id"`
	CreatedAt          time.Time         `json:"created_at"`
	UpdatedAt          time.Time         `json:"updated_at"`
}

// Actor must come from trusted upstream authentication (cmd/control-api bridge).
type Actor struct {
	PrincipalID, Role, RequestID string
}

type actorKey struct{}

func WithActor(ctx context.Context, actor Actor) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

func actorFrom(ctx context.Context) (Actor, bool) {
	actor, ok := ctx.Value(actorKey{}).(Actor)
	if !ok || actor.Role == "" || !types.Valid(types.PrincipalID(actor.PrincipalID)) || !types.Valid(types.PrincipalID(actor.RequestID)) {
		return Actor{}, false
	}
	return actor, true
}

// Service reads trusted_issuers in the caller's tenant.
type Service struct {
	db   *sql.DB
	pack func(context.Context) bool
}

func NewService(db *sql.DB, pack func(context.Context) bool) *Service {
	return &Service{db: db, pack: pack}
}

func (s *Service) enabled(ctx context.Context) bool {
	return s != nil && s.pack != nil && s.pack(ctx)
}

// authorize denies before the database: pack, identity, then entitlement.manage.
func (s *Service) authorize(ctx context.Context) error {
	if !s.enabled(ctx) {
		return ErrNotFound
	}
	if _, ok := tenancy.FromContext(ctx); !ok {
		return ErrUnauthenticated
	}
	actor, ok := actorFrom(ctx)
	if !ok {
		return ErrUnauthenticated
	}
	if !rbac.Allowed(actor.Role, CapabilityManage) {
		return ErrForbidden
	}
	return nil
}

const selectIssuers = `SELECT id::text, name, issuer, audience, jwks_uri, agent_claim, max_lifetime_seconds, subjects::text, revision,
	change_request_id::text, created_at, updated_at FROM trusted_issuers`

// List returns the tenant's registrations ordered by name.
func (s *Service) List(ctx context.Context) ([]Issuer, error) {
	if err := s.authorize(ctx); err != nil {
		return nil, err
	}
	out := []Issuer{}
	err := s.read(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, selectIssuers+` ORDER BY name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			issuer, err := scan(rows)
			if err != nil {
				return err
			}
			out = append(out, issuer)
		}
		return rows.Err()
	})
	return out, err
}

// Get returns the tenant's registration of name; any other name (or another tenant's) is ErrNotFound.
func (s *Service) Get(ctx context.Context, name string) (Issuer, error) {
	if err := s.authorize(ctx); err != nil {
		return Issuer{}, err
	}
	if !nameRe.MatchString(name) {
		return Issuer{}, ErrNotFound
	}
	var out Issuer
	err := s.read(ctx, func(tx *sql.Tx) error {
		issuer, err := scan(tx.QueryRowContext(ctx, selectIssuers+` WHERE name = $1`, name))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		out = issuer
		return err
	})
	return out, err
}

// read runs fn in a read-only transaction bound to the caller's tenant (RLS).
func (s *Service) read(ctx context.Context, fn func(*sql.Tx) error) error {
	if s.db == nil {
		return ErrUnavailable
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return ErrUnavailable
	}
	if err = fn(tx); err != nil {
		if errors.Is(err, ErrNotFound) {
			return err
		}
		return ErrUnavailable
	}
	if tx.Commit() != nil {
		return ErrUnavailable
	}
	return nil
}

type scanner interface{ Scan(...any) error }

func scan(sc scanner) (Issuer, error) {
	var (
		out      Issuer
		subjects string
	)
	if err := sc.Scan(&out.ID, &out.Name, &out.Issuer, &out.Audience, &out.JWKSURI, &out.AgentClaim, &out.MaxLifetimeSeconds, &subjects,
		&out.Revision, &out.ChangeRequestID, &out.CreatedAt, &out.UpdatedAt); err != nil {
		return Issuer{}, err
	}
	if err := json.Unmarshal([]byte(subjects), &out.Subjects); err != nil {
		return Issuer{}, err
	}
	out.CreatedAt, out.UpdatedAt = out.CreatedAt.UTC(), out.UpdatedAt.UTC()
	return out, nil
}
