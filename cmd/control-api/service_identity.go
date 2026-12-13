package main

// Workload identity for platform services (spec §1).
//
// In-cluster, a platform service is identified by its X.509-SVID on the mutual-TLS service
// listener (service_listener.go). This file keeps the development-only JWT-SVID path on the
// plain-HTTP human listener: it is honored only when CONTROL_API_ENVIRONMENT is explicitly
// local or ci ((iii)); anywhere else any Authorization header there is 401 and
// counted in control_api_service_plaintext_refused_total.
//
// A JWT-SVID in "Authorization: Bearer" is verified with go-spiffe jwtsvid.ParseAndValidate
// against the JWT bundles of the SPIRE Workload API (never wim, which accepts agent IDs only).
// The SVID must carry exactly the audience "control-api", the configured issuer, and a lifetime
// (exp - iat) of at most 900s. Its SPIFFE ID must be an exact allowlist entry. The tenant comes
// from X-Ent-Service-Tenant, honored only for allowlisted services (a human session sending it
// has it ignored). On either listener a service may call only the route templates of its
// allowlist groups; anywhere else it is 403 after Pack. Every allowed call writes one
// control_api.service_read audit row carrying the SHA-256 digest of the SPIFFE ID (never the
// ID itself).

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/spiffe/go-spiffe/v2/bundle/jwtbundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
)

const (
	serviceAudience     = "control-api"
	serviceTenantHeader = "X-Ent-Service-Tenant"
	maxServiceSVIDLife  = 900 * time.Second
	serviceReadAction   = "control_api.service_read"
	serviceAuditOutcome = "success"
)

// serviceCaller is the verified workload behind a request.
type serviceCaller struct {
	IDDigest string // hex SHA-256 of the SPIFFE ID
	Role     string // service role (injection-classifier)
	// routes are the route templates of the caller's allowlist groups (route -> group).
	routes map[string]string
}

// lazyBundles is a jwtbundle.Source that is filled once the Workload API answers; until
// then every lookup fails, so every SVID is refused (401).
type lazyBundles struct {
	mu  sync.RWMutex
	src jwtbundle.Source
}

func (l *lazyBundles) set(src jwtbundle.Source) {
	l.mu.Lock()
	l.src = src
	l.mu.Unlock()
}

func (l *lazyBundles) GetJWTBundleForTrustDomain(td spiffeid.TrustDomain) (*jwtbundle.Bundle, error) {
	l.mu.RLock()
	src := l.src
	l.mu.RUnlock()
	if src == nil {
		return nil, fmt.Errorf("jwt bundles unavailable")
	}
	return src.GetJWTBundleForTrustDomain(td)
}

type serviceVerifier struct {
	bundles jwtbundle.Source
	issuer  string
	allow   map[string]serviceGrant // exact SPIFFE ID -> role and routes
	now     func() time.Time
}

func (s *serviceVerifier) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// verify returns the allowlisted SPIFFE ID and its grant.
func (s *serviceVerifier) verify(header []string) (string, serviceGrant, bool) {
	if s == nil || s.bundles == nil || len(header) != 1 || !strings.HasPrefix(header[0], "Bearer ") {
		return "", serviceGrant{}, false
	}
	token := strings.TrimPrefix(header[0], "Bearer ")
	if token == "" || len(token) > 8<<10 || strings.ContainsAny(token, " \t") {
		return "", serviceGrant{}, false
	}
	svid, err := jwtsvid.ParseAndValidate(token, s.bundles, []string{serviceAudience})
	if err != nil {
		return "", serviceGrant{}, false
	}
	if len(svid.Audience) != 1 || svid.Audience[0] != serviceAudience {
		return "", serviceGrant{}, false
	}
	if iss, _ := svid.Claims["iss"].(string); s.issuer == "" || iss != s.issuer {
		return "", serviceGrant{}, false
	}
	iat, ok := numericClaim(svid.Claims["iat"])
	if !ok || svid.Expiry.Sub(iat) > maxServiceSVIDLife || svid.Expiry.Sub(iat) <= 0 || !s.clock().Before(svid.Expiry) {
		return "", serviceGrant{}, false
	}
	id := svid.ID.String()
	grant, ok := s.allow[id]
	if !ok {
		return "", serviceGrant{}, false
	}
	return id, grant, true
}

func numericClaim(v any) (time.Time, bool) {
	var f float64
	switch n := v.(type) {
	case float64:
		f = n
	case json.Number:
		parsed, err := n.Float64()
		if err != nil {
			return time.Time{}, false
		}
		f = parsed
	default:
		return time.Time{}, false
	}
	if f <= 0 || math.IsNaN(f) || math.IsInf(f, 0) {
		return time.Time{}, false
	}
	return time.Unix(int64(f), 0), true
}

// identify authenticates a workload and binds the bounded tenant header.
func (s *serviceVerifier) identify(r *http.Request) (verified, bool) {
	id, grant, ok := s.verify(r.Header.Values("Authorization"))
	if !ok {
		return verified{}, false
	}
	return serviceIdentity(r, id, grant)
}

// serviceIdentity binds the bounded tenant header to an authenticated, allowlisted SPIFFE ID
// (either listener). The header must be exactly one canonical UUIDv7.
func serviceIdentity(r *http.Request, id string, grant serviceGrant) (verified, bool) {
	tenants := r.Header.Values(serviceTenantHeader)
	if len(tenants) != 1 || !uuidV7.MatchString(tenants[0]) {
		return verified{}, false
	}
	role, ok := serviceRoles[grant.role]
	if !ok || len(grant.routes) == 0 {
		return verified{}, false
	}
	digest := sha256.Sum256([]byte(id))
	return verified{
		TenantID:      tenants[0],
		PrincipalID:   servicePrincipalID(id),
		Role:          role,
		PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE,
		Service:       &serviceCaller{IDDigest: hex.EncodeToString(digest[:]), Role: grant.role, routes: grant.routes},
	}, true
}

// servicePrincipalID is a stable UUIDv7-shaped principal for a SPIFFE ID (module actors need
// a UUIDv7 principal). It is derived, never taken from the request.
func servicePrincipalID(spiffeID string) string {
	sum := sha256.Sum256([]byte("ent-harness/service-principal/v1:" + spiffeID))
	b := sum[:16]
	b[6] = b[6]&0x0f | 0x70
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// serviceGuard runs after Pack: a service may call only the route templates of its allowlist
// groups (403 elsewhere), and each allowed call is audited before the module runs. A failed
// audit write refuses the read (fail closed).
type serviceGuard struct {
	db    *sql.DB
	reads *prometheus.CounterVec
}

func (g serviceGuard) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v, _ := verifiedFrom(r.Context())
		if v.Service == nil {
			next.ServeHTTP(w, r)
			return
		}
		if _, ok := v.Service.routes[r.Pattern]; !ok || !rbac.Allowed(v.Role, rbac.AuditRead) {
			writeError(w, r, http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", "forbidden")
			return
		}
		if err := g.audit(r.Context(), v, r.Pattern); err != nil {
			writeError(w, r, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
			return
		}
		if g.reads != nil {
			g.reads.WithLabelValues(r.Pattern).Inc()
		}
		next.ServeHTTP(w, r)
	})
}

// serviceResources names the audited resource of each service route the platform wires today
//: the classify route spends the tenant's model budget.
var serviceResources = map[string]string{
	modelgw.InjectionRoute: "injection_classify",
}

// serviceResource is the audited resource of a service route. A route the allowlist names but
// the table above does not (a group added in configuration only) is named for its first /v1
// path segment, so its rows never claim another route's resource.
func serviceResource(route string) string {
	if res, ok := serviceResources[route]; ok {
		return res
	}
	_, path, _ := strings.Cut(route, " ")
	seg, _, _ := strings.Cut(strings.TrimPrefix(path, "/v1/"), "/")
	if seg == "" || strings.ContainsAny(seg, "{}") || seg == path {
		return "service_route"
	}
	return seg
}

func (g serviceGuard) audit(ctx context.Context, v verified, route string) error {
	if g.db == nil {
		return fmt.Errorf("audit unavailable")
	}
	if _, ok := tenancy.FromContext(ctx); !ok {
		return tenancy.ErrTenantContextRequired
	}
	tx, err := g.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return err
	}
	payload, err := json.Marshal(map[string]string{"service_digest": v.Service.IDDigest, "route": route, "service_role": v.Service.Role})
	if err != nil {
		return err
	}
	b, _ := bridgedFrom(ctx)
	if _, err = (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{
		TenantID: v.TenantID, OccurredAt: time.Now().UTC(), Actor: "service:" + v.Service.IDDigest,
		Action: serviceReadAction, Resource: serviceResource(route), Outcome: serviceAuditOutcome,
		RequestID: b.RequestID, TraceID: b.TraceID, PolicyBundle: rbac.BundleID(), Payload: payload,
	}); err != nil {
		return err
	}
	return tx.Commit()
}
