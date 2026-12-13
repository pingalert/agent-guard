package tenancy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
)

var ErrTenantContextRequired = errors.New("tenant context required")

var tenantUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

type Scope struct {
	TenantID     string
	TelemetryKey string
}

type contextKey struct{}

func WithTenant(ctx context.Context, tenantID string) (context.Context, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if !tenantUUID.MatchString(tenantID) {
		return nil, ErrTenantContextRequired
	}
	sum := sha256.Sum256([]byte("ent-harness/tenant/v1\x00" + tenantID))
	scope := Scope{TenantID: tenantID, TelemetryKey: hex.EncodeToString(sum[:])}
	return context.WithValue(ctx, contextKey{}, scope), nil
}

func FromContext(ctx context.Context) (Scope, bool) {
	if ctx == nil {
		return Scope{}, false
	}
	scope, ok := ctx.Value(contextKey{}).(Scope)
	if !ok || scope.TenantID == "" {
		return Scope{}, false
	}
	return scope, true
}
