package telemetry

import (
	"context"
	"regexp"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

type principalKey struct{}
type packKey struct{}

var opaqueID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
var packID = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

// Call these only after the application's authentication and entitlement checks.
func WithPrincipal(ctx context.Context, id string) context.Context {
	if !opaqueID.MatchString(id) {
		return ctx
	}
	return context.WithValue(ctx, principalKey{}, id)
}

func WithPack(ctx context.Context, id string) context.Context {
	if !packID.MatchString(id) {
		return ctx
	}
	return context.WithValue(ctx, packKey{}, id)
}

func RequiredSpanAttributes(ctx context.Context) []attribute.KeyValue {
	attrs := make([]attribute.KeyValue, 0, 3)
	if scope, ok := tenancy.FromContext(ctx); ok && opaqueID.MatchString(scope.TenantID) {
		attrs = append(attrs, attribute.String("platform.tenant.id", scope.TenantID))
	}
	if id, ok := ctx.Value(principalKey{}).(string); ok && opaqueID.MatchString(id) {
		attrs = append(attrs, attribute.String("platform.principal.id", id))
	}
	if id, ok := ctx.Value(packKey{}).(string); ok && packID.MatchString(id) {
		attrs = append(attrs, attribute.String("platform.pack.id", id))
	}
	return attrs
}

// EnrichSpan is called downstream only after authentication and entitlement
// middleware attaches verified identity to the request context.
func EnrichSpan(ctx context.Context) {
	trace.SpanFromContext(ctx).SetAttributes(RequiredSpanAttributes(ctx)...)
}
