package tenancy

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"strings"
	"testing"

	_ "github.com/lib/pq"
)

func TestTenantStoreRequiresContext(t *testing.T) {
	db, err := sql.Open("postgres", "postgres://tenancy_app:invalid@127.0.0.1:1/tenancy?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	for _, topology := range []Topology{TopologyPooled, TopologyDedicatedSchema, TopologyDedicatedDatabase} {
		store, err := NewPostgres(db, topology)
		if err != nil {
			t.Fatalf("topology %s: %v", topology, err)
		}
		if store.Topology() != topology {
			t.Fatalf("topology = %s, want %s", store.Topology(), topology)
		}
		assertNoEmbeddedDatabase(t, store)
		_, err = store.GetTenant(context.Background(), "01999999-0000-7000-8000-000000000001")
		if !errors.Is(err, ErrTenantContextRequired) {
			t.Fatalf("topology %s missing context returned %v, want ErrTenantContextRequired before SQL", topology, err)
		}
	}
	if _, err := NewPostgres(db, Topology("customer-dedicated-db")); err == nil {
		t.Fatal("unknown topology accepted")
	}
	pooled, err := NewPostgres(db, TopologyPooled)
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := WithTenant(context.Background(), "01999999-0000-7000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	scope, ok := FromContext(ctx)
	if !ok || scope.TenantID != "01999999-0000-7000-8000-000000000001" {
		t.Fatalf("context = %+v ok=%v", scope, ok)
	}
	if scope.TelemetryKey == "" || scope.TelemetryKey == scope.TenantID || strings.Contains(scope.TelemetryKey, scope.TenantID) || len(scope.TelemetryKey) != 64 {
		t.Fatalf("telemetry key leaks or is unstable: %q", scope.TelemetryKey)
	}
	again, err := WithTenant(context.Background(), scope.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	other, ok := FromContext(again)
	if !ok || other.TelemetryKey != scope.TelemetryKey {
		t.Fatal("telemetry key changed for the same tenant")
	}
	_, err = pooled.GetTenant(ctx, scope.TenantID)
	if err == nil || errors.Is(err, ErrTenantContextRequired) {
		t.Fatalf("present context on closed database = %v", err)
	}
}

func assertNoEmbeddedDatabase(t *testing.T, store *PostgresStore) {
	t.Helper()
	value := reflect.ValueOf(store).Elem()
	typ := value.Type()
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		lower := strings.ToLower(field.Name)
		if lower == "database" || lower == "dsn" || strings.Contains(lower, "host") || strings.Contains(lower, "conn") {
			t.Fatalf("TenantStore embeds topology database field %s", field.Name)
		}
		if field.Type.Kind() == reflect.String {
			text := value.Field(i).String()
			if strings.Contains(text, "://") || strings.Contains(strings.ToLower(text), "postgres") {
				t.Fatalf("TenantStore field %s embeds database %q", field.Name, text)
			}
		}
	}
}
