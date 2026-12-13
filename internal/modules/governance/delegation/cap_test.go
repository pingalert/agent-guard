package delegation

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lib/pq"
)

// TestGrantLimitRefusal: governance 0052's refusal (SQLSTATE 54000) is ErrGrantLimit, answered 429
// RESOURCE_EXHAUSTED with the message "delegation limit reached"; no other database error becomes it.
func TestGrantLimitRefusal(t *testing.T) {
	if err := storeErr(fmt.Errorf("insert: %w", &pq.Error{Code: "54000"})); err != ErrGrantLimit {
		t.Fatalf("storeErr(54000) = %v, want ErrGrantLimit", err)
	}
	if err := storeErr(&pq.Error{Code: "54001"}); err != ErrUnavailable {
		t.Fatalf("storeErr(54001) = %v, want ErrUnavailable", err)
	}
	if status, code := StatusOf(ErrGrantLimit); status != 429 || code != "ERROR_CODE_V1_RESOURCE_EXHAUSTED" {
		t.Fatalf("StatusOf(ErrGrantLimit) = %d %s, want 429 ERROR_CODE_V1_RESOURCE_EXHAUSTED", status, code)
	}
	rec := httptest.NewRecorder()
	writeError(rec, httptest.NewRequest(http.MethodPost, "/v1/delegations", nil).WithContext(context.Background()), ErrGrantLimit)
	wantStatus(t, rec, 429, "ERROR_CODE_V1_RESOURCE_EXHAUSTED")
	if msg := publicMessage(ErrGrantLimit); msg != "delegation limit reached" {
		t.Fatalf("publicMessage(ErrGrantLimit) = %q", msg)
	}
}
