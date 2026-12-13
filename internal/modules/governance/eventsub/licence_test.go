package eventsub

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/edition"
)

// TestStreamFormatsLicence (F9): with the licence seam refusing streams, the formats ocsf, sentinel and
// secops are refused with siem.sinks right after authorization (before validation and the database); cloudevents and
// no format pass the seam; without the option every format passes; the HTTP refusal is the licence 403.
func TestStreamFormatsLicence(t *testing.T) {
	on := func(context.Context) bool { return true }
	locked := NewService(nil, WithPack(on), WithStreams(func() bool { return false }))
	licensed := NewService(nil, WithPack(on), WithStreams(func() bool { return true }))
	open := NewService(nil, WithPack(on))
	admin := unitCtx(t, "admin", "k1", true)
	// An otherwise empty input: without the seam, validation refuses it (ErrInvalid).
	create := func(svc *Service, format *string) error {
		_, err := svc.Create(admin, CreateInput{Format: format})
		return err
	}
	for _, format := range []string{FormatOCSF, FormatSentinel, FormatSecOps} {
		f, ok := edition.RequiredFeature(create(locked, strp(format)))
		if !ok || f != edition.SIEMSinks {
			t.Errorf("%s with the seam: licence refusal %v %q", format, ok, f)
		}
		for name, svc := range map[string]*Service{"licensed": licensed, "no option": open} {
			if err := create(svc, strp(format)); !errors.Is(err, ErrInvalid) {
				t.Errorf("%s %s: %v, want validation's ErrInvalid", format, name, err)
			}
		}
	}
	for _, format := range []*string{nil, strp(FormatCloudEvents)} {
		if err := create(locked, format); !errors.Is(err, ErrInvalid) {
			t.Errorf("format %v with the seam: %v, want validation's ErrInvalid", format, err)
		}
	}
	// The seam runs after authorization: a pack-off service is still 404.
	off := NewService(nil, WithPack(func(context.Context) bool { return false }), WithStreams(func() bool { return false }))
	if err := create(off, strp(FormatOCSF)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pack off: %v", err)
	}

	for _, format := range []string{FormatOCSF, FormatSentinel, FormatSecOps} {
		body := `{"event_types":["audit.recorded"],"format":"` + format + `","endpoint":"https://hooks.example.com/ent","secret_ref":"hooks-signing"}`
		req := httptest.NewRequest(http.MethodPost, "/v1/event-subscriptions", strings.NewReader(body)).WithContext(admin)
		rec := httptest.NewRecorder()
		NewHandler(locked).ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: %d %s", format, rec.Code, rec.Body)
		}
		parsed, err := contracts.ParseErrorJSON(rec.Body.Bytes())
		if err != nil {
			t.Fatalf("%s: ParseErrorJSON(%s): %v", format, rec.Body, err)
		}
		var e struct {
			ReasonCode string `json:"reason_code"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
			t.Fatal(err)
		}
		if parsed.GetCode().String() != "ERROR_CODE_V1_PERMISSION_DENIED" || parsed.GetRequestId() != unitRequest ||
			!slices.Equal(parsed.GetDetails(), []string{"feature:siem.sinks"}) || e.ReasonCode != "enterprise_licence_required" {
			t.Fatalf("%s: refusal %s", format, rec.Body)
		}
	}
}
