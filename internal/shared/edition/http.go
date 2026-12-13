package edition

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// Route is the edition read every authenticated principal may make.
const Route = "GET /v1/edition"

// RequiredError is the refusal of a feature the installation's licence does not enable.
type RequiredError struct{ Feature Feature }

func (e *RequiredError) Error() string { return "enterprise licence required: " + string(e.Feature) }

// Required is the error a module seam returns for a feature the licence does not enable.
func Required(f Feature) error { return &RequiredError{Feature: f} }

// RequiredFeature finds a RequiredError in err's chain.
func RequiredFeature(err error) (Feature, bool) {
	var re *RequiredError
	if errors.As(err, &re) && re != nil {
		return re.Feature, true
	}
	return "", false
}

// requiredBody is spec I-3's ErrorV1 body; the feature id is its only detail.
type requiredBody struct {
	Code       string   `json:"code"`
	Message    string   `json:"message"`
	RequestID  string   `json:"request_id"`
	Details    []string `json:"details"`
	ReasonCode string   `json:"reason_code"`
}

// WriteRequired writes the 403 refusal for f. A requestID that is not a UUIDv7 is replaced by a new one.
func WriteRequired(w http.ResponseWriter, requestID string, f Feature) {
	if !uuidV7.MatchString(requestID) {
		requestID = newUUIDv7()
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(requiredBody{Code: "ERROR_CODE_V1_PERMISSION_DENIED", Message: "enterprise licence required",
		RequestID: requestID, Details: []string{"feature:" + string(f)}, ReasonCode: "enterprise_licence_required"})
}

// Require calls next only when s enables f, and writes the refusal otherwise. A nil s is the open-source edition.
func Require(s *State, f Feature, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.Enabled(f) {
			WriteRequired(w, "", f)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type featureState struct {
	ID      Feature `json:"id"`
	Enabled bool    `json:"enabled"`
}

type editionBody struct {
	Edition    string         `json:"edition"`
	Status     Status         `json:"status"`
	Reason     string         `json:"reason,omitempty"`
	Trust      Trust          `json:"trust,omitempty"`
	LicenceID  string         `json:"licence_id,omitempty"`
	Licensee   string         `json:"licensee,omitempty"`
	NotBefore  string         `json:"not_before,omitempty"`
	ExpiresAt  string         `json:"expires_at,omitempty"`
	GraceUntil string         `json:"grace_until,omitempty"`
	MaxTenants *int           `json:"max_tenants,omitempty"`
	Features   []featureState `json:"features"`
}

// View is the GET /v1/edition body of s at its clock.
func view(s *State) editionBody {
	b := editionBody{Edition: string(StatusOSS), Status: s.Status(), Reason: s.Reason(), Features: make([]featureState, 0, len(Features))}
	for _, f := range Features {
		b.Features = append(b.Features, featureState{ID: f, Enabled: s.Enabled(f)})
	}
	if l, ok := s.Licence(); ok {
		tenants := l.MaxTenants
		b.Edition, b.Trust, b.LicenceID, b.Licensee = l.Edition, s.Trust(), l.LicenceID, l.Licensee
		b.NotBefore, b.ExpiresAt, b.GraceUntil = formatTime(l.NotBefore), formatTime(l.ExpiresAt), formatTime(l.ExpiresAt.Add(GracePeriod))
		b.MaxTenants = &tenants
	}
	return b
}

// NewHandler serves Route: 200 with the installation's edition, status, licence fields and every feature's state. It
// reads no dependency. The composing binary mounts it behind authentication.
func NewHandler(s *State) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "application/json")
		h.Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(view(s))
	})
}

// newUUIDv7 returns a lowercase canonical UUIDv7 (RFC 9562).
func newUUIDv7() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "00000000-0000-7000-8000-000000000000"
	}
	ms := uint64(time.Now().UnixMilli())
	for i := 5; i >= 0; i-- {
		b[i] = byte(ms)
		ms >>= 8
	}
	b[6] = b[6]&0x0f | 0x70
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}
