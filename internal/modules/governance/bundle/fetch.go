package bundle

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	policybundle "github.com/pingalert/agent-guard/internal/shared/bundle"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// bundle fetch route for the hybrid data plane. NewFetchHandler is a separate
// constructor from NewHandler: it is mounted only on the control API's data-plane mTLS
// listener (cmd/control-api/mount_dataplane.go), whose guard binds the tenant from the
// client certificate, checks revocation and agp.hybrid, and never on the human listener.
//
//	GET /v1/policy-bundles/{bundle_id}/current/{artifact}   artifact: manifest | signature | archive
//
// "current" is the tenant's highest published version of the bundle. The body is the exact
// stored object; ETag is the quoted manifest SHA-256 (identical for the three artifacts of
// one version, so a data plane detects a publish racing its fetch) and X-Bundle-Version the
// version. Each object is checked against the published row (manifest SHA-256, archive
// digest, signature) before it is served; a mismatch or a missing object is 503. An unknown
// bundle, another tenant's bundle (invisible under RLS), an unknown artifact, no bound
// tenant and agp.hybrid off are one indistinguishable 404. There is no actor and no RBAC
// capability on this route: the certificate identity is the authorization.

// FetchRoute is the data-plane bundle fetch pattern.
const FetchRoute = "GET /v1/policy-bundles/{bundle_id}/current/{artifact}"

// currentBundle is the published row the fetch route serves and checks objects against.
type currentBundle struct {
	Version        int
	ManifestSHA256 string
	Digest         string
	Signature      string
}

// lookupCurrent reads the tenant's highest published version of bundleID through an
// RLS-bound read-only transaction (a package variable so unit tests can run without a
// database; fetch_integration_test.go exercises the database path).
var lookupCurrent = func(ctx context.Context, s *Service, bundleID string) (currentBundle, error) {
	if s.db == nil {
		return currentBundle{}, ErrUnavailable
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return currentBundle{}, err
	}
	defer tx.Rollback()
	var c currentBundle
	err = tx.QueryRowContext(ctx, `SELECT version, manifest_sha256, digest, signature FROM policy_bundles
		WHERE bundle_id = $1 ORDER BY version DESC LIMIT 1`, bundleID).Scan(&c.Version, &c.ManifestSHA256, &c.Digest, &c.Signature)
	if errors.Is(err, sql.ErrNoRows) {
		return currentBundle{}, ErrNotFound
	}
	if err != nil {
		return currentBundle{}, ErrUnavailable
	}
	return c, commit(tx)
}

// NewFetchHandler serves the data-plane bundle fetch route.
func NewFetchHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(FetchRoute, func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Query()) != 0 {
			writeError(w, r, ErrInvalid)
			return
		}
		body, cur, contentType, err := svc.fetchCurrent(r.Context(), r.PathValue("bundle_id"), r.PathValue("artifact"))
		if errors.Is(err, ErrNotFound) {
			fetchNotFound(w)
			return
		}
		if err != nil {
			writeError(w, r, err)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("ETag", `"`+cur.ManifestSHA256+`"`)
		w.Header().Set("X-Bundle-Version", strconv.Itoa(cur.Version))
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body) // #nosec G705 -- the integrity-checked stored object, served with an explicit non-HTML Content-Type and X-Content-Type-Options: nosniff to an mTLS machine client
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { fetchNotFound(w) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !svc.enabled(r.Context()) {
			fetchNotFound(w)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// fetchNotFound is the data-plane listener's 404 (cmd/control-api dataplaneNotFound): the same
// headers and ErrorV1 fields for an unknown bundle, another tenant's bundle, an unknown
// artifact and the pack off as for a refused certificate identity, so nothing on this
// listener tells them apart.
func fetchNotFound(w http.ResponseWriter) {
	requestID, err := types.NewUUIDv7()
	if err != nil {
		requestID = ""
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNotFound)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": "ERROR_CODE_V1_NOT_FOUND", "message": "not found", "request_id": requestID})
}

// fetchCurrent returns one artifact of the bound tenant's current version, checked against
// the published row.
func (s *Service) fetchCurrent(ctx context.Context, bundleID, artifact string) ([]byte, currentBundle, string, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok || !types.Valid(types.PrincipalID(bundleID)) {
		return nil, currentBundle{}, "", ErrNotFound
	}
	if artifact != "manifest" && artifact != "signature" && artifact != "archive" {
		return nil, currentBundle{}, "", ErrNotFound
	}
	cur, err := lookupCurrent(ctx, s, bundleID)
	if err != nil {
		return nil, currentBundle{}, "", err
	}
	if s.objects == nil {
		return nil, currentBundle{}, "", ErrUnavailable
	}
	b := policybundle.PolicyBundleV1{TenantID: scope.TenantID, BundleID: bundleID, Version: cur.Version}
	relative, contentType := b.ManifestKey(), "application/json"
	switch artifact {
	case "signature":
		relative, contentType = b.SignatureKey(), "text/plain; charset=utf-8"
	case "archive":
		relative, contentType = b.ObjectKey(), "application/zstd"
	}
	key, err := object.TenantKey(scope.TenantID, relative)
	if err != nil {
		return nil, currentBundle{}, "", ErrUnavailable
	}
	_, body, err := s.objects.Get(scope.TenantID, key)
	if err != nil || len(body) == 0 {
		return nil, currentBundle{}, "", ErrUnavailable
	}
	sum := sha256.Sum256(body)
	var intact bool
	switch artifact {
	case "manifest":
		intact = hex.EncodeToString(sum[:]) == cur.ManifestSHA256
	case "archive":
		intact = "sha256:"+hex.EncodeToString(sum[:]) == cur.Digest && len(body) <= MaxArchiveBytes
	default:
		intact = cur.Signature != "" && strings.TrimSpace(string(body)) == cur.Signature && len(body) <= maxSignature
	}
	if !intact {
		return nil, currentBundle{}, "", ErrUnavailable
	}
	return body, cur, contentType, nil
}
