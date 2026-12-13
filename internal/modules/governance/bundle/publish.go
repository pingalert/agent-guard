// Package bundle is the control-plane publisher of signed policy/entitlement bundles
//. The bundle-publisher Job (deploy/helm/control/templates/
// bundle-publisher.yaml) signs a PolicyBundleV1 manifest with Cosign 3.1.3
// (scripts/security/sign_policy_bundle.sh) and POSTs it here with the archive and the
// detached signature. The service verifies before it stores anything: the signing key must
// be a trusted public key resolved through the SecretProvider, the signature must verify
// over the exact manifest bytes, the manifest must be this tenant's, the archive must match
// the signed digest, the bundle must not be stale and its version must be strictly newer
// than every published version of that bundle (no rollback). Only then are the archive,
// manifest and signature written under the tenant prefix
// (bundles/{tenant_id}/{bundle_id}/{version}.tar.zst, .json, .json.sig) and the
// policy_bundles row, its redacted audit row and its agp.hybrid.bundle.published
// PlatformCloudEventV1 committed in one transaction.
//
// The HTTP surface (NewHandler) is not mounted in cmd/control-api by this change (the
// composition root is outside its boundary), exactly like the other governance modules.
// With agp.hybrid off every path is an indistinguishable 404.
package bundle

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	policybundle "github.com/pingalert/agent-guard/internal/shared/bundle"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	eventSource    = "urn:pingalert:agentguard:agp:hybrid"
	eventSchema    = "https://schemas.agentguard.pingalert.io/v1/policy-bundle-event.json"
	eventPublished = "agp.hybrid.bundle.published"
	actionPublish  = "agp.hybrid.bundle.publish"

	// capability is the reviewed P0 RBAC capability for entitlement changes (admin only); a
	// bundle carries the data plane's entitlements, so no new capability is forked.
	capability      = "entitlement.manage"
	envelopePurpose = "agp.hybrid"
	resourceType    = "policy_bundle"

	// SecretPrefix names the trusted public verification keys in the SecretProvider:
	// "policy-bundle/verify/{signing_key_id}" holds cosign.pub (PEM). Private signing keys
	// never reach this service.
	SecretPrefix = "policy-bundle/verify/"

	MaxArchiveBytes = 8 << 20
	maxBody         = 12 << 20
	maxSignature    = 1024
)

// Deny reasons (fixed strings, the only ErrorV1 detail).
const (
	ReasonUntrustedKey     = "bundle_untrusted_key"
	ReasonSignatureInvalid = "bundle_signature_invalid"
	ReasonTenantMismatch   = "bundle_tenant_mismatch"
	ReasonDigestMismatch   = "bundle_digest_mismatch"
	ReasonStale            = "bundle_stale"
)

var (
	ErrNotFound        = errors.New("not found")
	ErrConflict        = errors.New("conflict")
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrForbidden       = errors.New("forbidden")
	ErrPrecondition    = errors.New("failed precondition")
	ErrUnavailable     = errors.New("unavailable")
	ErrInvalid         = errors.New("invalid request")
)

// DeniedError is a verification deny: 403 with the fixed reason as the only detail.
type DeniedError struct{ Reason string }

func (e *DeniedError) Error() string        { return "policy bundle denied: " + e.Reason }
func (e *DeniedError) Is(target error) bool { return target == ErrForbidden }

// StaleError is a stale bundle: 412 with the fixed reason as the only detail.
type StaleError struct{ Reason string }

func (e *StaleError) Error() string        { return "policy bundle precondition: " + e.Reason }
func (e *StaleError) Is(target error) bool { return target == ErrPrecondition }

var (
	traceHex     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	spanHex      = regexp.MustCompile(`^[0-9a-f]{16}$`)
	safeKey      = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,256}$`)
	keyLeak      = regexp.MustCompile(`(?i)(password|secret|token|authorization|credential|bearer|sk_live_|ghp_|AKIA)`)
	signingKeyID = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	environments = []string{"local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap"}
)

// StatusOf maps a domain error to its HTTP status and ErrorV1 code.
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
	case errors.Is(err, ErrPrecondition):
		return 412, "ERROR_CODE_V1_FAILED_PRECONDITION"
	default:
		return 503, "ERROR_CODE_V1_UNAVAILABLE"
	}
}

// Actor must originate from trusted upstream authentication and tracing; IdempotencyKey is
// the trusted per-request Idempotency-Key.
type Actor struct {
	PrincipalID, Role, RequestID, TraceID, SpanID, IdempotencyKey, Environment string
}

type actorKey struct{}

func WithActor(ctx context.Context, actor Actor) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

func actorFrom(ctx context.Context) (Actor, bool) {
	actor, ok := ctx.Value(actorKey{}).(Actor)
	if !ok || actor.Role == "" || !types.Valid(types.PrincipalID(actor.PrincipalID)) || !types.Valid(types.PrincipalID(actor.RequestID)) ||
		!traceHex.MatchString(actor.TraceID) || !spanHex.MatchString(actor.SpanID) ||
		strings.Trim(actor.TraceID, "0") == "" || strings.Trim(actor.SpanID, "0") == "" || !slices.Contains(environments, actor.Environment) {
		return Actor{}, false
	}
	return actor, true
}

// PublishInput is the POST body. Every field is required; manifest, signature and archive
// are standard base64 of the exact bytes (the signature is the .sig file content).
type PublishInput struct {
	Manifest     *string `json:"manifest"`
	Signature    *string `json:"signature"`
	SigningKeyID *string `json:"signing_key_id"`
	Archive      *string `json:"archive"`
}

var publishFields = []string{"manifest", "signature", "signing_key_id", "archive"}

// Published is one stored bundle version.
type Published struct {
	ID           string    `json:"id"`
	BundleID     string    `json:"bundle_id"`
	Version      int       `json:"version"`
	Digest       string    `json:"digest"`
	NotBefore    time.Time `json:"not_before"`
	ExpiresAt    time.Time `json:"expires_at"`
	Entitlements []string  `json:"entitlements"`
	PolicyPaths  []string  `json:"policy_paths"`
	SigningKeyID string    `json:"signing_key_id"`
	ObjectKey    string    `json:"object_key"`
	ManifestKey  string    `json:"manifest_key"`
	SignatureKey string    `json:"signature_key"`
	CreatedAt    time.Time `json:"created_at"`
}

type Option func(*Service)

func WithClock(now func() time.Time) Option { return func(s *Service) { s.now = now } }

func WithIDs(ids func() (string, error)) Option { return func(s *Service) { s.ids = ids } }

// WithPack supplies the agp.hybrid entitlement check; without it every call is 404.
func WithPack(enabled func(context.Context) bool) Option {
	return func(s *Service) { s.pack = enabled }
}

// WithObjects supplies the P0 ObjectStore (tenant-prefixed keys).
func WithObjects(store object.ObjectStore) Option { return func(s *Service) { s.objects = store } }

// WithSecrets supplies the SecretProvider holding trusted verification keys.
func WithSecrets(provider secrets.SecretProvider) Option {
	return func(s *Service) { s.secrets = provider }
}

type Service struct {
	db      *sql.DB
	now     func() time.Time
	ids     func() (string, error)
	pack    func(context.Context) bool
	objects object.ObjectStore
	secrets secrets.SecretProvider
	audit   audit.AuditWriter
	outbox  events.OutboxWriter
}

func NewService(db *sql.DB, opts ...Option) *Service {
	s := &Service{db: db, now: time.Now, ids: types.NewUUIDv7}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (s *Service) enabled(ctx context.Context) bool {
	return s != nil && s.pack != nil && s.pack(ctx)
}

func (s *Service) clock() time.Time { return s.now().UTC().Truncate(time.Microsecond) }

// authorize denies before any side effect: pack, identity, RBAC and key checks run before
// the database, the object store or the SecretProvider is reached.
func (s *Service) authorize(ctx context.Context, write bool) (tenancy.Scope, Actor, error) {
	if !s.enabled(ctx) {
		return tenancy.Scope{}, Actor{}, ErrNotFound
	}
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return tenancy.Scope{}, Actor{}, ErrUnauthenticated
	}
	actor, ok := actorFrom(ctx)
	if !ok {
		return tenancy.Scope{}, Actor{}, ErrUnauthenticated
	}
	if !rbac.Allowed(actor.Role, capability) {
		return tenancy.Scope{}, Actor{}, ErrForbidden
	}
	if write && (!safeKey.MatchString(actor.IdempotencyKey) || keyLeak.MatchString(actor.IdempotencyKey)) {
		return tenancy.Scope{}, Actor{}, ErrInvalid
	}
	return scope, actor, nil
}

type decoded struct {
	manifest, signature, archive []byte
	keyID                        string
}

// decodeInput is the 400 layer: presence, strict base64 and bounds.
func decodeInput(in PublishInput) (decoded, error) {
	if in.Manifest == nil || in.Signature == nil || in.SigningKeyID == nil || in.Archive == nil {
		return decoded{}, ErrInvalid
	}
	if !signingKeyID.MatchString(*in.SigningKeyID) || len(*in.Signature) == 0 || len(*in.Signature) > maxSignature {
		return decoded{}, ErrInvalid
	}
	strict := base64.StdEncoding.Strict()
	manifest, err1 := strict.DecodeString(*in.Manifest)
	archive, err2 := strict.DecodeString(*in.Archive)
	signature, err3 := strict.DecodeString(*in.Signature)
	if err1 != nil || err2 != nil || err3 != nil || len(manifest) == 0 || len(manifest) > policybundle.MaxManifestBytes ||
		len(archive) == 0 || len(archive) > MaxArchiveBytes || len(bytes.TrimSpace(signature)) == 0 {
		return decoded{}, ErrInvalid
	}
	return decoded{manifest: manifest, signature: signature, archive: archive, keyID: *in.SigningKeyID}, nil
}

// verify resolves the trusted key and checks signature, tenant and archive digest. Nothing
// is read from or written to the database or object store before it succeeds.
func (s *Service) verify(ctx context.Context, tenant string, in decoded) (policybundle.PolicyBundleV1, error) {
	if s.secrets == nil {
		return policybundle.PolicyBundleV1{}, ErrUnavailable
	}
	key, err := s.secrets.Get(ctx, SecretPrefix+in.keyID)
	if err != nil || len(key) == 0 {
		// Unknown and unresolvable keys are indistinguishable: fail closed as untrusted.
		return policybundle.PolicyBundleV1{}, &DeniedError{Reason: ReasonUntrustedKey}
	}
	b, err := policybundle.Verify(in.manifest, in.signature, key)
	switch {
	case errors.Is(err, policybundle.ErrMissingKey), errors.Is(err, policybundle.ErrUnsupportedAlgorithm):
		return policybundle.PolicyBundleV1{}, &DeniedError{Reason: ReasonUntrustedKey}
	case errors.Is(err, policybundle.ErrMalformed):
		return policybundle.PolicyBundleV1{}, ErrInvalid
	case err != nil:
		return policybundle.PolicyBundleV1{}, &DeniedError{Reason: ReasonSignatureInvalid}
	}
	if b.TenantID != tenant {
		return policybundle.PolicyBundleV1{}, &DeniedError{Reason: ReasonTenantMismatch}
	}
	sum := sha256.Sum256(in.archive)
	if "sha256:"+hex.EncodeToString(sum[:]) != b.Digest {
		return policybundle.PolicyBundleV1{}, &DeniedError{Reason: ReasonDigestMismatch}
	}
	return b, nil
}

// fresh refuses a bundle that is already stale; a future not_before is allowed (pre-staged
// rotation), the data-plane guard refuses it until then. It runs after the idempotency
// replay check, so a true replay still returns the original after the window closes.
func (s *Service) fresh(b policybundle.PolicyBundleV1) error {
	if errors.Is(policybundle.Fresh(b, s.clock()), policybundle.ErrExpired) {
		return &StaleError{Reason: ReasonStale}
	}
	return nil
}

func requestHash(in decoded) string {
	h := sha256.New()
	for _, part := range [][]byte{in.manifest, in.signature, in.archive, []byte(in.keyID)} {
		sum := sha256.Sum256(part)
		h.Write(sum[:])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Publish verifies and stores one signed bundle version. A replay of the same
// Idempotency-Key with the same body returns the original; with a different body it is
// 409; a version not newer than the latest published one is 409.
func (s *Service) Publish(ctx context.Context, in PublishInput) (Published, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return Published{}, err
	}
	input, err := decodeInput(in)
	if err != nil {
		return Published{}, err
	}
	b, err := s.verify(ctx, scope.TenantID, input)
	if err != nil {
		return Published{}, err
	}
	hash := requestHash(input)
	if s.db == nil || s.objects == nil {
		return Published{}, ErrUnavailable
	}
	tx, err := s.begin(ctx, true, "key:"+actor.IdempotencyKey, "bundle:"+b.BundleID)
	if err != nil {
		return Published{}, err
	}
	defer tx.Rollback()
	prior, gotHash, found, err := byKey(ctx, tx, actor.IdempotencyKey)
	if err != nil {
		return Published{}, ErrUnavailable
	}
	if found {
		if gotHash != hash {
			return Published{}, ErrConflict
		}
		return prior, commit(tx)
	}
	if err = s.fresh(b); err != nil {
		return Published{}, err
	}
	var latest sql.NullInt64
	if err = tx.QueryRowContext(ctx, `SELECT max(version) FROM policy_bundles WHERE bundle_id = $1`, b.BundleID).Scan(&latest); err != nil {
		return Published{}, ErrUnavailable
	}
	if latest.Valid && int64(b.Version) <= latest.Int64 {
		return Published{}, ErrConflict
	}
	id, err := s.ids()
	if err != nil || !types.Valid(types.PrincipalID(id)) {
		return Published{}, ErrUnavailable
	}
	now := s.clock()
	for _, put := range []struct {
		key  string
		body []byte
	}{{b.ObjectKey(), input.archive}, {b.ManifestKey(), input.manifest}, {b.SignatureKey(), input.signature}} {
		sum := sha256.Sum256(put.body)
		if err = s.objects.Put(object.ObjectRef{TenantID: scope.TenantID, Key: put.key, SHA256: hex.EncodeToString(sum[:]),
			Size: int64(len(put.body)), Classification: "internal", Encryption: "AES256"}, put.body); err != nil {
			return Published{}, ErrUnavailable
		}
	}
	manifestSum := sha256.Sum256(input.manifest)
	if _, err = tx.ExecContext(ctx, `INSERT INTO policy_bundles (id, tenant_id, bundle_id, version, digest, manifest_sha256, not_before, expires_at,
		entitlements, policy_paths, signing_key_id, signature, object_key, published_by, idempotency_key, request_sha256, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`,
		id, scope.TenantID, b.BundleID, b.Version, b.Digest, hex.EncodeToString(manifestSum[:]), b.NotBefore, b.ExpiresAt,
		pq.Array(b.Entitlements), pq.Array(b.PolicyPaths), input.keyID, strings.TrimSpace(string(input.signature)), b.ObjectKey(),
		actor.PrincipalID, actor.IdempotencyKey, hash, now); err != nil {
		return Published{}, storeErr(err)
	}
	data := map[string]string{
		"bundle_id": b.BundleID, "version": strconv.Itoa(b.Version), "digest": b.Digest,
		"not_before": b.NotBefore.Format(time.RFC3339), "expires_at": b.ExpiresAt.Format(time.RFC3339),
		"entitlements": strings.Join(b.Entitlements, ","), "signing_key_id": input.keyID, "request_sha256": hash,
	}
	if err = s.emit(ctx, tx, scope, actor, now, id, data); err != nil {
		return Published{}, err
	}
	if err = commit(tx); err != nil {
		return Published{}, err
	}
	return published(id, b, input.keyID, now), nil
}

func published(id string, b policybundle.PolicyBundleV1, keyID string, created time.Time) Published {
	return Published{ID: id, BundleID: b.BundleID, Version: b.Version, Digest: b.Digest, NotBefore: b.NotBefore, ExpiresAt: b.ExpiresAt,
		Entitlements: slices.Clone(b.Entitlements), PolicyPaths: slices.Clone(b.PolicyPaths), SigningKeyID: keyID,
		ObjectKey: b.ObjectKey(), ManifestKey: b.ManifestKey(), SignatureKey: b.SignatureKey(), CreatedAt: created.UTC()}
}

// Get reads one published version; a missing or foreign bundle is ErrNotFound.
func (s *Service) Get(ctx context.Context, bundleID string, version int) (Published, error) {
	if _, _, err := s.authorize(ctx, false); err != nil {
		return Published{}, err
	}
	if !types.Valid(types.PrincipalID(bundleID)) || version < 1 || version > policybundle.MaxVersion {
		return Published{}, ErrNotFound
	}
	if s.db == nil {
		return Published{}, ErrUnavailable
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return Published{}, err
	}
	defer tx.Rollback()
	p, err := scanOne(tx.QueryRowContext(ctx, selectPublished+` WHERE bundle_id = $1 AND version = $2`, bundleID, version))
	if errors.Is(err, sql.ErrNoRows) {
		return Published{}, ErrNotFound
	}
	if err != nil {
		return Published{}, ErrUnavailable
	}
	return p, commit(tx)
}

const selectPublished = `SELECT id, tenant_id, bundle_id, version, digest, not_before, expires_at, entitlements, policy_paths, signing_key_id, created_at FROM policy_bundles`

type rowScanner interface{ Scan(...any) error }

func scanOne(row rowScanner) (Published, error) {
	var p Published
	var tenant string
	var entitlements, paths pq.StringArray
	if err := row.Scan(&p.ID, &tenant, &p.BundleID, &p.Version, &p.Digest, &p.NotBefore, &p.ExpiresAt, &entitlements, &paths, &p.SigningKeyID, &p.CreatedAt); err != nil {
		return Published{}, err
	}
	b := policybundle.PolicyBundleV1{TenantID: tenant, BundleID: p.BundleID, Version: p.Version}
	p.NotBefore, p.ExpiresAt, p.CreatedAt = p.NotBefore.UTC(), p.ExpiresAt.UTC(), p.CreatedAt.UTC()
	p.Entitlements, p.PolicyPaths = []string(entitlements), []string(paths)
	p.ObjectKey, p.ManifestKey, p.SignatureKey = b.ObjectKey(), b.ManifestKey(), b.SignatureKey()
	return p, nil
}

func byKey(ctx context.Context, tx *sql.Tx, key string) (Published, string, bool, error) {
	var hash string
	row := tx.QueryRowContext(ctx, `SELECT id, tenant_id, bundle_id, version, digest, not_before, expires_at, entitlements, policy_paths,
		signing_key_id, created_at, request_sha256 FROM policy_bundles WHERE idempotency_key = $1`, key)
	p, err := scanOne(scannerWith(row, &hash))
	if errors.Is(err, sql.ErrNoRows) {
		return Published{}, "", false, nil
	}
	if err != nil {
		return Published{}, "", false, err
	}
	return p, hash, true, nil
}

// scannerWith appends extra destinations to a row scan.
type extraScanner struct {
	row   rowScanner
	extra []any
}

func (e extraScanner) Scan(dest ...any) error { return e.row.Scan(append(dest, e.extra...)...) }

func scannerWith(row rowScanner, extra ...any) rowScanner {
	return extraScanner{row: row, extra: extra}
}

// begin opens a tenant-bound transaction; writes take the named advisory locks in order.
func (s *Service) begin(ctx context.Context, write bool, locks ...string) (*sql.Tx, error) {
	scope, _ := tenancy.FromContext(ctx)
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: !write})
	if err != nil {
		return nil, ErrUnavailable
	}
	if err = tenancy.BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, ErrUnavailable
	}
	for _, name := range locks {
		if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", scope.TenantID+":policybundle:"+name); err != nil {
			_ = tx.Rollback()
			return nil, ErrUnavailable
		}
	}
	return tx, nil
}

// emit writes the redacted audit row and its CloudEvent in the caller's transaction. The
// payload carries strings only and never signatures, keys, manifests or tenant identity.
func (s *Service) emit(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, now time.Time, resourceID string, data map[string]string) error {
	envelopeDigest, err := envelope(scope, actor, now, resourceID)
	if err != nil {
		return err
	}
	data["envelope_sha256"] = envelopeDigest
	payload, err := json.Marshal(data)
	if err != nil {
		return ErrUnavailable
	}
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + scope.TenantID + ":" + actor.PrincipalID))
	if _, err = s.audit.AppendTx(ctx, tx, audit.Event{
		TenantID: scope.TenantID, OccurredAt: now, Actor: "principal:" + hex.EncodeToString(sum[:]),
		Action: actionPublish, Resource: resourceType, Outcome: "success", RequestID: actor.RequestID,
		TraceID: actor.TraceID, PolicyBundle: rbac.BundleID(), Payload: payload,
	}); err != nil {
		return ErrUnavailable
	}
	id, err := types.NewUUIDv7()
	if err != nil {
		return ErrUnavailable
	}
	fields := make(map[string]any, len(data))
	for key, value := range data {
		fields[key] = value
	}
	body, err := structpb.NewStruct(fields)
	if err != nil {
		return ErrUnavailable
	}
	if err = s.outbox.AddTx(ctx, tx, &platformv1.PlatformCloudEventV1{
		Specversion: "1.0", Id: id, Source: eventSource, Type: eventPublished, Subject: resourceID,
		Time: now.Format(time.RFC3339Nano), Datacontenttype: "application/json", Dataschema: eventSchema,
		Tenantid: scope.TenantID, Idempotencykey: actor.IdempotencyKey,
		Traceparent: "00-" + actor.TraceID + "-" + actor.SpanID + "-01", Data: body,
	}); err != nil {
		return ErrUnavailable
	}
	return nil
}

// envelope derives and validates the ActionEnvelopeV1 for the publish; its digest binds
// the audit row and event to the authorization input.
func envelope(scope tenancy.Scope, actor Actor, now time.Time, resourceID string) (string, error) {
	actionID, err := types.NewUUIDv7()
	if err != nil {
		return "", ErrUnavailable
	}
	bundleID, policyDigest, _ := strings.Cut(rbac.BundleID(), ":sha256:")
	score := uint32(0)
	message := &platformv1.ActionEnvelopeV1{
		Version: "1", ActionId: actionID, TenantId: scope.TenantID,
		Principal:   &platformv1.PrincipalRefV1{Id: actor.PrincipalID, Type: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER},
		Purpose:     envelopePurpose,
		Capability:  capability,
		Resource:    &platformv1.ResourceRefV1{Type: resourceType, Id: resourceID},
		Environment: actor.Environment, Classification: []string{"internal"},
		Risk:           &platformv1.RiskRefV1{Level: platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW, Score: &score},
		Policy:         &platformv1.PolicyRefV1{BundleId: bundleID, Version: "1", Digest: "sha256:" + policyDigest},
		Trace:          &platformv1.TraceContextV1{TraceId: actor.TraceID, SpanId: actor.SpanID},
		OccurredAt:     now.Format(time.RFC3339Nano),
		IdempotencyKey: actor.IdempotencyKey,
	}
	raw, err := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(message)
	if err != nil {
		return "", ErrUnavailable
	}
	if _, err = contracts.ParseActionEnvelopeJSON(raw); err != nil {
		return "", ErrUnavailable
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// storeErr keeps domain sentinels and hides every database detail behind ErrUnavailable.
func storeErr(err error) error {
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		switch pqErr.Code {
		case "23505":
			return ErrConflict
		case "23514":
			return ErrInvalid
		}
	}
	return ErrUnavailable
}

func commit(tx *sql.Tx) error {
	if err := tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}

// NewHandler mounts the policy-bundle API (api/openapi/fragments/p5-bundle.yaml):
//
//	POST /v1/policy-bundles                                 publish a signed bundle (201)
//	GET  /v1/policy-bundles/{bundle_id}/versions/{version}  read one published version
//
// With agp.hybrid off every path, known or not, is an indistinguishable 404.
func NewHandler(svc *Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/policy-bundles", func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Query()) != 0 {
			writeError(w, r, ErrInvalid)
			return
		}
		var in PublishInput
		if err := decodeStrict(r, &in); err != nil {
			writeError(w, r, err)
			return
		}
		p, err := svc.Publish(r.Context(), in)
		respond(w, r, http.StatusCreated, p, err)
	})
	mux.HandleFunc("GET /v1/policy-bundles/{bundle_id}/versions/{version}", func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Query()) != 0 {
			writeError(w, r, ErrInvalid)
			return
		}
		version, err := strconv.Atoi(r.PathValue("version"))
		if err != nil || strconv.Itoa(version) != r.PathValue("version") {
			version = 0
		}
		p, err := svc.Get(r.Context(), r.PathValue("bundle_id"), version)
		respond(w, r, http.StatusOK, p, err)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { writeError(w, r, ErrNotFound) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !svc.enabled(r.Context()) {
			writeError(w, r, ErrNotFound)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// decodeStrict accepts exactly one flat JSON object whose keys are exact-case field names,
// each at most once, with no trailing data (Go's decoder alone would match keys
// case-insensitively and keep the last duplicate).
func decodeStrict(r *http.Request, into *PublishInput) error {
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, maxBody))
	if err != nil {
		return ErrInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		key, ok := tok.(string)
		if err != nil || !ok || seen[key] || !slices.Contains(publishFields, key) {
			return ErrInvalid
		}
		seen[key] = true
		var skip json.RawMessage
		if err = dec.Decode(&skip); err != nil {
			return ErrInvalid
		}
	}
	strictDec := json.NewDecoder(bytes.NewReader(raw))
	strictDec.DisallowUnknownFields()
	if err = strictDec.Decode(into); err != nil {
		return ErrInvalid
	}
	if _, err = strictDec.Token(); !errors.Is(err, io.EOF) {
		return ErrInvalid
	}
	return nil
}

func respond(w http.ResponseWriter, r *http.Request, status int, body any, err error) {
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, status, body)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// publicMessage never echoes request data, tenant identity or storage detail.
func publicMessage(err error) string {
	switch {
	case errors.Is(err, ErrInvalid):
		return "invalid request"
	case errors.Is(err, ErrUnauthenticated):
		return "unauthenticated"
	case errors.Is(err, ErrForbidden):
		return "permission denied"
	case errors.Is(err, ErrNotFound):
		return "not found"
	case errors.Is(err, ErrConflict):
		return "conflict"
	case errors.Is(err, ErrPrecondition):
		return "failed precondition"
	default:
		return "unavailable"
	}
}

// writeError emits ErrorV1{code,message,request_id,details}; a verification deny or stale
// bundle carries its fixed reason as the only detail.
func writeError(w http.ResponseWriter, r *http.Request, err error) {
	status, code := StatusOf(err)
	requestID := ""
	if actor, ok := actorFrom(r.Context()); ok {
		requestID = actor.RequestID
	} else if id, idErr := types.NewUUIDv7(); idErr == nil {
		requestID = id
	}
	details := []string{}
	var denied *DeniedError
	var stale *StaleError
	switch {
	case errors.As(err, &denied):
		details = []string{denied.Reason}
	case errors.As(err, &stale):
		details = []string{stale.Reason}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]any{"code": code, "message": publicMessage(err), "request_id": requestID, "details": details})
}
