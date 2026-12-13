package bundle

// The tenant's current published policy digest: the policy fallback of the
// control API's run-start SubjectResolver when an agent version registers no policy digest.

import (
	"context"
	"errors"
	"time"
)

// ErrBundleExpired: the tenant's highest published bundle version has expired. The policy digest
// fallback refuses (the security lead's decision): an expired bundle never stands as the
// policy digest, and no lower, still-valid version is picked in its place, because "current" is
// the highest version (spec section 4, the data-plane fetch rule) and the spec has
// no fall-back clause. Publishing a new version, or registering a policy digest on the agent
// version, clears it.
var ErrBundleExpired = errors.New("policy bundle expired")

// CurrentPolicyDigest returns the digest of the tenant's current published policy bundle: the
// highest version of its single bundle_id (the data-plane fetch rule, fetch.go). It is an
// in-process read under the tenant bound to ctx, through an RLS-bound read-only transaction;
// it is not pack-gated and needs no bundle actor. No published bundle is ErrNotFound; more
// than one bundle_id published for the tenant is ErrConflict (ambiguous, the caller fails
// closed); a highest version whose expires_at is not after now is ErrBundleExpired (it never
// falls back to a lower version); a missing database, tenant or query failure is ErrUnavailable.
func (s *Service) CurrentPolicyDigest(ctx context.Context) (string, error) {
	if s == nil || s.db == nil {
		return "", ErrUnavailable
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return "", ErrUnavailable
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT ON (bundle_id) bundle_id, digest, expires_at FROM policy_bundles
		ORDER BY bundle_id, version DESC LIMIT 2`)
	if err != nil {
		return "", ErrUnavailable
	}
	var digests []string
	var expiries []time.Time
	for rows.Next() {
		var bundle, digest string
		var expires time.Time
		if err = rows.Scan(&bundle, &digest, &expires); err != nil {
			_ = rows.Close()
			return "", ErrUnavailable
		}
		digests = append(digests, digest)
		expiries = append(expiries, expires)
	}
	if err = rows.Err(); err != nil {
		return "", ErrUnavailable
	}
	if err = rows.Close(); err != nil {
		return "", ErrUnavailable
	}
	switch len(digests) {
	case 0:
		return "", ErrNotFound
	case 1:
		if !expiries[0].After(s.clock()) {
			return "", ErrBundleExpired
		}
		return digests[0], commit(tx)
	}
	return "", ErrConflict
}
