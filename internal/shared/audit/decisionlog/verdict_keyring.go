package decisionlog

// The verdict public keyring (rotation): the public keys a decision row's key_id resolves
// against, so a row signed before a rotation still verifies. It is a JSON file beside the
// signing seed (CONTROL_API_VERDICT_PUBLIC_KEYRING_FILE, TOOLGW_VERDICT_PUBLIC_KEYRING_FILE):
//
//	{"keys":[{"key_id":"ed25519:<32 hex>","public_key":"<64 hex>","status":"active"|"retired",
//	          "not_after":"<RFC 3339>"}]}
//
// key_id is VerdictKeyID(public_key); not_after is optional: a row decided after it does not
// verify under that key (key_expired). tenant_id is optional: a key with one is a
// per-plane key, the key of a customer-operated (hybrid) data plane, and verifies only rows of
// that tenant (key_tenant_mismatch for any other, never anything signed with SignBytes); a key
// without one is platform-wide and only platform-operated signers may hold its seed. A rotation adds the new key as active and marks the old
// one retired (optionally with not_after, the moment the old key stopped signing); rows signed by
// a retired key still verify, noted as retired_key. The signing seed must be an active key of the
// keyring (RequireActive), so a process never signs with a key verifiers would not accept. The
// file holds public keys only, but it is the trust anchor of verification: whoever can write it
// can add a key of their own, so it needs the seed's access control. not_after bounds a planned
// retirement only: decided_at is signed by the key holder, so a leaked key is removed instead.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"time"
)

// Keyring statuses.
const (
	VerdictKeyActive  = "active"
	VerdictKeyRetired = "retired"
)

// MaxVerdictKeyringKeys bounds the keyring.
const MaxVerdictKeyringKeys = 16

// Verification reasons of a signed row (VerdictKeyring.Verify). Verified and RetiredKey are the
// two under which the signature is valid.
const (
	VerdictVerified   = "verified"
	VerdictRetiredKey = "retired_key"
	VerdictUnknownKey = "unknown_key"
	VerdictKeyExpired = "key_expired"
	VerdictInvalid    = "invalid_signature"
	// VerdictV1Retired: the row carries a valid v1 signature (its stage not signed), but it was
	// decided after the v1 compatibility window closed (SetV1NotAfter): not valid.
	VerdictV1Retired = "verdict_v1_retired"
	// VerdictKeyTenantMismatch: the key is scoped to a tenant (a data plane's key) and
	// the signed thing is not that tenant's decision row: not valid.
	VerdictKeyTenantMismatch = "key_tenant_mismatch"
)

var (
	// ErrVerdictKeyring: the keyring file is not a valid verdict public keyring. No message
	// carries the file's bytes.
	ErrVerdictKeyring = errors.New(`decisionlog: the verdict public keyring must be one JSON object {"keys":[{"key_id","public_key","status":"active"|"retired","not_after"?}]}: 1 to 16 keys, unique key ids, each key_id naming its public key, at least one active`)
	// ErrVerdictKeyNotActive: the signing key is not an active, unexpired key of the keyring.
	ErrVerdictKeyNotActive = errors.New("decisionlog: the verdict signing key is not an active key of the verdict public keyring")
	// ErrVerdictKeyScope: the signing key's tenant scope in the keyring is not the one its signer
	// must have (RequireScope).
	ErrVerdictKeyScope = errors.New("decisionlog: the verdict signing key's tenant scope in the verdict public keyring is not the one this signer requires")

	verdictKeyIDPattern  = regexp.MustCompile(`^ed25519:[0-9a-f]{32}$`)
	verdictTenantPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	verdictPubKeyPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// VerdictKeyringKey is one keyring entry. NotAfter is RFC 3339, nil when unbounded.
type VerdictKeyringKey struct {
	KeyID     string  `json:"key_id"`
	PublicKey string  `json:"public_key"`
	Status    string  `json:"status"`
	NotAfter  *string `json:"not_after,omitempty"`
	// TenantID scopes a per-plane key to one tenant (canonical lowercase UUID); nil is a
	// platform-wide key.
	TenantID *string `json:"tenant_id,omitempty"`
}

// VerdictKeyring is a parsed verdict public keyring.
type VerdictKeyring struct {
	keys     []VerdictKeyringKey
	pubs     map[string]ed25519.PublicKey
	notAfter map[string]time.Time
	// tenant is the tenant scope of each per-plane key; absent: platform-wide.
	tenant map[string]string
	// v1NotAfter closes the v1 compatibility window (SetV1NotAfter); zero keeps it open.
	v1NotAfter time.Time
}

// SetV1NotAfter closes the v1 compatibility window at t: a row decided after t whose
// signature is only a valid v1 verdict (stage not signed) verifies as VerdictV1Retired. The zero
// time keeps the window open (every v1 row verifies, reported as version 1). Set it once every
// signer writes v2, to a time after the last v1 signer stopped; like a key's not_after it bounds
// a planned cutover only (decided_at is chosen by the key holder). It is configuration, set
// before the keyring is used.
func (k *VerdictKeyring) SetV1NotAfter(t time.Time) { k.v1NotAfter = t.UTC() }

// V1NotAfter is the end of the v1 compatibility window, zero when it is open.
func (k *VerdictKeyring) V1NotAfter() time.Time { return k.v1NotAfter }

// VerifyRow verifies a decision row's signature over v (built without a stage) and the row's
// stage: as a v2 verdict first, then, for a row signed before v2, as a v1 verdict without the
// stage. reason is Verify's for the version that verified (VerdictV1Retired for a v1 row decided
// after the window closed); version is 2 or 1 when the signature verifies as that version
// (whatever the key's status), 0 when it verifies as neither (or the key is unknown).
func (k *VerdictKeyring) VerifyRow(v Verdict, stage, keyID, signature string) (reason string, version int) {
	switch reason = k.Verify(v.WithStage(stage), keyID, signature); reason {
	case VerdictUnknownKey:
		return reason, 0
	case VerdictInvalid:
	default:
		return reason, 2
	}
	legacy := v.WithoutStage()
	if reason = k.Verify(legacy, keyID, signature); reason == VerdictInvalid {
		return reason, 0
	}
	if VerdictValid(reason) && !k.v1NotAfter.IsZero() {
		decided, err := time.Parse(VerdictTimeLayout, legacy.DecidedAt)
		if err != nil || decided.After(k.v1NotAfter) {
			return VerdictV1Retired, 1
		}
	}
	return reason, 1
}

// ParseVerdictKeyring parses the keyring strictly: one JSON object (white space is free), exact
// member names each at most once and in any order (a file written with sorted members, jq -S or
// Python's sort_keys, is accepted:), no unknown field, no null member, no trailing data,
// 1..MaxVerdictKeyringKeys keys with unique key ids, each key_id VerdictKeyID of its public key
// (64 lowercase hex), each status active or retired, not_after RFC 3339 when present, tenant_id
// a canonical lowercase UUID when present, and at least one active key.
func ParseVerdictKeyring(raw []byte) (*VerdictKeyring, error) {
	keys, ok := walkVerdictKeyring(raw)
	if !ok {
		return nil, ErrVerdictKeyring
	}
	if len(keys) < 1 || len(keys) > MaxVerdictKeyringKeys {
		return nil, ErrVerdictKeyring
	}
	ring := &VerdictKeyring{pubs: map[string]ed25519.PublicKey{}, notAfter: map[string]time.Time{}, tenant: map[string]string{}}
	active := 0
	for _, k := range keys {
		if !verdictKeyIDPattern.MatchString(k.KeyID) || !verdictPubKeyPattern.MatchString(k.PublicKey) {
			return nil, ErrVerdictKeyring
		}
		if _, dup := ring.pubs[k.KeyID]; dup {
			return nil, ErrVerdictKeyring
		}
		pub, _ := hex.DecodeString(k.PublicKey)
		if VerdictKeyID(pub) != k.KeyID {
			return nil, ErrVerdictKeyring
		}
		switch k.Status {
		case VerdictKeyActive:
			active++
		case VerdictKeyRetired:
		default:
			return nil, ErrVerdictKeyring
		}
		if k.NotAfter != nil {
			at, err := time.Parse(time.RFC3339Nano, *k.NotAfter)
			if err != nil {
				return nil, ErrVerdictKeyring
			}
			ring.notAfter[k.KeyID] = at.UTC()
		}
		if k.TenantID != nil {
			if !verdictTenantPattern.MatchString(*k.TenantID) {
				return nil, ErrVerdictKeyring
			}
			ring.tenant[k.KeyID] = *k.TenantID
		}
		ring.pubs[k.KeyID] = ed25519.PublicKey(pub)
		ring.keys = append(ring.keys, k)
	}
	if active == 0 {
		return nil, ErrVerdictKeyring
	}
	return ring, nil
}

// OneKeyVerdictKeyring is the keyring of a single active key (a deployment that has not rotated;
// tests).
func OneKeyVerdictKeyring(pub ed25519.PublicKey) *VerdictKeyring {
	id := VerdictKeyID(pub)
	return &VerdictKeyring{
		keys:     []VerdictKeyringKey{{KeyID: id, PublicKey: hex.EncodeToString(pub), Status: VerdictKeyActive}},
		pubs:     map[string]ed25519.PublicKey{id: append(ed25519.PublicKey(nil), pub...)},
		notAfter: map[string]time.Time{},
		tenant:   map[string]string{},
	}
}

// TenantScope is the tenant a per-plane key is scoped to, and false for a platform-wide key (or
// a key the keyring does not hold).
func (k *VerdictKeyring) TenantScope(keyID string) (string, bool) {
	if k == nil {
		return "", false
	}
	tenant, ok := k.tenant[keyID]
	return tenant, ok
}

// RequireScope returns nil when signer's key has the tenant scope the signer must have: tenantID
// for a data plane's key (a customer-operated plane holds only its own tenant's key),
// "" for a platform-wide key (a platform signer never holds a per-plane key). It binds the scope
// to signer, which then refuses to sign another tenant's verdict and anything with SignBytes.
func (k *VerdictKeyring) RequireScope(signer *VerdictSigner, tenantID string) error {
	if k == nil || signer == nil {
		return ErrVerdictKeyScope
	}
	if scope, _ := k.TenantScope(signer.KeyID()); scope != tenantID {
		return ErrVerdictKeyScope
	}
	signer.tenant = tenantID
	return nil
}

// RequireActive returns nil when signer's key is an active key of the keyring whose not_after,
// if any, is not before now, and binds that not_after to signer: past it, signer refuses to sign
// (ErrVerdictKeyExpired), so a long-running process never writes rows that verify as key_expired.
func (k *VerdictKeyring) RequireActive(signer *VerdictSigner, now time.Time) error {
	if k == nil || signer == nil {
		return ErrVerdictKeyNotActive
	}
	pub, ok := k.pubs[signer.KeyID()]
	if !ok || !bytes.Equal(pub, signer.PublicKey()) {
		return ErrVerdictKeyNotActive
	}
	for _, e := range k.keys {
		if e.KeyID == signer.KeyID() && e.Status != VerdictKeyActive {
			return ErrVerdictKeyNotActive
		}
	}
	at, bounded := k.notAfter[signer.KeyID()]
	if bounded && now.After(at) {
		return ErrVerdictKeyNotActive
	}
	if bounded {
		signer.notAfter = at
	}
	return nil
}

// Has reports whether keyID is a key of the keyring (any status).
func (k *VerdictKeyring) Has(keyID string) bool {
	if k == nil {
		return false
	}
	_, ok := k.pubs[keyID]
	return ok
}

// Keys returns the entries, the one named first (the current signing key) leading and the rest
// in file order.
func (k *VerdictKeyring) Keys(first string) []VerdictKeyringKey {
	if k == nil {
		return nil
	}
	out := make([]VerdictKeyringKey, 0, len(k.keys))
	for _, e := range k.keys {
		if e.KeyID == first {
			out = append(out, e)
		}
	}
	for _, e := range k.keys {
		if e.KeyID != first {
			out = append(out, e)
		}
	}
	return out
}

// Verify resolves keyID against the keyring and checks signature over v: VerdictVerified (an
// active key), VerdictRetiredKey (a retired key; still valid), VerdictUnknownKey (no such key),
// VerdictInvalid (the signature does not verify), VerdictKeyTenantMismatch (it verifies, but the
// key is a data plane's key scoped to another tenant) or VerdictKeyExpired (it verifies, but the
// row was decided after the key's not_after).
func (k *VerdictKeyring) Verify(v Verdict, keyID, signature string) string {
	if k == nil {
		return VerdictUnknownKey
	}
	pub, ok := k.pubs[keyID]
	if !ok {
		return VerdictUnknownKey
	}
	if !VerifyVerdict(pub, v, signature) {
		return VerdictInvalid
	}
	if scope, scoped := k.tenant[keyID]; scoped && scope != v.TenantID {
		return VerdictKeyTenantMismatch
	}
	if at, bounded := k.notAfter[keyID]; bounded {
		decided, err := time.Parse(VerdictTimeLayout, v.DecidedAt)
		if err != nil || decided.After(at) {
			return VerdictKeyExpired
		}
	}
	for _, e := range k.keys {
		if e.KeyID == keyID && e.Status == VerdictKeyRetired {
			return VerdictRetiredKey
		}
	}
	return VerdictVerified
}

// VerifyBytes resolves keyID against the keyring and checks a SignBytes signature over domain and
// payload, with the same reasons as Verify. at is the time the signed thing was made (a key's
// not_after is checked against it): VerdictKeyExpired when it is after the key's not_after.
func (k *VerdictKeyring) VerifyBytes(domain string, payload []byte, keyID, signature string, at time.Time) string {
	if k == nil {
		return VerdictUnknownKey
	}
	pub, ok := k.pubs[keyID]
	if !ok {
		return VerdictUnknownKey
	}
	if !VerifyBytes(pub, domain, payload, signature) {
		return VerdictInvalid
	}
	if _, scoped := k.tenant[keyID]; scoped {
		// A data plane's key signs its tenant's decision rows only.
		return VerdictKeyTenantMismatch
	}
	if notAfter, bounded := k.notAfter[keyID]; bounded && at.After(notAfter) {
		return VerdictKeyExpired
	}
	for _, e := range k.keys {
		if e.KeyID == keyID && e.Status == VerdictKeyRetired {
			return VerdictRetiredKey
		}
	}
	return VerdictVerified
}

// VerdictValid reports whether a Verify reason means the signature is valid.
func VerdictValid(reason string) bool {
	return reason == VerdictVerified || reason == VerdictRetiredKey
}

// walkVerdictKeyring reads the document member by member, so what encoding/json would hide
// (names matched in any case, the last of duplicate members kept, null accepted) is refused
// here: member names are exact and appear once, in any order, and every value is a string.
func walkVerdictKeyring(raw []byte) ([]VerdictKeyringKey, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	delim := func(want json.Delim) bool {
		tok, err := dec.Token()
		d, isDelim := tok.(json.Delim)
		return err == nil && isDelim && d == want
	}
	name := func() (string, bool) {
		tok, err := dec.Token()
		n, isString := tok.(string)
		return n, err == nil && isString
	}
	if !delim('{') {
		return nil, false
	}
	first, ok := name()
	if !ok || first != "keys" || !delim('[') {
		return nil, false
	}
	keys := []VerdictKeyringKey{}
	for dec.More() {
		if !delim('{') || len(keys) >= MaxVerdictKeyringKeys {
			return nil, false
		}
		var k VerdictKeyringKey
		seen := map[string]bool{}
		for dec.More() {
			member, ok := name()
			if !ok || seen[member] {
				return nil, false
			}
			seen[member] = true
			var value *string
			if dec.Decode(&value) != nil || value == nil {
				return nil, false
			}
			switch member {
			case "key_id":
				k.KeyID = *value
			case "public_key":
				k.PublicKey = *value
			case "status":
				k.Status = *value
			case "not_after":
				k.NotAfter = value
			case "tenant_id":
				k.TenantID = value
			default:
				return nil, false
			}
		}
		if !delim('}') {
			return nil, false
		}
		keys = append(keys, k)
	}
	if !delim(']') || !delim('}') {
		return nil, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return keys, true
}
