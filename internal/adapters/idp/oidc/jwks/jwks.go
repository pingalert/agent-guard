// Package jwks is the standard-library JSON Web Key Set verifier of the OIDC adapter
// (internal/adapters/idp/oidc), moved here unchanged in purpose so that the Tool Gateway's
// trusted issuers reuse it instead of adopting go-jose. It parses a JWKS
// document into usable signature keys and verifies a compact JWS signature with one of them.
//
// Rules, for every caller:
//   - only RS256, RS384, RS512, ES256 and ES384 verify; none, HMAC and every other alg never do;
//   - the header alg must fit the key: RS* needs an RSA key of at least 2048 bits, ES256 a
//     P-256 key and ES384 a P-384 key; a key that names its own alg must name this one;
//   - a key with use other than "sig", an unknown kty or curve, a short RSA modulus or an
//     undecodable member is not a usable key and is skipped by Parse; a set with no usable
//     key, or with two usable keys under one kid, is refused;
//   - an empty kid selects the only key of a one-key set only when the caller allows it
//     (the login adapter does; the trusted-issuer verifier never does).
//
// It imports only the standard library and makes no network call.
package jwks

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
)

// MinRSABits is the smallest RSA modulus a usable key may have.
const MinRSABits = 2048

var (
	// ErrNoUsableKey: the document is not a JWKS or holds no usable signature key.
	ErrNoUsableKey = errors.New("jwks: no usable signature key")
	// ErrDuplicateKid: two usable keys share one kid.
	ErrDuplicateKid = errors.New("jwks: duplicate kid")
	// ErrTooManyKeys: the document lists more keys than the caller allows.
	ErrTooManyKeys = errors.New("jwks: too many keys")
	// ErrUnknownKid: no usable key has the kid.
	ErrUnknownKid = errors.New("jwks: unknown kid")
	// ErrAlgorithm: the alg is unsupported, refused by the caller or does not fit the key.
	ErrAlgorithm = errors.New("jwks: algorithm refused")
	// ErrSignature: the signature does not verify.
	ErrSignature = errors.New("jwks: bad signature")
)

// Key is one usable public signature key.
type Key struct {
	ID  string
	Alg string // the key's own alg member; "" when absent
	pub crypto.PublicKey
}

// Set is the usable keys of one JWKS document. The zero Set verifies nothing.
type Set struct {
	keys []Key
}

// Len is the number of usable keys.
func (s Set) Len() int { return len(s.keys) }

// Has reports whether a usable key has kid.
func (s Set) Has(kid string) bool {
	for _, k := range s.keys {
		if k.ID == kid {
			return true
		}
	}
	return false
}

type rawKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// Parse reads a JWKS document ({"keys": [...]}) and keeps its usable signature keys. maxKeys
// bounds the listed keys (usable or not); 0 means no bound.
func Parse(doc []byte, maxKeys int) (Set, error) {
	var parsed struct {
		Keys []rawKey `json:"keys"`
	}
	if err := json.Unmarshal(doc, &parsed); err != nil {
		return Set{}, ErrNoUsableKey
	}
	if maxKeys > 0 && len(parsed.Keys) > maxKeys {
		return Set{}, ErrTooManyKeys
	}
	var out Set
	seen := map[string]bool{}
	for _, raw := range parsed.Keys {
		key, ok := usable(raw)
		if !ok {
			continue
		}
		if seen[key.ID] {
			return Set{}, ErrDuplicateKid
		}
		seen[key.ID] = true
		out.keys = append(out.keys, key)
	}
	if len(out.keys) == 0 {
		return Set{}, ErrNoUsableKey
	}
	return out, nil
}

// usable turns one listed key into a usable signature key, or reports it is not one.
func usable(raw rawKey) (Key, bool) {
	if raw.Use != "" && raw.Use != "sig" {
		return Key{}, false
	}
	switch raw.Kty {
	case "RSA":
		n, errN := base64.RawURLEncoding.DecodeString(raw.N)
		e, errE := base64.RawURLEncoding.DecodeString(raw.E)
		if errN != nil || errE != nil || len(e) == 0 || len(e) > 4 {
			return Key{}, false
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if pub.N.BitLen() < MinRSABits || pub.E < 3 || pub.E%2 == 0 {
			return Key{}, false
		}
		return Key{ID: raw.Kid, Alg: raw.Alg, pub: pub}, true
	case "EC":
		var curve elliptic.Curve
		switch raw.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		default:
			return Key{}, false
		}
		x, errX := base64.RawURLEncoding.DecodeString(raw.X)
		y, errY := base64.RawURLEncoding.DecodeString(raw.Y)
		size := (curve.Params().BitSize + 7) / 8
		if errX != nil || errY != nil || len(x) != size || len(y) != size {
			return Key{}, false
		}
		pub := &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		if !curve.IsOnCurve(pub.X, pub.Y) {
			return Key{}, false
		}
		return Key{ID: raw.Kid, Alg: raw.Alg, pub: pub}, true
	}
	return Key{}, false
}

// VerifyOptions narrow Verify for one caller.
type VerifyOptions struct {
	// AllowMissingKid lets an empty kid select the only key of a one-key set.
	AllowMissingKid bool
	// Algs, when non-nil, is the caller's own allowlist inside the supported algorithms.
	Algs map[string]bool
}

// supported maps each verifiable alg to its hash.
var supported = map[string]crypto.Hash{
	"RS256": crypto.SHA256, "RS384": crypto.SHA384, "RS512": crypto.SHA512,
	"ES256": crypto.SHA256, "ES384": crypto.SHA384,
}

// Verify checks signature (base64url, unpadded) over signingInput ("<header>.<claims>") with
// the key kid selects, under alg.
func (s Set) Verify(alg, kid, signingInput, signature string, opts VerifyOptions) error {
	hash, ok := supported[alg]
	if !ok || opts.Algs != nil && !opts.Algs[alg] {
		return ErrAlgorithm
	}
	key, ok := s.find(kid, opts.AllowMissingKid)
	if !ok {
		return ErrUnknownKid
	}
	if key.Alg != "" && key.Alg != alg {
		return ErrAlgorithm
	}
	sig, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil {
		return ErrSignature
	}
	digest := digestOf(hash, signingInput)
	switch pub := key.pub.(type) {
	case *rsa.PublicKey:
		if alg[:2] != "RS" {
			return ErrAlgorithm
		}
		if rsa.VerifyPKCS1v15(pub, hash, digest, sig) != nil {
			return ErrSignature
		}
		return nil
	case *ecdsa.PublicKey:
		if alg[:2] != "ES" || (alg == "ES256") != (pub.Curve == elliptic.P256()) {
			return ErrAlgorithm
		}
		size := (pub.Curve.Params().BitSize + 7) / 8
		if len(sig) != 2*size {
			return ErrSignature
		}
		if !ecdsa.Verify(pub, digest, new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:])) {
			return ErrSignature
		}
		return nil
	}
	return ErrAlgorithm
}

func (s Set) find(kid string, allowMissing bool) (Key, bool) {
	if kid == "" {
		if allowMissing && len(s.keys) == 1 {
			return s.keys[0], true
		}
		return Key{}, false
	}
	for _, k := range s.keys {
		if k.ID == kid {
			return k, true
		}
	}
	return Key{}, false
}

func digestOf(hash crypto.Hash, input string) []byte {
	switch hash {
	case crypto.SHA384:
		sum := sha512.Sum384([]byte(input))
		return sum[:]
	case crypto.SHA512:
		sum := sha512.Sum512([]byte(input))
		return sum[:]
	default:
		sum := sha256.Sum256([]byte(input))
		return sum[:]
	}
}
