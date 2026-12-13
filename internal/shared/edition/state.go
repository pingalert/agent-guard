package edition

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// Trust is the root a licence verified under.
type Trust string

const (
	TrustProduction  Trust = "production"
	TrustDevelopment Trust = "development"
)

// Status is the installation's licence state at a moment.
type Status string

const (
	StatusOSS         Status = "oss"
	StatusInvalid     Status = "invalid"
	StatusNotYetValid Status = "not_yet_valid"
	StatusActive      Status = "active"
	StatusGrace       Status = "grace"
	StatusExpired     Status = "expired"
)

// LoadOptions are the licence inputs. LicenceFile "" is the open-source edition. DevKeyFile is a PKIX PEM P-256
// public key, read only when AllowDevKey is true (the composing binary sets it with DevKeyAllowed: a devlicence
// build and an explicitly local or ci environment). Now defaults to time.Now.
type LoadOptions struct {
	LicenceFile, DevKeyFile string
	AllowDevKey             bool
	Now                     func() time.Time
}

// State is the installation's edition: the open-source edition, an invalid licence (run as open source), or a
// verified licence whose window is judged at each call.
type State struct {
	invalid bool
	reason  string
	trust   Trust
	licence *Licence
	now     func() time.Time
}

// OSS is the open-source edition: no feature enabled.
func OSS() *State { return &State{now: time.Now} }

func invalidState(reason string, now func() time.Time) *State {
	return &State{invalid: true, reason: reason, now: now}
}

// readBounded reads at most MaxLicenceBytes of path; a longer file is errOversized.
func readBounded(path string) ([]byte, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, MaxLicenceBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxLicenceBytes {
		return nil, errOversized
	}
	return raw, nil
}

var errOversized = errors.New("edition: file oversized")

func readReason(err error) string {
	if errors.Is(err, errOversized) {
		return "oversized"
	}
	return "unreadable"
}

// Load reads and verifies the licence once. It never fails: without LicenceFile the result is the open-source
// edition, and any refusal is Status invalid with Reason (unreadable, oversized, malformed, unknown_key, signature,
// dev_key, keyring), which runs as the open-source edition.
func Load(o LoadOptions) *State {
	now := o.Now
	if now == nil {
		now = time.Now
	}
	if o.LicenceFile == "" {
		return &State{now: now}
	}
	ring, err := ProductionKeyring()
	if err != nil {
		return invalidState("keyring", now)
	}
	raw, err := readBounded(o.LicenceFile)
	if err != nil {
		return invalidState(readReason(err), now)
	}
	devID := ""
	if o.AllowDevKey && o.DevKeyFile != "" {
		keyRaw, err := readBounded(o.DevKeyFile)
		if err != nil {
			return invalidState(readReason(err), now)
		}
		pub, err := ParsePublicKeyPEM(keyRaw)
		if err != nil {
			return invalidState("keyring", now)
		}
		if devID, err = KeyID(pub); err != nil {
			return invalidState("keyring", now)
		}
		if _, production := ring[devID]; production {
			devID = "" // the production root wins: the key is not a development one
		} else {
			ring[devID] = pub
		}
	}
	l, err := Verify(raw, ring)
	switch {
	case errors.Is(err, ErrSize):
		return invalidState("oversized", now)
	case errors.Is(err, ErrUnknownKey):
		return invalidState("unknown_key", now)
	case errors.Is(err, ErrSignature):
		return invalidState("signature", now)
	case err != nil:
		return invalidState("malformed", now)
	}
	trust := TrustProduction
	if devID != "" && l.KeyID == devID {
		trust = TrustDevelopment
		if l.Edition != EditionDevelopment {
			return invalidState("dev_key", now)
		}
	}
	return &State{trust: trust, licence: &l, now: now}
}

func (s *State) clock() time.Time {
	if s.now == nil {
		return time.Now()
	}
	return s.now()
}

// Enabled reports whether f is on now: the licence verified, lists f, and NotBefore - MaxSkew <= now <
// ExpiresAt + GracePeriod. A nil State is the open-source edition.
func (s *State) Enabled(f Feature) bool {
	if s == nil {
		return false
	}
	if s.licence == nil {
		return false
	}
	if !slices.Contains(s.licence.Features, f) {
		return false
	}
	now := s.clock()
	return !now.Before(s.licence.NotBefore.Add(-MaxSkew)) && now.Before(s.licence.ExpiresAt.Add(GracePeriod))
}

// Status is the state at now.
func (s *State) Status() Status {
	switch {
	case s == nil:
		return StatusOSS
	case s.invalid:
		return StatusInvalid
	case s.licence == nil:
		return StatusOSS
	}
	now := s.clock()
	switch {
	case now.Before(s.licence.NotBefore.Add(-MaxSkew)):
		return StatusNotYetValid
	case now.Before(s.licence.ExpiresAt):
		return StatusActive
	case now.Before(s.licence.ExpiresAt.Add(GracePeriod)):
		return StatusGrace
	default:
		return StatusExpired
	}
}

// Reason is the fixed reason word of an invalid licence, else "".
func (s *State) Reason() string {
	if s == nil || !s.invalid {
		return ""
	}
	return s.reason
}

// Trust is the root the licence verified under, or "" without a verified licence.
func (s *State) Trust() Trust {
	if s == nil || s.licence == nil {
		return ""
	}
	return s.trust
}

// Licence returns a copy of the verified licence, if any.
func (s *State) Licence() (Licence, bool) {
	if s == nil || s.licence == nil {
		return Licence{}, false
	}
	l := *s.licence
	l.Features = slices.Clone(l.Features)
	return l, true
}

// EnabledFeatures lists the features on now, in Features order.
func (s *State) EnabledFeatures() []Feature {
	var out []Feature
	for _, f := range Features {
		if s.Enabled(f) {
			out = append(out, f)
		}
	}
	return out
}
