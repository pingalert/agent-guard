// Package replay is the Valkey replay cache of the workload identity verifier: a
// wim.ReplayCache over the shared Valkey client. Each Claim is one
// SET wim:replay:<key> 1 PX <ttl ms> NX, sent once and never retried (a retry of a command
// whose reply was lost would read the first one's key and refuse a fresh value): OK is a fresh
// value, a nil reply one claimed before, anything else an error the verifier refuses on. Keys
// are the verifier's digests ("tok:" or "dpop:" and 64 hex digits); no token, jti or key
// material reaches Valkey, a log or a metric label.
package replay

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/valkey"
	"github.com/prometheus/client_golang/prometheus"
)

// keyPrefix namespaces every replay key in the shared Valkey.
const keyPrefix = "wim:replay:"

// MaxTTL is the longest a key is kept: a trusted issuer's longest token (2 h) plus the skew
// margin, with room to spare.
const MaxTTL = 3 * time.Hour

var keyShape = regexp.MustCompile(`^(tok|dpop):[0-9a-f]{64}$`)

var (
	// ErrKey: a key that is not a verifier digest, or a ttl outside 1 ms..MaxTTL; nothing is sent.
	ErrKey = errors.New("replay: invalid key or ttl")
	// ErrReply: Valkey answered something other than OK or nil.
	ErrReply = errors.New("replay: unexpected valkey reply")
)

// Config builds a Store. Client must authenticate (AUTH); Registerer, when set, receives
// wim_replay_claims_total.
type Config struct {
	Client     *valkey.Client
	Registerer prometheus.Registerer
}

// Store is the Valkey replay cache. It is safe for concurrent use.
type Store struct {
	client *valkey.Client
	claims *prometheus.CounterVec
}

// New returns the store; a nil client, one without AUTH, or a failed registration is an error.
func New(cfg Config) (*Store, error) {
	if cfg.Client == nil || !cfg.Client.Authenticated() {
		return nil, errors.New("replay: a Valkey client with AUTH is required")
	}
	claims := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "wim_replay_claims_total",
		Help: "Replay cache claims, by kind (tok, dpop) and result (fresh, replayed, unavailable)."}, []string{"kind", "result"})
	for _, kind := range []string{"tok", "dpop"} {
		for _, result := range []string{"fresh", "replayed", "unavailable"} {
			claims.WithLabelValues(kind, result)
		}
	}
	if cfg.Registerer != nil {
		if err := cfg.Registerer.Register(claims); err != nil {
			return nil, err
		}
	}
	return &Store{client: cfg.Client, claims: claims}, nil
}

// Claim implements wim.ReplayCache.
func (s *Store) Claim(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	if !keyShape.MatchString(key) || ttl < time.Millisecond || ttl > MaxTTL {
		return false, ErrKey
	}
	kind, _, _ := strings.Cut(key, ":")
	reply, err := s.client.Do(ctx, "SET", keyPrefix+key, "1", "PX", strconv.FormatInt(ttl.Milliseconds(), 10), "NX")
	switch {
	case err != nil:
	case reply.Kind == valkey.KindSimple && reply.Str == "OK":
		s.claims.WithLabelValues(kind, "fresh").Inc()
		return true, nil
	case reply.Kind == valkey.KindBulk && reply.Null:
		s.claims.WithLabelValues(kind, "replayed").Inc()
		return false, nil
	default:
		err = ErrReply
	}
	s.claims.WithLabelValues(kind, "unavailable").Inc()
	return false, err
}
