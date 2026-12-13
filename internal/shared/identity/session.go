package identity

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/valkey"
)

type SessionStore interface {
	SavePending(ctx context.Context, state string, pending Pending, ttl time.Duration) error
	ConsumePending(ctx context.Context, state string) (Pending, error)
	PutSession(ctx context.Context, session Session, ttl time.Duration) error
	GetSession(ctx context.Context, id string) (Session, error)
	DeleteSession(ctx context.Context, id string) error
	PutOpaque(ctx context.Context, key, value string, ttl time.Duration) error
	GetOpaque(ctx context.Context, key string) (string, error)
}

// ValkeyStore keeps login state and sessions on the shared Valkey client.
type ValkeyStore struct {
	client    *valkey.Client
	namespace string
}

// NewValkeyStore requires an address and the AUTH password; it builds a plain-TCP client (tests
// and local tools). Binaries use NewValkeyStoreWithClient.
func NewValkeyStore(addr, password, namespace string) (*ValkeyStore, error) {
	if addr == "" || password == "" {
		return nil, fmt.Errorf("valkey address and password are required")
	}
	client, err := valkey.New(valkey.Config{Addr: addr, Password: password})
	if err != nil {
		return nil, fmt.Errorf("valkey address and password are required")
	}
	return NewValkeyStoreWithClient(client, namespace)
}

// NewValkeyStoreWithClient requires a client that authenticates.
func NewValkeyStoreWithClient(client *valkey.Client, namespace string) (*ValkeyStore, error) {
	if !client.Authenticated() {
		return nil, fmt.Errorf("valkey client with AUTH is required")
	}
	return &ValkeyStore{client: client, namespace: namespace}, nil
}

func (s *ValkeyStore) key(parts ...string) string {
	return s.namespace + strings.Join(parts, "")
}

func (s *ValkeyStore) SavePending(ctx context.Context, state string, pending Pending, ttl time.Duration) error {
	raw, err := json.Marshal(pending)
	if err != nil {
		return err
	}
	return s.set(ctx, s.key("authn:state:", state), raw, ttl)
}

func (s *ValkeyStore) ConsumePending(ctx context.Context, state string) (Pending, error) {
	key := s.key("authn:state:", state)
	raw, err := s.get(ctx, key)
	if err != nil {
		return Pending{}, err
	}
	if err := s.del(ctx, key); err != nil {
		return Pending{}, err
	}
	var pending Pending
	if err := json.Unmarshal(raw, &pending); err != nil {
		return Pending{}, ErrUnauthenticated
	}
	return pending, nil
}

func (s *ValkeyStore) PutSession(ctx context.Context, session Session, ttl time.Duration) error {
	raw, err := json.Marshal(session)
	if err != nil {
		return err
	}
	if err := s.set(ctx, s.key("session:id:", session.ID), raw, ttl); err != nil {
		return err
	}
	index := s.key("session:t/", session.TenantID, "/p/", session.PrincipalID, "/", session.ID)
	return s.set(ctx, index, []byte(session.ID), ttl)
}

func (s *ValkeyStore) GetSession(ctx context.Context, id string) (Session, error) {
	raw, err := s.get(ctx, s.key("session:id:", id))
	if err != nil {
		return Session{}, err
	}
	var session Session
	if err := json.Unmarshal(raw, &session); err != nil {
		return Session{}, ErrUnauthenticated
	}
	return session, nil
}

func (s *ValkeyStore) DeleteSession(ctx context.Context, id string) error {
	session, err := s.GetSession(ctx, id)
	if err != nil && err != errNotFound && err != ErrUnavailable {
		return err
	}
	if err := s.del(ctx, s.key("session:id:", id)); err != nil && err != errNotFound {
		return err
	}
	if session.TenantID != "" && session.PrincipalID != "" {
		_ = s.del(ctx, s.key("session:t/", session.TenantID, "/p/", session.PrincipalID, "/", id))
	}
	return nil
}

func (s *ValkeyStore) PutOpaque(ctx context.Context, key, value string, ttl time.Duration) error {
	return s.set(ctx, s.key("opaque:", key), []byte(value), ttl)
}

func (s *ValkeyStore) GetOpaque(ctx context.Context, key string) (string, error) {
	raw, err := s.get(ctx, s.key("opaque:", key))
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (s *ValkeyStore) set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	seconds := int(ttl.Seconds())
	if seconds < 1 {
		seconds = 1
	}
	_, err := s.call(ctx, "SET", key, string(value), "EX", strconv.Itoa(seconds))
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

func (s *ValkeyStore) get(ctx context.Context, key string) ([]byte, error) {
	value, err := s.call(ctx, "GET", key)
	if err == errNotFound {
		return nil, errNotFound
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	return []byte(value), nil
}

func (s *ValkeyStore) del(ctx context.Context, key string) error {
	_, err := s.call(ctx, "DEL", key)
	if err == errNotFound {
		return nil
	}
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

func (s *ValkeyStore) call(ctx context.Context, args ...string) (string, error) {
	var last error
	for attempt := 0; attempt < 2; attempt++ {
		value, err := s.callOnce(ctx, args...)
		if err == nil || err == errNotFound {
			return value, err
		}
		last = err
		if ctx.Err() != nil {
			return "", ErrUnavailable
		}
	}
	if last == nil {
		last = ErrUnavailable
	}
	return "", last
}

func (s *ValkeyStore) callOnce(ctx context.Context, args ...string) (string, error) {
	reply, err := s.client.Do(ctx, args...)
	if err != nil {
		return "", ErrUnavailable
	}
	switch reply.Kind {
	case valkey.KindSimple, valkey.KindInt:
		return reply.Str, nil
	case valkey.KindBulk:
		if reply.Null {
			return "", errNotFound
		}
		if len(reply.Str) > 1<<20 {
			return "", ErrUnavailable
		}
		return reply.Str, nil
	}
	return "", ErrUnavailable
}
