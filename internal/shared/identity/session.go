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
	// PutSession writes a new session (login only).
	PutSession(ctx context.Context, session Session, ttl time.Duration) error
	// RefreshSession writes back a session a reader slid (console P0-2): only while the session is still stored.
	// A session deleted since it was read (revoked, logged out, deprovisioned) is ErrSessionGone and is not written.
	RefreshSession(ctx context.Context, session Session, ttl time.Duration) error
	GetSession(ctx context.Context, id string) (Session, error)
	DeleteSession(ctx context.Context, id string) error
	// ListSessions returns the stored sessions of one principal in one tenant (console P0-2), at most
	// maxPrincipalSessions of them: more is ErrSessionLimit.
	ListSessions(ctx context.Context, tenantID, principalID string) ([]Session, error)
	// EachSession calls fn with each stored session of one principal in one tenant (console P0-2, the revoke
	// paths), with no cap, and stops at fn's first error, which it returns.
	EachSession(ctx context.Context, tenantID, principalID string, fn func(Session) error) error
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

// PutSession writes a new session: its record, its legacy index key (scim.ValkeyRevoker.findOnce SCANs those)
// and its member in the principal's set index (sessionSet, console P0-2).
func (s *ValkeyStore) PutSession(ctx context.Context, session Session, ttl time.Duration) error {
	raw, err := json.Marshal(session)
	if err != nil {
		return err
	}
	if err := s.set(ctx, s.key("session:id:", session.ID), raw, ttl); err != nil {
		return err
	}
	index := s.key("session:t/", session.TenantID, "/p/", session.PrincipalID, "/", session.ID)
	if err := s.set(ctx, index, []byte(session.ID), ttl); err != nil {
		return err
	}
	return s.addMember(ctx, session, ttl)
}

// RefreshSession writes back a session a reader slid (console P0-2): SET ... XX on the record,
// so a session deleted between the reader's GET and this write stays deleted (ErrSessionGone); only then the legacy
// index key (XX too) and the set member.
func (s *ValkeyStore) RefreshSession(ctx context.Context, session Session, ttl time.Duration) error {
	raw, err := json.Marshal(session)
	if err != nil {
		return err
	}
	if err := s.setExisting(ctx, s.key("session:id:", session.ID), raw, ttl); err != nil {
		return err
	}
	index := s.key("session:t/", session.TenantID, "/p/", session.PrincipalID, "/", session.ID)
	if err := s.setExisting(ctx, index, []byte(session.ID), ttl); err != nil && err != ErrSessionGone {
		return err
	}
	return s.addMember(ctx, session, ttl)
}

// sessionSet is the set index of one principal's sessions in one tenant (console P0-2): the session ids, living as
// long as the longest-lived member.
func (s *ValkeyStore) sessionSet(tenantID, principalID string) string {
	return s.key("session:set:t/", tenantID, "/p/", principalID)
}

// addMember adds session to its set index, then sets the set's TTL: EXPIRE NX when the set has none (a new set),
// then EXPIRE GT, so the set lives as long as its longest member.
func (s *ValkeyStore) addMember(ctx context.Context, session Session, ttl time.Duration) error {
	set := s.sessionSet(session.TenantID, session.PrincipalID)
	seconds := strconv.Itoa(ttlSeconds(ttl))
	for _, args := range [][]string{{"SADD", set, session.ID}, {"EXPIRE", set, seconds, "NX"}, {"EXPIRE", set, seconds, "GT"}} {
		reply, err := s.client.Do(ctx, args...)
		if err != nil || reply.Kind != valkey.KindInt {
			return ErrUnavailable
		}
	}
	return nil
}

func ttlSeconds(ttl time.Duration) int {
	seconds := int(ttl.Seconds())
	if seconds < 1 {
		seconds = 1
	}
	return seconds
}

// setExisting is SET key value EX ttl XX: ErrSessionGone when the key no longer exists (nothing written).
func (s *ValkeyStore) setExisting(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	reply, err := s.client.Do(ctx, "SET", key, string(value), "EX", strconv.Itoa(ttlSeconds(ttl)), "XX")
	if err != nil {
		return ErrUnavailable
	}
	if reply.Kind == valkey.KindBulk && reply.Null {
		return ErrSessionGone
	}
	if reply.Kind != valkey.KindSimple || reply.Str != "OK" {
		return ErrUnavailable
	}
	return nil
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
		_, _ = s.client.Do(ctx, "SREM", s.sessionSet(session.TenantID, session.PrincipalID), id)
	}
	return nil
}

// maxPrincipalSessions caps one principal's session list (console P0-2); the revoke paths are
// not capped (EachSession).
const maxPrincipalSessions = 500

// ListSessions returns the stored sessions of one principal in one tenant (console P0-2) from its set index: SCARD
// first; over maxPrincipalSessions members, one prune pass removes the stale and foreign ones and SCARD counts again,
// and more than maxPrincipalSessions members left is ErrSessionLimit; then SMEMBERS and each record. A member
// whose record is gone or malformed, or stored for another id, tenant or principal, is skipped and removed (SREM).
// Both ids must be UUIDv7: anything else is ErrUnavailable before Valkey is called, as is any Valkey failure or
// malformed reply. Without a context deadline the whole read is bounded by 5 s. Expiry is the caller's.
func (s *ValkeyStore) ListSessions(ctx context.Context, tenantID, principalID string) ([]Session, error) {
	if !uuidV7.MatchString(tenantID) || !uuidV7.MatchString(principalID) {
		return nil, ErrUnavailable
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	set := s.sessionSet(tenantID, principalID)
	reply, err := s.client.Do(ctx, "SCARD", set)
	count, ok := reply.Int()
	if err != nil || !ok {
		return nil, ErrUnavailable
	}
	if count > maxPrincipalSessions {
		// Stale members (records expired through their TTL) count in SCARD until a list or revoke reads them: prune
		// them before refusing, so a list never stays over the cap on stale members alone.
		if err := s.prune(ctx, tenantID, principalID); err != nil {
			return nil, err
		}
		reply, err = s.client.Do(ctx, "SCARD", set)
		count, ok = reply.Int()
		if err != nil || !ok {
			return nil, ErrUnavailable
		}
	}
	if count > maxPrincipalSessions {
		return nil, ErrSessionLimit
	}
	reply, err = s.client.Do(ctx, "SMEMBERS", set)
	if err != nil || reply.Kind != valkey.KindArray {
		return nil, ErrUnavailable
	}
	sessions := []Session{}
	for _, item := range reply.Items {
		if item.Kind != valkey.KindBulk {
			return nil, ErrUnavailable
		}
		session, ok, err := s.member(ctx, set, item.Str, tenantID, principalID)
		if err != nil {
			return nil, err
		}
		if ok {
			sessions = append(sessions, session)
		}
	}
	return sessions, nil
}

// EachSession calls fn with each stored session of one principal in one tenant, read from the set index with
// SSCAN ... COUNT 100 page by page and uncapped (the revoke paths), skipping and removing a
// stale member as ListSessions does. It stops at fn's first error and returns it; a Valkey failure, a malformed reply
// or a page past its 5 s bound is ErrUnavailable. Members ended before a failure stay ended, so a retry progresses.
func (s *ValkeyStore) EachSession(ctx context.Context, tenantID, principalID string, fn func(Session) error) error {
	if !uuidV7.MatchString(tenantID) || !uuidV7.MatchString(principalID) {
		return ErrUnavailable
	}
	set := s.sessionSet(tenantID, principalID)
	cursor := "0"
	for {
		page, cancel := ctx, context.CancelFunc(func() {})
		if _, ok := ctx.Deadline(); !ok {
			page, cancel = context.WithTimeout(ctx, 5*time.Second)
		}
		reply, err := s.client.Do(page, "SSCAN", set, cursor, "COUNT", "100")
		if err != nil || reply.Kind != valkey.KindArray || len(reply.Items) != 2 || reply.Items[1].Kind != valkey.KindArray {
			cancel()
			return ErrUnavailable
		}
		cursor = reply.Items[0].Str
		var found []Session
		for _, item := range reply.Items[1].Items {
			if item.Kind != valkey.KindBulk {
				cancel()
				return ErrUnavailable
			}
			session, ok, err := s.member(page, set, item.Str, tenantID, principalID)
			if err != nil {
				cancel()
				return err
			}
			if ok {
				found = append(found, session)
			}
		}
		cancel()
		for _, session := range found {
			if err := fn(session); err != nil {
				return err
			}
		}
		if cursor == "0" {
			return nil
		}
	}
}

// prune walks the set index once with SSCAN (EachSession, whose member check removes every stale or foreign member
// it reads) within the caller's deadline. It stops early once more than maxPrincipalSessions valid sessions are seen:
// the list is over the cap whatever the rest holds.
func (s *ValkeyStore) prune(ctx context.Context, tenantID, principalID string) error {
	seen := map[string]bool{}
	err := s.EachSession(ctx, tenantID, principalID, func(session Session) error {
		seen[session.ID] = true
		if len(seen) > maxPrincipalSessions {
			return ErrSessionLimit
		}
		return nil
	})
	if err != nil && err != ErrSessionLimit {
		return err
	}
	return nil
}

// member reads the record a set member names: ok is false (and the member removed) when the record is gone,
// malformed, or stored for another id, tenant or principal.
func (s *ValkeyStore) member(ctx context.Context, set, id, tenantID, principalID string) (Session, bool, error) {
	session, err := s.GetSession(ctx, id)
	if err != nil && err != errNotFound && err != ErrUnauthenticated {
		return Session{}, false, ErrUnavailable
	}
	if err != nil || session.ID != id || session.TenantID != tenantID || session.PrincipalID != principalID {
		_, _ = s.client.Do(ctx, "SREM", set, id)
		return Session{}, false, nil
	}
	return session, true, nil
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
	_, err := s.call(ctx, "SET", key, string(value), "EX", strconv.Itoa(ttlSeconds(ttl)))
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
