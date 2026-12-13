package secrets

import (
	"context"
	"errors"
)

// SecretProvider resolves a named secret. A backend tells three failures apart by wrapping one of
// the sentinels below; a caller that needs no distinction treats every error as "no secret" and fails closed.
type SecretProvider interface {
	Get(ctx context.Context, name string) ([]byte, error)
}

var (
	// ErrNotFound: the backend answered, and holds no secret of that name (or the name cannot exist).
	ErrNotFound = errors.New("secret not found")
	// ErrDenied: the backend refused the provider's own identity (its login, or its policy for that name).
	ErrDenied = errors.New("secret access denied")
	// ErrUnavailable: no usable answer (unreachable, timed out, failing, or an answer the provider cannot use).
	ErrUnavailable = errors.New("secret provider unavailable")
)

type LocalStub struct {
	values map[string][]byte
}

func NewLocalStub(values map[string][]byte) *LocalStub {
	copied := make(map[string][]byte, len(values))
	for name, value := range values {
		copied[name] = append([]byte(nil), value...)
	}
	return &LocalStub{values: copied}
}

func (s *LocalStub) Get(_ context.Context, name string) ([]byte, error) {
	if s == nil {
		return nil, ErrUnavailable
	}
	value, ok := s.values[name]
	if !ok || len(value) == 0 {
		return nil, ErrNotFound
	}
	return append([]byte(nil), value...), nil
}
