// Package types publishes the canonical platform ID types (P0 consumed contract).
//
// IDs are lowercase canonical UUIDv7 strings on the wire. Each kind is a distinct
// string type so a DatasetRecordID can never be passed where an AgentID is expected.
// Modules (governance, dataeval) and exec consume these types instead of creating
// competing ID spaces; this package imports only the standard library so any plane
// may depend on it without importing another plane's internals.
package types

import (
	"crypto/rand"
	"errors"
	"fmt"
	"regexp"
	"time"
)

type (
	TenantID        string
	PrincipalID     string
	AgentID         string
	AgentVersionID  string
	AgentRunID      string
	DatasetRecordID string
	AnnotationID    string
	BenchmarkID     string
	EvaluationRunID string
	QualificationID string
)

// ID is satisfied by every published ID type.
type ID interface {
	~string
}

// ErrInvalidID reports a value that is not a lowercase canonical UUIDv7.
var ErrInvalidID = errors.New("invalid id")

var uuidV7 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// Valid reports whether id is a lowercase canonical UUIDv7.
func Valid[T ID](id T) bool {
	return uuidV7.MatchString(string(id))
}

// Parse returns raw as the requested ID type, or ErrInvalidID.
func Parse[T ID](raw string) (T, error) {
	if !uuidV7.MatchString(raw) {
		return "", ErrInvalidID
	}
	return T(raw), nil
}

// NewUUIDv7 returns a new lowercase canonical UUIDv7 (RFC 9562) string.
func NewUUIDv7() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	ms := uint64(time.Now().UnixMilli())
	for i := 5; i >= 0; i-- {
		b[i] = byte(ms)
		ms >>= 8
	}
	b[6] = b[6]&0x0f | 0x70
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}
