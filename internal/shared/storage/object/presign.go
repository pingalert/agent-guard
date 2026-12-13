package object

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	maxPresignExpiry = 15 * time.Minute
	// maxPresignContentLength is the S3 single-PUT object size limit (5 GiB).
	maxPresignContentLength = 5 << 30
)

var sha256Hex = regexp.MustCompile(`^[a-f0-9]{64}$`)

type PresignRequest struct {
	TenantID       string
	RelativeKey    string
	ContentType    string
	ContentLength  int64
	ChecksumSHA256 string
	SSE            string
	Expiry         time.Duration
}

func (r PresignRequest) Validate() error {
	if _, err := TenantKey(r.TenantID, r.RelativeKey); err != nil {
		return err
	}
	if r.SSE != "AES256" && r.SSE != "aws:kms" {
		return fmt.Errorf("presign rejected")
	}
	if !sha256Hex.MatchString(r.ChecksumSHA256) {
		return fmt.Errorf("presign rejected")
	}
	if r.ContentType == "" || strings.IndexFunc(r.ContentType, func(c rune) bool { return c < 0x20 || c >= 0x7f }) >= 0 {
		return fmt.Errorf("presign rejected")
	}
	if r.ContentLength <= 0 || r.ContentLength > maxPresignContentLength {
		return fmt.Errorf("presign rejected")
	}
	if r.Expiry < time.Second || r.Expiry > maxPresignExpiry || r.Expiry%time.Second != 0 {
		return fmt.Errorf("presign rejected")
	}
	return nil
}

// PresignedUpload is a time-boxed SigV4 PUT URL for one tenant-prefixed key.
// The uploader must send every entry of Headers verbatim; they are signed, so
// the content type, exact length, SHA-256 checksum, and SSE mode are bound to
// the signature and verified by the object store. Formatting a
// PresignedUpload never prints the URL or key.
type PresignedUpload struct {
	Method    string
	URL       string
	Key       string
	Headers   map[string]string
	ExpiresAt time.Time
}

func (p PresignedUpload) String() string {
	return "PresignedUpload{Method:" + p.Method + " URL:[redacted] Key:[redacted] ExpiresAt:" + p.ExpiresAt.UTC().Format(time.RFC3339) + "}"
}

func (p PresignedUpload) GoString() string { return p.String() }

// PresignUpload validates req and returns a presigned PUT for its
// tenant-prefixed key. No request is sent to the object store.
func (s *Store) PresignUpload(req PresignRequest) (PresignedUpload, error) {
	if err := req.Validate(); err != nil {
		return PresignedUpload{}, err
	}
	key, err := TenantKey(req.TenantID, req.RelativeKey)
	if err != nil {
		return PresignedUpload{}, err
	}
	sum, err := hex.DecodeString(req.ChecksumSHA256)
	if err != nil {
		return PresignedUpload{}, fmt.Errorf("presign rejected")
	}
	headers := map[string]string{
		"Content-Type":                 req.ContentType,
		"Content-Length":               strconv.FormatInt(req.ContentLength, 10),
		"X-Amz-Checksum-Sha256":        base64.StdEncoding.EncodeToString(sum),
		"X-Amz-Server-Side-Encryption": req.SSE,
	}
	target := s.objectURL(key)
	signed := map[string]string{"host": target.Host}
	for name, value := range headers {
		signed[strings.ToLower(name)] = value
	}
	now := s.now().UTC().Truncate(time.Second)
	return PresignedUpload{
		Method:    http.MethodPut,
		URL:       s.presignURL(http.MethodPut, target, signed, now, req.Expiry),
		Key:       key,
		Headers:   headers,
		ExpiresAt: now.Add(req.Expiry),
	}, nil
}
