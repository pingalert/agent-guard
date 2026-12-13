package awsregistry

// AWS Signature Version 4 for the two Agent Registry Control list requests, standard library only.
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html. Pinned by AWS's
// published Glacier example and the spec's POST regression vector (sigv4_test.go).

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/shadow"
)

const (
	algorithm  = "AWS4-HMAC-SHA256"
	amzDate    = "20060102T150405Z"
	scopeTerm  = "aws4_request"
	headerDate = "X-Amz-Date"
	headerSTS  = "X-Amz-Security-Token"
)

// Sign applies: sets X-Amz-Date (and X-Amz-Security-Token when SessionToken is set) then Authorization:
// "AWS4-HMAC-SHA256 Credential=<id>/<yyyymmdd>/<region>/<service>/aws4_request, SignedHeaders=<list>, Signature=<hex>".
// body must be exactly the bytes sent. A request with a query string is refused (ErrInvalid) and left unsigned.
func Sign(req *http.Request, body []byte, c Credentials, region, service string, now time.Time) error {
	if req == nil || req.URL == nil || req.URL.RawQuery != "" || req.URL.ForceQuery {
		return shadow.ErrInvalid
	}
	stamp := now.UTC().Format(amzDate)
	date := stamp[:8]
	req.Header.Set(headerDate, stamp)
	if c.SessionToken != "" {
		req.Header.Set(headerSTS, c.SessionToken)
	} else {
		req.Header.Del(headerSTS)
	}
	payload := sha256.Sum256(body)
	canonical, signed, err := canonicalRequest(req, hex.EncodeToString(payload[:]))
	if err != nil {
		req.Header.Del(headerDate)
		req.Header.Del(headerSTS)
		return err
	}
	scope := date + "/" + region + "/" + service + "/" + scopeTerm
	hashed := sha256.Sum256([]byte(canonical))
	toSign := algorithm + "\n" + stamp + "\n" + scope + "\n" + hex.EncodeToString(hashed[:])
	signature := hex.EncodeToString(hmacSHA256(signingKey(c.SecretAccessKey, date, region, service), toSign))
	req.Header.Set("Authorization", algorithm+" Credential="+c.AccessKeyID+"/"+scope+", SignedHeaders="+signed+", Signature="+signature)
	return nil
}

// canonicalRequest is the canonical request of req with payloadHash, and its signed header list (Sign has refused a
// query string, so the canonical query string is empty). Signed headers:
// content-type when present, host, every x-amz-* header present, sorted; values trimmed with inner runs of spaces
// collapsed. The canonical URI encodes each segment of the escaped path once more (the non-S3 rule).
func canonicalRequest(req *http.Request, payloadHash string) (canonical, signedHeaders string, err error) {
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	if host == "" {
		return "", "", shadow.ErrInvalid
	}
	headers := map[string]string{"host": canonicalValue(host)}
	for name, values := range req.Header {
		lower := strings.ToLower(name)
		if lower == "content-type" || strings.HasPrefix(lower, "x-amz-") {
			parts := make([]string, len(values))
			for i, v := range values {
				parts[i] = canonicalValue(v)
			}
			headers[lower] = strings.Join(parts, ",")
		}
	}
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteString(req.Method)
	b.WriteByte('\n')
	b.WriteString(canonicalURI(req.URL.EscapedPath()))
	b.WriteString("\n\n") // the canonical query string is empty
	for _, name := range names {
		b.WriteString(name)
		b.WriteByte(':')
		b.WriteString(headers[name])
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	signedHeaders = strings.Join(names, ";")
	b.WriteString(signedHeaders)
	b.WriteByte('\n')
	b.WriteString(payloadHash)
	return b.String(), signedHeaders, nil
}

// canonicalValue trims a header value and collapses inner runs of spaces to one.
func canonicalValue(v string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(v)), " ")
}

func canonicalURI(escaped string) string {
	if escaped == "" {
		return "/"
	}
	segments := strings.Split(escaped, "/")
	for i, s := range segments {
		segments[i] = uriEncode(s)
	}
	return strings.Join(segments, "/")
}

// uriEncode is SigV4's UriEncode of one segment: unreserved A-Za-z0-9-._~ kept, every other byte %XX in upper case.
func uriEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

// signingKey is the HMAC chain "AWS4"+secret, date, region, service, "aws4_request".
func signingKey(secret, date, region, service string) []byte {
	key := hmacSHA256([]byte("AWS4"+secret), date)
	key = hmacSHA256(key, region)
	key = hmacSHA256(key, service)
	return hmacSHA256(key, scopeTerm)
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}
