package object

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var ErrNotFound = errors.New("object not found")

type Store struct {
	endpoint *url.URL
	bucket   string
	region   string
	access   string
	secret   string
	client   *http.Client
	now      func() time.Time
}

// Config configures a Store. Endpoints must use https, except loopback hosts
// and the single-label local/CI service names listed in PlainHTTPHosts (for
// example the compose/in-cluster "minio" service). Dotted names and IP
// literals can never be allowlisted for plain http.
type Config struct {
	Endpoint       string
	Bucket         string
	AccessKey      string
	SecretKey      string
	Region         string
	PlainHTTPHosts []string
	// Transport overrides the HTTP transport (nil uses http.DefaultTransport).
	Transport http.RoundTripper
}

// New builds a Store with no plain-http allowlist beyond loopback.
func New(endpoint, bucket, access, secret string) (*Store, error) {
	return NewWithConfig(Config{Endpoint: endpoint, Bucket: bucket, AccessKey: access, SecretKey: secret})
}

func NewWithConfig(cfg Config) (*Store, error) {
	parsed, err := parseEndpoint(cfg.Endpoint, cfg.PlainHTTPHosts)
	if err != nil {
		return nil, err
	}
	if cfg.Bucket == "" || cfg.AccessKey == "" || cfg.SecretKey == "" || strings.Contains(cfg.Bucket, "/") {
		return nil, fmt.Errorf("object store rejected")
	}
	region := cfg.Region
	if region == "" {
		region = "us-east-1"
	}
	return &Store{
		endpoint: parsed,
		bucket:   cfg.Bucket,
		region:   region,
		access:   cfg.AccessKey,
		secret:   cfg.SecretKey,
		client:   &http.Client{Transport: cfg.Transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		now:      time.Now,
	}, nil
}

func (s *Store) EnsurePrivateBucket() error {
	response, err := s.do(http.MethodPut, "", nil, nil)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusConflict || response.StatusCode == http.StatusOK {
		return nil
	}
	return fmt.Errorf("object store rejected")
}

// classificationMeta is the user-metadata header that carries an object's classification
// label: Put writes ref.Classification under it and Get reports it back, so a reader
// can check the label the writer recorded.
const classificationMeta = "x-amz-meta-classification"

// classificationLabel is the grammar a stored classification label must match: a short ASCII
// token (lower- or upper-case levels such as internal or INTERNAL), safe as a header value.
var classificationLabel = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$`)

// Put stores body under the tenant key with server-side encryption and, when ref names one,
// its classification label as object metadata (a label outside classificationLabel is refused).
func (s *Store) Put(ref ObjectRef, body []byte) error {
	key, err := TenantKey(ref.TenantID, ref.Key)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	if ref.SHA256 != "" && ref.SHA256 != hex.EncodeToString(sum[:]) {
		return fmt.Errorf("object store rejected")
	}
	if ref.Encryption != "AES256" && ref.Encryption != "aws:kms" {
		return fmt.Errorf("object store rejected")
	}
	headers := map[string]string{"x-amz-server-side-encryption": ref.Encryption}
	if ref.Classification != "" {
		if !classificationLabel.MatchString(ref.Classification) {
			return fmt.Errorf("object store rejected")
		}
		headers[classificationMeta] = ref.Classification
	}
	response, err := s.do(http.MethodPut, key, body, headers)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("object store rejected")
	}
	return nil
}

// Get reads the tenant's object. The returned ref reports the classification label Put
// recorded ("" for an object stored without one, or before labels were recorded); it is
// reported as stored, so a reader that parses it fails closed on anything it does not know.
func (s *Store) Get(tenantID, key string) (ObjectRef, []byte, error) {
	if !strings.HasPrefix(key, "tenants/"+tenantID+"/") || !canonicalTenantID(tenantID) {
		return ObjectRef{}, nil, ErrNotFound
	}
	response, err := s.do(http.MethodGet, key, nil, nil)
	if err != nil {
		return ObjectRef{}, nil, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return ObjectRef{}, nil, ErrNotFound
	}
	if response.StatusCode != http.StatusOK {
		return ObjectRef{}, nil, fmt.Errorf("object store rejected")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 8<<20))
	if err != nil {
		return ObjectRef{}, nil, err
	}
	sum := sha256.Sum256(body)
	return ObjectRef{TenantID: tenantID, Bucket: s.bucket, Key: key, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(body)),
		Classification: response.Header.Get(classificationMeta), Encryption: response.Header.Get("X-Amz-Server-Side-Encryption")}, body, nil
}

func (s *Store) do(method, key string, body []byte, extra map[string]string) (*http.Response, error) {
	if body == nil {
		body = []byte{}
	}
	target := s.objectURL(key)
	request, err := http.NewRequest(method, target.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	now := s.now().UTC()
	amzDate := now.Format("20060102T150405Z")
	sum := sha256.Sum256(body)
	payload := hex.EncodeToString(sum[:])
	headers := map[string]string{
		"host":                 target.Host,
		"x-amz-content-sha256": payload,
		"x-amz-date":           amzDate,
	}
	for name, value := range extra {
		headers[strings.ToLower(name)] = value
	}
	request.Header.Set("Authorization", s.authorization(method, target.EscapedPath(), "", headers, payload, amzDate))
	for name, value := range headers {
		if name != "host" {
			request.Header.Set(name, value)
		}
	}
	if method == http.MethodGet {
		request.Body = nil
		request.ContentLength = 0
	}
	return s.client.Do(request)
}

func (s *Store) objectURL(key string) *url.URL {
	path := "/" + s.bucket
	if key != "" {
		path += "/" + encodeKey(key)
	}
	copy := *s.endpoint
	copy.Path = path
	copy.RawPath = path
	return &copy
}

func encodeKey(key string) string {
	parts := strings.Split(key, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return strings.Join(parts, "/")
}

func (s *Store) authorization(method, path, query string, headers map[string]string, payload, amzDate string) string {
	signed, signature := s.sign(method, path, query, headers, payload, amzDate)
	return "AWS4-HMAC-SHA256 Credential=" + s.access + "/" + s.scope(amzDate) + ", SignedHeaders=" + signed + ", Signature=" + signature
}

func (s *Store) scope(amzDate string) string {
	return amzDate[:8] + "/" + s.region + "/s3/aws4_request"
}

// sign computes the SigV4 signature over the canonical request. headers keys
// must be lower-case; it returns the signed-header list and hex signature.
func (s *Store) sign(method, path, query string, headers map[string]string, payload, amzDate string) (string, string) {
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	canonical := make([]string, 0, len(names))
	for _, name := range names {
		canonical = append(canonical, name+":"+strings.TrimSpace(headers[name]))
	}
	signed := strings.Join(names, ";")
	request := strings.Join([]string{method, path, query, strings.Join(canonical, "\n") + "\n", signed, payload}, "\n")
	hashed := sha256.Sum256([]byte(request))
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + s.scope(amzDate) + "\n" + hex.EncodeToString(hashed[:])
	return signed, hex.EncodeToString(hmacSHA256(signingKey(s.secret, amzDate[:8], s.region), []byte(stringToSign)))
}

// presignURL returns target signed with SigV4 query parameters (payload
// UNSIGNED-PAYLOAD). headers (lower-case, including host) become signed
// headers the client must send verbatim.
func (s *Store) presignURL(method string, target *url.URL, headers map[string]string, now time.Time, expires time.Duration) string {
	amzDate := now.UTC().Format("20060102T150405Z")
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	params := [][2]string{
		{"X-Amz-Algorithm", "AWS4-HMAC-SHA256"},
		{"X-Amz-Credential", s.access + "/" + s.scope(amzDate)},
		{"X-Amz-Date", amzDate},
		{"X-Amz-Expires", strconv.FormatInt(int64(expires/time.Second), 10)},
		{"X-Amz-SignedHeaders", strings.Join(names, ";")},
	}
	pairs := make([]string, 0, len(params))
	for _, param := range params {
		pairs = append(pairs, awsEscape(param[0])+"="+awsEscape(param[1]))
	}
	query := strings.Join(pairs, "&")
	_, signature := s.sign(method, target.EscapedPath(), query, headers, "UNSIGNED-PAYLOAD", amzDate)
	signedURL := *target
	signedURL.RawQuery = query + "&X-Amz-Signature=" + signature
	signedURL.Fragment = ""
	return signedURL.String()
}

// awsEscape applies SigV4 URI encoding: everything except A-Z a-z 0-9 - _ . ~.
func awsEscape(value string) string {
	return strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
}

func signingKey(secret, day, region string) []byte {
	date := hmacSHA256([]byte("AWS4"+secret), []byte(day))
	regionKey := hmacSHA256(date, []byte(region))
	service := hmacSHA256(regionKey, []byte("s3"))
	return hmacSHA256(service, []byte("aws4_request"))
}

func hmacSHA256(key, value []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(value)
	return mac.Sum(nil)
}

var serviceLabel = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

func parseEndpoint(raw string, plainHTTPHosts []string) (*url.URL, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, fmt.Errorf("object store rejected")
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "metadata.google.internal" || strings.Contains(host, "metadata") {
		return nil, fmt.Errorf("object store rejected")
	}
	ip := net.ParseIP(host)
	if ip != nil && (ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()) {
		return nil, fmt.Errorf("object store rejected")
	}
	allowed := make(map[string]bool, len(plainHTTPHosts))
	for _, name := range plainHTTPHosts {
		// Only single DNS labels (compose/in-cluster service names) may be
		// declared; FQDNs and IP literals always require https.
		if !serviceLabel.MatchString(name) || net.ParseIP(name) != nil || strings.Contains(name, "metadata") {
			return nil, fmt.Errorf("object store rejected")
		}
		allowed[name] = true
	}
	switch parsed.Scheme {
	case "https":
	case "http":
		loopback := host == "localhost" || (ip != nil && ip.IsLoopback())
		if !loopback && !allowed[host] {
			return nil, fmt.Errorf("object store rejected")
		}
	default:
		return nil, fmt.Errorf("object store rejected")
	}
	return parsed, nil
}
