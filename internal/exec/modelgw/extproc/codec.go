package extproc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// maxBodyBytes bounds the buffered body ext_proc accepts. It is one byte over
// the Go proxy's own 64 KiB limit so an oversized body reaches the Go handler
// and gets the same 400 the Go path returns; anything larger is also refused
// by Envoy's buffer limit before it reaches ext_proc.
const maxBodyBytes = 64<<10 + 1

// maxHeaderCount and maxHeaderBytes bound what the codec copies out of an
// Envoy HeaderMap.
const (
	maxHeaderCount = 128
	maxHeaderBytes = 64 << 10
)

// completionPath is the single route Envoy fronts; it is the path of
// modelgw.RoutePattern ("POST /api/v1/model-gateway/completions").
const completionPath = "/api/v1/model-gateway/completions"

var errProtocol = errors.New("extproc: protocol violation")

// decodedHeaders is the request head Envoy sent on the header phase.
type decodedHeaders struct {
	method string
	path   string // :path as sent, including any query string
	header http.Header
}

// decodeHeaders copies an Envoy HeaderMap into a request head. Pseudo-headers
// become method/path; every other header keeps its value. Envoy 1.39 sends
// raw_value bytes; the legacy string value is accepted too. A header map
// without :method or :path cannot be classified and is a protocol violation
// (fail closed).
func decodeHeaders(hm *corev3.HeaderMap) (decodedHeaders, error) {
	out := decodedHeaders{header: http.Header{}}
	if hm == nil || len(hm.GetHeaders()) > maxHeaderCount {
		return out, errProtocol
	}
	total := 0
	for _, h := range hm.GetHeaders() {
		key := strings.ToLower(h.GetKey())
		value := h.GetValue()
		if raw := h.GetRawValue(); len(raw) > 0 {
			value = string(raw)
		}
		total += len(key) + len(value)
		if key == "" || total > maxHeaderBytes {
			return out, errProtocol
		}
		switch key {
		case ":method":
			out.method = value
		case ":path":
			out.path = value
		case ":authority":
			out.header.Set("Host", value)
		default:
			if strings.HasPrefix(key, ":") {
				continue
			}
			out.header.Add(key, value)
		}
	}
	if out.method == "" || out.path == "" {
		return out, errProtocol
	}
	return out, nil
}

// onRoute reports whether the head is the one route ext_proc serves. Like the
// Go mux, the query string is ignored and the path must match exactly (no
// cleaning, no trailing slash).
func (h decodedHeaders) onRoute() bool {
	if h.method != http.MethodPost {
		return false
	}
	u, err := url.ParseRequestURI(h.path)
	if err != nil {
		return false
	}
	return u.Path == completionPath && u.RawPath == ""
}

// httpRequest builds the request the Go proxy handler serves, from the head
// and the buffered body. The context carries the authenticated tenant.
func (h decodedHeaders) httpRequest(ctx context.Context, body []byte) (*http.Request, error) {
	r, err := http.NewRequestWithContext(ctx, h.method, h.path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	r.Header = h.header.Clone()
	r.Host = h.header.Get("Host")
	r.ContentLength = int64(len(body))
	return r, nil
}

// recorder captures the Go proxy handler's response in memory so ext_proc can
// return it to Envoy as an ImmediateResponse.
type recorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func newRecorder() *recorder { return &recorder{header: http.Header{}} }

func (r *recorder) Header() http.Header { return r.header }

func (r *recorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.body.Write(b)
}

// forwardedHeaders are the only response headers copied into the
// ImmediateResponse; Envoy sets content-length itself.
var forwardedHeaders = []string{"Content-Type", "Cache-Control"}

// immediateResponse encodes a complete HTTP answer. Envoy sends it to the
// client and never forwards the request upstream.
func immediateResponse(status int, header http.Header, body []byte, details string) *extprocv3.ProcessingResponse {
	mutation := &extprocv3.HeaderMutation{}
	for _, name := range forwardedHeaders {
		if v := header.Get(name); v != "" {
			mutation.SetHeaders = append(mutation.SetHeaders, &corev3.HeaderValueOption{
				Header:       &corev3.HeaderValue{Key: strings.ToLower(name), RawValue: []byte(v)},
				AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
			})
		}
	}
	return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ImmediateResponse{
		ImmediateResponse: &extprocv3.ImmediateResponse{
			Status:  &typev3.HttpStatus{Code: typev3.StatusCode(status)}, // #nosec G115 -- status is an HTTP status written by the in-process Go handler (http.Status* constants) or notFound(); never request-derived
			Headers: mutation,
			Body:    body,
			Details: details,
		},
	}}
}

// continueHeaders lets Envoy proceed to the buffered body phase. It is the
// only CONTINUE ext_proc ever returns: the body phase always answers with an
// ImmediateResponse, so nothing reaches the Envoy upstream cluster.
func continueHeaders() *extprocv3.ProcessingResponse {
	return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestHeaders{
		RequestHeaders: &extprocv3.HeadersResponse{Response: &extprocv3.CommonResponse{Status: extprocv3.CommonResponse_CONTINUE}},
	}}
}

// notFound is the ErrorV1 answer for anything that is not the completions
// route: indistinguishable from an absent route.
func notFound(requestID string) (int, http.Header, []byte) {
	body, _ := json.Marshal(map[string]any{"code": "ERROR_CODE_V1_NOT_FOUND", "message": "not found", "request_id": requestID, "details": []string{}})
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	return http.StatusNotFound, h, append(body, '\n')
}

// newRequestID mirrors the Go handler's ErrorV1 request_id (UUIDv7).
func newRequestID() string {
	id, err := types.NewUUIDv7()
	if err != nil {
		return ""
	}
	return string(id)
}
