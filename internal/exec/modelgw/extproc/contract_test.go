package extproc

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
)

type checkFixture struct {
	Messages []json.RawMessage `json:"messages"`
	Expect   struct {
		HeadersResponse string `json:"headers_response"`
		ImmediateStatus int    `json:"immediate_status"`
		ResponseSHA256  string `json:"response_sha256"`
	} `json:"expect"`
}

func loadCheckRequest(t testing.TB) ([]*extprocv3.ProcessingRequest, checkFixture) {
	t.Helper()
	raw, err := os.ReadFile(testdataPath("extproc-check-request.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx checkFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	var msgs []*extprocv3.ProcessingRequest
	for _, m := range fx.Messages {
		var pr extprocv3.ProcessingRequest
		if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(m, &pr); err != nil {
			t.Fatalf("fixture message is not an ext_proc v3 ProcessingRequest: %v", err)
		}
		msgs = append(msgs, &pr)
	}
	if len(msgs) != 2 {
		t.Fatalf("fixture has %d messages, want headers+body", len(msgs))
	}
	return msgs, fx
}

// TestExtProcContractCheckRequest replays the recorded Envoy ext_proc stream
// (headers with raw_value, one buffered body) and checks the v3 contract:
// the header phase is a plain CONTINUE with no mutation, and the body phase is
// an ImmediateResponse whose bytes equal ModelGateway.Complete's response.
// This is a unit helper only; the integration tests start a running Envoy.
func TestExtProcContractCheckRequest(t *testing.T) {
	f := loadParity(t)
	msgs, fx := loadCheckRequest(t)
	env := newFixtureEnv(t, f)
	want, err := newFixtureEnv(t, f).direct(t, f.ModelRequest)
	if err != nil {
		t.Fatalf("direct Complete: %v", err)
	}
	if sha256Hex(want) != f.ExpectedResponseSHA256 || fx.Expect.ResponseSHA256 != f.ExpectedResponseSHA256 {
		t.Fatalf("direct Complete bytes %q do not match the recorded fixture hash", want)
	}

	server := newTestServer(t, env)
	c := newUnitClient(t, server)
	resps, err := c.exchange(t, context.Background(), msgs)
	if err != nil {
		t.Fatal(err)
	}
	if len(resps) != 2 {
		t.Fatalf("got %d replies, want 2", len(resps))
	}
	hr := resps[0].GetRequestHeaders()
	if hr == nil {
		t.Fatalf("header phase reply is %T, want RequestHeaders", resps[0].GetResponse())
	}
	common := hr.GetResponse()
	if common.GetStatus().String() != fx.Expect.HeadersResponse || common.GetHeaderMutation() != nil || common.GetBodyMutation() != nil || common.GetClearRouteCache() {
		t.Fatalf("header phase must be a bare CONTINUE, got %v", common)
	}
	if resps[0].GetModeOverride() != nil {
		t.Fatal("ext_proc must not override the processing mode")
	}
	assertNoBodyContinue(t, resps)
	st, headers, body := immediate(t, resps)
	if st != fx.Expect.ImmediateStatus {
		t.Fatalf("status %d, want %d", st, fx.Expect.ImmediateStatus)
	}
	if headers["content-type"] != "application/json" || headers["cache-control"] != "no-store" {
		t.Fatalf("allow headers %v", headers)
	}
	requireSameBytes(t, "ext_proc unit", body, want)
	if env.provider.callCount() != 1 {
		t.Fatalf("provider called %d times, want exactly once (no double execution)", env.provider.callCount())
	}
	if server.Streams() != 1 {
		t.Fatalf("server counted %d streams, want 1", server.Streams())
	}
}

// TestExtProcHeaderValueForms accepts both HeaderValue encodings Envoy uses
// (raw_value bytes and the legacy string value).
func TestExtProcHeaderValueForms(t *testing.T) {
	f := loadParity(t)
	env := newFixtureEnv(t, f)
	c := newUnitClient(t, newTestServer(t, env))
	hm := headerMsg(requestHeaders("POST", "/api/v1/model-gateway/completions", f.BearerTokens.Tenant), false)
	for _, h := range hm.GetRequestHeaders().GetHeaders().GetHeaders() {
		h.Value, h.RawValue = string(h.RawValue), nil
	}
	resps, err := c.exchange(t, context.Background(), []*extprocv3.ProcessingRequest{hm, bodyMsg(f.body(t), true)})
	if err != nil {
		t.Fatal(err)
	}
	if st, _, _ := immediate(t, resps); st != 200 {
		t.Fatalf("legacy string header values: status %d", st)
	}
}

// TestExtProcFailsClosedOnProtocolViolations: anything outside the configured
// processing mode (response phases, body before headers, a partial body,
// duplicate headers, an oversized body) ends the stream with a gRPC error.
// With failure_mode_allow=false Envoy then answers 500 and never forwards the
// request upstream.
func TestExtProcFailsClosedOnProtocolViolations(t *testing.T) {
	f := loadParity(t)
	hdr := func() *extprocv3.ProcessingRequest {
		return headerMsg(requestHeaders("POST", "/api/v1/model-gateway/completions", f.BearerTokens.Tenant), false)
	}
	cases := map[string][]*extprocv3.ProcessingRequest{
		"body before headers":   {bodyMsg(f.body(t), true)},
		"response headers":      {{Request: &extprocv3.ProcessingRequest_ResponseHeaders{ResponseHeaders: &extprocv3.HttpHeaders{}}}},
		"response body":         {hdr(), {Request: &extprocv3.ProcessingRequest_ResponseBody{ResponseBody: &extprocv3.HttpBody{}}}},
		"request trailers":      {hdr(), {Request: &extprocv3.ProcessingRequest_RequestTrailers{RequestTrailers: &extprocv3.HttpTrailers{}}}},
		"partial body":          {hdr(), bodyMsg(f.body(t), false)},
		"duplicate headers":     {hdr(), hdr()},
		"empty request oneof":   {{}},
		"missing pseudo header": {headerMsg([][2]string{{":path", "/api/v1/model-gateway/completions"}}, false)},
	}
	for name, msgs := range cases {
		t.Run(name, func(t *testing.T) {
			env := newFixtureEnv(t, f)
			c := newUnitClient(t, newTestServer(t, env))
			resps, err := c.exchange(t, context.Background(), msgs)
			assertNoBodyContinue(t, resps)
			if err == nil {
				t.Fatalf("protocol violation accepted: %v", resps)
			}
			if code := status.Code(err); code != codes.FailedPrecondition && code != codes.InvalidArgument {
				t.Fatalf("gRPC code %s, want FailedPrecondition/InvalidArgument", code)
			}
			if env.provider.callCount() != 0 {
				t.Fatal("provider reached on a protocol violation")
			}
		})
	}
}

func TestNewServerRequiresGatewayAndAuthenticator(t *testing.T) {
	f := loadParity(t)
	env := newFixtureEnv(t, f)
	if _, err := NewServer(Options{Authenticator: fixtureAuthenticator(f)}); err == nil {
		t.Fatal("server without a gateway accepted")
	}
	if _, err := NewServer(Options{Gateway: env.gateway}); err == nil {
		t.Fatal("server without an authenticator accepted")
	}
	var nilFunc AuthenticatorFunc
	if _, err := NewServer(Options{Gateway: env.gateway, Authenticator: nilFunc}); err == nil {
		t.Fatal("server with a nil authenticator func accepted")
	}
}
