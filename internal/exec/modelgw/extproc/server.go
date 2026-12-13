// Package extproc runs Envoy 1.39.1 in front of model-gw through the real
// Envoy ext_proc (envoy.service.ext_proc.v3.ExternalProcessor) gRPC
// connection.
//
// Policy ownership does not move: every request Envoy receives is decided by
// the unchanged P2 ModelGateway.Complete, reached through the same Go proxy
// handler (modelgw.NewHandler) that serves the direct Go route. ext_proc only
// transports Envoy's request head and buffered body to that handler and
// returns its answer to Envoy as an ImmediateResponse. Consequences:
//
//   - Allow and deny are byte-identical to the Go proxy, which is the
//     rollback path (exec.models.envoy.enabled=false).
//   - The provider (the model-gw upstream) is called only inside Complete,
//     after authentication, validation, prompt resolution and the budget
//     reservation; a denied request never reaches it.
//   - ext_proc never tells Envoy to forward a request body: the only CONTINUE
//     is on the header phase, and the body phase always answers immediately.
//     Anything unexpected ends the stream with a gRPC error, and the Envoy
//     filter runs with failure_mode_allow=false, so errors and timeouts deny.
package extproc

import (
	"context"
	"errors"
	"io"
	"net/http"
	"reflect"
	"sync/atomic"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Authenticator resolves the caller's tenant from the request head Envoy
// forwarded (for example the P0 session cookie or bearer token). It is the
// only tenant source: the request body cannot name a tenant. cmd/control-api
// wires the same verifier its HTTP authentication middleware uses.
type Authenticator interface {
	Authenticate(r *http.Request) (tenantID string, err error)
}

// AuthenticatorFunc adapts a function to Authenticator.
type AuthenticatorFunc func(*http.Request) (string, error)

// Authenticate calls f.
func (f AuthenticatorFunc) Authenticate(r *http.Request) (string, error) { return f(r) }

// Options configures a Server. Both fields are required.
type Options struct {
	// Gateway is the P2 policy owner; ext_proc calls its Complete unchanged.
	Gateway modelgw.ModelGateway
	// Authenticator is the tenant source (see Authenticator).
	Authenticator Authenticator
}

// Server implements envoy.service.ext_proc.v3.ExternalProcessor.
type Server struct {
	extprocv3.UnimplementedExternalProcessorServer

	handler http.Handler
	auth    Authenticator
	streams atomic.Int64
}

var _ extprocv3.ExternalProcessorServer = (*Server)(nil)

// NewServer validates options and builds a Server.
func NewServer(opts Options) (*Server, error) {
	if isNil(opts.Gateway) {
		return nil, errors.New("extproc: a ModelGateway is required")
	}
	if isNil(opts.Authenticator) {
		return nil, errors.New("extproc: an Authenticator is required")
	}
	return &Server{handler: modelgw.NewHandler(opts.Gateway), auth: opts.Authenticator}, nil
}

// Streams reports how many ext_proc streams this server has accepted. The
// integration tests use it to prove requests crossed a real Envoy
// connection.
func (s *Server) Streams() int64 { return s.streams.Load() }

// Process handles one Envoy ext_proc stream (one HTTP request). Envoy is
// configured with request_header_mode=SEND, request_body_mode=BUFFERED and
// every other phase skipped, so a valid stream is exactly: request headers,
// then (unless the request has no body) one complete request body.
func (s *Server) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	s.streams.Add(1)
	ctx := stream.Context()
	var (
		head   *decodedHeaders
		tenant context.Context // nil until authenticated
	)
	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		switch req := msg.GetRequest().(type) {
		case *extprocv3.ProcessingRequest_RequestHeaders:
			if head != nil {
				return status.Error(codes.FailedPrecondition, "extproc: duplicate request headers")
			}
			decoded, err := decodeHeaders(req.RequestHeaders.GetHeaders())
			if err != nil {
				return status.Error(codes.InvalidArgument, "extproc: request headers cannot be classified")
			}
			head = &decoded
			if !decoded.onRoute() {
				st, h, body := notFound(newRequestID())
				return stream.Send(immediateResponse(st, h, body, "modelgw_extproc_not_found"))
			}
			tenant = s.authenticate(ctx, decoded)
			if tenant == nil || req.RequestHeaders.GetEndOfStream() {
				// Unauthenticated: the Go handler answers 401 before reading
				// any body. No body: it answers 400. Either way Envoy never
				// buffers or forwards a body.
				serveCtx := ctx
				if tenant != nil {
					serveCtx = tenant
				}
				return stream.Send(s.serve(serveCtx, decoded, nil))
			}
			if err := stream.Send(continueHeaders()); err != nil {
				return err
			}
		case *extprocv3.ProcessingRequest_RequestBody:
			if head == nil || tenant == nil {
				return status.Error(codes.FailedPrecondition, "extproc: request body before authenticated headers")
			}
			if !req.RequestBody.GetEndOfStream() {
				// Only BUFFERED mode is supported: a partial body means Envoy
				// is misconfigured or its buffer overflowed. Fail closed.
				return status.Error(codes.FailedPrecondition, "extproc: partial request body")
			}
			return stream.Send(s.serve(tenant, *head, req.RequestBody.GetBody()))
		default:
			return status.Error(codes.FailedPrecondition, "extproc: unexpected processing phase")
		}
	}
}

// authenticate returns a context bound to the authenticated tenant, or nil.
func (s *Server) authenticate(ctx context.Context, head decodedHeaders) context.Context {
	r, err := head.httpRequest(ctx, nil)
	if err != nil {
		return nil
	}
	tenantID, err := s.auth.Authenticate(r)
	if err != nil || tenantID == "" {
		return nil
	}
	bound, err := tenancy.WithTenant(ctx, tenantID)
	if err != nil {
		return nil
	}
	return bound
}

// serve runs the Go proxy handler (and so ModelGateway.Complete) for the
// request and converts its answer into an ImmediateResponse.
func (s *Server) serve(ctx context.Context, head decodedHeaders, body []byte) *extprocv3.ProcessingResponse {
	r, err := head.httpRequest(ctx, body)
	if err != nil {
		st, h, b := notFound(newRequestID())
		return immediateResponse(st, h, b, "modelgw_extproc_not_found")
	}
	rec := newRecorder()
	s.handler.ServeHTTP(rec, r)
	st := rec.status
	if st == 0 {
		st = http.StatusOK
	}
	details := "modelgw_extproc_deny"
	if st == http.StatusOK {
		details = "modelgw_extproc_allow"
	}
	return immediateResponse(st, rec.header, rec.body.Bytes(), details)
}

func isNil(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Func, reflect.Map, reflect.Interface, reflect.Slice, reflect.Chan:
		return rv.IsNil()
	}
	return false
}
