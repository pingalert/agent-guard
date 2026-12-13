package googleregistry

// the recorded mode of the local demo. An in-process http.RoundTripper serves the embedded pages of
// recorded/ on the list route by page token, so Pull, paging, the route check and Normalize run unchanged, while no
// credential is read, nothing is signed and no socket is opened. The pages follow the documented response shape with
// fictitious values: four agents of project acme-demo in us-central1 over two pages, one without a display name (named
// by its id) and one whose display name looks like a credential (quarantined, to show the guard). The token route is
// answered 404 and counted: the recorded Pull never asks for one.

import (
	"bytes"
	"embed"
	"io"
	"net/http"
	"strconv"
	"sync/atomic"
)

//go:embed recorded/*.json
var recordedPages embed.FS

// recordedTokenRequests counts token requests the recorded transport has answered (none, in recorded mode).
var recordedTokenRequests atomic.Int64

// recordedTransport answers the list route from recordedPages: agents-1.json without a pageToken, agents-2.json for
// p2; anything else, the token route included, is a 404 (ErrInvalidFeed).
type recordedTransport struct{}

func (recordedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
	if req.URL.Host != registryHost {
		recordedTokenRequests.Add(1)
		return recordedResponse(req, http.StatusNotFound, nil), nil
	}
	name := ""
	switch req.URL.Query().Get("pageToken") {
	case "":
		name = "recorded/agents-1.json"
	case "p2":
		name = "recorded/agents-2.json"
	}
	raw, err := recordedPages.ReadFile(name)
	if name == "" || err != nil {
		return recordedResponse(req, http.StatusNotFound, nil), nil
	}
	return recordedResponse(req, http.StatusOK, raw), nil
}

func recordedResponse(req *http.Request, status int, body []byte) *http.Response {
	if body == nil {
		body = []byte(`{"error":{"code":404,"status":"NOT_FOUND"}}`)
	}
	return &http.Response{StatusCode: status, Status: strconv.Itoa(status) + " " + http.StatusText(status), Proto: "HTTP/1.1", ProtoMajor: 1,
		ProtoMinor: 1, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)), Request: req}
}
