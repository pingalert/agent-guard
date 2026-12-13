package awsregistry

// the recorded mode of the local demo. An in-process http.RoundTripper serves the embedded pages of
// recorded/ by route and page token, so Pull, paging, the route check and Normalize run unchanged, while no
// credential is read, no signature computed and no socket opened. The pages follow the documented response shapes
// with fictitious values: three registries over two pages, five AGENT records of account 111122223333 in us-east-1,
// one of them named with credential-like text (quarantined, to show the guard).

import (
	"bytes"
	"embed"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
)

//go:embed recorded/*.json
var recordedPages embed.FS

// recordedTransport answers the two list routes from recordedPages; any other request, or a page that is not
// recorded, is a 404 (ErrInvalidFeed).
type recordedTransport struct{}

func (recordedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var body struct {
		NextToken string `json:"nextToken"`
	}
	if req.Body != nil {
		raw, _ := io.ReadAll(io.LimitReader(req.Body, maxRequestBody+1))
		_ = req.Body.Close()
		_ = json.Unmarshal(raw, &body)
	}
	page := 1
	if body.NextToken != "" {
		n, err := strconv.Atoi(strings.TrimPrefix(body.NextToken, "p"))
		if !strings.HasPrefix(body.NextToken, "p") || err != nil || n < 2 || n > maxPages {
			return recordedResponse(req, http.StatusNotFound, nil), nil
		}
		page = n
	}
	var name string
	path := req.URL.Path
	switch {
	case path == "/registries-list":
		name = "recorded/registries-" + strconv.Itoa(page) + ".json"
	case strings.HasPrefix(path, "/registries/") && strings.HasSuffix(path, "/records-list"):
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/registries/"), "/records-list")
		if !registryID.MatchString(id) {
			return recordedResponse(req, http.StatusNotFound, nil), nil
		}
		name = "recorded/records-" + id + "-" + strconv.Itoa(page) + ".json"
	default:
		return recordedResponse(req, http.StatusNotFound, nil), nil
	}
	raw, err := recordedPages.ReadFile(name)
	if err != nil {
		return recordedResponse(req, http.StatusNotFound, nil), nil
	}
	return recordedResponse(req, http.StatusOK, raw), nil
}

func recordedResponse(req *http.Request, status int, body []byte) *http.Response {
	if body == nil {
		body = []byte(`{"message":"not recorded"}`)
	}
	return &http.Response{StatusCode: status, Status: strconv.Itoa(status) + " " + http.StatusText(status), Proto: "HTTP/1.1", ProtoMajor: 1,
		ProtoMinor: 1, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)), Request: req}
}
