package spireentries

// Kubernetes access without client-go: net/http plus encoding/json against the
// in-cluster API server. Only the cluster-scoped collection
// /apis/spire.spiffe.io/v1alpha1/clusterspiffeids is ever addressed: list (label selector
// agentguard.pingalert.io/managed-by=agent-spire-entries), get, create, update (with resourceVersion)
// and delete (with a resourceVersion precondition), by name.
//
//   - TLS trust comes only from the given CA bundle (the kube-root-ca.crt ConfigMap mounted
//     read-only); TLS 1.2 minimum; plain http is refused at construction.
//   - The bearer token is the projected ServiceAccount token, re-read from its file on every
//     request (kubelet rotates it); an unreadable or empty token sends nothing.
//   - Redirects are never followed; response bodies are bounded at 4 MiB and strictly decoded
//     (unknown fields, trailing data and paginated lists are errors).
//   - Writer self-restraint: an object whose name lacks the agent-guard-agent-<uuidv7> shape or
//     the managed-by label is refused before any request (RBAC cannot scope create or list by
//     name; the ValidatingAdmissionPolicy enforces the same rule server-side).
//
// Every transport, status or decoding failure is ErrUnavailable; a 409 is ErrConflict.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Client errors.
var (
	ErrUnavailable = errors.New("spireentries: Kubernetes API unavailable")
	ErrConflict    = errors.New("spireentries: write conflict")
)

const (
	collection   = "/apis/spire.spiffe.io/v1alpha1/clusterspiffeids"
	maxBody      = 4 << 20
	listSelector = ManagedByLabel + "=" + ManagedByValue
)

// KubeClient is the writer's minimal Kubernetes API client.
type KubeClient struct {
	base      *url.URL
	http      *http.Client
	tokenFile string
}

// NewKubeClient builds a client for baseURL (https://host:port, no path) trusting only caPEM
// and authenticating with the token in tokenFile.
func NewKubeClient(baseURL string, caPEM []byte, tokenFile string) (*KubeClient, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil {
		return nil, errors.New("spireentries: the API server URL must be https://host:port")
	}
	u.Path = ""
	pool := x509.NewCertPool()
	if len(caPEM) == 0 || !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("spireentries: the API server CA bundle has no certificate")
	}
	if tokenFile == "" {
		return nil, errors.New("spireentries: a token file is required")
	}
	transport := &http.Transport{
		TLSClientConfig:       &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		MaxIdleConns:          2,
		IdleConnTimeout:       60 * time.Second,
	}
	return &KubeClient{
		base:      u,
		tokenFile: tokenFile,
		http: &http.Client{
			Transport: transport,
			Timeout:   15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("redirect refused")
			},
		},
	}, nil
}

// NewInClusterKubeClient uses KUBERNETES_SERVICE_HOST/PORT with the mounted CA file.
func NewInClusterKubeClient(caFile, tokenFile string) (*KubeClient, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("spireentries: KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT are required")
	}
	ca, err := os.ReadFile(caFile) // #nosec G304 -- operator-set path of the mounted kube-root-ca.crt ConfigMap, not request input
	if err != nil {
		return nil, errors.New("spireentries: the API server CA file is unreadable")
	}
	return NewKubeClient("https://"+net.JoinHostPort(host, port), ca, tokenFile)
}

// managedName reports whether name is exactly agent-guard-agent-<canonical UUIDv7>, which
// also keeps every request inside the collection path.
func managedName(name string) bool {
	return strings.HasPrefix(name, NamePrefix) && types.Valid(types.AgentID(strings.TrimPrefix(name, NamePrefix)))
}

func refuseUnmanaged(obj ClusterSPIFFEID) error {
	if !managedName(obj.Metadata.Name) || !Managed(obj.Metadata.Name, obj.Metadata.Labels) {
		return fmt.Errorf("%w: the writer touches only %s<agent> objects labelled %s=%s", ErrRefused, NamePrefix, ManagedByLabel, ManagedByValue)
	}
	return nil
}

func (c *KubeClient) token() (string, error) {
	raw, err := os.ReadFile(c.tokenFile) // #nosec G304 -- operator-set path of the projected ServiceAccount token, not request input
	if err != nil {
		return "", fmt.Errorf("%w: token unreadable", ErrUnavailable)
	}
	tok := strings.TrimSpace(string(raw))
	if tok == "" || strings.ContainsAny(tok, " \r\n\t") {
		return "", fmt.Errorf("%w: token empty or malformed", ErrUnavailable)
	}
	return tok, nil
}

// do sends one request and strictly decodes a 2xx body into out (when non-nil).
func (c *KubeClient) do(ctx context.Context, method, path, query string, body any, out any) error {
	tok, err := c.token()
	if err != nil {
		return err
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("%w: encode", ErrUnavailable)
		}
		reader = bytes.NewReader(raw)
	}
	u := *c.base
	u.Path = path
	u.RawQuery = query
	req, err := http.NewRequestWithContext(ctx, method, u.String(), reader)
	if err != nil {
		return fmt.Errorf("%w: request", ErrUnavailable)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %s %s: transport error", ErrUnavailable, method, path)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return fmt.Errorf("%w: read body", ErrUnavailable)
	}
	if len(raw) > maxBody {
		return fmt.Errorf("%w: response body exceeds 4 MiB", ErrUnavailable)
	}
	switch {
	case resp.StatusCode == http.StatusConflict:
		return fmt.Errorf("%w: %s %s", ErrConflict, method, path)
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return fmt.Errorf("%w: %s %s: status %d", ErrUnavailable, method, path, resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	return strictDecode(raw, out)
}

func strictDecode(raw []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("%w: malformed response", ErrUnavailable)
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%w: trailing data in response", ErrUnavailable)
	}
	return nil
}

type listMeta struct {
	ResourceVersion    string `json:"resourceVersion,omitempty"`
	Continue           string `json:"continue,omitempty"`
	RemainingItemCount *int64 `json:"remainingItemCount,omitempty"`
	SelfLink           string `json:"selfLink,omitempty"`
}

type objectList struct {
	APIVersion string            `json:"apiVersion,omitempty"`
	Kind       string            `json:"kind"`
	Metadata   listMeta          `json:"metadata"`
	Items      []ClusterSPIFFEID `json:"items"`
}

// List returns the objects labelled managed-by=agent-spire-entries. A paginated (truncated)
// list or an item of another kind is ErrUnavailable: the reconciler never acts on a partial view.
func (c *KubeClient) List(ctx context.Context) ([]ClusterSPIFFEID, error) {
	var list objectList
	query := url.Values{"labelSelector": {listSelector}}.Encode()
	if err := c.do(ctx, http.MethodGet, collection, query, nil, &list); err != nil {
		return nil, err
	}
	if list.Kind != "ClusterSPIFFEIDList" || list.Metadata.Continue != "" || list.Metadata.RemainingItemCount != nil {
		return nil, fmt.Errorf("%w: unexpected or truncated list", ErrUnavailable)
	}
	for _, item := range list.Items {
		if (item.Kind != "" && item.Kind != Kind) || (item.APIVersion != "" && item.APIVersion != APIVersion) || item.Metadata.Name == "" {
			return nil, fmt.Errorf("%w: unexpected list item", ErrUnavailable)
		}
	}
	return list.Items, nil
}

// Get reads one managed object by name.
func (c *KubeClient) Get(ctx context.Context, name string) (ClusterSPIFFEID, error) {
	if !managedName(name) {
		return ClusterSPIFFEID{}, fmt.Errorf("%w: %q is not a managed agent object name", ErrRefused, name)
	}
	var obj ClusterSPIFFEID
	err := c.do(ctx, http.MethodGet, collection+"/"+name, "", nil, &obj)
	return obj, err
}

// Create creates a managed object (no resourceVersion).
func (c *KubeClient) Create(ctx context.Context, obj ClusterSPIFFEID) error {
	if err := refuseUnmanaged(obj); err != nil {
		return err
	}
	obj.Metadata = ObjectMeta{Name: obj.Metadata.Name, Labels: obj.Metadata.Labels}
	obj.Status = nil
	return c.do(ctx, http.MethodPost, collection, "", obj, nil)
}

// Update replaces a managed object; obj must carry the resourceVersion it was read at.
func (c *KubeClient) Update(ctx context.Context, obj ClusterSPIFFEID) error {
	if err := refuseUnmanaged(obj); err != nil {
		return err
	}
	if obj.Metadata.ResourceVersion == "" {
		return fmt.Errorf("%w: update without resourceVersion", ErrRefused)
	}
	obj.Metadata = ObjectMeta{Name: obj.Metadata.Name, Labels: obj.Metadata.Labels, ResourceVersion: obj.Metadata.ResourceVersion}
	obj.Status = nil
	return c.do(ctx, http.MethodPut, collection+"/"+obj.Metadata.Name, "", obj, nil)
}

// Delete deletes a managed object as it was read: the name, the labels it was listed with and
// a resourceVersion precondition.
func (c *KubeClient) Delete(ctx context.Context, obj ClusterSPIFFEID) error {
	if err := refuseUnmanaged(obj); err != nil {
		return err
	}
	if obj.Metadata.ResourceVersion == "" {
		return fmt.Errorf("%w: delete without resourceVersion", ErrRefused)
	}
	opts := map[string]any{"preconditions": map[string]string{"resourceVersion": obj.Metadata.ResourceVersion}}
	return c.do(ctx, http.MethodDelete, collection+"/"+obj.Metadata.Name, "", opts, nil)
}
