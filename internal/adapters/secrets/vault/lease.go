package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
)

// Dynamic secrets: the credential broker's dynamic_secret mode asks Vault for a secret leased for one
// call (Issue, a GET of a secrets engine path such as database/creds/<role>) and revokes the lease once the call
// is over (Revoke, sys/leases/revoke).

const (
	maxLeaseMembers     = 16
	minLeaseValueBytes  = 8
	maxLeaseValueBytes  = 8 << 10
	maxLeaseDurationSec = 1 << 31
)

var (
	leaseIDForm  = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,512}$`)
	leaseKeyForm = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	// reservedMounts are never a lease path: Vault's own system, auth, identity and cubbyhole paths, each with
	// its trailing slash.
	reservedMounts = map[string]bool{"sys/": true, "auth/": true, "identity/": true, "cubbyhole/": true}
)

// Lease is one dynamic secret: its lease id, its lifetime and its data (string members only). It prints and
// logs its lifetime and member count only, never its id or data.
type Lease struct {
	ID       string
	Duration time.Duration
	Data     map[string]string
}

// Format prints the lifetime and the member count only, whatever the verb.
func (l Lease) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "vault.Lease{duration:%s members:%d}", l.Duration, len(l.Data))
}

// LogValue is the lifetime and the member count only.
func (l Lease) LogValue() slog.Value {
	return slog.GroupValue(slog.Duration("duration", l.Duration), slog.Int("members", len(l.Data)))
}

// ValidLeasePath reports whether path may name a dynamic secret: a valid path outside Vault's sys, auth,
// identity and cubbyhole mounts.
func ValidLeasePath(path string) bool {
	mount, _, _ := strings.Cut(path, "/")
	return validPath(path) && strings.Contains(path, "/") && !reservedMounts[mount+"/"]
}

// Issue asks Vault for a dynamic secret at path. The answer is used only when it is a 200 JSON object with a
// lease_id, an integer lease_duration of at least 1 second and data of 1 to 16 members named in lower-case
// snake form, each a string of 8 bytes to 8 KiB or null (left out), at least one a string. An answer that is
// not usable but names a well-formed lease is revoked before Issue returns, so no lease outlives a refusal. A
// path ValidLeasePath refuses is ErrNotFound with no request.
func (c *Client) Issue(ctx context.Context, path string) (Lease, error) {
	if !ValidLeasePath(path) {
		return Lease{}, secrets.ErrNotFound
	}
	lease, err := c.issue(ctx, path)
	observe("issue", err)
	return lease, err
}

func (c *Client) issue(ctx context.Context, path string) (Lease, error) {
	status, raw, err := c.call(ctx, http.MethodGet, path, nil)
	if err != nil {
		return Lease{}, err
	}
	if status != http.StatusOK {
		return Lease{}, classify(status)
	}
	var head struct {
		LeaseID       string          `json:"lease_id"`
		LeaseDuration json.RawMessage `json:"lease_duration"`
		Data          json.RawMessage `json:"data"`
	}
	if json.Unmarshal(raw, &head) != nil || !leaseIDForm.MatchString(head.LeaseID) {
		return Lease{}, secrets.ErrUnavailable
	}
	lease, ok := leaseOf(head.LeaseID, head.LeaseDuration, head.Data)
	if !ok {
		// Revoked on a context of its own: the issue's may be all but spent by now.
		revokeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.cfg.Timeout)
		defer cancel()
		_ = c.Revoke(revokeCtx, head.LeaseID)
		return Lease{}, secrets.ErrUnavailable
	}
	return lease, nil
}

// leaseOf checks the lease's lifetime (an integer number of seconds) and its data.
func leaseOf(id string, rawSeconds, rawData json.RawMessage) (Lease, bool) {
	var seconds int64
	var raw map[string]json.RawMessage
	if json.Unmarshal(rawSeconds, &seconds) != nil || seconds < 1 || seconds > maxLeaseDurationSec ||
		json.Unmarshal(rawData, &raw) != nil || len(raw) == 0 || len(raw) > maxLeaseMembers {
		return Lease{}, false
	}
	data := make(map[string]string, len(raw))
	for key, member := range raw {
		if !leaseKeyForm.MatchString(key) {
			return Lease{}, false
		}
		if string(member) == "null" {
			continue
		}
		var value string
		if json.Unmarshal(member, &value) != nil || len(value) < minLeaseValueBytes || len(value) > maxLeaseValueBytes {
			return Lease{}, false
		}
		data[key] = value
	}
	if len(data) == 0 {
		return Lease{}, false
	}
	return Lease{ID: id, Duration: time.Duration(seconds) * time.Second, Data: data}, true
}

// Revoke revokes the lease leaseID at once (sys/leases/revoke). A malformed id is ErrNotFound with no request.
func (c *Client) Revoke(ctx context.Context, leaseID string) error {
	if !leaseIDForm.MatchString(leaseID) {
		return secrets.ErrNotFound
	}
	err := c.revoke(ctx, leaseID)
	observe("revoke", err)
	return err
}

func (c *Client) revoke(ctx context.Context, leaseID string) error {
	status, _, err := c.call(ctx, http.MethodPut, "sys/leases/revoke", map[string]string{"lease_id": leaseID})
	if err != nil {
		return err
	}
	if status == http.StatusNoContent || status == http.StatusOK {
		return nil
	}
	return classify(status)
}
