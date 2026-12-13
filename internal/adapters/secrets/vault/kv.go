package vault

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
)

// Get is the secret named name (secrets.SecretProvider): the string field "value" of the latest version of
// <KVMount>/data/<KVPrefix>/<name> in the KV version 2 engine, white space trimmed, 1 byte to 64 KiB. A name
// that is not a valid path is ErrNotFound with no request. A value, or its absence (404), is reused for
// CacheTTL; a refusal or a failure is never cached, so the next call asks again.
func (c *Client) Get(ctx context.Context, name string) ([]byte, error) {
	if !validPath(name) {
		return nil, secrets.ErrNotFound
	}
	if hit, ok := c.lookup(name); ok {
		if !hit.found {
			return nil, secrets.ErrNotFound
		}
		return append([]byte(nil), hit.value...), nil
	}
	path := c.cfg.KVMount + "/data/" + name
	if c.cfg.KVPrefix != "" {
		path = c.cfg.KVMount + "/data/" + c.cfg.KVPrefix + "/" + name
	}
	value, err := c.read(ctx, path)
	observe("read", err)
	switch {
	case err == nil:
		c.store(name, value, true)
		return append([]byte(nil), value...), nil
	case errors.Is(err, secrets.ErrNotFound):
		c.store(name, nil, false)
	}
	return nil, err
}

func (c *Client) read(ctx context.Context, path string) ([]byte, error) {
	status, raw, err := c.call(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, classify(status)
	}
	var answer struct {
		Data *struct {
			Data map[string]json.RawMessage `json:"data"`
		} `json:"data"`
	}
	var value string
	if json.Unmarshal(raw, &answer) != nil || answer.Data == nil || json.Unmarshal(answer.Data.Data["value"], &value) != nil {
		return nil, secrets.ErrUnavailable
	}
	value = strings.TrimSpace(value)
	if value == "" || len(value) > maxValueBytes {
		return nil, secrets.ErrUnavailable
	}
	return []byte(value), nil
}

// lookup is name's cached answer while it is fresh.
func (c *Client) lookup(name string) (cached, bool) {
	if c.cfg.CacheTTL <= 0 {
		return cached{}, false
	}
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	hit, ok := c.cache[name]
	if !ok || !c.cfg.Now().Before(hit.until) {
		return cached{}, false
	}
	return hit, true
}

// store keeps name's answer for CacheTTL; a full cache is emptied first.
func (c *Client) store(name string, value []byte, found bool) {
	if c.cfg.CacheTTL <= 0 {
		return
	}
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	if len(c.cache) >= maxCacheEntries {
		clear(c.cache)
	}
	c.cache[name] = cached{value: append([]byte(nil), value...), found: found, until: c.cfg.Now().Add(c.cfg.CacheTTL)}
}
