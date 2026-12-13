package object

// the S3 Object Lock configuration read and the version-aware segment delete that the audit archive's
// Object Lock check and 365-day sweep use. Additive: Put, Get, ListTenant and Delete are unchanged. The client is
// the package's own SigV4 client, so no SDK and no dependency is involved.

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
)

var (
	// ErrObjectLockNotConfigured: the bucket answers that it has no Object Lock configuration (S3
	// ObjectLockConfigurationNotFoundError, or a store without Object Lock).
	ErrObjectLockNotConfigured = errors.New("bucket has no object lock configuration")
	// ErrObjectLocked: the store refused to delete a version (a retention period or legal hold still applies, or
	// the key may not delete versions); the caller treats it as "not yet", never as a failure.
	ErrObjectLocked = errors.New("object version is locked")
)

// LockConfig is a bucket's Object Lock configuration (GetObjectLockConfiguration).
type LockConfig struct {
	// Enabled is true when ObjectLockEnabled is "Enabled".
	Enabled bool
	// Mode is the default retention mode, "COMPLIANCE" or "GOVERNANCE"; empty without a default retention rule.
	Mode string
	// Days and Years are the default retention period (S3 sets one of them); both zero without a rule.
	Days  int
	Years int
}

// RetentionDays is the default retention in days; a year counts 365 days.
func (c LockConfig) RetentionDays() int { return c.Days + c.Years*365 }

// ObjectLockConfiguration reads the bucket's Object Lock configuration. A bucket without one is
// ErrObjectLockNotConfigured; any other failure is an opaque "object store rejected" (the answer is not a verdict).
func (s *Store) ObjectLockConfiguration() (LockConfig, error) {
	response, err := s.doKeyQuery(http.MethodGet, "", map[string]string{"object-lock": ""})
	if err != nil {
		return LockConfig{}, err
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	response.Body.Close()
	if err != nil {
		return LockConfig{}, err
	}
	if response.StatusCode == http.StatusNotFound && strings.Contains(string(raw), "ObjectLockConfigurationNotFoundError") {
		return LockConfig{}, ErrObjectLockNotConfigured
	}
	if response.StatusCode != http.StatusOK {
		return LockConfig{}, fmt.Errorf("object store rejected")
	}
	var parsed struct {
		Enabled string `xml:"ObjectLockEnabled"`
		Rule    struct {
			Default struct {
				Mode  string `xml:"Mode"`
				Days  int    `xml:"Days"`
				Years int    `xml:"Years"`
			} `xml:"DefaultRetention"`
		} `xml:"Rule"`
	}
	if err := xml.Unmarshal(raw, &parsed); err != nil {
		return LockConfig{}, fmt.Errorf("object store rejected")
	}
	d := parsed.Rule.Default
	return LockConfig{Enabled: parsed.Enabled == "Enabled", Mode: d.Mode, Days: d.Days, Years: d.Years}, nil
}

// DeleteAllVersions removes every version and delete marker stored under exactly key, for the caller's tenant
// (ListObjectVersions, then DeleteObject with each versionId). On a bucket without versioning the one "null"
// version goes. A key with no version is a no-op (nil). A refused delete is ErrObjectLocked; a foreign or malformed
// key is ErrNotFound without a request. More than 1000 versions of one key is refused ("object store rejected").
func (s *Store) DeleteAllVersions(tenantID, key string) error {
	if !canonicalTenantID(tenantID) || !strings.HasPrefix(key, "tenants/"+tenantID+"/") {
		return ErrNotFound
	}
	if _, err := normalizeRelative(strings.TrimPrefix(key, "tenants/"+tenantID+"/")); err != nil {
		return ErrNotFound
	}
	response, err := s.doKeyQuery(http.MethodGet, "", map[string]string{"versions": "", "prefix": key, "max-keys": "1000"})
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 16<<20))
	response.Body.Close()
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("object store rejected")
	}
	var listing struct {
		IsTruncated bool `xml:"IsTruncated"`
		Versions    []struct {
			Key       string `xml:"Key"`
			VersionID string `xml:"VersionId"`
		} `xml:"Version"`
		Markers []struct {
			Key       string `xml:"Key"`
			VersionID string `xml:"VersionId"`
		} `xml:"DeleteMarker"`
	}
	if err := xml.Unmarshal(raw, &listing); err != nil || listing.IsTruncated {
		return fmt.Errorf("object store rejected")
	}
	var ids []string
	for _, v := range listing.Versions {
		if v.Key == key && v.VersionID != "" {
			ids = append(ids, v.VersionID)
		}
	}
	for _, v := range listing.Markers {
		if v.Key == key && v.VersionID != "" {
			ids = append(ids, v.VersionID)
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		del, err := s.doKeyQuery(http.MethodDelete, key, map[string]string{"versionId": id})
		if err != nil {
			return err
		}
		del.Body.Close()
		switch del.StatusCode {
		case http.StatusNoContent, http.StatusOK, http.StatusNotFound:
		case http.StatusForbidden:
			return ErrObjectLocked
		default:
			return fmt.Errorf("object store rejected")
		}
	}
	return nil
}

// doKeyQuery sends a SigV4-signed request for key (empty: the bucket) with a canonical query string.
func (s *Store) doKeyQuery(method, key string, params map[string]string) (*http.Response, error) {
	names := make([]string, 0, len(params))
	for name := range params {
		names = append(names, name)
	}
	sort.Strings(names)
	pairs := make([]string, 0, len(names))
	for _, name := range names {
		pairs = append(pairs, awsEscape(name)+"="+awsEscape(params[name]))
	}
	query := strings.Join(pairs, "&")
	target := s.objectURL(key)
	target.RawQuery = query
	request, err := http.NewRequest(method, target.String(), nil)
	if err != nil {
		return nil, err
	}
	amzDate := s.now().UTC().Format("20060102T150405Z")
	payload := digestHex(nil)
	headers := map[string]string{"host": target.Host, "x-amz-content-sha256": payload, "x-amz-date": amzDate}
	request.Header.Set("Authorization", s.authorization(method, target.EscapedPath(), query, headers, payload, amzDate))
	request.Header.Set("x-amz-content-sha256", payload)
	request.Header.Set("x-amz-date", amzDate)
	return s.client.Do(request)
}
