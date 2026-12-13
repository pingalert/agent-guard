package siemsink

// Microsoft Sentinel through the Azure Monitor Logs Ingestion API.
//
//	POST https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token   (application/x-www-form-urlencoded)
//	  client_id={client_id}&client_secret={client_secret}&scope=https://monitor.azure.com//.default&grant_type=client_credentials
//	200 {"token_type":"Bearer","expires_in":3599,"access_token":"..."}
//
//	POST {endpoint}/dataCollectionRules/{dcr_immutable_id}/streams/{stream_name}?api-version=2023-01-01
//	  Authorization: Bearer {token}   Content-Type: application/json
//	  [{"TimeGenerated":"...","EventUid":"...", ...}, ...]
//	204 (the whole batch accepted)
//
// The endpoint is the data collection endpoint's (or the rule's own) logs ingestion origin, for example
// https://{name}.{region}-1.ingest.monitor.azure.com. The credential document is
// {"tenant_id","client_id","client_secret","dcr_immutable_id","stream_name"}: an Entra application whose
// service principal holds Monitoring Metrics Publisher on the rule.

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"

	"github.com/pingalert/agent-guard/internal/shared/audit/archive"
)

const (
	// SentinelAPIVersion is the Logs Ingestion API version the batch URL names.
	SentinelAPIVersion = "2023-01-01"
	// SentinelScope is the token scope of the Logs Ingestion API (the double slash is Azure's).
	SentinelScope = "https://monitor.azure.com//.default"
	// sentinelMaxBody keeps a batch under the API's 1 MB request limit.
	sentinelMaxBody = 1_000_000
)

var (
	entraID      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	dcrID        = regexp.MustCompile(`^dcr-[0-9a-f]{32}$`)
	customStream = regexp.MustCompile(`^Custom-[A-Za-z][A-Za-z0-9_]{0,99}$`)
	printable    = regexp.MustCompile(`^[\x21-\x7e]{1,1000}$`)
)

// sentinel is a parsed Sentinel credential document.
type sentinel struct {
	TenantID       string `json:"tenant_id"`
	ClientID       string `json:"client_id"`
	ClientSecret   string `json:"client_secret"`
	DCRImmutableID string `json:"dcr_immutable_id"`
	StreamName     string `json:"stream_name"`
}

func parseSentinel(doc []byte) (sentinel, error) {
	var c sentinel
	if err := decodeDocument(doc, &c); err != nil {
		return sentinel{}, err
	}
	c.TenantID, c.ClientID = strings.ToLower(c.TenantID), strings.ToLower(c.ClientID)
	if !entraID.MatchString(c.TenantID) || !entraID.MatchString(c.ClientID) || !printable.MatchString(c.ClientSecret) ||
		!dcrID.MatchString(c.DCRImmutableID) || !customStream.MatchString(c.StreamName) {
		return sentinel{}, ErrCredentials
	}
	return c, nil
}

func (c sentinel) tokenRequest(s Sender) (string, url.Values, error) {
	authority := s.Options.EntraAuthority
	if authority == "" {
		authority = DefaultEntraAuthority
	}
	form := url.Values{"client_id": {c.ClientID}, "client_secret": {c.ClientSecret}, "scope": {SentinelScope},
		"grant_type": {"client_credentials"}}
	return authority + "/" + c.TenantID + "/oauth2/v2.0/token", form, nil
}

func (c sentinel) ingestURL(endpoint string) string {
	return endpoint + "/dataCollectionRules/" + c.DCRImmutableID + "/streams/" + c.StreamName + "?api-version=" + SentinelAPIVersion
}

func (c sentinel) body(records []archive.OCSFRecord) ([]byte, int, error) {
	return batch("[", "]", SentinelRows(records), sentinelMaxBody)
}

// SentinelRow is one OCSF record as a row of the custom table's stream: flat columns, the payload as
// dynamic. The key set is pinned by TestSentinelRowKeySet.
type SentinelRow struct {
	TimeGenerated   string          `json:"TimeGenerated"`
	EventUID        string          `json:"EventUid"`
	TenantUID       string          `json:"TenantUid"`
	Operation       string          `json:"Operation"`
	ObjectType      string          `json:"ObjectType"`
	ActivityID      int             `json:"ActivityId"`
	ActivityName    string          `json:"ActivityName"`
	StatusID        int             `json:"StatusId"`
	Status          string          `json:"Status"`
	StatusDetail    string          `json:"StatusDetail"`
	SeverityID      int             `json:"SeverityId"`
	Severity        string          `json:"Severity"`
	ClassUID        int             `json:"ClassUid"`
	TypeUID         int             `json:"TypeUid"`
	RequestUID      string          `json:"RequestUid"`
	CorrelationUID  string          `json:"CorrelationUid"`
	ChainSequence   int64           `json:"ChainSequence"`
	PreviousHash    string          `json:"PreviousHash"`
	EventHash       string          `json:"EventHash"`
	HashVerified    bool            `json:"HashVerified"`
	PayloadRedacted json.RawMessage `json:"PayloadRedacted"`
	OCSFVersion     string          `json:"OcsfVersion"`
	Product         string          `json:"Product"`
}

// SentinelRows maps OCSF records to rows, field for field: nothing is added that the record does not carry.
func SentinelRows(records []archive.OCSFRecord) []SentinelRow {
	out := make([]SentinelRow, 0, len(records))
	for _, r := range records {
		row := SentinelRow{TimeGenerated: recordTime(r.Time), EventUID: r.Metadata.UID, TenantUID: r.Metadata.TenantUID,
			Operation: r.API.Operation, ActivityID: r.ActivityID, ActivityName: r.ActivityName, StatusID: r.StatusID,
			Status: r.Status, StatusDetail: r.StatusDetail, SeverityID: r.SeverityID, Severity: r.Severity, ClassUID: r.ClassUID,
			TypeUID: r.TypeUID, CorrelationUID: r.Metadata.CorrelationUID, ChainSequence: r.Unmapped.Chain.Sequence,
			PreviousHash: r.Unmapped.Chain.PreviousHash, EventHash: r.Unmapped.Chain.EventHash,
			HashVerified: r.Unmapped.Chain.HashVerified, PayloadRedacted: r.Unmapped.Payload, OCSFVersion: r.Metadata.Version,
			Product: r.Metadata.Product.Name}
		if len(r.Resources) > 0 {
			row.ObjectType = r.Resources[0].Type
		}
		if r.API.Request != nil {
			row.RequestUID = r.API.Request.UID
		}
		out = append(out, row)
	}
	return out
}
