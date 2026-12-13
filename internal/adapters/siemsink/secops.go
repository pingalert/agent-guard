package siemsink

// Google Security Operations through the Ingestion API's UDM events.
//
//	POST https://oauth2.googleapis.com/token   (application/x-www-form-urlencoded)
//	  grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion={RS256 JWT}
//	  JWT: header {"alg":"RS256","kid":"{private_key_id}","typ":"JWT"}
//	       claims {"iss":"{client_email}","scope":"https://www.googleapis.com/auth/malachite-ingestion",
//	               "aud":"https://oauth2.googleapis.com/token","iat":{now},"exp":{now+3600}}
//	200 {"access_token":"...","expires_in":3599,"token_type":"Bearer"}
//
//	POST {endpoint}/v2/udmevents:batchCreate
//	  Authorization: Bearer {token}   Content-Type: application/json
//	  {"customer_id":"{customer_id}","events":[{UDM event}, ...]}
//	200 {}
//
// The endpoint is the regional ingestion origin, for example https://malachiteingestion-pa.googleapis.com or
// https://europe-malachiteingestion-pa.googleapis.com. The credential document is a service account key file
// (client_email, private_key_id, private_key) with the instance's customer_id added; its token_uri is ignored:
// the token endpoint is the operator's (Options.GoogleOAuth2URL).

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit/archive"
)

const (
	// SecOpsScope is the token scope of the Ingestion API.
	SecOpsScope = "https://www.googleapis.com/auth/malachite-ingestion"
	// SecOpsEventType is the UDM event type of every record: the audit actor is not exported (parity),
	// and the USER_RESOURCE_* types need a principal user.
	SecOpsEventType = "GENERIC_EVENT"
	// secopsMaxBody keeps a batch under the API's 1 MB request limit.
	secopsMaxBody = 1_000_000
	grantJWT      = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	assertionTTL  = time.Hour
	minKeyBits    = 2048
)

var (
	customerID   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	serviceEmail = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,99}@[a-z0-9][a-z0-9.-]{0,99}\.[a-z]{2,}$`)
	keyID        = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)
)

// secops is a parsed SecOps credential document.
type secops struct {
	CustomerID   string `json:"customer_id"`
	ClientEmail  string `json:"client_email"`
	PrivateKeyID string `json:"private_key_id"`
	PrivateKey   string `json:"private_key"`
	key          *rsa.PrivateKey
}

func parseSecOps(doc []byte) (secops, error) {
	var c secops
	if err := decodeDocument(doc, &c); err != nil {
		return secops{}, err
	}
	c.CustomerID = strings.ToLower(c.CustomerID)
	if !customerID.MatchString(c.CustomerID) || !serviceEmail.MatchString(c.ClientEmail) || !keyID.MatchString(c.PrivateKeyID) {
		return secops{}, ErrCredentials
	}
	block, rest := pem.Decode([]byte(c.PrivateKey))
	if block == nil || block.Type != "PRIVATE KEY" || strings.TrimSpace(string(rest)) != "" {
		return secops{}, ErrCredentials
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return secops{}, ErrCredentials
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() < minKeyBits {
		return secops{}, ErrCredentials
	}
	c.key, c.PrivateKey = key, ""
	return c, nil
}

func (c secops) tokenRequest(s Sender) (string, url.Values, error) {
	aud := s.Options.GoogleOAuth2URL
	if aud == "" {
		aud = DefaultGoogleOAuth2URL
	}
	now := s.now().Unix()
	header, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}{"RS256", c.PrivateKeyID, "JWT"})
	if err != nil {
		return "", nil, ErrCredentials
	}
	claims, err := json.Marshal(struct {
		Iss   string `json:"iss"`
		Scope string `json:"scope"`
		Aud   string `json:"aud"`
		Iat   int64  `json:"iat"`
		Exp   int64  `json:"exp"`
	}{c.ClientEmail, SecOpsScope, aud, now, now + int64(assertionTTL/time.Second)})
	if err != nil {
		return "", nil, ErrCredentials
	}
	signing := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signing))
	signature, err := rsa.SignPKCS1v15(nil, c.key, crypto.SHA256, digest[:])
	if err != nil {
		return "", nil, ErrCredentials
	}
	form := url.Values{"grant_type": {grantJWT}, "assertion": {signing + "." + base64.RawURLEncoding.EncodeToString(signature)}}
	return aud, form, nil
}

func (c secops) ingestURL(endpoint string) string {
	return endpoint + "/v2/udmevents:batchCreate"
}

func (c secops) body(records []archive.OCSFRecord) ([]byte, int, error) {
	open, err := json.Marshal(struct {
		CustomerID string `json:"customer_id"`
	}{c.CustomerID})
	if err != nil {
		return nil, 0, ErrInvalid
	}
	return batch(string(open[:len(open)-1])+`,"events":[`, "]}", UDMEvents(records), secopsMaxBody)
}

// UDMEvent is one OCSF record as a UDM event. The key set is pinned by
// TestUDMEventKeySet.
type UDMEvent struct {
	Metadata       UDMMetadata         `json:"metadata"`
	Principal      UDMNoun             `json:"principal"`
	Target         UDMTarget           `json:"target"`
	SecurityResult []UDMSecurityResult `json:"security_result"`
	Additional     UDMAdditional       `json:"additional"`
}

type UDMMetadata struct {
	EventTimestamp   string `json:"event_timestamp"`
	EventType        string `json:"event_type"`
	VendorName       string `json:"vendor_name"`
	ProductName      string `json:"product_name"`
	ProductEventType string `json:"product_event_type"`
	ProductLogID     string `json:"product_log_id"`
	Description      string `json:"description"`
}

// UDMNoun names the platform that recorded the row; the audit actor is not exported.
type UDMNoun struct {
	Application string `json:"application"`
}

type UDMTarget struct {
	Application string      `json:"application"`
	Resource    UDMResource `json:"resource"`
}

type UDMResource struct {
	ResourceSubtype string `json:"resource_subtype"`
}

type UDMSecurityResult struct {
	Action  []string `json:"action"`
	Summary string   `json:"summary"`
}

// UDMAdditional is the event's additional fields (a protobuf Struct): what UDM has no field for. The chain
// sequence is a decimal string, since a Struct number is a double.
type UDMAdditional struct {
	TenantUID      string          `json:"tenant_uid"`
	RequestUID     string          `json:"request_uid"`
	CorrelationUID string          `json:"correlation_uid"`
	ChainSequence  string          `json:"chain_sequence"`
	PreviousHash   string          `json:"previous_hash"`
	EventHash      string          `json:"event_hash"`
	HashVerified   bool            `json:"hash_verified"`
	OCSFClassUID   int             `json:"ocsf_class_uid"`
	OCSFActivityID int             `json:"ocsf_activity_id"`
	OCSFStatusID   int             `json:"ocsf_status_id"`
	Payload        json.RawMessage `json:"payload_redacted"`
}

// udmAction is the security result action of a record: a success is ALLOW, a refusal BLOCK, any other
// failure FAIL, anything else UNKNOWN_ACTION.
func udmAction(r archive.OCSFRecord) string {
	switch r.StatusID {
	case archive.OCSFStatusSuccess:
		return "ALLOW"
	case archive.OCSFStatusFailure:
		switch r.StatusDetail {
		case "denied", "rejected", "refused":
			return "BLOCK"
		}
		return "FAIL"
	}
	return "UNKNOWN_ACTION"
}

// UDMEvents maps OCSF records to UDM events, field for field: nothing is added that the record does not carry.
func UDMEvents(records []archive.OCSFRecord) []UDMEvent {
	out := make([]UDMEvent, 0, len(records))
	for _, r := range records {
		e := UDMEvent{
			Metadata: UDMMetadata{EventTimestamp: recordTime(r.Time), EventType: SecOpsEventType, VendorName: r.Metadata.Product.VendorName,
				ProductName: r.Metadata.Product.Name, ProductEventType: r.API.Operation, ProductLogID: r.Metadata.UID, Description: r.TypeName},
			Principal:      UDMNoun{Application: r.Actor.AppName},
			Target:         UDMTarget{Application: r.Metadata.Product.Name},
			SecurityResult: []UDMSecurityResult{{Action: []string{udmAction(r)}, Summary: r.StatusDetail}},
			Additional: UDMAdditional{TenantUID: r.Metadata.TenantUID, CorrelationUID: r.Metadata.CorrelationUID,
				ChainSequence: strconv.FormatInt(r.Unmapped.Chain.Sequence, 10), PreviousHash: r.Unmapped.Chain.PreviousHash,
				EventHash: r.Unmapped.Chain.EventHash, HashVerified: r.Unmapped.Chain.HashVerified, OCSFClassUID: r.ClassUID,
				OCSFActivityID: r.ActivityID, OCSFStatusID: r.StatusID, Payload: r.Unmapped.Payload},
		}
		if len(r.Resources) > 0 {
			e.Target.Resource.ResourceSubtype = r.Resources[0].Type
		}
		if r.API.Request != nil {
			e.Additional.RequestUID = r.API.Request.UID
		}
		out = append(out, e)
	}
	return out
}
