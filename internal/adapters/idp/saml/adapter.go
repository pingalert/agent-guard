package saml

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/identity"
)

type Config struct {
	Issuer      string
	Audience    string
	SSOURL      string
	Certificate *x509.Certificate
	Now         func() time.Time
}

type Adapter struct {
	issuer   string
	audience string
	sso      string
	cert     *x509.Certificate
	now      func() time.Time
}

func New(cfg Config) (*Adapter, error) {
	if cfg.Issuer == "" || cfg.Audience == "" || cfg.SSOURL == "" || cfg.Certificate == nil {
		return nil, errors.New("saml issuer, audience, sso url, and certificate are required")
	}
	if _, ok := cfg.Certificate.PublicKey.(*rsa.PublicKey); !ok {
		return nil, errors.New("saml certificate must be rsa")
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Adapter{issuer: cfg.Issuer, audience: cfg.Audience, sso: cfg.SSOURL, cert: cfg.Certificate, now: now}, nil
}

func (a *Adapter) Begin(state, nonce, redirectURI string) (identity.BeginResult, error) {
	instant := a.now().UTC().Format(time.RFC3339)
	request := `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="` + xmlEscape(nonce) + `" Version="2.0" IssueInstant="` + instant + `" AssertionConsumerServiceURL="` + xmlEscape(redirectURI) + `"><saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">` + xmlEscape(a.issuer) + `</saml:Issuer></samlp:AuthnRequest>`
	var compressed bytes.Buffer
	writer, err := flate.NewWriter(&compressed, flate.DefaultCompression)
	if err != nil {
		return identity.BeginResult{}, identity.ErrUnavailable
	}
	if _, err := writer.Write([]byte(request)); err != nil {
		return identity.BeginResult{}, identity.ErrUnavailable
	}
	if err := writer.Close(); err != nil {
		return identity.BeginResult{}, identity.ErrUnavailable
	}
	q := url.Values{}
	q.Set("SAMLRequest", base64.StdEncoding.EncodeToString(compressed.Bytes()))
	q.Set("RelayState", state)
	return identity.BeginResult{Location: a.sso + "?" + q.Encode()}, nil
}

func (a *Adapter) Finish(_ context.Context, in identity.FinishInput) (identity.IdentityClaims, error) {
	raw, err := base64.StdEncoding.DecodeString(in.SAMLResponse)
	if err != nil {
		return identity.IdentityClaims{}, identity.ErrUnauthenticated
	}
	if countLocal(raw, "Assertion") != 1 || countLocal(raw, "Signature") != 1 {
		return identity.IdentityClaims{}, identity.ErrUnauthenticated
	}
	assertion, ok := element(raw, "saml:Assertion")
	if !ok {
		return identity.IdentityClaims{}, identity.ErrUnauthenticated
	}
	signedTenant := tenantIn(assertion)
	if signedTenant == "" || !onlyTenant(raw, signedTenant) {
		return identity.IdentityClaims{}, identity.ErrUnauthenticated
	}
	parsed, err := parseResponse(raw)
	if err != nil {
		return identity.IdentityClaims{}, identity.ErrUnauthenticated
	}
	if parsed.tenantID != signedTenant || parsed.inResponseTo != in.Nonce || parsed.issuer != a.issuer || parsed.audience != a.audience || parsed.subject == "" {
		return identity.IdentityClaims{}, identity.ErrUnauthenticated
	}
	parsed.tenantID = signedTenant
	now := a.now()
	if parsed.notBefore.After(now.Add(30*time.Second)) || !parsed.notOnOrAfter.After(now) {
		return identity.IdentityClaims{}, identity.ErrUnauthenticated
	}
	if err := verifyEnveloped(raw, a.cert.PublicKey.(*rsa.PublicKey)); err != nil {
		return identity.IdentityClaims{}, identity.ErrUnauthenticated
	}
	return identity.IdentityClaims{
		Issuer: parsed.issuer, Subject: parsed.subject, TenantID: parsed.tenantID,
		Groups: parsed.groups, Nonce: parsed.inResponseTo, Audience: []string{parsed.audience},
	}, nil
}

type parsedSAML struct {
	inResponseTo string
	issuer       string
	subject      string
	audience     string
	tenantID     string
	groups       []string
	notBefore    time.Time
	notOnOrAfter time.Time
}

func parseResponse(raw []byte) (parsedSAML, error) {
	var parsed parsedSAML
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var current string
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return parsedSAML{}, err
		}
		switch el := tok.(type) {
		case xml.StartElement:
			current = el.Name.Local
			switch el.Name.Local {
			case "Response":
				parsed.inResponseTo = xmlAttr(el, "InResponseTo")
			case "Conditions":
				parsed.notBefore = parseTime(xmlAttr(el, "NotBefore"))
				parsed.notOnOrAfter = parseTime(xmlAttr(el, "NotOnOrAfter"))
			case "Audience":
				var text string
				if err := dec.DecodeElement(&text, &el); err != nil {
					return parsedSAML{}, err
				}
				parsed.audience = strings.TrimSpace(text)
				current = ""
			case "NameID":
				var text string
				if err := dec.DecodeElement(&text, &el); err != nil {
					return parsedSAML{}, err
				}
				parsed.subject = strings.TrimSpace(text)
				current = ""
			case "Issuer":
				if parsed.issuer == "" {
					var text string
					if err := dec.DecodeElement(&text, &el); err != nil {
						return parsedSAML{}, err
					}
					parsed.issuer = strings.TrimSpace(text)
					current = ""
				}
			case "Attribute":
				name := xmlAttr(el, "Name")
				values, err := attributeValues(dec, el)
				if err != nil {
					return parsedSAML{}, err
				}
				switch name {
				case "tenant_id":
					if len(values) > 0 {
						parsed.tenantID = values[0]
					}
				case "groups":
					parsed.groups = append(parsed.groups, values...)
				}
				current = ""
			}
		case xml.CharData:
			_ = current
		}
	}
	if parsed.inResponseTo == "" || parsed.issuer == "" || parsed.subject == "" || parsed.audience == "" || parsed.tenantID == "" {
		return parsedSAML{}, errors.New("saml claims incomplete")
	}
	return parsed, nil
}

func attributeValues(dec *xml.Decoder, start xml.StartElement) ([]string, error) {
	var values []string
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch el := tok.(type) {
		case xml.StartElement:
			if el.Name.Local == "AttributeValue" {
				var text string
				if err := dec.DecodeElement(&text, &el); err != nil {
					return nil, err
				}
				if text = strings.TrimSpace(text); text != "" {
					values = append(values, text)
				}
			}
		case xml.EndElement:
			if el.Name.Local == "Attribute" {
				return values, nil
			}
		}
	}
}

func verifyEnveloped(raw []byte, pub *rsa.PublicKey) error {
	assertion, ok := element(raw, "saml:Assertion")
	if !ok {
		return errors.New("assertion")
	}
	signedInfo, ok := element(assertion, "ds:SignedInfo")
	if !ok {
		return errors.New("signed info")
	}
	signature, ok := element(assertion, "ds:Signature")
	if !ok {
		return errors.New("signature")
	}
	value := textBetween(signature, "<ds:SignatureValue>", "</ds:SignatureValue>")
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil {
		return err
	}
	sum := sha256.Sum256(signedInfo)
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
		return err
	}
	digest := textBetween(signedInfo, "<ds:DigestValue>", "</ds:DigestValue>")
	without := bytes.Replace(assertion, signature, nil, 1)
	got := sha256.Sum256(without)
	want, err := base64.StdEncoding.DecodeString(strings.TrimSpace(digest))
	if err != nil || subtleCompare(got[:], want) != 1 {
		return errors.New("digest")
	}
	return nil
}

func countLocal(raw []byte, local string) int {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	n := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			return n
		}
		if start, ok := tok.(xml.StartElement); ok && start.Name.Local == local {
			n++
		}
	}
}

func tenantIn(raw []byte) string {
	values := tenantValues(raw)
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func onlyTenant(raw []byte, want string) bool {
	values := tenantValues(raw)
	if want == "" || len(values) == 0 {
		return false
	}
	for _, value := range values {
		if value != want {
			return false
		}
	}
	return true
}

func tenantValues(raw []byte) []string {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var values []string
	for {
		tok, err := dec.Token()
		if err != nil {
			return values
		}
		start, ok := tok.(xml.StartElement)
		if !ok || start.Name.Local != "Attribute" || xmlAttr(start, "Name") != "tenant_id" {
			continue
		}
		found, err := attributeValues(dec, start)
		if err != nil {
			return values
		}
		values = append(values, found...)
	}
}

func element(doc []byte, name string) ([]byte, bool) {
	start := bytes.Index(doc, []byte("<"+name))
	endTag := []byte("</" + name + ">")
	end := bytes.Index(doc, endTag)
	if start < 0 || end < start {
		return nil, false
	}
	return doc[start : end+len(endTag)], true
}

func textBetween(doc []byte, start, end string) string {
	s := bytes.Index(doc, []byte(start))
	if s < 0 {
		return ""
	}
	s += len(start)
	e := bytes.Index(doc[s:], []byte(end))
	if e < 0 {
		return ""
	}
	return string(doc[s : s+e])
}

func subtleCompare(a, b []byte) int {
	if len(a) != len(b) {
		return 0
	}
	diff := 0
	for i := range a {
		diff |= int(a[i] ^ b[i])
	}
	if diff == 0 {
		return 1
	}
	return 0
}

func xmlAttr(el xml.StartElement, name string) string {
	for _, attr := range el.Attr {
		if attr.Name.Local == name {
			return attr.Value
		}
	}
	return ""
}

func parseTime(value string) time.Time {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}
	}
	return parsed
}

func xmlEscape(value string) string {
	replacer := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")
	return replacer.Replace(value)
}
