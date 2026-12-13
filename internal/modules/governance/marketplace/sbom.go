package marketplace

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// syftCreator is the SPDX creationInfo.creators entry Syft 1.52.0 writes. The
// supply-chain policy (ci/supply-chain/policy.yaml) pins syft and sbom_attestation_type
// spdxjson; the marketplace accepts exactly that producer and format.
const syftCreator = "Tool: syft-" + SyftVersion

type spdxDocument struct {
	SPDXVersion  *string `json:"spdxVersion"`
	DataLicense  *string `json:"dataLicense"`
	SPDXID       *string `json:"SPDXID"`
	CreationInfo *struct {
		Creators []json.RawMessage `json:"creators"`
	} `json:"creationInfo"`
	Packages []json.RawMessage `json:"packages"`
}

// ParseSBOM validates a Syft 1.52.0 SPDX 2.3 JSON SBOM and returns its digest
// (sha256 over the exact bytes). Anything it cannot fully classify is ErrInvalidSBOM:
// other formats or SPDX versions, another (or an additional) Syft version, missing or
// empty packages, duplicate object keys, trailing data, or oversize input.
func ParseSBOM(raw []byte) (string, error) {
	if len(raw) == 0 || len(raw) > MaxSBOMBytes {
		return "", ErrInvalidSBOM
	}
	if err := rejectDuplicateKeys(raw); err != nil {
		return "", ErrInvalidSBOM
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	var doc spdxDocument
	if err := dec.Decode(&doc); err != nil {
		return "", ErrInvalidSBOM
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return "", ErrInvalidSBOM
	}
	if doc.SPDXVersion == nil || *doc.SPDXVersion != "SPDX-2.3" || doc.DataLicense == nil || *doc.DataLicense != "CC0-1.0" ||
		doc.SPDXID == nil || *doc.SPDXID != "SPDXRef-DOCUMENT" || doc.CreationInfo == nil || len(doc.Packages) == 0 {
		return "", ErrInvalidSBOM
	}
	syft := 0
	for _, raw := range doc.CreationInfo.Creators {
		var creator string
		if err := json.Unmarshal(raw, &creator); err != nil {
			return "", ErrInvalidSBOM
		}
		if strings.HasPrefix(creator, "Tool: syft-") {
			if creator != syftCreator {
				return "", ErrInvalidSBOM
			}
			syft++
		}
	}
	if syft != 1 {
		return "", ErrInvalidSBOM
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// rejectDuplicateKeys walks the JSON token stream and fails on any object that
// repeats a key: encoding/json would silently keep the last value, so the validated
// document could differ from what another SPDX reader sees.
func rejectDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	type frame struct {
		object bool
		keys   map[string]bool
		expect bool // next string token in an object is a key
	}
	var stack []*frame
	for {
		token, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		switch value := token.(type) {
		case json.Delim:
			switch value {
			case '{', '[':
				if top != nil && top.object {
					top.expect = true
				}
				stack = append(stack, &frame{object: value == '{', keys: map[string]bool{}, expect: value == '{'})
			case '}', ']':
				stack = stack[:len(stack)-1]
			}
		default:
			if top != nil && top.object {
				if top.expect {
					key, _ := value.(string)
					if top.keys[key] {
						return ErrInvalidSBOM
					}
					top.keys[key] = true
					top.expect = false
				} else {
					top.expect = true
				}
			}
		}
	}
}
