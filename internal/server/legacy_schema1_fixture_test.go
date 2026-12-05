// Frozen historical schema1 DTO/validator from a3ab93ccf481f8292973fb7c2fb924db73c254e0,
// internal/selfservice/contract/{types.go,descriptor.go}. Only test-local names differ.
// Shared Token and legacy DecodeStrict primitives are unchanged from that base.
package server

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"net/url"
	"reflect"
	"strings"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
)

const (
	legacyEnrollmentPath = "/v1/self/enroll"
	legacyRevocationPath = "/v1/self/devices/revoke"
)

type legacySchema1Descriptor struct {
	SchemaVersion         int      `json:"schema_version"`
	GatewayID             string   `json:"gateway_id"`
	PublicURL             string   `json:"public_url"`
	Issuer                string   `json:"issuer"`
	NativeClientID        string   `json:"native_client_id"`
	Audience              string   `json:"audience"`
	EnrollmentURL         string   `json:"enrollment_url"`
	SelfEnrollmentURL     string   `json:"self_enrollment_url"`
	RevokeURL             string   `json:"revoke_url"`
	DeviceWSSURL          string   `json:"device_wss_url"`
	DeviceCAPEM           string   `json:"device_ca_pem"`
	SupportedWireVersions []int    `json:"supported_wire_versions"`
	Capabilities          []string `json:"capabilities"`
}

func (d legacySchema1Descriptor) Validate() error {
	if d.validateEndpoints() != nil || d.SchemaVersion != 1 || domain.Token(d.GatewayID) != nil || !legacyVisible(d.NativeClientID, 1024) {
		return domain.ErrInvalid
	}
	if !legacyValidDeviceCA(d.DeviceCAPEM) || !legacyValidVersions(d.SupportedWireVersions) || len(d.Capabilities) > 100 {
		return domain.ErrInvalid
	}
	seen := make(map[string]bool, len(d.Capabilities))
	for _, capability := range d.Capabilities {
		if seen[capability] || domain.Token(capability) != nil {
			return domain.ErrInvalid
		}
		seen[capability] = true
	}
	return nil
}

func (d legacySchema1Descriptor) validateEndpoints() error {
	public, err := legacyEndpoint(d.PublicURL, "https")
	if err != nil || public.Path != "" {
		return domain.ErrInvalid
	}
	if _, err = legacyEndpoint(d.Issuer, "https"); err != nil {
		return domain.ErrInvalid
	}
	if d.Audience != d.PublicURL+"/mcp" || d.EnrollmentURL != d.PublicURL+"/v1/enroll" || d.SelfEnrollmentURL != d.PublicURL+legacyEnrollmentPath || d.RevokeURL != d.PublicURL+legacyRevocationPath {
		return domain.ErrInvalid
	}
	wss, err := legacyEndpoint(d.DeviceWSSURL, "wss")
	if err != nil || !strings.EqualFold(wss.Hostname(), public.Hostname()) || wss.Path != "/device" {
		return domain.ErrInvalid
	}
	return nil
}

func legacyEndpoint(value, scheme string) (*url.URL, error) {
	if len(value) > 4096 || strings.TrimSpace(value) != value {
		return nil, domain.ErrInvalid
	}
	u, err := url.Parse(value)
	if err != nil || u.Scheme != scheme || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" || u.Opaque != "" {
		return nil, domain.ErrInvalid
	}
	return u, nil
}

func legacyVisible(value string, maximum int) bool {
	if len(value) == 0 || len(value) > maximum {
		return false
	}
	for _, character := range []byte(value) {
		if character < 33 || character > 126 {
			return false
		}
	}
	return true
}

func legacyValidVersions(versions []int) bool {
	if len(versions) == 0 || len(versions) > 2 {
		return false
	}
	seen := make(map[int]bool, len(versions))
	for _, version := range versions {
		if seen[version] || (version != 1 && version != 2) {
			return false
		}
		seen[version] = true
	}
	return true
}

func legacyValidDeviceCA(value string) bool {
	if len(value) == 0 || len(value) > 32<<10 {
		return false
	}
	remaining := bytes.TrimSpace([]byte(value))
	count := 0
	for len(remaining) != 0 {
		block, rest, ok := legacyCertificateBlock(remaining)
		if !ok || count == 8 {
			return false
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !certificate.BasicConstraintsValid || !certificate.IsCA || certificate.KeyUsage&x509.KeyUsageCertSign == 0 {
			return false
		}
		count++
		remaining = bytes.TrimSpace(rest)
	}
	return count != 0
}

// Decode exactly the first block. pem.Decode alone skips malformed prefixes,
// which could otherwise publish accidental secret text with a later valid CA.
func legacyCertificateBlock(data []byte) (*pem.Block, []byte, bool) {
	const start, end = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
	endAt := bytes.Index(data, []byte(end))
	if !bytes.HasPrefix(data, []byte(start)) || endAt < 0 {
		return nil, nil, false
	}
	chunk := data[:endAt+len(end)]
	block, rest := pem.Decode(chunk)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 || bytes.Count(chunk, []byte("-----BEGIN ")) != 1 || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
		return nil, nil, false
	}
	return block, data[endAt+len(end):], true
}

// Exact descriptor predicate from the same base deviceclient/profile.go pinnedProfile.
// Other profile source/issuer checks are outside this compatibility fixture.
func legacyDescriptorPinMatches(existing, next legacySchema1Descriptor) bool {
	return reflect.DeepEqual(existing, next)
}
