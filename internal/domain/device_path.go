package domain

import (
	"encoding/base64"
	"strings"
	"unicode/utf8"
)

const DeviceFilesystemScope = "device-filesystem"

// DevicePathConstraint distinguishes account filesystem resolution from legacy
// workspace omission. Native owns its canonical persisted interpretation.
type DevicePathConstraint struct {
	Version int `json:"version"`
}

func (c DevicePathConstraint) Validate() error {
	if c.Version != 1 {
		return ErrInvalid
	}
	return nil
}

// DecodeDevicePath validates transport shape without cleaning or resolving the
// path. Native alone owns OS resolution and canonical directory identity.
func DecodeDevicePath(text, encoded string) (string, error) {
	if (text == "") == (encoded == "") {
		return "", ErrInvalid
	}
	value := text
	if encoded != "" {
		if len(encoded) > base64.StdEncoding.EncodedLen(4096) {
			return "", ErrInvalid
		}
		data, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil || base64.StdEncoding.EncodeToString(data) != encoded {
			return "", ErrInvalid
		}
		value = string(data)
	} else if !utf8.ValidString(value) {
		return "", ErrInvalid
	}
	if len(value) > 4096 || !strings.HasPrefix(value, "/") || strings.ContainsRune(value, 0) {
		return "", ErrInvalid
	}
	return value, nil
}
