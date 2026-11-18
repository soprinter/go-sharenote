package evt

import (
	"encoding/base64"
	"errors"

	"github.com/ohstr/nmilat/nip01"
)

// ErrBase64 is a value that is not the canonical padded standard base64 (RFC 4648 §4) of at most the allowed length:
// a line break, another alphabet, missing padding, non-zero pad bits or an empty value.
var ErrBase64 = errors.New("evt: not canonical padded base64")

// ReadBase64 reads an event carried as base64 on a bytes path (SNP-01 §Reading JSON: the SNP-07 authorization
// header after its scheme, the SNP-09 Sharenote-Auth value): enc, at most maxLen bytes, must be the canonical padded
// standard base64 of its bytes (it decodes and re-encodes to itself), and those bytes are read with Read — never a
// lenient decoder that skips line breaks, folds key case, keeps the last of two keys or reads an invalid byte as
// U+FFFD. A text past the created_at bound is refused too (Read's ErrCreatedAt).
func ReadBase64(enc string, maxLen int) (nip01.Event, error) {
	if enc == "" || len(enc) > maxLen {
		return nip01.Event{}, ErrBase64
	}
	b, err := base64.StdEncoding.DecodeString(enc)
	if err != nil || base64.StdEncoding.EncodeToString(b) != enc {
		return nip01.Event{}, ErrBase64
	}
	ev, err := Read(b)
	if err != nil {
		return nip01.Event{}, err
	}
	return ev, nil
}
