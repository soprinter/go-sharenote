package snp09

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/nip98"
)

// ErrAuthSharenote is a caller proof whose sharenote tag is not the hash of this payment's records.
var ErrAuthSharenote = errors.New("snp09: sharenote tag is not the SHA-256 of the payment's records")

// PaymentHash is the caller proof's `sharenote` tag value: SHA-256 of the records' bytes concatenated in header
// order, lowercase hex.
func PaymentHash(records [][]byte) string {
	h := sha256.New()
	for _, r := range records {
		h.Write(r)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// AuthRequest is the call a caller proof covers.
type AuthRequest struct {
	Origin string // the service's origin, as configured (service) or taken from the 402's URL (caller)
	Target string // the request target as sent: path and query
	Method string
	Body   []byte // nil without a request body; otherwise the payload tag covers it
}

func (a *AuthRequest) nip98(records [][]byte) nip98.Request {
	return nip98.Request{URL: a.Origin + a.Target, Method: a.Method, Body: a.Body,
		Tags: nostr.Tags{{"sharenote", PaymentHash(records)}}}
}

// BuildAuth returns the Sharenote-Auth value: the padded base64 of a NIP-98 kind:27235 event's JSON, no scheme
// prefix, signed by the notes' identity, with u = origin + target, method, the sharenote tag over records and, with a
// body, the payload tag.
func BuildAuth(secretKey string, req AuthRequest, records [][]byte, now time.Time) (string, error) {
	ev, err := nip98.Build(secretKey, req.nip98(records), now)
	if err != nil {
		return "", err
	}
	return nip98.Encode(&ev), nil
}

// VerifyAuth checks a Sharenote-Auth value against the call and the payment's records and returns its signer.
func VerifyAuth(value string, req AuthRequest, records [][]byte, now time.Time) (string, error) {
	ev, err := nip98.Decode(value)
	if err != nil {
		return "", err
	}
	nr := req.nip98(records)
	signer, err := nip98.Verify(&ev, nr, now)
	if err != nil {
		return "", err
	}
	if v, ok := evt.Value(&ev, "sharenote"); !ok || v != nr.Tags[0][1] || evt.Count(&ev, "sharenote") != 1 {
		return "", ErrAuthSharenote
	}
	return signer, nil
}
