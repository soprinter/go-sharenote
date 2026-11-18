package snp09

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip98"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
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
		Tags: [][]string{{"sharenote", PaymentHash(records)}}}
}

// BuildAuth returns the Sharenote-Auth value: the padded base64 of a NIP-98 kind:27235 event's JSON (nmilat's
// deterministic nip98.NewEvent), no scheme prefix, signed by the notes' identity, with u = origin + target, method,
// the sharenote tag over records and, with a body, the payload tag.
func BuildAuth(secretKey string, req AuthRequest, records [][]byte, now time.Time) (string, error) {
	ev := nip98.NewEvent(req.nip98(records), now)
	if err := ev.Sign(secretKey); err != nil {
		return "", err
	}
	return nip98.EncodeEvent(ev)
}

// MaxAuth is the longest Sharenote-Auth value a service reads (SNP-09 §Caller proof): 16 KiB, as SNP-07's
// authorization header.
const MaxAuth = nip98.MaxHeader

// ErrAuthRead is a Sharenote-Auth value no SNP reader takes: not the canonical padded standard base64 (RFC 4648 §4:
// no line break, no other alphabet, zero pad bits) of at most MaxAuth bytes, or whose bytes are not an event text
// SNP-01 §Reading an event reads (strict UTF-8, each key once and spelled exactly, the value budget).
var ErrAuthRead = errors.New("snp09: Sharenote-Auth not read")

// ReadAuth reads a Sharenote-Auth value the one way every SDK reads it (SNP-01 §Reading JSON, its third bytes path;
// P3F5-1): canonical padded base64 of at most MaxAuth bytes, its bytes read as an event text — never nmilat's
// lenient nip98.DecodeEvent, which skips line breaks, folds key case, keeps the last of two keys and reads an invalid
// byte as U+FFFD. Anything else is ErrAuthRead: the call fails check 9 (caller).
func ReadAuth(value string) (*nip01.Event, error) {
	ev, err := evt.ReadBase64(value, MaxAuth)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAuthRead, err)
	}
	return &ev, nil
}

// VerifyAuth checks a Sharenote-Auth value against the call and the payment's records at now: read with ReadAuth,
// then the NIP-98 checks through nmilat's nip98.VerifyEventAnyPubkey (kind, id and signature, created_at within 60 s,
// u, method and — with a body — the payload tag), then exactly one sharenote tag over records. It returns the signer.
func VerifyAuth(value string, req AuthRequest, records [][]byte, now time.Time) (string, error) {
	ev, err := ReadAuth(value)
	if err != nil {
		return "", err
	}
	nr := req.nip98(records)
	signer, err := nip98.VerifyEventAnyPubkey(ev, nr.URL, nr.Method,
		nip98.Options{Body: nr.Body, RequirePayload: nr.Body != nil, Now: func() time.Time { return now }})
	if err != nil {
		return "", err
	}
	if v, ok := evt.Value(ev, "sharenote"); !ok || v != nr.Tags[0][1] || evt.Count(ev, "sharenote") != 1 {
		return "", ErrAuthSharenote
	}
	return signer, nil
}
