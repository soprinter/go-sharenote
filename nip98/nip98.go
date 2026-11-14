// Package nip98 builds and verifies NIP-98 HTTP Auth events (kind 27235), as SNP-06 orders, SNP-07 gRPC calls and
// SNP-09 caller proofs use them.
package nip98

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
)

// Kind is the NIP-98 event kind.
const Kind = 27235

// Window is NIP-98's suggested time window around now for created_at.
const Window = 60 * time.Second

// Scheme is the Authorization scheme prefix.
const Scheme = "Nostr "

// Verification errors.
var (
	ErrEncoding = errors.New("nip98: not a base64 JSON event")
	ErrKind     = errors.New("nip98: kind is not 27235")
	ErrSigned   = errors.New("nip98: event id or signature invalid")
	ErrTime     = errors.New("nip98: created_at outside the time window")
	ErrURL      = errors.New("nip98: u tag is not the request URL")
	ErrMethod   = errors.New("nip98: method tag is not the request method")
	ErrPayload  = errors.New("nip98: payload tag is not the SHA-256 of the body")
	ErrScheme   = errors.New("nip98: authorization is not \"Nostr <base64>\"")
)

// Request is what an auth event covers.
type Request struct {
	URL    string
	Method string
	// Body is the request body; when non-nil, the event carries (and verification requires) a payload tag with its
	// SHA-256 in hex.
	Body []byte
	// Tags are extra tags added after u, method and payload (such as SNP-09's sharenote tag).
	Tags nostr.Tags
}

// Build returns the signed kind:27235 event for req at time now.
func Build(secretKey string, req Request, now time.Time) (nostr.Event, error) {
	ev := Unsigned(req, now)
	if err := ev.Sign(secretKey); err != nil {
		return nostr.Event{}, err
	}
	return ev, nil
}

// Unsigned returns the kind:27235 event for req at time now before signing: tags u, method, payload (when req.Body
// is non-nil), then req.Tags; no pubkey, id or signature.
func Unsigned(req Request, now time.Time) nostr.Event {
	ev := nostr.Event{
		Kind:      Kind,
		CreatedAt: nostr.Timestamp(now.Unix()),
		Tags:      nostr.Tags{{"u", req.URL}, {"method", req.Method}},
	}
	if req.Body != nil {
		ev.Tags = append(ev.Tags, nostr.Tag{"payload", PayloadHash(req.Body)})
	}
	ev.Tags = append(ev.Tags, req.Tags...)
	return ev
}

// SignFunc signs an event in place — sets its pubkey, id and signature — with a key the caller holds anywhere: a
// locked keyring, a NIP-46 bunker. It must not change the event otherwise.
type SignFunc func(ctx context.Context, ev *nostr.Event) error

// SecretKeySigner returns the SignFunc of a raw hex secret key: what Build uses.
func SecretKeySigner(secretKey string) SignFunc {
	return func(_ context.Context, ev *nostr.Event) error { return ev.Sign(secretKey) }
}

// ErrSigner is returned by BuildWith when the signer returns an event that is not the one it was given, validly
// signed.
var ErrSigner = errors.New("nip98: the signer returned another event or an invalid signature")

// BuildWith is Build with a signer: the event of Unsigned, signed by sign. A signer's error is returned wrapped; an
// event the signer changed or signed invalidly is refused (ErrSigner).
func BuildWith(ctx context.Context, sign SignFunc, req Request, now time.Time) (nostr.Event, error) {
	ev := Unsigned(req, now)
	want := ev.Serialize()
	if err := sign(ctx, &ev); err != nil {
		return nostr.Event{}, fmt.Errorf("nip98: sign: %w", err)
	}
	bare := ev
	bare.PubKey, bare.ID, bare.Sig = "", "", ""
	if !bytes.Equal(bare.Serialize(), want) {
		return nostr.Event{}, ErrSigner
	}
	if ok, err := ev.CheckSignature(); err != nil || !ok || ev.ID != ev.GetID() {
		return nostr.Event{}, ErrSigner
	}
	return ev, nil
}

// PayloadHash is the payload tag value: SHA-256 of body, lowercase hex.
func PayloadHash(body []byte) string {
	h := sha256.Sum256(body)
	return hex.EncodeToString(h[:])
}

// Encode returns the padded standard base64 (RFC 4648 §4) of the event's JSON.
func Encode(ev *nostr.Event) string { return base64.StdEncoding.EncodeToString([]byte(ev.String())) }

// Decode parses Encode's form.
func Decode(s string) (nostr.Event, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nostr.Event{}, ErrEncoding
	}
	var ev nostr.Event
	if err := json.Unmarshal(b, &ev); err != nil {
		return nostr.Event{}, ErrEncoding
	}
	return ev, nil
}

// Authorization returns the header value `Nostr <base64 event>`.
func Authorization(ev *nostr.Event) string { return Scheme + Encode(ev) }

// ParseAuthorization decodes an `Authorization: Nostr <base64>` value.
func ParseAuthorization(v string) (nostr.Event, error) {
	b64, ok := strings.CutPrefix(v, Scheme)
	if !ok {
		return nostr.Event{}, ErrScheme
	}
	return Decode(b64)
}

// Verify checks ev against req at time now: kind 27235, a valid id and signature, created_at within Window of now,
// the u tag byte for byte req.URL, the method tag req.Method, and — when req.Body is non-nil — a payload tag equal to
// the body's SHA-256. It returns the signer's pubkey.
func Verify(ev *nostr.Event, req Request, now time.Time) (string, error) {
	if ev.Kind != Kind {
		return "", ErrKind
	}
	if evt.CheckSigned(ev) != nil {
		return "", ErrSigned
	}
	d := now.Sub(ev.CreatedAt.Time())
	if d > Window || d < -Window {
		return "", ErrTime
	}
	if u, ok := evt.Value(ev, "u"); !ok || u != req.URL {
		return "", ErrURL
	}
	if m, ok := evt.Value(ev, "method"); !ok || m != req.Method {
		return "", ErrMethod
	}
	if req.Body != nil {
		if p, ok := evt.Value(ev, "payload"); !ok || p != PayloadHash(req.Body) {
			return "", ErrPayload
		}
	}
	return ev.PubKey, nil
}
