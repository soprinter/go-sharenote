// Package evt holds the Nostr event helpers shared by the SNP packages: signed-event checks, tag access and the
// canonical forms SNP tags use (decimals without leading zeros, lowercase hex, https and wss URLs).
package evt

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"

	"github.com/ohstr/nmilat/nip01"
)

// Errors of CheckSigned.
var (
	ErrID  = errors.New("event id is not the NIP-01 hash of the event")
	ErrSig = errors.New("event signature does not verify")
)

// ID returns ev's NIP-01 id: the SHA-256 of its serialization, lowercase hex.
func ID(ev *nip01.Event) string {
	// HashID fails only when the tags do not serialize, which [][]string always does.
	h, _ := ev.HashID()
	return hex.EncodeToString(h)
}

// CheckID reports whether ev's id is its NIP-01 hash, written in lowercase hex.
func CheckID(ev *nip01.Event) bool { return IsHex64(ev.ID) && ev.ID == ID(ev) }

// MaxCreatedAt is the largest created_at a Sharenote event may carry: 2^53 − 1, the SNP number bound every SDK
// holds exactly (JS numbers among them).
const MaxCreatedAt = 1<<53 - 1

// CreatedAtRange is the stable name of the created_at bound, as the SDKs' refusals and the vectors write it.
const CreatedAtRange = "created-at-range"

// ErrCreatedAt is an event whose created_at is above MaxCreatedAt.
var ErrCreatedAt = errors.New("evt: " + CreatedAtRange)

// CheckCreatedAt returns ErrCreatedAt for an event whose created_at is above MaxCreatedAt.
func CheckCreatedAt(ev *nip01.Event) error {
	if ev.CreatedAt > MaxCreatedAt {
		return ErrCreatedAt
	}
	return nil
}

// CheckSigned verifies that ev's created_at is at most MaxCreatedAt, its id is its NIP-01 hash and sig is a valid
// BIP-340 signature of it by pubkey, written as 64 lowercase hex digits. A nonce tag is not taken for NIP-13 proof of
// work.
func CheckSigned(ev *nip01.Event) error {
	if err := CheckCreatedAt(ev); err != nil {
		return err
	}
	if !CheckID(ev) {
		return ErrID
	}
	if !IsHex64(ev.PubKey) || ev.Verify(nip01.WithoutPowCheck()) != nil {
		return ErrSig
	}
	return nil
}

// rumor is an event as a NIP-59 seal carries it: unsigned, so without sig.
type rumor struct {
	ID        string     `json:"id"`
	PubKey    string     `json:"pubkey"`
	CreatedAt uint64     `json:"created_at"`
	Kind      int        `json:"kind"`
	Tags      [][]string `json:"tags"`
	Content   string     `json:"content"`
}

// RumorSize returns the length in bytes of ev's JSON as an unsigned rumor (no sig key), the plaintext a NIP-59 seal
// encrypts: what SNP rumor size limits measure.
func RumorSize(ev *nip01.Event) int {
	tags := ev.Tags
	if tags == nil {
		tags = [][]string{}
	}
	// Strings and integers always marshal.
	b, _ := json.Marshal(rumor{ev.ID, ev.PubKey, ev.CreatedAt, ev.Kind, tags, ev.Content})
	return len(b)
}

// All returns the tags of ev named name, in order.
func All(ev *nip01.Event, name string) [][]string {
	var out [][]string
	for _, t := range ev.Tags {
		if len(t) > 0 && t[0] == name {
			out = append(out, t)
		}
	}
	return out
}

// Count returns how many tags of ev are named name.
func Count(ev *nip01.Event, name string) int {
	n := 0
	for _, t := range ev.Tags {
		if len(t) > 0 && t[0] == name {
			n++
		}
	}
	return n
}

// First returns the first tag named name.
func First(ev *nip01.Event, name string) ([]string, bool) {
	for _, t := range ev.Tags {
		if len(t) > 0 && t[0] == name {
			return t, true
		}
	}
	return nil, false
}

// Value returns element 1 of the first tag named name, if the tag has one.
func Value(ev *nip01.Event, name string) (string, bool) {
	t, ok := First(ev, name)
	if !ok || len(t) < 2 {
		return "", false
	}
	return t[1], true
}

// IsHex64 reports whether s is exactly 64 lowercase hex characters (an event id, a pubkey, a hash).
func IsHex64(s string) bool { return len(s) == 64 && IsLowerHex(s) }

// ParseHex32 decodes s, exactly 64 lowercase hex characters, into 32 bytes; ok is false for any other s.
func ParseHex32(s string) (b [32]byte, ok bool) {
	if !IsHex64(s) {
		return b, false
	}
	if _, err := hex.Decode(b[:], []byte(s)); err != nil {
		return [32]byte{}, false
	}
	return b, true
}

// IsLowerHex reports whether s is lowercase hex of even length (the empty string included).
func IsLowerHex(s string) bool {
	if len(s)%2 != 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ParseDecimal parses a base-10 integer without sign or leading zeros ("0" itself is canonical).
func ParseDecimal(s string) (uint64, bool) {
	if s == "" || len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(s, 10, 64)
	return v, err == nil
}

// MaxNumber is the largest number that counts seconds or items in an SNP: 2^53 − 1, which every common integer type
// holds exactly.
const MaxNumber = 1<<53 - 1

// ParseNumber parses an SNP number counting seconds or items: a decimal without sign or leading zeros, at most
// MaxNumber.
func ParseNumber(s string) (uint64, bool) {
	v, ok := ParseDecimal(s)
	return v, ok && v <= MaxNumber
}

// IsDecimal reports whether s is a base-10 integer of any size, without sign or leading zeros.
func IsDecimal(s string) bool {
	if s == "" || len(s) > 1 && s[0] == '0' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// IsPositiveDecimal reports whether s is a canonical decimal above 0.
func IsPositiveDecimal(s string) bool { return IsDecimal(s) && s != "0" }

// IsHTTPS reports whether s is an absolute https URL with a host and no trailing slash (SNP-03 common rules).
func IsHTTPS(s string) bool { return isURL(s, "https") && !strings.HasSuffix(s, "/") }

// IsWSS reports whether s is an absolute wss URL with a host.
func IsWSS(s string) bool { return isURL(s, "wss") }

func isURL(s, scheme string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == scheme && u.Host != "" && u.User == nil && strings.HasPrefix(s, scheme+"://")
}
