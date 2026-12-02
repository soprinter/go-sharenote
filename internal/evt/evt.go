// Package evt holds the Nostr event helpers shared by the SNP packages: signed-event checks, tag access and the
// canonical forms SNP tags use (decimals without leading zeros, lowercase hex, https and wss URLs).
package evt

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ohstr/nmilat/nip01"

	"github.com/soprinter/go-sharenote/v2/internal/hostrule"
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

// CheckShape returns ErrMalformed for an event object no text read under SNP-01 §Reading an event could give (P3F3-4):
// a kind outside 0…65535, or a content or tag element that is not valid UTF-8 (no SNP reader replaces bytes with
// U+FFFD, so such an event has no id every SDK computes alike). A struct has no other keys, so the key rules of Read
// hold by construction; an event decoded by another reader (a relay client's encoding/json, which folds key case and
// keeps the last of two keys) has lost them, which is why relay text goes through Read first.
func CheckShape(ev *nip01.Event) error {
	if ev.Kind < 0 || ev.Kind > MaxKind {
		return fmt.Errorf("%w: kind outside 0…%d", ErrMalformed, MaxKind)
	}
	if !utf8.ValidString(ev.Content) {
		return fmt.Errorf("%w: content not UTF-8", ErrMalformed)
	}
	for _, t := range ev.Tags {
		for _, e := range t {
			if !utf8.ValidString(e) {
				return fmt.Errorf("%w: tag not UTF-8", ErrMalformed)
			}
		}
	}
	return nil
}

// CheckSigned verifies that ev is an event SNP-01 reads (CheckShape), its created_at is at most MaxCreatedAt, its id
// is its NIP-01 hash (64 lowercase hex), pubkey is 64 and sig 128 lowercase hex digits, and sig is a valid BIP-340
// signature of the id by pubkey (P3F10-3: the case of sig is checked here, not left to the hex decoder). A nonce tag
// is not taken for NIP-13 proof of work. The object is checked as it stands: an event from a relay or any other wire
// is first read from its text with Read (snp01.ReadEvent), so a text another SDK reads differently never reaches it.
// Every signed event of every SNP is checked by it, a zap receipt included (P3F12-1: no reader places an event past
// the created_at bound; it is not valid).
func CheckSigned(ev *nip01.Event) error {
	if err := CheckShape(ev); err != nil {
		return err
	}
	if err := CheckCreatedAt(ev); err != nil {
		return err
	}
	if !CheckID(ev) {
		return ErrID
	}
	if !IsHex64(ev.PubKey) || !IsHex128(ev.Sig) || ev.Verify(nip01.WithoutPowCheck()) != nil {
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

// TagSize returns the length in bytes of one tag's JSON as RumorSize writes it inside a rumor's tags: a rumor's size
// is its size without those tags plus each tag's TagSize and one comma between tags (P3R14-LAT-01: sizes add).
func TagSize(tag []string) int {
	b, _ := json.Marshal(tag) // strings always marshal; a nil tag is null, as inside the rumor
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

// IsHex128 reports whether s is exactly 128 lowercase hex characters (an event sig).
func IsHex128(s string) bool { return len(s) == 128 && IsLowerHex(s) }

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

// MaxDigits is SNP-01's decimal bound (§Decimals, P3F11-1): a decimal in any SNP tag, content or field is at most 20
// digits unless its SNP names another bound. Every reader checks the length on the text before it converts it.
const MaxDigits = 20

// MaxWeightDigits bounds the SNP-05 decimals that count weights: a `pay` tag's `<weight>` and a part's `cap_applied`
// (units of 1/W of the method's unit). A weight sum is below 2^401 and a cap_applied below 2^448 (136 digits).
const MaxWeightDigits = 160

// ParseDecimal parses a base-10 integer without sign or leading zeros ("0" itself is canonical), at most MaxDigits
// digits and at most 2^64 − 1.
func ParseDecimal(s string) (uint64, bool) {
	if !IsDecimal(s) {
		return 0, false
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

// IsDecimal reports whether s is a base-10 integer without sign or leading zeros, of at most MaxDigits digits.
func IsDecimal(s string) bool { return IsDecimalN(s, MaxDigits) }

// IsDecimalN reports whether s is a base-10 integer without sign or leading zeros, of at most n digits. The length
// is checked first, so no longer text is scanned or converted.
func IsDecimalN(s string, n int) bool {
	if s == "" || len(s) > n || len(s) > 1 && s[0] == '0' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// IsPositiveDecimal reports whether s is a canonical decimal above 0, of at most MaxDigits digits.
func IsPositiveDecimal(s string) bool { return IsDecimal(s) && s != "0" }

// ParseBig parses a canonical decimal of at most n digits (IsDecimalN) into a big.Int; ok is false for any other s.
func ParseBig(s string, n int) (*big.Int, bool) {
	if !IsDecimalN(s, n) {
		return nil, false
	}
	v, _ := new(big.Int).SetString(s, 10)
	return v, true
}

// ParsePositiveBig is ParseBig for a value above 0.
func ParsePositiveBig(s string, n int) (*big.Int, bool) {
	if s == "0" {
		return nil, false
	}
	return ParseBig(s, n)
}

// IsHTTPS reports whether s is an absolute https URL with a host and no trailing slash (SNP-03 common rules).
func IsHTTPS(s string) bool { return isURL(s, "https") && !strings.HasSuffix(s, "/") }

// IsWSS reports whether s is a relay URL (SNP-03 §Common rules, P3F4-11): "wss://", a host[:port] under SNP-03
// §NSP's host rule (no IPv4 shorthand, a canonical bracketed IPv6), then nothing or a path — no user info, query,
// fragment, whitespace or non-ASCII character. Every SDK checks this grammar itself, never a general URL parser.
func IsWSS(s string) bool { return hostrule.URL(s, "wss", false, false) }

func isURL(s, scheme string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == scheme && u.Host != "" && u.User == nil && strings.HasPrefix(s, scheme+"://")
}
