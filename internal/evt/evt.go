// Package evt holds the Nostr event helpers shared by the SNP packages: signed-event checks, tag access and the
// canonical forms SNP tags use (decimals without leading zeros, lowercase hex, https and wss URLs).
package evt

import (
	"encoding/hex"
	"errors"
	"net/url"
	"strconv"
	"strings"

	"github.com/nbd-wtf/go-nostr"
)

// Errors of CheckSigned.
var (
	ErrID  = errors.New("event id is not the NIP-01 hash of the event")
	ErrSig = errors.New("event signature does not verify")
)

// CheckSigned verifies that ev's id is its NIP-01 hash and that sig is a valid BIP-340 signature of it by pubkey.
func CheckSigned(ev *nostr.Event) error {
	if !IsHex64(ev.ID) || !ev.CheckID() {
		return ErrID
	}
	if ok, _ := ev.CheckSignature(); !ok {
		return ErrSig
	}
	return nil
}

// All returns the tags of ev named name, in order.
func All(ev *nostr.Event, name string) []nostr.Tag {
	var out []nostr.Tag
	for _, t := range ev.Tags {
		if len(t) > 0 && t[0] == name {
			out = append(out, t)
		}
	}
	return out
}

// Count returns how many tags of ev are named name.
func Count(ev *nostr.Event, name string) int {
	n := 0
	for _, t := range ev.Tags {
		if len(t) > 0 && t[0] == name {
			n++
		}
	}
	return n
}

// First returns the first tag named name.
func First(ev *nostr.Event, name string) (nostr.Tag, bool) {
	for _, t := range ev.Tags {
		if len(t) > 0 && t[0] == name {
			return t, true
		}
	}
	return nil, false
}

// Value returns element 1 of the first tag named name, if the tag has one.
func Value(ev *nostr.Event, name string) (string, bool) {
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
