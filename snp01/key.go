package snp01

import (
	"encoding/hex"
	"errors"
	"strings"
)

// Key identifies a note: its (algorithm, H). A note counts at most once per key, however many events carry it.
type Key struct {
	Algorithm string
	H         [32]byte
}

// ErrKeySyntax is returned for a key not of the form `<algorithm>:<64 lowercase hex>`.
var ErrKeySyntax = errors.New("snp01: key is not <algorithm>:<64 lowercase hex>")

// String formats the key as `<algorithm>:<H in 64 lowercase hex>` (the SNP-05 `n` tag value).
func (k Key) String() string { return k.Algorithm + ":" + hex.EncodeToString(k.H[:]) }

// ParseKey parses `<algorithm>:<H>`, H in exactly 64 lowercase hex characters and the algorithm lowercase ASCII.
func ParseKey(s string) (Key, error) {
	i := strings.LastIndexByte(s, ':')
	if i <= 0 || !ValidAlgorithmID(s[:i]) {
		return Key{}, ErrKeySyntax
	}
	h, ok := ParseHash(s[i+1:])
	if !ok {
		return Key{}, ErrKeySyntax
	}
	return Key{Algorithm: s[:i], H: h}, nil
}

// ParseHash parses exactly 64 lowercase hex characters.
func ParseHash(s string) (h [32]byte, ok bool) {
	if len(s) != 64 || !IsLowerHex(s) {
		return h, false
	}
	_, err := hex.Decode(h[:], []byte(s))
	return h, err == nil
}

// IsLowerHex reports whether s is lowercase hex of even length (the empty string included).
func IsLowerHex(s string) bool {
	if len(s)%2 != 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
