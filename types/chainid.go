package types

import (
	"errors"
	"fmt"
)

// ChainID names a chain: a registry-assigned stable string, "flokicoin" or "dogecoin-regtest" (a network suffix for
// test networks). Grammar: a lowercase letter, then lowercase letters and digits, in segments joined by single
// hyphens; at most MaxChainIDLen bytes.
type ChainID string

// MaxChainIDLen is the longest ChainID, in bytes.
const MaxChainIDLen = 32

// The registry's chain ids.
const (
	ZChain ChainID = "zchain"

	Flokicoin ChainID = "flokicoin"
	Dogecoin  ChainID = "dogecoin"
	Litecoin  ChainID = "litecoin"
	Pepecoin  ChainID = "pepecoin"
	Bellscoin ChainID = "bellscoin"
	Trumpow   ChainID = "trumpow"

	FlokicoinRegtest ChainID = "flokicoin-regtest"
	DogecoinRegtest  ChainID = "dogecoin-regtest"
	LitecoinRegtest  ChainID = "litecoin-regtest"
	PepecoinRegtest  ChainID = "pepecoin-regtest"
	BellscoinRegtest ChainID = "bellscoin-regtest"
	TrumpowRegtest   ChainID = "trumpow-regtest"
)

// ErrChainID is returned for a string outside the ChainID grammar.
var ErrChainID = errors.New("types: not a chain id (lowercase letters and digits in hyphen-joined segments, at most 32 bytes, starting with a letter)")

// ParseChainID checks s against the ChainID grammar. It says nothing of whether a registry knows it.
func ParseChainID(s string) (ChainID, error) {
	if !ChainID(s).Valid() {
		return "", fmt.Errorf("%w: %q", ErrChainID, s)
	}
	return ChainID(s), nil
}

// Valid reports whether c follows the ChainID grammar.
func (c ChainID) Valid() bool {
	if len(c) == 0 || len(c) > MaxChainIDLen || c[0] < 'a' || c[0] > 'z' || c[len(c)-1] == '-' {
		return false
	}
	for i := 0; i < len(c); i++ {
		switch b := c[i]; {
		case b >= 'a' && b <= 'z', b >= '0' && b <= '9':
		case b == '-' && c[i-1] != '-':
		default:
			return false
		}
	}
	return true
}
