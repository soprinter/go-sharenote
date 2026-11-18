package types

import (
	"errors"
	"regexp"
	"strings"
	"testing"
)

var chainIDGrammar = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)

func TestChainID(t *testing.T) {
	for _, s := range []string{"flokicoin", "dogecoin-regtest", "a", "x1-2-3", strings.Repeat("a", 32)} {
		if id, err := ParseChainID(s); err != nil || string(id) != s {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"", "Doge", "1doge", "-doge", "doge-", "doge--x", "doge_x", "dogé", strings.Repeat("a", 33), "doge x"} {
		if _, err := ParseChainID(s); !errors.Is(err, ErrChainID) {
			t.Errorf("%q accepted", s)
		}
	}
	for _, c := range Default().Chains() {
		if !chainIDGrammar.MatchString(string(c.ID)) {
			t.Error(c.ID)
		}
	}
}

func FuzzParseChainID(f *testing.F) {
	f.Add("dogecoin-regtest")
	f.Add("a--b")
	f.Fuzz(func(t *testing.T, s string) {
		_, err := ParseChainID(s)
		if want := chainIDGrammar.MatchString(s) && len(s) <= MaxChainIDLen; (err == nil) != want {
			t.Fatalf("%q: %v, grammar says %v", s, err, want)
		}
	})
}
