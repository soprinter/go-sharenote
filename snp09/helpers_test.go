package snp09

import (
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip98"
	"github.com/ohstr/nmilat/utils"
)

func encodeEvent(t *testing.T, ev *nip01.Event) string {
	t.Helper()
	s, err := nip98.EncodeEvent(ev)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// newKey returns a fresh secret key, 64 hex digits.
func newKey(t *testing.T) string {
	t.Helper()
	k, err := utils.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}
