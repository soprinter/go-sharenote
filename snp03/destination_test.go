package snp03

import (
	"strings"
	"testing"

	"github.com/soprinter/go-sharenote/v3/internal/bech32"
)

// P3F5-10 (P3R5-PAR-01): a Pay announcement's lightning destination is a Lightning address whose domain is a DNS
// name, or an LNURL whose https URL follows the endpoint host rule — the SSRF class closed for every other address.
func TestLightningDestination(t *testing.T) {
	lnurl := func(u string) string { return strings.ToUpper(bech32.Encode("lnurl", []byte(u))) }
	for s, ok := range map[string]bool{
		"alice@ln.example": true, "a.b-c_d+e@xn--bcher-kva.example": true,
		lnurl("https://ln.example/.well-known/lnurlp/alice"): true, strings.ToLower(lnurl("https://ln.example/p?x=1")): true,
		lnurl("https://192.0.2.1:8443/p"): true,
		"alice@127.0.0.1":                 false, "alice@0x7f.1": false, "alice@1.2.3": false, "alice@4294967295": false, "alice@[::1]": false,
		"alice@localhost": false, "alice@example.123": false, "alice@-a.com": false, "@example.com": false, "a b@example.com": false,
		"a@b@example.com": false, "alice@EXAMPLE.com": false, "Alice@example.com": false, "https://ln.example/p": false,
		lnurl("https://0x7f.1/p"): false, lnurl("http://ln.example/p"): false, lnurl("https://u@ln.example/p"): false,
		lnurl("https://ln.example/p#f"): false, lnurl("https://ln.example/p?secret=1"): false, lnurl("https://LN.example/p"): false,
		lnurl("https://ln.example/a b"): false, strings.ToUpper(bech32.Encode("lnbc", []byte("https://ln.example/p"))): false,
		"LNURL1" + strings.ToLower(lnurl("https://ln.example/p")[6:]): false, lnurl("https://ln.example/p")[:20]: false,
	} {
		if IsLightningDestination(s) != ok {
			t.Errorf("%q: want %v", s, ok)
		}
	}
	if _, ok := DecodeLNURL(strings.Repeat("q", MaxLNURL+1)); ok {
		t.Fatal("past MaxLNURL")
	}
}

// FuzzLightningDestination: never panics; an LNURL it takes decodes to an https URL.
func FuzzLightningDestination(f *testing.F) {
	f.Add("alice@ln.example")
	f.Add(strings.ToUpper(bech32.Encode("lnurl", []byte("https://ln.example/p"))))
	f.Fuzz(func(t *testing.T, s string) {
		if !IsLightningDestination(s) || IsLightningAddress(s) {
			return
		}
		if u, ok := DecodeLNURL(s); !ok || !strings.HasPrefix(u, "https://") {
			t.Fatalf("%q: %q", s, u)
		}
	})
}
