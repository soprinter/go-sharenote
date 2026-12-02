package snp03

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/soprinter/go-sharenote/v2/internal/bech32"
)

// P3F5-10 (P3R5-PAR-01): a Pay announcement's lightning destination is a Lightning address whose domain is a DNS
// name, or an LNURL whose https URL follows the endpoint host rule — the SSRF class closed for every other address.
func TestLightningDestination(t *testing.T) {
	lnurl := func(u string) string { return strings.ToUpper(bech32.Encode("lnurl", []byte(u))) }
	for s, ok := range map[string]bool{
		"alice@ln.example": true, "a.b-c_d+e@xn--bcher-kva.example": true,
		lnurl("https://ln.example/.well-known/lnurlp/alice"): true, strings.ToLower(lnurl("https://ln.example/p?x=1")): true,
		lnurl("https://ln.example:8443/p"): true,
		// P3F6-2 (P3R6-ATT-02): the LNURL's host follows the Lightning address's rule: a DNS name, never an IP literal
		// or a single label.
		lnurl("https://192.0.2.1:8443/p"): false, lnurl("https://127.0.0.1/x"): false, lnurl("https://localhost/"): false,
		lnurl("https://[::1]/"): false, lnurl("https://[::]/"): false, lnurl("https://169.254.169.254/latest"): false,
		lnurl("https://10.0.0.1:8080/a"): false, lnurl("https://1.2.3.4"): false, lnurl("https://a.0x/p"): false,
		// P3R6-ATT-04: secret= is found once %HH escapes are decoded too.
		lnurl("https://ln.example/?%73ecret=1"): false, lnurl("https://ln.example/p?secret%3D1"): false,
		lnurl("https://ln.example/p?%2573ecret=1"): false, lnurl("https://ln.example/p?%41=1"): true,
		// P3F7-1: escapes are decoded once; a %HH left after that is refused.
		lnurl("https://ln.example/p?%2541=1"): false, lnurl("https://ln.example/p?%25zz=1"): true,
		// P3R6-PAR-04: an LNURL's data is ASCII.
		strings.ToUpper(bech32.Encode("lnurl", []byte("https://a.example/\xc3\xa9"))): false,
		strings.ToUpper(bech32.Encode("lnurl", []byte("https://a.example/\xff"))):     false,
		"alice@127.0.0.1": false, "alice@0x7f.1": false, "alice@1.2.3": false, "alice@4294967295": false, "alice@[::1]": false,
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
	for _, d := range []string{"https://a.example/\xc3\xa9", "https://a.example/\xff", "\x80"} {
		if u, ok := DecodeLNURL(bech32.Encode("lnurl", []byte(d))); ok {
			t.Errorf("non-ASCII data %q decoded to %q", d, u)
		}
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
		if u, ok := DecodeLNURL(s); !ok || !strings.HasPrefix(u, "https://") || !IsDomain(lnurlHost(u)) {
			t.Fatalf("%q: %q", s, u)
		}
	})
}

// P3F7-1 (P3R7-ATT-01): every pay element is bounded at 2048 bytes and its escapes are decoded once, so a crafted
// "%2525…41" costs linear time: refused past the bound, refused (an escape left) within it, under any method.
func TestPayDestinationBoundedAndDecodedOnce(t *testing.T) {
	v := load(t)
	ln := []string{"d", Lightning}
	good := []string{"pay", Lightning, "alice@ln.example"}
	for _, n := range []int{2048, 64 << 10} {
		k := (n - 3) / 2
		dest := "%" + strings.Repeat("25", k) + "41"
		e := mutate(t, v.Pay, aliceSK, set(ln, []string{"pay", "bolt12", dest}, good))
		start := time.Now()
		_, err := ParsePay(&e)
		if took := time.Since(start); took > 50*time.Millisecond {
			t.Errorf("%d bytes: %v", len(dest), took)
		}
		if !errors.Is(err, ErrPayTag) {
			t.Errorf("%d bytes: %v, want ErrPayTag", len(dest), err)
		}
	}
	for dest, ok := range map[string]bool{
		strings.Repeat("a", MaxPayDestination): true, strings.Repeat("a", MaxPayDestination+1): false,
		"lno1%41": true, "lno1%2541": false, "lno1%25": true, "lno1%%41": true, "lno1%2%41": false, "lno1%%341": false, "lno1%%41x": true,
	} {
		e := mutate(t, v.Pay, aliceSK, set(ln, []string{"pay", "bolt12", dest}, good))
		if _, err := ParsePay(&e); (err == nil) != ok {
			t.Errorf("%.20q (%d bytes): %v, want valid %v", dest, len(dest), err, ok)
		}
	}
}

func BenchmarkIsSecretEscapes(b *testing.B) {
	dest := "%" + strings.Repeat("25", 1022) + "41"
	for b.Loop() {
		isSecret(dest)
	}
}
