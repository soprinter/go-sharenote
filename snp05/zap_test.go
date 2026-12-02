package snp05

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v2/snp03"
)

func zapReq(t testing.TB, tags [][]string, content string) nip01.Event {
	t.Helper()
	z := &ZapRequest{Payee: pubOf(bobK), AmountMsat: big.NewInt(21000), Relays: []string{"wss://relay.example.com"}, Tags: tags,
		Content: content, CreatedAt: 1700000000}
	ev, err := z.Sign(sk(aliceK))
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func TestCanonicalZapRequest(t *testing.T) {
	ev := zapReq(t, nil, "")
	b, err := CanonicalZapRequest(&ev)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"id":"` + ev.ID + `","pubkey":"` + ev.PubKey + `","created_at":1700000000,"kind":9734,"tags":[["p","` + pubOf(bobK) +
		`"],["amount","21000"],["relays","wss://relay.example.com"]],"content":"","sig":"` + ev.Sig + `"}`
	if string(b) != want {
		t.Fatalf("\n%s\n%s", b, want)
	}
	// Re-read from a relay with other key order, whitespace and escaping (\u escapes, \/), it serializes the same.
	relayForm := `{ "kind": 9734, "sig": "` + ev.Sig + `", "content": "", "tags": [ ["p", "` + pubOf(bobK) +
		`"], ["amount", "21000"], ["relays", "wss:\/\/relay.example.com"] ], "pubkey": "` + ev.PubKey +
		`", "created_at": 1700000000, "id": "` + ev.ID + `" }`
	var back nip01.Event
	if err := json.Unmarshal([]byte(relayForm), &back); err != nil {
		t.Fatal(err)
	}
	b2, err := CanonicalZapRequest(&back)
	if err != nil || string(b2) != want {
		t.Fatalf("re-read: %s %v", b2, err)
	}
	h, _ := DescriptionHash(&back)
	if h != sha256.Sum256([]byte(want)) {
		t.Fatal("description hash")
	}
	// NIP-01's escapes, and every other character as itself.
	esc := zapReq(t, [][]string{{"e", "x"}}, "a\nb\"c\\d\re\tf\bg\fh é ☃ </script>  ")
	b, err = CanonicalZapRequest(&esc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"content":"a\nb\"c\\d\re\tf\bg\fh é ☃ </script> `+" "+`"`) {
		t.Fatal(string(b))
	}
	// Any other character below U+0020: no canonical serialization, never paid.
	for _, c := range []string{"\x00", "\x01", "\x0b", "\x1f"} {
		bad := ev
		bad.Content = "x" + c
		if _, err := CanonicalZapRequest(&bad); !errors.Is(err, ErrNoCanonical) {
			t.Errorf("%q: %v", c, err)
		}
		inTag := ev
		inTag.Tags = append([][]string{}, ev.Tags...)
		inTag.Tags = append(inTag.Tags, []string{"x", c})
		if _, err := CanonicalZapRequest(&inTag); !errors.Is(err, ErrNoCanonical) {
			t.Errorf("tag %q: %v", c, err)
		}
	}
	// Invalid UTF-8: two readers would decode it differently, so it has no canonical serialization.
	badUTF := ev
	badUTF.Content = "\xff"
	if _, err := CanonicalZapRequest(&badUTF); !errors.Is(err, ErrNoCanonical) {
		t.Fatal(err)
	}
	// \x7f (DEL) is above U+0020: written as itself.
	del := ev
	del.Content = "\x7f"
	if b, err := CanonicalZapRequest(&del); err != nil || !strings.Contains(string(b), "\x7f") {
		t.Fatal(err)
	}
}

// The canonical serialization is valid JSON that decodes to the same event, and it is the only form: serializing
// the decoded event again gives the same bytes.
func FuzzCanonicalZapRequest(f *testing.F) {
	f.Add("hello", "e", "x")
	f.Add("a\n\"\\\t", "relays", "wss://r")
	f.Add("\x00", "p", " ")
	f.Fuzz(func(t *testing.T, content, k, v string) {
		ev := nip01.Event{ID: strings.Repeat("a", 64), PubKey: strings.Repeat("b", 64), CreatedAt: 1, Kind: 9734,
			Tags: [][]string{{k, v}}, Content: content, Sig: strings.Repeat("c", 128)}
		b, err := CanonicalZapRequest(&ev)
		if err != nil {
			for _, s := range []string{content, k, v} {
				if !utf8.ValidString(s) {
					return
				}
				for i := 0; i < len(s); i++ {
					if c := s[i]; c < 0x20 && !strings.ContainsRune("\n\r\t\b\f", rune(c)) {
						return
					}
				}
			}
			t.Fatalf("refused %q %q %q: %v", content, k, v, err)
		}
		var back nip01.Event
		if err := json.Unmarshal(b, &back); err != nil {
			t.Fatal(err)
		}
		b2, err := CanonicalZapRequest(&back)
		if err != nil {
			t.Fatal(err)
		}
		if string(b2) != string(b) {
			t.Fatalf("not stable:\n%s\n%s", b, b2)
		}
	})
}

func TestParseZapRequest(t *testing.T) {
	good := zapReq(t, [][]string{{"settles", strings.Repeat("ab", 32), "21000"}}, "")
	z, err := ParseZapRequest(&good)
	if err != nil || z.AmountMsat.Int64() != 21000 || len(z.Tags) != 1 || z.Payee != pubOf(bobK) {
		t.Fatal(z, err)
	}
	resign := func(f func(e *nip01.Event)) nip01.Event {
		e := good
		e.Tags = append([][]string{}, good.Tags...)
		f(&e)
		if err := e.Sign(sk(aliceK)); err != nil {
			t.Fatal(err)
		}
		return e
	}
	set := func(name string, tag []string) func(e *nip01.Event) {
		return func(e *nip01.Event) {
			for i, tg := range e.Tags {
				if tg[0] == name {
					e.Tags[i] = tag
				}
			}
		}
	}
	forged := good
	forged.Sig = strings.Repeat("0", 128)
	tampered := good
	tampered.Content = "x"
	cases := map[string]struct {
		ev   nip01.Event
		want error
	}{
		"forged signature":      {forged, ErrZapRequest},
		"content changed after": {tampered, ErrZapRequest},
		"another kind":          {resign(func(e *nip01.Event) { e.Kind = 9735 }), ErrZapRequest},
		"two p":                 {resign(func(e *nip01.Event) { e.Tags = append(e.Tags, []string{"p", pubOf(carolK)}) }), ErrZapPayee},
		"p not hex":             {resign(set("p", []string{"p", "npub1x"})), ErrZapPayee},
		"two amounts":           {resign(func(e *nip01.Event) { e.Tags = append(e.Tags, []string{"amount", "1"}) }), ErrZapAmount},
		"amount 0":              {resign(set("amount", []string{"amount", "0"})), ErrZapAmount},
		"amount a leading zero": {resign(set("amount", []string{"amount", "021000"})), ErrZapAmount},
		"amount negative":       {resign(set("amount", []string{"amount", "-1"})), ErrZapAmount},
		"amount an exponent":    {resign(set("amount", []string{"amount", "2.1e4"})), ErrZapAmount},
		"no relays":             {resign(func(e *nip01.Event) { e.Tags = e.Tags[:2] }), ErrZapRelaysTag},
		"relays ws":             {resign(set("relays", []string{"relays", "ws://r.example"})), ErrZapRelaysTag},
		"17 relays":             {resign(set("relays", append([]string{"relays"}, strings.Split(strings.Repeat("wss://r.example,", 17), ",")[:17]...))), ErrZapRelaysTag},
		"a control character":   {resign(func(e *nip01.Event) { e.Content = "\x01" }), ErrZapCanonical},
	}
	for name, c := range cases {
		if _, err := ParseZapRequest(&c.ev); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	// P3F13-1 (P3R13-MON-01): an amount is at most MaxZapMsat, the most a bolt11 a reader reads carries; one msat
	// past it, 2^63, 20 digits (P3F11-1), 21 and 4400 digits (refused by length) are not valid.
	most := resign(set("amount", []string{"amount", "922337203685477580"}))
	if z, err := ParseZapRequest(&most); err != nil || z.AmountMsat.Int64() != MaxZapMsat {
		t.Fatal(err)
	}
	for _, v := range []string{"922337203685477581", "9223372036854775807", "9223372036854775808", strings.Repeat("9", 20)} {
		past := resign(set("amount", []string{"amount", v}))
		if _, err := ParseZapRequest(&past); !errors.Is(err, ErrZapAmount) {
			t.Errorf("an amount of %s: %v", v, err)
		}
	}
	// A builder never signs one: Sign reads back what it wrote.
	if _, err := (&ZapRequest{Payee: pubOf(bobK), AmountMsat: big.NewInt(MaxZapMsat + 1), Relays: []string{"wss://relay.example.com"}}).Sign(sk(aliceK)); !errors.Is(err, ErrZapAmount) {
		t.Fatal("Sign wrote a request past MaxZapMsat", err)
	}
	for _, n := range []int{21, 4400} {
		long := resign(set("amount", []string{"amount", "1" + strings.Repeat("0", n-1)}))
		if _, err := ParseZapRequest(&long); !errors.Is(err, ErrZapAmount) {
			t.Fatalf("an amount of %d digits: %v", n, err)
		}
	}
}

func TestZapRelays(t *testing.T) {
	payee := []string{"wss://a.example", "wss://b.example"}
	got, err := ZapRelays(payee, []string{"wss://b.example", "wss://c.example"})
	if err != nil || strings.Join(got, ",") != "wss://a.example,wss://b.example,wss://c.example" {
		t.Fatal(got, err)
	}
	if _, err := ZapRelays(payee, strings.Split(strings.Repeat("wss://x.example/", 9), "/")[:0]); err != nil {
		t.Fatal(err)
	}
	nine := []string{}
	for i := 0; i < 9; i++ {
		nine = append(nine, "wss://p"+string(rune('a'+i))+".example")
	}
	if _, err := ZapRelays(payee, nine); !errors.Is(err, ErrZapRelays) {
		t.Fatal("9 of the payer's")
	}
	if _, err := ZapRelays(nine, nil); !errors.Is(err, ErrZapRelays) {
		t.Fatal("9 of the payee's")
	}
	if _, err := ZapRelays(payee, []string{"https://x.example"}); !errors.Is(err, ErrZapRelays) {
		t.Fatal("not wss")
	}
}

func TestCheckInvoiceAndReceived(t *testing.T) {
	zr := zapReq(t, nil, "")
	h, _ := DescriptionHash(&zr)
	server := &LNURLPay{MinSendable: big.NewInt(1000), MaxSendable: big.NewInt(1e9), AllowsNostr: true, NostrPubkey: pubOf(bobK)}
	paidHash, newHash := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	tried := func(h string) bool { return h == paidHash }
	inv := &Invoice{AmountMsat: big.NewInt(21000), DescriptionHash: h, Network: "lnbc", PaymentHash: newHash}
	if err := CheckInvoice(&zr, server, inv, "lnbc", tried); err != nil {
		t.Fatal(err)
	}
	if err := CheckInvoice(&zr, server, inv, "lnbc", nil); err != nil {
		t.Fatal("no books: nothing tried", err)
	}
	mod := func(f func(s *LNURLPay, i *Invoice)) error {
		s, i := *server, *inv
		f(&s, &i)
		return CheckInvoice(&zr, &s, &i, "lnbc", tried)
	}
	for name, c := range map[string]struct {
		f    func(s *LNURLPay, i *Invoice)
		want error
	}{
		"allowsNostr false":     {func(s *LNURLPay, _ *Invoice) { s.AllowsNostr = false }, ErrServerNostr},
		"no nostrPubkey":        {func(s *LNURLPay, _ *Invoice) { s.NostrPubkey = "" }, ErrServerNostr},
		"an amount 1 msat more": {func(_ *LNURLPay, i *Invoice) { i.AmountMsat = big.NewInt(21001) }, ErrInvoiceAmount},
		"an amount 1 msat less": {func(_ *LNURLPay, i *Invoice) { i.AmountMsat = big.NewInt(20999) }, ErrInvoiceAmount},
		"no amount":             {func(_ *LNURLPay, i *Invoice) { i.AmountMsat = nil }, ErrInvoiceAmount},
		"below minSendable":     {func(s *LNURLPay, _ *Invoice) { s.MinSendable = big.NewInt(21001) }, ErrInvoiceRange},
		"above maxSendable":     {func(s *LNURLPay, _ *Invoice) { s.MaxSendable = big.NewInt(20999) }, ErrInvoiceRange},
		"another description":   {func(_ *LNURLPay, i *Invoice) { i.DescriptionHash[0] ^= 1 }, ErrInvoiceHash},
		"another network":       {func(_ *LNURLPay, i *Invoice) { i.Network = "lntb" }, ErrInvoiceNetwork},
		// P3F10-4 (P3R10-UX-01): p is the payee's key (NIP-57's recipient); the payer never compares it with the
		// server's key, which only the reader's signer check uses.
		"p is not the server's key: paid": {func(s *LNURLPay, _ *Invoice) { s.NostrPubkey = pubOf(0x5E) }, nil},
		// P3F9-2 (P3R9-ATT-01): a payment hash already paid or tried for any zap request is never paid again.
		"a payment hash already tried": {func(_ *LNURLPay, i *Invoice) { i.PaymentHash = paidHash }, ErrInvoicePaymentHash},
		"no payment hash":              {func(_ *LNURLPay, i *Invoice) { i.PaymentHash = "" }, ErrInvoicePaymentHash},
		"an upper-case payment hash":   {func(_ *LNURLPay, i *Invoice) { i.PaymentHash = strings.ToUpper(newHash) }, ErrInvoicePaymentHash},
	} {
		if err := mod(c.f); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	// At the bounds exactly: paid.
	if err := mod(func(s *LNURLPay, _ *Invoice) { s.MinSendable, s.MaxSendable = big.NewInt(21000), big.NewInt(21000) }); err != nil {
		t.Fatal(err)
	}
	// Received: the payee's wallet confirms; a description hash over a non-canonical form never matches.
	ph := sha256.Sum256([]byte("preimage"))
	n := big.NewInt
	if _, _, err := Received(&zr, &Settled{AmountMsat: n(21000), ReceivedMsat: n(21000), DescriptionHash: h}); !errors.Is(err, ErrPaymentHash) {
		t.Fatal("P3F-4: a payment without its hash never counts", err)
	}
	if _, x, err := Received(&zr, &Settled{PaymentHash: ph, AmountMsat: n(21000), ReceivedMsat: n(21000), DescriptionHash: h}); err != nil || x.Sign() != 0 {
		t.Fatal(x, err)
	}
	pretty, _ := json.MarshalIndent(zr, "", " ")
	if _, _, err := Received(&zr, &Settled{PaymentHash: ph, AmountMsat: n(21000), ReceivedMsat: n(21000), DescriptionHash: sha256.Sum256(pretty)}); !errors.Is(err, ErrInvoiceHash) {
		t.Fatal(err)
	}
	if _, _, err := Received(&zr, &Settled{PaymentHash: ph, AmountMsat: n(1), ReceivedMsat: n(21000), DescriptionHash: h}); !errors.Is(err, ErrInvoiceAmount) {
		t.Fatal(err)
	}
	forged := zr
	forged.Sig = strings.Repeat("1", 128)
	if _, _, err := Received(&forged, &Settled{PaymentHash: ph, AmountMsat: n(21000), ReceivedMsat: n(21000), DescriptionHash: h}); !errors.Is(err, ErrZapRequest) {
		t.Fatal(err)
	}
	// P3R2-MON-05: an overpaid invoice counts at the request's amount, the excess returned for refund; one received
	// short, or with no received amount, never counts (boundary ±1).
	if _, x, err := Received(&zr, &Settled{PaymentHash: ph, AmountMsat: n(21000), ReceivedMsat: n(21001), DescriptionHash: h}); err != nil || x.Int64() != 1 {
		t.Fatal(x, err)
	}
	for _, r := range []*big.Int{n(20999), nil} {
		if _, _, err := Received(&zr, &Settled{PaymentHash: ph, AmountMsat: n(21000), ReceivedMsat: r, DescriptionHash: h}); !errors.Is(err, ErrReceivedAmount) {
			t.Fatal(r, err)
		}
	}
}

// P3F11-5 (P3R11-AUD-02): a payout pays the first lightning destination of the payee's announcement version and
// only it; when that one is down the payout is held, never paid at a later destination, so every reader learns the
// one server key the payer used. Attack: a payee (or a server outage) steering a payout to a destination whose key a
// rig never looks up.
func TestPayoutDestination(t *testing.T) {
	pay := &snp03.Pay{PubKey: pubOf(bobK), Destinations: []snp03.Destination{
		{Method: "onchain", Destination: "x"}, {Method: snp03.Lightning, Destination: "first@b.example"}, {Method: snp03.Lightning, Destination: "bob@b.example"},
	}}
	if d, ok := PayoutDestination(pubOf(bobK), pay); !ok || d != "first@b.example" {
		t.Fatal(d)
	}
	if _, ok := PayoutDestination(pubOf(aliceK), pay); ok {
		t.Fatal("an announcement signed by another key redirects nothing")
	}
	onchain := *pay
	onchain.Destinations = pay.Destinations[:1]
	if _, ok := PayoutDestination(pubOf(bobK), &onchain); ok {
		t.Fatal("no lightning destination: held")
	}
	if _, ok := PayoutDestination(pubOf(bobK), nil); ok {
		t.Fatal("none: held")
	}
}

// P3F7-2 (P3R7-ATT-02): the payer calls only an https callback; an http one (an on-path attacker's invoice) or one
// that is not a plain URL is never called.
func TestCheckCallback(t *testing.T) {
	for cb, ok := range map[string]bool{
		"https://ln.example/cb": true, "https://ln.example/cb?x=1": true, "http://ln.example/cb": false, "HTTPS://ln.example/": false,
		"https://u@ln.example/": false, "https:///cb": false, "//ln.example/": false, "https://ln.example/\x00": false, "": false,
		"https://ln.example\\@evil.example/": false, "https://ln.example/é": false, "javascript:alert(1)": false,
	} {
		if err := CheckCallback(cb); (err == nil) != ok {
			t.Errorf("%q: %v, want usable %v", cb, err, ok)
		}
	}
}

func FuzzCheckCallback(f *testing.F) {
	f.Add("https://ln.example/cb")
	f.Fuzz(func(t *testing.T, cb string) {
		if CheckCallback(cb) == nil && (!strings.HasPrefix(cb, "https://") || strings.ContainsAny(cb, " \\")) {
			t.Fatalf("%q usable", cb)
		}
	})
}
