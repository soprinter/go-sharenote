package snp09

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/soprinter/go-sharenote/v2/snp01"
)

const origin = "https://api.example"

var now = time.Unix(1731000000, 0)

func TestParsePriceEdges(t *testing.T) {
	two := "g=sha256d;z=12z00;epoch=7;until=10;period=3600;max=16 , g=scrypt;z=4z00;epoch=7;until=10;period=3600;max=16"
	o, err := ParsePrice(two)
	if err != nil || len(o.Prices) != 2 {
		t.Fatal(o, err)
	}
	if p, ok := o.Price("scrypt"); !ok || p.ZBit.String() != "4z00" {
		t.Fatal(p)
	}
	if _, ok := o.Price("blake3"); ok {
		t.Fatal("unpriced")
	}
	// Repeated header lines combine; whitespace around ',' and ';' is ignored; unknown keys ignored; any order.
	o2, err := ParsePrice("max=16 ;\tperiod=3600; until=10; foo=bar; epoch=7; z=12z00; g=sha256d", " g=scrypt;z=4z00;epoch=7;until=10;period=3600;max=16;size=256")
	if err != nil || o2.String() != o.String() {
		t.Fatal(o2.String(), err)
	}
	// Optional fields.
	o3, err := ParsePrice("g=sha256d;z=12z00;epoch=4294967295;until=10;period=1;max=16;size=4096;keyed=1;session=600")
	if err != nil || !o3.Keyed || o3.Session != 600 || o3.Size != 4096 || o3.Epoch != 1<<32-1 {
		t.Fatal(o3, err)
	}
	if back, err := ParsePrice(o3.String()); err != nil || back.String() != o3.String() {
		t.Fatal(back, err)
	}
	ok := "g=sha256d;z=12z00;epoch=7;until=10;period=3600;max=16"
	bad := map[string]error{
		"":              ErrPriceField,
		"g=sha256d":     ErrPriceField,
		ok + ";max=17":  ErrPriceSyntax,
		ok + ";novalue": ErrPriceSyntax,
		ok + ";=1":      ErrPriceSyntax,
		strings.Replace(ok, "max=16", "max=15", 1):            ErrPriceField,
		strings.Replace(ok, "max=16", "max=016", 1):           ErrPriceField,
		strings.Replace(ok, "period=3600", "period=0", 1):     ErrPriceField,
		strings.Replace(ok, "epoch=7", "epoch=4294967296", 1): ErrPriceField,
		strings.Replace(ok, "epoch=7", "epoch=-7", 1):         ErrPriceField,
		strings.Replace(ok, "epoch=7", "epoch=+7", 1):         ErrPriceField,
		strings.Replace(ok, "z=12z00", "z=12Z00", 1):          ErrPriceField,
		ok + ";size=255":  ErrPriceField,
		ok + ";keyed=0":   ErrPriceField,
		ok + ";session=0": ErrPriceField,
		// session below 2^32; every other number at most 2^53 − 1; no leading zeros; any length refused, not parsed.
		ok + ";session=4294967296":                                       ErrPriceField,
		ok + ";session=18446744073709551616":                             ErrPriceField,
		ok + ";session=060":                                              ErrPriceField,
		ok + ";session=" + strings.Repeat("9", 40):                       ErrPriceField,
		ok + ";size=9007199254740992":                                    ErrPriceField,
		strings.Replace(ok, "max=16", "max=9007199254740992", 1):         ErrPriceField,
		strings.Replace(ok, "until=10", "until=9007199254740992", 1):     ErrPriceField,
		strings.Replace(ok, "period=3600", "period=9007199254740992", 1): ErrPriceField,
		strings.Replace(ok, "g=sha256d", "g=SHA256D", 1):                 ErrPriceField,
		ok + "," + ok: ErrPriceTwice,
		ok + ",g=scrypt;z=4z00;until=10;period=3600;max=16":                                                ErrPriceField,
		ok + "," + strings.Replace(strings.Replace(ok, "g=sha256d", "g=scrypt", 1), "max=16", "max=17", 1): ErrPriceDisagree,
		ok + "," + strings.Replace(ok, "g=sha256d", "g=scrypt", 1) + ";keyed=1":                            ErrPriceDisagree,
		strings.Replace(ok, "g=sha256d", "g=sha256d-aux", 1):                                               ErrPriceAuxSize,
		strings.Replace(ok, "g=sha256d", "g=scrypt-aux", 1) + ";size=2047":                                 ErrPriceAuxSize,
	}
	for h, want := range bad {
		if _, err := ParsePrice(h); !errors.Is(err, want) {
			t.Errorf("%q: %v, want %v", h, err, want)
		}
	}
	// The largest of each number is accepted.
	big, err := ParsePrice(strings.NewReplacer("until=10", "until=9007199254740991", "period=3600", "period=9007199254740991", "max=16", "max=9007199254740991").Replace(ok) + ";size=9007199254740991;session=4294967295")
	if err != nil || big.Until != MaxNumber || big.Period != MaxNumber || big.Max != MaxNumber || big.Size != MaxNumber || big.Session != MaxSession {
		t.Fatal(big, err)
	}
	// Validate holds an offer built in code to the same bounds.
	for name, mut := range map[string]func(*Offer){
		"until":   func(o *Offer) { o.Until = MaxNumber + 1 },
		"period":  func(o *Offer) { o.Period = MaxNumber + 1 },
		"max":     func(o *Offer) { o.Max = MaxNumber + 1 },
		"size":    func(o *Offer) { o.Size = MaxNumber + 1 },
		"session": func(o *Offer) { o.Session = MaxSession + 1 },
	} {
		o := big
		if err := o.Validate(); err != nil {
			t.Fatal(err)
		}
		mut(&o)
		if err := o.Validate(); !errors.Is(err, ErrPriceField) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Empty parameters are skipped (RFC 9110 §5.6.6), unknown keys ignored even when repeated.
	if o4, err := ParsePrice(strings.Replace(ok, ";z=12z00", ";; z=12z00 ; ;", 1) + ";;x=1;x=2"); err != nil || o4.String() != ok {
		t.Fatal(o4, err)
	}
	if _, err := ParsePrice(strings.Replace(ok, "g=sha256d", "g=scrypt-aux", 1) + ";size=2048"); err != nil {
		t.Fatal("-aux with size 2048:", err)
	}
}

func TestOrigin(t *testing.T) {
	for in, want := range map[string]string{
		"https://api.example":         "https://api.example",
		"HTTPS://API.Example:443/x?y": "https://api.example",
		"https://api.example:8443/":   "https://api.example:8443",
		"https://api.example:0443":    "https://api.example",
		"https://api.example:/x":      "https://api.example",
		"https://api.example#frag":    "https://api.example",
		"https://api.example?q=a@b":   "https://api.example",
		"https://bücher.example/":     "https://xn--bcher-kva.example",
		// UTS #46, non-transitional: ß and ς are kept, full-width dots and compatibility forms are mapped.
		"https://BÜCHER.Example":        "https://xn--bcher-kva.example",
		"https://faß.de":                "https://xn--fa-hia.de",
		"https://aẞb.example":           "https://assb.example", // Unicode 15.0 maps U+1E9E to "ss"
		"https://例え.テスト":                "https://xn--r8jz45g.xn--zckzah",
		"https://ПРИМЕР.рф:8443":        "https://xn--e1afmkfd.xn--p1ai:8443",
		"https://a．example":             "https://a.example",
		"https://ﬁ.example":             "https://fi.example",
		"https://xn--bcher-kva.example": "https://xn--bcher-kva.example",
		"https://1.example":             "https://1.example",
		"https://example.0x7g":          "https://example.0x7g",
	} {
		if got, err := Origin(in); err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", in, got, err, want)
		}
	}
	// URLs that are not payable, and hosts the pinned UTS #46 processing refuses (internal/uts46 tests every rule).
	for _, in := range []string{"ftp://x.example", "http://api.example", "/relative", "https://", "https:api.example",
		"https:/api.example", "httpſ://api.example", "HTTPſ://api.example", "mailto:a@b", "::", "https://#x", "https://:443",
		"https://127.0.0.1", "https://127.0.0.1:8080", "https://127.1", "https://0x7f.1", "https://0X7F.1",
		"https://2130706433", "https://a.0x", "https://a.0x7F", "https://１２７.０.０.１", "https://[::1]",
		"https://[2001:db8::1]:443/", "https://[v1.x]", "https://user@api.example", "https://user:pw@api.example",
		"https://@api.example", "https://b%C3%BCcher.example", "https://api%2eexample", "https://api.example\\x",
		"https://api.example\tx", "https://api .example", "https://api.example/a b", "https://api.example\n",
		"https://api.example\u00a0", "https://api.example/\u3000", "https://api.example:65536",
		"https://api.example:-1", "https://api.example:+443", "https://api.example:1bb", "https://a:b:443",
		"https://under_score.example", "https://-lead.example", "https://ab--cd.example", "https://☃.example",
		"https://xn--n3h.example", "https://a..b", "https://api.example./", "https://api.example.:443",
		"https://\U0002EBF0.example", "https://xn--8g0n.example", "https://\U000105C0.example",
		"https://" + strings.Repeat("a", 64) + ".example"} {
		if got, err := Origin(in); !errors.Is(err, ErrOrigin) {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
}

func TestPaymentHeader(t *testing.T) {
	recs := [][]byte{{0xab}, {0x01, 0x02}}
	h := FormatPayment(recs)
	if h != "ab,0102" {
		t.Fatal(h)
	}
	if got := ParsePayment(" ab , 0102", "", "ff"); len(got) != 3 || got[0] != "ab" || got[2] != "ff" {
		t.Fatal(got)
	}
}

// fixture mines notes for the service credited to sk's key.
type fixture struct {
	sk, pk string
	id     [32]byte
	ver    *Verifier
	spent  *memSpent
	offer  Offer
}

func newFixture(t *testing.T, keyed bool) *fixture {
	f := &fixture{sk: nostr.GeneratePrivateKey(), spent: &memSpent{}}
	var err error
	if f.pk, err = nostr.GetPublicKey(f.sk); err != nil {
		t.Fatal(err)
	}
	if _, err = hex.Decode(f.id[:], []byte(f.pk)); err != nil {
		t.Fatal(err)
	}
	f.ver = &Verifier{Origin: origin, Spent: f.spent}
	o, err := ParsePrice("g=sha256d;z=4z00;epoch=7;until=1731003600;period=3600;max=16")
	if err != nil {
		t.Fatal(err)
	}
	o.Keyed = keyed
	f.offer = o
	return f
}

var nonce atomic.Uint64

func (f *fixture) note(t *testing.T, z uint8, epoch uint32) []byte {
	b := Binding(origin, epoch)
	rec, err := snp01.Mine(context.Background(), snp01.Record{Algorithm: "sha256d", Identity: f.id, ZBit: snp01.ZBit{Z: z}, Binding: b[:]}, nonce.Add(1<<24))
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func (f *fixture) pay(c *Call) error {
	_, err := f.ver.Pay(context.Background(), &f.offer, Window{Epoch: 7, Accepting: true}, c, now)
	return err
}

func hexes(recs ...[]byte) []string {
	out := make([]string, len(recs))
	for i, r := range recs {
		out[i] = hex.EncodeToString(r)
	}
	return out
}

func reason(err error) string {
	var r *Refusal
	if errors.As(err, &r) {
		return fmt.Sprintf("%s/%d", r.Reason, r.Check)
	}
	return fmt.Sprint(err)
}

func TestKeyed(t *testing.T) {
	f := newFixture(t, true)
	a, b := f.note(t, 3, 7), f.note(t, 3, 7)
	req := AuthRequest{Origin: origin, Target: "/v1/call?q=1", Method: "POST", Body: []byte(`{"x":1}`)}
	auth, err := BuildAuth(f.sk, req, [][]byte{a, b}, now)
	if err != nil {
		t.Fatal(err)
	}
	call := func(auth string, recs ...[]byte) *Call {
		return &Call{Notes: hexes(recs...), Auth: auth, Target: req.Target, Method: req.Method, Body: req.Body}
	}
	// Each invalid proof is refused with `caller`, and spends nothing.
	other := nostr.GeneratePrivateKey()
	byOther, _ := BuildAuth(other, req, [][]byte{a, b}, now)
	reordered, _ := BuildAuth(f.sk, req, [][]byte{b, a}, now)
	wrongTarget, _ := BuildAuth(f.sk, AuthRequest{Origin: origin, Target: "/v1/other", Method: "POST", Body: req.Body}, [][]byte{a, b}, now)
	wrongOrigin, _ := BuildAuth(f.sk, AuthRequest{Origin: "https://evil.example", Target: req.Target, Method: "POST", Body: req.Body}, [][]byte{a, b}, now)
	wrongBody, _ := BuildAuth(f.sk, AuthRequest{Origin: origin, Target: req.Target, Method: "POST", Body: []byte("{}")}, [][]byte{a, b}, now)
	stale, _ := BuildAuth(f.sk, req, [][]byte{a, b}, now.Add(-2*time.Minute))
	getMethod, _ := BuildAuth(f.sk, AuthRequest{Origin: origin, Target: req.Target, Method: "GET", Body: req.Body}, [][]byte{a, b}, now)
	for name, au := range map[string]string{"absent": "", "garbage": "!!", "with scheme": "Nostr " + auth, "another signer": byOther,
		"notes in another order": reordered, "another target": wrongTarget, "another origin": wrongOrigin, "another body": wrongBody,
		"outside the window": stale, "another method": getMethod} {
		if err := f.pay(call(au, a, b)); reason(err) != "caller/9" {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Notes of two identities cannot be keyed.
	g := newFixture(t, true)
	c := g.note(t, 3, 7)
	mixed, _ := BuildAuth(f.sk, req, [][]byte{a, c}, now)
	if err := f.pay(call(mixed, a, c)); reason(err) != "caller/9" {
		t.Fatal(err)
	}
	if err := f.pay(call(auth, a, b)); err != nil {
		t.Fatal(err)
	}
	// Without a body there is no payload tag to require.
	d, e := f.note(t, 4, 7), f.note(t, 4, 6)
	nb := AuthRequest{Origin: origin, Target: "/x", Method: "GET"}
	au, _ := BuildAuth(f.sk, nb, [][]byte{d}, now)
	if err := f.pay(&Call{Notes: hexes(d), Auth: au, Target: "/x", Method: "GET"}); err != nil {
		t.Fatal(err)
	}
	// A tag-less proof: sharenote missing.
	ev, _ := (func() (nostr.Event, error) {
		ev := nostr.Event{Kind: 27235, CreatedAt: nostr.Timestamp(now.Unix()), Tags: nostr.Tags{{"u", origin + "/x"}, {"method", "GET"}}}
		return ev, ev.Sign(f.sk)
	})()
	if _, err := VerifyAuth(encodeEvent(&ev), nb, [][]byte{e}, now); !errors.Is(err, ErrAuthSharenote) {
		t.Fatal(err)
	}
}

func TestChecks(t *testing.T) {
	f := newFixture(t, false)
	n4 := f.note(t, 4, 7)
	n3a, n3b := f.note(t, 3, 7), f.note(t, 3, 6) // previous epoch accepted
	if err := f.pay(&Call{Notes: hexes(n3a, n3b)}); err != nil {
		t.Fatal(err)
	}
	if err := f.pay(&Call{Notes: hexes(n3a)}); reason(err) != "spent/7" {
		t.Fatal(err)
	}
	cases := map[string]struct {
		notes []string
		want  string
	}{
		"uppercase hex": {[]string{strings.ToUpper(hex.EncodeToString(n4))}, "proof/3"},
		"odd hex":       {[]string{hex.EncodeToString(n4)[1:]}, "proof/3"},
		"unknown algorithm": {hexes(func() []byte {
			r := snp01.Record{Algorithm: "blake3", Identity: f.id, ZBit: snp01.ZBit{Z: 4}}
			b, _ := r.MarshalBinary()
			return b
		}()), "proof/3"},
		"epoch 8 (next)": {hexes(f.note(t, 4, 8)), "binding/4"},
		"epoch 5":        {hexes(f.note(t, 4, 5)), "binding/4"},
		"duplicate":      {hexes(n4, n4), "duplicate/6"},
		"two algorithms": {hexes(n4, func() []byte {
			b := Binding(origin, 7)
			r, _ := snp01.Mine(context.Background(), snp01.Record{Algorithm: "scrypt", Identity: f.id, ZBit: snp01.ZBit{Z: 1}, Binding: b[:]}, 0)
			return r
		}()), "algorithm/5"},
		"one 3z00 below 4z00": {hexes(f.note(t, 3, 7)), "amount/8"},
		"17 notes":            {make([]string, 17), "count/1"},
		"over size":           {[]string{strings.Repeat("a", 513)}, "size/2"},
	}
	for name, c := range cases {
		if err := f.pay(&Call{Notes: c.notes}); reason(err) != c.want {
			t.Errorf("%s: %v, want %s", name, err, c.want)
		}
	}
	// A call without notes is unpaid, not refused.
	if _, err := f.ver.Pay(context.Background(), &f.offer, Window{Epoch: 7, Accepting: true}, &Call{}, now); !errors.Is(err, ErrUnpaid) {
		t.Fatal(err)
	}
	var r *Refusal
	if errors.As(ErrUnpaid, &r) {
		t.Fatal("unpaid is not a refusal")
	}
	// Recovering: nothing is accepted, refused at check 4 — checks 1–3 answer first.
	recovering := func(notes []string) string {
		_, err := f.ver.Pay(context.Background(), &f.offer, Window{Epoch: 9}, &Call{Notes: notes}, now)
		return reason(err)
	}
	for want, notes := range map[string][]string{
		"binding/4": hexes(n4),
		"count/1":   slices.Repeat(hexes(n4), int(f.offer.Max)+1),
		"size/2":    {strings.Repeat("00", int(f.offer.Size)+1)},
		"proof/3":   {"zz"},
	} {
		if got := recovering(notes); got != want {
			t.Errorf("recovering: %s, want %s", got, want)
		}
	}
	// Epoch 0 has no previous epoch.
	z := newFixture(t, false)
	z.offer.Epoch = 0
	if _, err := z.ver.Pay(context.Background(), &z.offer, Window{Epoch: 0, Accepting: true}, &Call{Notes: hexes(z.note(t, 4, 0))}, now); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(f.pay(&Call{Notes: hexes(n3a)}), &Refusal{Reason: ReasonSpent}) || (&Refusal{Reason: "x", Err: errors.New("y")}).Error() == "" {
		t.Fatal("errors.Is by reason")
	}
}

// TestCheck10 forges the lighter note of a payment: the heavier, checked first, is recorded; nothing else is.
func TestCheck10(t *testing.T) {
	f := newFixture(t, false)
	good := f.note(t, 4, 7)
	b := Binding(origin, 7)
	forged := snp01.Record{Algorithm: "sha256d", Identity: f.id, ZBit: snp01.ZBit{Z: 30}, Binding: b[:], Nonce: []byte{0}}
	fb, _ := forged.MarshalBinary()
	light := f.note(t, 2, 7)
	// forged (30z00) is heaviest and fails first: nothing recorded.
	if err := f.pay(&Call{Notes: hexes(good, fb)}); reason(err) != "proof/10" {
		t.Fatal(err)
	}
	if err := f.pay(&Call{Notes: hexes(good)}); err != nil {
		t.Fatal("good was not recorded:", err)
	}
	// A forged light note behind a heavier genuine one: the genuine one is recorded.
	g2 := f.note(t, 5, 7)
	forgedLight := snp01.Record{Algorithm: "sha256d", Identity: f.id, ZBit: snp01.ZBit{Z: 2}, Binding: b[:], Nonce: []byte{0}}
	flb, _ := forgedLight.MarshalBinary()
	if _, err := snp01.Verify(flb); err == nil {
		t.Skip("the fixed nonce happens to clear 2z00")
	}
	if err := f.pay(&Call{Notes: hexes(flb, g2, light)}); reason(err) != "proof/10" {
		t.Fatal(err)
	}
	if err := f.pay(&Call{Notes: hexes(g2)}); reason(err) != "spent/7" {
		t.Fatal("the note whose work passed is recorded:", err)
	}
	if err := f.pay(&Call{Notes: hexes(light, f.note(t, 3, 7), f.note(t, 3, 7))}); err != nil {
		t.Fatal("light was not recorded (ties in header order, it came after the forged one):", err)
	}
}

// TestConcurrentSpend: two calls racing with the same note — exactly one is served.
func TestConcurrentSpend(t *testing.T) {
	f := newFixture(t, false)
	n := f.note(t, 4, 7)
	var wg sync.WaitGroup
	var served atomic.Int32
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if f.pay(&Call{Notes: hexes(n)}) == nil {
				served.Add(1)
			}
		}()
	}
	wg.Wait()
	if served.Load() != 1 {
		t.Fatal(served.Load())
	}
}

type memSessions struct{ tokens map[string]time.Time }

func (m *memSessions) Valid(_ context.Context, tok string, now time.Time) (bool, error) {
	exp, ok := m.tokens[tok]
	return ok && now.Before(exp), nil
}

func (m *memSessions) Issue(_ context.Context, now time.Time, d time.Duration) (string, error) {
	tok := fmt.Sprintf("tok%d", len(m.tokens))
	m.tokens[tok] = now.Add(d)
	return tok, nil
}

func TestSessions(t *testing.T) {
	f := newFixture(t, false)
	f.offer.Session = 600
	s := &memSessions{tokens: map[string]time.Time{}}
	w := Window{Epoch: 7, Accepting: true}
	ctx := context.Background()
	if _, err := f.ver.Charge(ctx, &f.offer, w, &Call{}, "", s, now); reason(err) != "session/0" {
		t.Fatal(err)
	}
	ch, err := f.ver.Charge(ctx, &f.offer, w, &Call{Notes: hexes(f.note(t, 4, 7))}, "", s, now)
	if err != nil || !ValidToken(ch.Session) || ch.Payment == nil {
		t.Fatal(ch, err)
	}
	// A valid token covers the call; its notes are ignored, not spent.
	n := f.note(t, 4, 7)
	if ch2, err := f.ver.Charge(ctx, &f.offer, w, &Call{Notes: hexes(n)}, ch.Session, s, now.Add(time.Minute)); err != nil || !ch2.Covered {
		t.Fatal(err)
	}
	// Expired: the notes go through the checks (and n is unspent).
	if ch3, err := f.ver.Charge(ctx, &f.offer, w, &Call{Notes: hexes(n)}, ch.Session, s, now.Add(11*time.Minute)); err != nil || ch3.Session == "" {
		t.Fatal(err)
	}
	if _, err := f.ver.Charge(ctx, &f.offer, w, &Call{}, "unknown", s, now); reason(err) != "session/0" {
		t.Fatal(err)
	}
	// The longest session is issued for exactly that long; one above it is refused before anything is spent.
	f.offer.Session = MaxSession
	if ch, err := f.ver.Charge(ctx, &f.offer, w, &Call{Notes: hexes(f.note(t, 4, 7))}, "", s, now); err != nil || !s.tokens[ch.Session].Equal(now.Add(MaxSession*time.Second)) || s.tokens[ch.Session].Sub(now) != MaxSession*time.Second {
		t.Fatal(ch, err)
	}
	f.offer.Session = MaxSession + 1
	if _, err := f.ver.Charge(ctx, &f.offer, w, &Call{Notes: hexes(f.note(t, 4, 7))}, "", s, now); !errors.Is(err, ErrPriceField) {
		t.Fatal(err)
	}
	// Without session the call is Pay.
	f.offer.Session = 0
	if ch, err := f.ver.Charge(ctx, &f.offer, w, &Call{Notes: hexes(f.note(t, 4, 7))}, "", nil, now); err != nil || ch.Payment == nil {
		t.Fatal(err)
	}
	for s, ok := range map[string]bool{"a": true, "": false, "a b": false, "é": false} {
		if ValidToken(s) != ok {
			t.Errorf("%q", s)
		}
	}
}

func TestEpochs(t *testing.T) {
	e := &Epochs{Schedule: Schedule{E0: 1731000000 - 7*3600, Period: 3600}}
	w, err := e.Window(now)
	if err != nil || w.Epoch != 7 || w.Until != 1731003600 || !w.Accepting {
		t.Fatal(w, err)
	}
	// The clock steps back: the epoch holds.
	if w, _ := e.Window(now.Add(-2 * time.Hour)); w.Epoch != 7 || e.Highest != 7 {
		t.Fatal(w)
	}
	if w, _ := e.Window(now.Add(time.Hour)); w.Epoch != 8 {
		t.Fatal(w)
	}
	// Spent entries may be lost while 8 was the highest: refuse until epoch 10, advertising 10.
	e.Recover(8)
	w, _ = e.Window(now.Add(time.Hour))
	if w.Accepting || w.Epoch != 10 || w.Until != uint64(e.E0+11*3600) {
		t.Fatal(w)
	}
	if w, _ := e.Window(now.Add(3 * time.Hour)); !w.Accepting || w.Epoch != 10 {
		t.Fatal(w)
	}
	e.Recover(1) // an older loss never lowers the floor
	if e.Floor != 10 {
		t.Fatal(e.Floor)
	}
	if (Schedule{E0: 100, Period: 10}).At(time.Unix(50, 0)) != 0 {
		t.Fatal("before E0")
	}
	if _, err := (&Epochs{}).Window(now); !errors.Is(err, ErrEpochSchedule) {
		t.Fatal(err)
	}
	if !Droppable(5, 7) || Droppable(5, 6) {
		t.Fatal("droppable")
	}
}

// TestSchedule: a schedule is valid iff E0 ≥ 0, Period ≥ 1 and E0 + 2^32·Period ≤ MaxNumber; the last epoch of a valid
// one ends at most at MaxNumber, and an invalid one yields epoch 0, until 0 and ErrEpochSchedule.
func TestSchedule(t *testing.T) {
	const maxPeriod = 1<<21 - 1 // the largest period with E0 below 2^32
	for _, c := range []struct {
		s    Schedule
		last uint64 // Until(2^32 − 1); 0 when invalid
	}{
		{Schedule{E0: 0, Period: 1}, 1 << 32},
		{Schedule{E0: 1731000000, Period: 3600}, 1731000000 + 3600<<32},
		{Schedule{E0: 0, Period: maxPeriod}, maxPeriod << 32},
		{Schedule{E0: 1<<32 - 1, Period: maxPeriod}, MaxNumber}, // the last epoch ends exactly at the bound
		{Schedule{E0: MaxNumber - 1<<32, Period: 1}, MaxNumber}, // the largest E0
		{Schedule{E0: 1 << 32, Period: maxPeriod}, 0},           // one past, by E0
		{Schedule{E0: 1<<32 - 1, Period: maxPeriod + 1}, 0},     // one past, by Period
		{Schedule{E0: MaxNumber - 1<<32 + 1, Period: 1}, 0},
		{Schedule{E0: MaxNumber, Period: 1}, 0},
		{Schedule{E0: math.MaxInt64, Period: 1}, 0},
		{Schedule{E0: -1, Period: 3600}, 0},
		{Schedule{E0: math.MinInt64, Period: 3600}, 0},
		{Schedule{E0: 0, Period: 0}, 0},
		{Schedule{E0: 0, Period: -1}, 0},
		{Schedule{E0: 0, Period: MaxNumber}, 0},
		{Schedule{E0: 0, Period: math.MaxInt64}, 0},
		{Schedule{E0: math.MaxInt64, Period: math.MaxInt64}, 0},
	} {
		err := c.s.Validate()
		if (err == nil) != (c.last != 0) || (err != nil && !errors.Is(err, ErrEpochSchedule)) {
			t.Errorf("%+v: Validate %v", c.s, err)
		}
		if got := c.s.Until(math.MaxUint32); got != c.last {
			t.Errorf("%+v: Until(2^32 − 1) = %d, want %d", c.s, got, c.last)
		}
		if c.last == 0 {
			if c.s.Until(0) != 0 || c.s.At(now) != 0 {
				t.Errorf("%+v: invalid schedule yields an epoch", c.s)
			}
			e := &Epochs{Schedule: c.s, Highest: 3, Floor: 5}
			if w, err := e.Window(now); !errors.Is(err, ErrEpochSchedule) || w != (Window{}) || e.Highest != 3 {
				t.Errorf("%+v: Window %+v %v", c.s, w, err)
			}
			continue
		}
		if c.s.Until(0) != uint64(c.s.E0+c.s.Period) {
			t.Errorf("%+v: Until(0)", c.s)
		}
	}
	// At: 0 before E0 (even at the earliest time), capped at 2^32 − 1.
	s := Schedule{E0: 1000, Period: 10}
	if s.At(time.Unix(math.MinInt64, 0)) != 0 || s.At(time.Unix(999, 0)) != 0 || s.At(time.Unix(1000, 0)) != 0 ||
		s.At(time.Unix(1019, 0)) != 1 || s.At(time.Unix(math.MaxInt64, 0)) != math.MaxUint32 {
		t.Fatal("At")
	}
	// A recovery to the last epoch advertises an until that is still a valid price number.
	e := &Epochs{Schedule: Schedule{E0: 1<<32 - 1, Period: maxPeriod}}
	e.Recover(math.MaxUint32)
	w, err := e.Window(now)
	if err != nil || w.Accepting || w.Epoch != math.MaxUint32 || w.Until != MaxNumber {
		t.Fatal(w, err)
	}
	o := Offer{Prices: []Price{{Algorithm: "sha256d", ZBit: snp01.ZBit{Z: 12}}},
		Service: Service{Epoch: w.Epoch, Until: w.Until, Period: uint64(e.Period), Max: MinMax, Size: DefaultSize}}
	if err := o.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestMCP(t *testing.T) {
	o, _ := ParsePrice("g=sha256d;z=20z00;epoch=7;until=1731003600;period=3600;max=16;keyed=1")
	e := NewMCPError(origin, &o, "")
	b, _ := json.Marshal(e)
	want := `{"code":402,"message":"Payment Required","data":{"origin":"https://api.example","prices":[{"g":"sha256d","z":"20z00","epoch":7,"until":1731003600,"period":3600,"max":16}]}}`
	if string(b) != want {
		t.Fatalf("%s\n%s", b, want)
	}
	_, back, err := ParseMCPError(b)
	if err != nil || back.Keyed || back.String() != "g=sha256d;z=20z00;epoch=7;until=1731003600;period=3600;max=16" {
		t.Fatal(back, err)
	}
	aux, _ := ParsePrice("g=scrypt-aux;z=20z00;epoch=7;until=1;period=3600;max=16;size=4096")
	b, _ = json.Marshal(NewMCPError(origin, &aux, ReasonSpent))
	if !strings.Contains(string(b), `"size":4096`) || !strings.Contains(string(b), `"error":"spent"`) {
		t.Fatal(string(b))
	}
	if _, back, err := ParseMCPError(b); err != nil || back.Size != 4096 {
		t.Fatal(err)
	}
	for _, bad := range []string{`{}`, `{"code":402,"data":{"prices":[]}}`, `{"code":402,"data":{"prices":[{"g":"sha256d","z":"x"}]}}`, `x`,
		`{"code":402,"data":{"origin":"https://api.example","prices":[{"g":"sha256d","z":"12z00","epoch":7,"until":9007199254740992,"period":3600,"max":16}]}}`} {
		if _, _, err := ParseMCPError([]byte(bad)); err == nil {
			t.Errorf("%s parsed", bad)
		}
	}
	if o, err := ClientOrigin(origin, origin); err != nil || o != origin {
		t.Fatal(err)
	}
	if _, err := ClientOrigin("", origin); !errors.Is(err, ErrNoOrigin) {
		t.Fatal(err)
	}
	if _, err := ClientOrigin(origin, "https://evil.example"); !errors.Is(err, ErrOriginMismatch) {
		t.Fatal(err)
	}
}
