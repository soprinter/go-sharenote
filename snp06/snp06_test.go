package snp06

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/soprinter/go-sharenote/v2/internal/vectors"
	"github.com/soprinter/go-sharenote/v2/snp01"
)

type vecFile struct {
	Announcement nostr.Event
	Order        Order
	Cost         struct {
		Amount int64
		Unit   string
	}
	Delivered []struct {
		Record, H string
		Passes    bool
	}
	Rejected []struct {
		Case   string
		Check  int
		Record string
		Passes bool
	}
	OrderBodies []struct {
		Case, Body string
		Valid      bool
	} `json:"order_bodies"`
}

func load(t *testing.T) vecFile {
	var v vecFile
	vectors.Load(t, "snp06.json", &v)
	return v
}

// termsOf reads the announcement's tags into Terms (snp03 does this for applications).
func termsOf(t *testing.T, ev nostr.Event) Terms {
	tm := Terms{Largest: map[string]snp01.ZBit{}, Prices: map[string]Price{}}
	for _, tg := range ev.Tags {
		switch tg[0] {
		case "g":
			tm.Largest[tg[1]] = snp01.MustParseZBit(tg[2])
		case "max":
			if err := json.Unmarshal([]byte(tg[1]), &tm.Max); err != nil {
				t.Fatal(err)
			}
		case "price":
			a, _ := new(big.Int).SetString(tg[1], 10)
			tm.Prices[tg[3]] = Price{Amount: a, Unit: tg[2], ZBit: snp01.MustParseZBit(tg[4])}
		}
	}
	return tm
}

func unhex(t testing.TB, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVectorsCost(t *testing.T) {
	v := load(t)
	tm := termsOf(t, v.Announcement)
	if err := v.Order.Validate(tm); err != nil {
		t.Fatal(err)
	}
	ceiling, unit, ok := tm.Cap(&v.Order)
	if !ok || ceiling.Int64() != v.Cost.Amount || unit != v.Cost.Unit {
		t.Fatal(ceiling, unit, ok)
	}
	// SNP-06 worked example: ⌈1 · 3 · 2^140 / 2^144⌉ = 1.
	if c := Cost(big.NewInt(1), 3, snp01.MustParseZBit("12z00"), snp01.MustParseZBit("16z00")); c.Int64() != 1 {
		t.Fatal(c)
	}
	if c := Cost(big.NewInt(1), 32, snp01.MustParseZBit("12z00"), snp01.MustParseZBit("16z00")); c.Int64() != 2 {
		t.Fatal("exact multiple stays", c)
	}
	if c := Cost(big.NewInt(1), 33, snp01.MustParseZBit("12z00"), snp01.MustParseZBit("16z00")); c.Int64() != 3 {
		t.Fatal("ceiling", c)
	}
}

// TestVectorsOrderBodies parses each order body as sent: count only as a JSON integer without fraction or exponent.
func TestVectorsOrderBodies(t *testing.T) {
	v := load(t)
	tm := termsOf(t, v.Announcement)
	if len(v.OrderBodies) == 0 {
		t.Fatal("no order_bodies")
	}
	for _, c := range v.OrderBodies {
		o, err := ParseOrder([]byte(c.Body))
		if got := err == nil && o.Validate(tm) == nil; got != c.Valid {
			t.Errorf("%s: valid %v, want %v (%v)", c.Case, got, c.Valid, err)
		}
	}
}

func TestVectorsDelivery(t *testing.T) {
	v := load(t)
	recv := &MemoryReceived{}
	c, err := NewChecker(&v.Order, recv)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range v.Delivered {
		n, err := c.Check(unhex(t, d.Record))
		if err != nil || hex.EncodeToString(n.H[:]) != d.H {
			t.Fatal(err)
		}
	}
	if !c.Done() || len(c.Passed()) != 3 {
		t.Fatal("three passed")
	}
	// Each rejected note fails the check it names, against a fresh order that already received the good notes.
	for _, r := range v.Rejected {
		o := v.Order
		o.Count = 10
		fresh, _ := NewChecker(&o, recv)
		_, err := fresh.Check(unhex(t, r.Record))
		var de *DeliveryError
		if !errors.As(err, &de) || de.Check != r.Check {
			t.Errorf("%s: %v, want check %d", r.Case, err, r.Check)
		}
	}
}

func TestCheckerRepeatsAndCount(t *testing.T) {
	v := load(t)
	o := v.Order
	o.Count = 2
	c, _ := NewChecker(&o, &MemoryReceived{})
	a, b, x := unhex(t, v.Delivered[0].Record), unhex(t, v.Delivered[1].Record), unhex(t, v.Delivered[2].Record)
	for _, r := range [][]byte{a, a, b, a} { // a later GET lists a again: checked once, counted once
		if _, err := c.Check(r); err != nil {
			t.Fatal(err)
		}
	}
	if len(c.Passed()) != 2 {
		t.Fatal(len(c.Passed()))
	}
	if _, err := c.Check(x); !errors.Is(err, ErrOrderFilled) {
		t.Fatal(err)
	}
	if _, err := c.Check(x); !errors.Is(err, ErrOrderFilled) {
		t.Fatal("a repeated note keeps its first result", err)
	}
	// The same note in another order of the same identity is a re-delivery.
	c2, _ := NewChecker(&o, c.received)
	if _, err := c2.Check(a); !errors.Is(err, ErrRedelivered) {
		t.Fatal(err)
	}
	if _, err := NewChecker(&Order{Z: "x"}, nil); err == nil {
		t.Fatal("bad order")
	}
	if _, err := NewChecker(&Order{Z: "1z00", Identity: "00"}, nil); err == nil {
		t.Fatal("bad identity")
	}
	if _, err := NewChecker(&Order{Z: "1z00", Identity: o.Identity, Binding: "x"}, nil); err == nil {
		t.Fatal("bad binding")
	}
}

func TestValidate(t *testing.T) {
	v := load(t)
	tm := termsOf(t, v.Announcement)
	cases := map[string]struct {
		f    func(o *Order)
		code string
	}{
		"unknown algorithm":  {func(o *Order) { o.G = "scrypt" }, CodeUnknownAlgorithm},
		"z too large":        {func(o *Order) { o.Z = "24z01" }, CodeZTooLarge},
		"z not a Z-bit":      {func(o *Order) { o.Z = "12Z00" }, ""},
		"count 0":            {func(o *Order) { o.Count = 0 }, CodeCountOutOfRange},
		"count above max":    {func(o *Order) { o.Count = 101 }, CodeCountOutOfRange},
		"identity uppercase": {func(o *Order) { o.Identity = "A" + o.Identity[1:] }, CodeInvalidIdentity},
		"identity off curve": {func(o *Order) {
			o.Identity = string(make([]byte, 0)) + "0000000000000000000000000000000000000000000000000000000000000000"
		}, CodeInvalidIdentity},
		"binding odd":       {func(o *Order) { o.Binding = "abc" }, CodeInvalidBinding},
		"binding uppercase": {func(o *Order) { o.Binding = "AB" }, CodeInvalidBinding},
		"binding over 1024": {func(o *Order) { o.Binding = string(make([]byte, 0)) + hex.EncodeToString(make([]byte, 1025)) }, CodeInvalidBinding},
		"relay not wss":     {func(o *Order) { o.Relays = []string{"wss://ok.example", "https://r.example"} }, CodeInvalidRelays},
	}
	for name, c := range cases {
		o := v.Order
		c.f(&o)
		err := o.Validate(tm)
		var re *RequestError
		if !errors.As(err, &re) || re.Code != c.code || re.Error() == "" {
			t.Errorf("%s: %v, want code %q", name, err, c.code)
		}
	}
	o := v.Order
	o.Z, o.Count, o.Binding, o.Relays = "24z00", 100, "", []string{"wss://r.example"}
	if err := o.Validate(tm); err != nil {
		t.Fatal("largest z, max count, unbound:", err)
	}
	if !errors.Is(o.Validate(Terms{}), &RequestError{Code: CodeUnknownAlgorithm}) {
		t.Fatal("errors.Is by code")
	}
	o.Binding = hex.EncodeToString(make([]byte, 1024))
	if err := o.Validate(tm); err != nil {
		t.Fatal("1024-byte binding:", err)
	}
}

func TestParseOrder(t *testing.T) {
	o, err := ParseOrder([]byte(`{"g":"sha256d","z":"12z00","identity":"x","binding":"","count":3}`))
	if err != nil || o.Count != 3 {
		t.Fatal(o, err)
	}
	for _, bad := range []string{`{"count":3.5}`, `{"count":"3"}`, `{"count":-1}`, `{"extra":1}`, `[]`, `{} {}`, ``} {
		if _, err := ParseOrder([]byte(bad)); !errors.Is(err, ErrOrderJSON) {
			t.Errorf("%s parsed", bad)
		}
	}
	b, _ := json.Marshal(&Order{G: "sha256d", Z: "12z00", Count: 1})
	if string(b) != `{"g":"sha256d","z":"12z00","identity":"","binding":"","count":1}` {
		t.Fatal(string(b))
	}
}

// TestWorkedExample walks SNP-06 §Worked example's table from the customer's side.
func TestWorkedExample(t *testing.T) {
	v := load(t)
	tm := termsOf(t, v.Announcement)
	now := time.Unix(1731000000, 0)
	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	o := v.Order

	// POST /orders → 402 {"amount":"1","unit":"sat","quote":"q7"}: within the cap, payable.
	due := PaymentDue{Amount: "1", Unit: "sat", Quote: "q7"}
	if err := CheckPaymentDue(&due, tm, &o, now, time.Minute); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		p    PaymentDue
		want error
	}{
		"above cap":  {PaymentDue{Amount: "2", Unit: "sat", Quote: "q7"}, ErrQuoteOverCap},
		"other unit": {PaymentDue{Amount: "1", Unit: "msat", Quote: "q7"}, ErrQuoteUnit},
		"bad amount": {PaymentDue{Amount: "01", Unit: "sat", Quote: "q7"}, ErrQuoteForm},
		"bad quote":  {PaymentDue{Amount: "1", Unit: "sat", Quote: "q 7"}, ErrQuoteForm},
		"expiring":   {PaymentDue{Amount: "1", Unit: "sat", Quote: "q7", Expires: ptr(now.Unix() + 30)}, ErrQuoteExpired},
		"expired":    {PaymentDue{Amount: "1", Unit: "sat", Quote: "q7", Expires: ptr(now.Unix() - 1)}, ErrQuoteExpired},
	} {
		if err := CheckPaymentDue(&c.p, tm, &o, now, time.Minute); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	later := PaymentDue{Amount: "1", Unit: "sat", Quote: "q7", Expires: ptr(now.Unix() + 3600)}
	if err := CheckPaymentDue(&later, tm, &o, now, time.Minute); err != nil {
		t.Fatal(err)
	}
	// Without a price the provider asks what it wants.
	if err := CheckPaymentDue(&PaymentDue{Amount: "999", Unit: "usd", Quote: "q"}, Terms{}, &o, now, 0); err != nil {
		t.Fatal(err)
	}

	// Resend with the quote: a new NIP-98 event over the same body plus quote.
	o.Quote = "q7"
	body, auth, err := PostOrder(sk, "https://prov.example", &o, now)
	if err != nil {
		t.Fatal(err)
	}
	who, err := Authenticate(auth, "https://prov.example/orders", http.MethodPost, body, now)
	if err != nil || who != pk {
		t.Fatal(who, err)
	}
	if _, err := Authenticate(auth, "https://prov.example/orders", http.MethodPost, []byte("{}"), now); err == nil {
		t.Fatal("payload over another body")
	}
	if _, err := Authenticate("Basic x", "https://prov.example/orders", http.MethodPost, body, now); err == nil {
		t.Fatal("401 for a missing scheme")
	}
	id1, _ := EventID(auth)
	first := o
	first.Quote = ""
	_, auth0, _ := PostOrder(sk, "https://prov.example", &first, now)
	if id0, _ := EventID(auth0); id0 == id1 {
		t.Fatal("the resend with a quote is a new NIP-98 event")
	}
	_, again, _ := PostOrder(sk, "https://prov.example", &o, now)
	if id2, _ := EventID(again); id2 != id1 {
		t.Fatal("an identical retry in the same second is the same event: the provider answers it the same")
	}
	// The quote scope: the same order and key match; count 4 or another key is a quote-mismatch.
	s := o.Scope(pk)
	o4 := o
	o4.Count = 4
	if s != o.Scope(pk) || s == o4.Scope(pk) || s == o.Scope("other") {
		t.Fatal("scope")
	}
	withEmpty := o
	withEmpty.Relays = []string{}
	if withEmpty.Scope(pk) != s {
		t.Fatal("absent relays equal []")
	}
	withRelay := o
	withRelay.Relays = []string{"wss://r.example"}
	if withRelay.Scope(pk) == s {
		t.Fatal("relays are covered")
	}

	// GET /orders/<id> by the ordering key.
	ga, err := GetOrder(sk, "https://prov.example", "abc_-1", now)
	if err != nil {
		t.Fatal(err)
	}
	if who, err := Authenticate(ga, OrderURL("https://prov.example", "abc_-1"), http.MethodGet, nil, now); err != nil || who != pk {
		t.Fatal(err)
	}
	st := OrderStatus{Order: v.Order, Status: StatusMining, Notes: []string{}}
	b, _ := json.Marshal(st)
	var back OrderStatus
	if err := json.Unmarshal(b, &back); err != nil || back.Status != StatusMining || back.Count != 3 || back.Notes == nil {
		t.Fatal(string(b), err)
	}
	// Alice orders one note credited to Bob: it passes — a gift.
	gift := Order{G: "sha256d", Z: "1z00", Identity: "5d45cb81aa765d69ca52e3869491ecf0e8fdf6a63d64e65b5213647ee4973ae5", Binding: "", Count: 1}
	if err := gift.Validate(tm); err != nil {
		t.Fatal(err)
	}
	bob, _ := gift.IdentityKey()
	rec, err := snp01.Mine(context.Background(), snp01.Record{Algorithm: "sha256d", Identity: bob, ZBit: snp01.ZBit{Z: 1}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	gc, _ := NewChecker(&gift, &MemoryReceived{})
	if _, err := gc.Check(rec); err != nil {
		t.Fatal(err)
	}
}

func ptr(v int64) *int64 { return &v }

func TestIDs(t *testing.T) {
	for s, ok := range map[string]bool{"a": true, "A-z_09": true, "": false, "a b": false, "é": false, string(make([]byte, 65)): false} {
		if ValidID(s) != ok {
			t.Errorf("%q", s)
		}
	}
	long := make([]byte, 64)
	for i := range long {
		long[i] = 'x'
	}
	if !ValidID(string(long)) {
		t.Fatal("64 characters")
	}
	if (&RequestError{Reason: "x"}).Error() != "snp06: x" || ErrRedelivered.Error() == "" {
		t.Fatal()
	}
}
