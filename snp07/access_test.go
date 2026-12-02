package snp07_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"math"
	"math/big"
	"math/rand/v2"
	"testing"

	"github.com/soprinter/go-sharenote/v2/types"

	"github.com/soprinter/go-sharenote/v2/snp07"
	"github.com/soprinter/go-sharenote/v2/snp07/snp07v1"
	"google.golang.org/protobuf/proto"
)

const t0 = uint64(1_800_000_000)

var v1, v2 = "11", "22"

func book(price1, price2 uint64, eff2 uint64, auto bool) snp07.Book {
	return snp07.Book{
		Versions: []snp07.Version{
			{ID: v1, CreatedAt: 1, EffectiveAt: 1, Hourly: true, PriceMsat: price1, MinHours: 24},
			{ID: v2, CreatedAt: 2, EffectiveAt: eff2, Hourly: true, PriceMsat: price2, MinHours: 24},
		},
		AutoAcceptable: func(_, _ string) bool { return auto },
	}
}

// TestCreditConservation: for any payment, carry and cap, nothing is lost or made: seconds × price + carry' + held ×
// 3600 = msat × 3600 + carry, in units of 1/3600 msat; paid_until never passes now + cap.
func TestCreditConservation(t *testing.T) {
	r := rand.New(rand.NewPCG(9, 10))
	for range 20_000 {
		price := 1 + r.Uint64N(10_000_000)
		carry := r.Uint64N(price)
		msat := r.Uint64N(1 << 40)
		if r.IntN(10) == 0 {
			msat = r.Uint64()
		}
		capS := uint64(31*86400) + r.Uint64N(369*86400)
		pu := t0 + r.Uint64N(capS+86400)
		acc := snp07.Account{Ent: &snp07.Entitlement{Announcement: v1, PaidUntil: pu}, Carry: carry}
		b := book(price, price, 1<<62, false)
		out, err := snp07.Credit(acc, snp07.Payment{Order: anOrder, Msat: msat, SettledAt: t0, Version: v1}, b, t0, capS)
		if err != nil {
			t.Fatal(err)
		}
		lhs := new(big.Int).Mul(new(big.Int).SetUint64(out.Seconds), new(big.Int).SetUint64(price))
		lhs.Add(lhs, new(big.Int).SetUint64(out.Account.Carry))
		if out.Held != nil {
			lhs.Add(lhs, new(big.Int).Mul(new(big.Int).SetUint64(out.Held.Msat), big.NewInt(3600)))
		}
		rhs := new(big.Int).Mul(new(big.Int).SetUint64(msat), big.NewInt(3600))
		rhs.Add(rhs, new(big.Int).SetUint64(carry))
		if lhs.Cmp(rhs) != 0 {
			t.Fatalf("not conserved: price %d carry %d msat %d cap %d pu %d: %s ≠ %s", price, carry, msat, capS, pu, lhs, rhs)
		}
		if out.Account.Ent.PaidUntil > t0+capS && out.Account.Ent.PaidUntil != pu {
			t.Fatalf("paid_until %d passes now + cap %d", out.Account.Ent.PaidUntil, t0+capS)
		}
		if out.Account.Carry >= max(price, 3600) { // < price after a full credit, < 3600 (one msat) after a limit
			t.Fatal("carry too large")
		}
		if out.Credited && !snp07.CreditPlausible(int64(out.Seconds), price, msat, out.UncreditedMsat, 0) && out.Held == nil {
			t.Fatalf("a payer would flag an honest credit: %d s for %d msat at %d", out.Seconds, msat, price)
		}
	}
}

// TestCredit2e64: integers of any size.
func TestCredit2e64(t *testing.T) {
	out, err := snp07.Credit(snp07.Account{}, snp07.Payment{Order: anOrder, Msat: ^uint64(0), SettledAt: t0, Version: v1}, book(50_000, 50_000, 1<<62, false), t0, 400*86400)
	if err != nil || out.Seconds != 400*86400 || out.Held == nil || out.Held.Msat != ^uint64(0)-400*86400*50_000/3600 {
		t.Fatalf("%+v %v", out.Held, err)
	}
}

// TestCreditGraceEdge: ±1 s around effective + 20 min.
func TestCreditGraceEdge(t *testing.T) {
	b := book(50_000, 60_000, t0, false)
	acc := snp07.Account{Ent: &snp07.Entitlement{Announcement: v1, PaidUntil: t0 + 3600}}
	for d, credited := range map[uint64]bool{1199: true, 1200: true, 1201: false} {
		out, _ := snp07.Credit(acc, snp07.Payment{Order: anOrder, Msat: 50_000, SettledAt: t0 + d, Version: v1}, b, t0+d, 31*86400)
		if out.Credited != credited {
			t.Errorf("effective + %d s: credited %v", d, out.Credited)
		}
	}
	// A client cannot dodge the raise by backdating: the payee wallet's settled_at decides, not the zap request.
	out, _ := snp07.Credit(acc, snp07.Payment{Order: anOrder, Msat: 50_000, SettledAt: t0 + 5000, Version: v1}, b, t0+5000, 31*86400)
	if out.Credited || out.Held.SupersededBy.ID != v2 {
		t.Fatal("paid at the old price after the grace")
	}
	// The input account is never modified.
	if acc.Ent.PaidUntil != t0+3600 || acc.CreditSeq != 0 {
		t.Fatal("Credit modified its input")
	}
}

// TestOrderFitProperty: OrderFit pays exactly when paid + asked ≤ cap − 60 s (rationals), and what it offers fits.
func TestOrderFitProperty(t *testing.T) {
	r := rand.New(rand.NewPCG(11, 12))
	for range 20_000 {
		o := snp07.Order{Now: t0, CapSeconds: 31*86400 + r.Uint64N(369*86400), PaidUntil: t0 - 86400 + r.Uint64N(420*86400),
			PriceMsat: 1 + r.Uint64N(1_000_000), MinHours: 1 + uint32(r.Uint64N(800)), Msat: r.Uint64N(1 << 45)}
		f := snp07.OrderFit(o)
		paid := uint64(0)
		if o.PaidUntil > o.Now {
			paid = o.PaidUntil - o.Now
		}
		lhs := new(big.Rat).SetFrac(new(big.Int).Mul(new(big.Int).SetUint64(o.Msat), big.NewInt(3600)), new(big.Int).SetUint64(o.PriceMsat))
		lhs.Add(lhs, new(big.Rat).SetInt64(int64(paid)))
		fits := lhs.Cmp(new(big.Rat).SetInt64(int64(o.CapSeconds)-60)) <= 0
		unbuyable := (o.CapSeconds-60)/3600 < uint64(o.MinHours)
		switch {
		case unbuyable:
			if f.Kind != snp07.FitCannotBeBought {
				t.Fatalf("%+v: %v", o, f)
			}
		case fits != (f.Kind == snp07.FitPay):
			t.Fatalf("%+v: fits %v, got %v", o, fits, f)
		case f.Kind == snp07.FitOffer:
			if f.Hours < uint64(o.MinHours) || paid+f.Hours*3600 > o.CapSeconds-60 || paid+(f.Hours+1)*3600 <= o.CapSeconds-60 {
				t.Fatalf("%+v: offer %d h does not fit exactly", o, f.Hours)
			}
		case f.Kind == snp07.FitRenewFrom:
			// At RenewFrom, min_hours fits; one second earlier it does not.
			at := o
			at.Now, at.Msat = f.RenewFrom, uint64(o.MinHours)*o.PriceMsat
			if snp07.OrderFit(at).Kind != snp07.FitPay {
				t.Fatalf("%+v: at renew-from %d min_hours does not fit", o, f.RenewFrom)
			}
			at.Now--
			if snp07.OrderFit(at).Kind == snp07.FitPay {
				t.Fatalf("%+v: fits before renew-from", o)
			}
		}
	}
}

// TestStateDigestProperty: the incremental digest equals a recomputation over the live set, in any order.
func TestStateDigestProperty(t *testing.T) {
	r := rand.New(rand.NewPCG(13, 14))
	live := map[int][32]byte{}
	var inc snp07.StateDigest
	for range 2000 {
		k := r.IntN(64)
		if h, ok := live[k]; ok {
			inc.Remove(h)
			delete(live, k)
		}
		if r.IntN(3) > 0 {
			var key [32]byte
			key[0] = byte(k)
			h, err := snp07.EntryHash(key, "g", &snp07v1.Prepaid{Announcement: "a", PaidUntil: r.Uint64(), CreditSeq: uint64(k)})
			if err != nil {
				t.Fatal(err)
			}
			live[k] = h
			inc.Add(h)
		}
	}
	var full snp07.StateDigest
	for _, h := range live {
		full.Add(h)
	}
	if full != inc {
		t.Fatal("incremental digest differs from the full one")
	}
	var x snp07.StateDigest
	ff := [32]byte{}
	for i := range ff {
		ff[i] = 0xff
	}
	x.Add(ff)
	x.Add([32]byte{31: 1})
	if x != (snp07.StateDigest{}) {
		t.Fatal("not mod 2^256")
	}
}

// TestCanonicalOneofOrder: the canonical encoding puts the oneof case at its own number (Go's deterministic encoder
// writes it last), so other SDKs reproduce the bytes.
func TestCanonicalOneofOrder(t *testing.T) {
	b := &snp07v1.AdjustmentBody{AdjustId: "a", Key: make([]byte, 32), Group: "g",
		Entitlement: &snp07v1.AdjustmentBody_Prepaid{Prepaid: &snp07v1.Prepaid{Announcement: "x", PaidUntil: 5}},
		CreditSeq:   9, Reason: "decrease", CreatedAt: 3, PreviousPaidUntil: 10, Seconds: -5}
	c, err := snp07.AdjustmentBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	if i, j := bytes.Index(c, []byte{0x22}), bytes.Index(c, []byte{0x28, 0x09}); i < 0 || j < 0 || i > j {
		t.Fatalf("field 4 not before field 5: %x", c)
	}
	var back snp07v1.AdjustmentBody
	if err := proto.Unmarshal(c, &back); err != nil || !proto.Equal(&back, b) {
		t.Fatal("round trip")
	}
}

// FuzzCanonical: Canonical is idempotent through a decode, and a body is accepted only in its canonical bytes.
func FuzzCanonical(f *testing.F) {
	b := &snp07v1.AdjustmentBody{AdjustId: "a", Key: make([]byte, 32), Group: "g",
		Entitlement: &snp07v1.AdjustmentBody_Prepaid{Prepaid: &snp07v1.Prepaid{Announcement: "x", PaidUntil: 5,
			Next: &snp07v1.NextVersion{Announcement: "y", From: 4}}}, CreditSeq: 9}
	seed, _ := snp07.AdjustmentBytes(b)
	f.Add(seed)
	f.Fuzz(func(t *testing.T, raw []byte) {
		var m snp07v1.AdjustmentBody
		if proto.Unmarshal(raw, &m) != nil {
			return
		}
		c, err := snp07.Canonical(&m)
		if err != nil {
			return
		}
		var back snp07v1.AdjustmentBody
		if err := proto.Unmarshal(c, &back); err != nil {
			t.Fatal(err)
		}
		again, err := snp07.Canonical(&back)
		if err != nil || !bytes.Equal(c, again) {
			t.Fatal("not idempotent")
		}
		_ = sha256.Sum256(c)
	})
}

// TestCreditNearMax: with every time and amount drawn near 2^64 − 1, Credit either refuses (ErrOverflow, account
// unchanged) or credits with nothing lost and no paid_until wrapped below its start.
func TestCreditNearMax(t *testing.T) {
	r := rand.New(rand.NewPCG(15, 16))
	near := func() uint64 {
		if r.IntN(2) == 0 {
			return ^uint64(0) - r.Uint64N(1<<32)
		}
		return r.Uint64N(1 << 40)
	}
	for range 20_000 {
		price := 1 + near()%(^uint64(0)-1)
		acc := snp07.Account{Ent: &snp07.Entitlement{Announcement: v1, PaidUntil: near()}, Carry: near() % price, CreditSeq: near()}
		b := book(price, price, near(), r.IntN(2) == 0)
		now, capS := near(), uint64(31*86400)+r.Uint64N(369*86400)
		msat := near()
		out, err := snp07.Credit(acc, snp07.Payment{Order: anOrder, Msat: msat, SettledAt: near(), Version: v1}, b, now, capS)
		if errors.Is(err, snp07.ErrPaymentHorizon) {
			if out.Credited || out.Held != nil || len(out.Account.Payments) != 0 {
				t.Fatal("a payment past the hash horizon was taken")
			}
			continue
		}
		if errors.Is(err, snp07.ErrOverflow) {
			if out.Account.Ent.PaidUntil != acc.Ent.PaidUntil || out.Account.CreditSeq != acc.CreditSeq || out.Credited {
				t.Fatal("an overflow refusal changed the account")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if out.Credited && out.Account.Ent.PaidUntil < out.Seconds {
			t.Fatal("paid_until wrapped")
		}
		if out.Held == nil && out.Credited {
			lhs := new(big.Int).Mul(new(big.Int).SetUint64(out.Seconds), new(big.Int).SetUint64(price))
			lhs.Add(lhs, new(big.Int).SetUint64(out.Account.Carry))
			rhs := new(big.Int).Mul(new(big.Int).SetUint64(msat), big.NewInt(3600))
			rhs.Add(rhs, new(big.Int).SetUint64(acc.Carry))
			if lhs.Cmp(rhs) != 0 {
				t.Fatal("not conserved near 2^64")
			}
		}
	}
}

// TestAdjustmentDelta: the signed change must equal paid_until − previous_paid_until, exactly, near 2^63 too, with a
// sign that fits the reason (P3R1-AUD-10).
func TestAdjustmentDelta(t *testing.T) {
	mk := func(until, prev uint64, s int64, reason string) error {
		_, err := snp07.AdjustmentBytes(&snp07v1.AdjustmentBody{AdjustId: "a", Key: make([]byte, 32), Group: "g",
			Entitlement: &snp07v1.AdjustmentBody_Prepaid{Prepaid: &snp07v1.Prepaid{Announcement: "x", PaidUntil: until}},
			CreditSeq:   9, Reason: reason, PreviousPaidUntil: prev, Seconds: s, Counterpart: counterpartFor(reason)})
		return err
	}
	const top = ^uint64(0)
	for _, c := range []struct {
		until, prev uint64
		s           int64
		reason      string
		ok          bool
	}{
		{5, 10, -5, "decrease", true}, {5, 10, -4, "decrease", false}, {10, 5, 5, "decrease", false},
		{5, 5, 0, "decrease", false}, {10, 5, 5, "transfer", true}, {5, 10, -5, "transfer", true},
		{5, 5, 0, "transfer", false}, {0, 1 << 63, math.MinInt64, "decrease", true},
		{0, 1<<63 + 1, math.MinInt64, "decrease", false}, {top, 0, 0, "transfer", false},
		{1<<63 - 1, 0, math.MaxInt64, "transfer", true},
	} {
		if err := mk(c.until, c.prev, c.s, c.reason); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

// TestOrderFitNextPending: with a next pending at another version, no order fits until next.from (P3R1-UX-07).
func TestOrderFitNextPending(t *testing.T) {
	o := snp07.Order{Now: 1000, CapSeconds: snp07.MinCapSeconds, PaidUntil: 5000, PriceMsat: 3600, MinHours: 1, Msat: 3600,
		Version: "b", Next: "c", NextFrom: 5000}
	if f := snp07.OrderFit(o); f.Kind != snp07.FitNextPending || f.RenewFrom != 5000 {
		t.Fatal(f)
	}
	o.Version = "c"
	if f := snp07.OrderFit(o); f.Kind != snp07.FitPay {
		t.Fatal(f)
	}
	o.Version, o.NextFrom = "b", 1000
	if f := snp07.OrderFit(o); f.Kind != snp07.FitPay {
		t.Fatal("a next whose from passed still blocks", f)
	}
}

// FuzzEntryHashFast: the schema-specific canonical writer equals Canonical on every Prepaid, and refuses exactly
// the ones carrying unknown fields (P3R1-LAT-05).
func FuzzEntryHashFast(f *testing.F) {
	p := &snp07v1.Prepaid{Announcement: "x", PaidUntil: 5, Next: &snp07v1.NextVersion{Announcement: "y", From: 4},
		GraceUntil: 7, CreditSeq: 3, Carry: 9,
		Credits: []*snp07v1.CreditEntry{
			{CreditSeq: 1, Source: &snp07v1.CreditEntry_Zap{Zap: &snp07v1.ZapCredit{PaymentHash: make([]byte, 32)}}, Seconds: -4, SettledAt: 2},
			{CreditSeq: 2, Source: &snp07v1.CreditEntry_Manual{Manual: &snp07v1.ManualCredit{Reason: "own"}}, UncreditedMsat: 6},
			{CreditSeq: 3, Source: &snp07v1.CreditEntry_Adjustment{Adjustment: &snp07v1.AdjustmentCredit{AdjustId: "a", Body: []byte{1}}}},
		},
		Held: []*snp07v1.HeldPayment{{PaymentHash: []byte{1}, Amount: types.LightningMsat(7).Proto(), Reason: 2, CapSeconds: 3, SupersededBy: "z"}},
	}
	seed, _ := proto.Marshal(p)
	f.Add(seed)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, raw []byte) {
		var m snp07v1.Prepaid
		if proto.Unmarshal(raw, &m) != nil {
			return
		}
		want, werr := snp07.Canonical(&m)
		got, ok := snp07.AppendPrepaidCanonical(nil, &m)
		if (werr == nil) != ok || (ok && !bytes.Equal(got, want)) {
			t.Fatalf("fast %x (%v) vs canonical %x (%v)", got, ok, want, werr)
		}
	})
}

func BenchmarkEntryHash(b *testing.B) {
	p := &snp07v1.Prepaid{Announcement: v1, PaidUntil: 1 << 40, CreditSeq: 99, Carry: 12345}
	for i := range 8 {
		p.Credits = append(p.Credits, &snp07v1.CreditEntry{CreditSeq: uint64(i), Source: &snp07v1.CreditEntry_Zap{Zap: &snp07v1.ZapCredit{PaymentHash: make([]byte, 32)}}, Seconds: 3600, SettledAt: 1 << 30})
		p.Held = append(p.Held, &snp07v1.HeldPayment{PaymentHash: make([]byte, 32), Amount: types.LightningMsat(70_000).Proto(), Reason: 2, HeldAt: 1 << 30})
	}
	var h snp07.EntryHasher
	var k [32]byte
	b.ReportAllocs()
	for b.Loop() {
		if _, err := h.Hash(k, "scrypt-regtest", p); err != nil {
			b.Fatal(err)
		}
	}
}

// anOrder is the order id of the tests' access payments: every access payment has one (SPEC1-15).
var anOrder = [snp07.OrderIDSize]byte{0x0f}

// counterpartFor is a counterpart that fits reason: a transfer names another key, a decrease none (V1-XFER).
func counterpartFor(reason string) []byte {
	if reason == "transfer" {
		return bytes.Repeat([]byte{7}, 32)
	}
	return nil
}

// TestAdjustmentCounterpart (V1-XFER): a transfer body names a 32-byte key other than its own; a decrease none.
func TestAdjustmentCounterpart(t *testing.T) {
	mk := func(reason string, key, cp []byte) error {
		until, prev, s := uint64(5), uint64(10), int64(-5)
		_, err := snp07.AdjustmentBytes(&snp07v1.AdjustmentBody{AdjustId: "a", Key: key, Group: "g",
			Entitlement: &snp07v1.AdjustmentBody_Prepaid{Prepaid: &snp07v1.Prepaid{Announcement: "x", PaidUntil: until}},
			CreditSeq:   9, Reason: reason, PreviousPaidUntil: prev, Seconds: s, Counterpart: cp})
		return err
	}
	k, o := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	for _, c := range []struct {
		reason string
		cp     []byte
		ok     bool
	}{{"transfer", o, true}, {"transfer", nil, false}, {"transfer", k, false}, {"transfer", o[:31], false},
		{"decrease", nil, true}, {"decrease", o, false}} {
		if err := mk(c.reason, k, c.cp); (err == nil) != c.ok || (err != nil && !errors.Is(err, snp07.ErrAdjustCounterpart)) {
			t.Errorf("%s %x: %v", c.reason, c.cp, err)
		}
	}
}
