package snp04

import (
	"math/big"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"

	"github.com/soprinter/go-sharenote/v2/snp01"
)

func zb(t testing.TB, s string) snp01.ZBit {
	z, err := snp01.ParseZBit(s)
	if err != nil {
		t.Fatal(err)
	}
	return z
}

func perNoteOffer(t testing.TB, created uint64, closes *uint64, period uint64) *Offer {
	t.Helper()
	return &Offer{ID: strings.Repeat("ab", 32), CreatedAt: created, Algorithm: "sha256d", Min: zb(t, "20z00"), Closes: closes,
		Pricing: &Pricing{Name: PricingPerNote, Rate: big.NewInt(1000), Cap: big.NewInt(10000), Period: period},
		Methods: []string{MethodLightning}, Stratum: []Stratum{{URL: "stratum+tcp://p.example:1", RigKey: strings.Repeat("0", 64)}}}
}

func id(b byte) (k [32]byte) { k[0] = b; return }

// The worked example of SNP-04 §Per note: rate 1000, cap 10000, z 20z00; one part lists Alice 20z00, Bob 22z00,
// Alice 21z00, Carol 22z00 — Alice 3000, Bob 4000, Carol 3000; every later note 0.
func TestPerNoteExample(t *testing.T) {
	o := perNoteOffer(t, 0, nil, 86400)
	w := o.W()
	alice, bob, carol := id(1), id(2), id(3)
	notes := []Due{
		{alice, zb(t, "20z00").Weight()}, {bob, zb(t, "22z00").Weight()}, {alice, zb(t, "21z00").Weight()}, {carol, zb(t, "22z00").Weight()},
	}
	paid, spent := SpendCap(o.Pricing.Rate, o.Pricing.Cap, w, new(big.Int), notes)
	for i, want := range []int64{1000, 4000, 2000, 3000} {
		if paid[i].Cmp(new(big.Int).Mul(big.NewInt(want), w)) != 0 {
			t.Fatalf("note %d gets %s units, want %d W", i, paid[i], want)
		}
	}
	if spent.Cmp(new(big.Int).Mul(big.NewInt(10000), w)) != 0 {
		t.Fatal(spent)
	}
	owed, _ := PartAmounts(o.Pricing.Rate, o.Pricing.Cap, w, new(big.Int), notes)
	want := map[[32]byte]int64{alice: 3000, bob: 4000, carol: 3000}
	if len(owed) != 3 || owed[0].Identity != alice || owed[1].Identity != bob || owed[2].Identity != carol {
		t.Fatal(owed)
	}
	for _, ow := range owed {
		if ow.Amount.Int64() != want[ow.Identity] {
			t.Errorf("%x gets %s, want %d", ow.Identity[0], ow.Amount, want[ow.Identity])
		}
	}
	// Part 2 of the period, from cap_applied = cap·W: every note gets 0.
	later, spent2 := PartAmounts(o.Pricing.Rate, o.Pricing.Cap, w, spent, notes[:1])
	if later[0].Amount.Sign() != 0 || spent2.Sign() != 0 {
		t.Fatal(later, spent2)
	}
	// Spent from the weights alone equals the greedy sum.
	sum := new(big.Int)
	for _, n := range notes {
		sum.Add(sum, n.Weight)
	}
	if Spent(o.Pricing.Rate, o.Pricing.Cap, w, new(big.Int), sum).Cmp(spent) != 0 {
		t.Fatal("Spent")
	}
	// A note at z + 2 is due 4 · rate.
	p, _ := SpendCap(o.Pricing.Rate, big.NewInt(1<<40), w, new(big.Int), []Due{{alice, zb(t, "22z00").Weight()}})
	if new(big.Int).Quo(p[0], w).Int64() != 4000 {
		t.Fatal(p)
	}
}

// Properties of the cap in list order, on random notes: the units given never exceed cap·W, every note gets at most
// its due, notes are paid in full until the one crossing the cap, the amounts never exceed the cap, and splitting a
// period's notes into parts at any point (carrying cap_applied) gives the same per-note pay.
func TestSpendCapProperties(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 9))
	w := zb(t, "20z00").Weight()
	for round := 0; round < 300; round++ {
		rate := big.NewInt(1 + rng.Int64N(5000))
		cp := big.NewInt(1 + rng.Int64N(100000))
		var notes []Due
		for i := 0; i < 1+rng.IntN(30); i++ {
			z := snp01.ZBit{Z: uint8(20 + rng.IntN(4)), CC: uint8(rng.IntN(100))}
			notes = append(notes, Due{id(byte(rng.IntN(4))), z.Weight()})
		}
		paid, spent := SpendCap(rate, cp, w, new(big.Int), notes)
		budget := new(big.Int).Mul(cp, w)
		if spent.Cmp(budget) > 0 {
			t.Fatal("over the cap")
		}
		crossed := false
		for i, n := range notes {
			due := new(big.Int).Mul(n.Weight, rate)
			switch c := paid[i].Cmp(due); {
			case c > 0:
				t.Fatal("more than due")
			case c < 0 && !crossed:
				crossed = true
			case crossed && paid[i].Sign() != 0:
				t.Fatal("paid after the cap was spent")
			}
		}
		owed, _ := PartAmounts(rate, cp, w, new(big.Int), notes)
		total := new(big.Int)
		for _, o := range owed {
			total.Add(total, o.Amount)
		}
		if total.Cmp(cp) > 0 {
			t.Fatal("amounts above the cap")
		}
		cut := rng.IntN(len(notes) + 1)
		p1, s1 := SpendCap(rate, cp, w, new(big.Int), notes[:cut])
		p2, _ := SpendCap(rate, cp, w, s1, notes[cut:])
		for i := range notes {
			var got *big.Int
			if i < cut {
				got = p1[i]
			} else {
				got = p2[i-cut]
			}
			if got.Cmp(paid[i]) != 0 {
				t.Fatalf("round %d: a part boundary at %d changed note %d", round, cut, i)
			}
		}
	}
}

func TestPeriods(t *testing.T) {
	closes := uint64(1000 + 3*3600 + 1800)
	o := perNoteOffer(t, 1000, &closes, 3600)
	for _, c := range []struct {
		k          uint64
		start, end uint64
		ok         bool
	}{
		{0, 1000, 4600, true}, {1, 4600, 8200, true}, {2, 8200, 11800, true}, {3, 11800, 13600, true}, {4, 0, 0, false},
	} {
		s, e, ok := o.Period(c.k)
		if ok != c.ok || ok && (s != c.start || e != c.end) {
			t.Errorf("period %d: %d %d %v", c.k, s, e, ok)
		}
	}
	for _, c := range []struct {
		at uint64
		k  uint64
		ok bool
	}{
		{999, 0, false}, {1000, 0, true}, {4599, 0, true}, {4600, 1, true}, {13599, 3, true}, {13600, 0, false}, {1 << 60, 0, false},
	} {
		k, ok := o.PeriodOf(c.at)
		if ok != c.ok || ok && k != c.k {
			t.Errorf("at %d: %d %v", c.at, k, ok)
		}
	}
	if _, ok := o.IsPeriod(1000, 4600); !ok {
		t.Fatal("a period")
	}
	for _, p := range [][2]uint64{{1000, 4599}, {1001, 4601}, {11800, 15400}, {13600, 17200}} {
		if _, ok := o.IsPeriod(p[0], p[1]); ok {
			t.Errorf("%v is not a period (cut at closes, or misaligned)", p)
		}
	}
	// Overflow: periods past 2^53 - 1 do not exist.
	far := perNoteOffer(t, MaxNumber-10, nil, 3600)
	if _, _, ok := far.Period(1); ok {
		t.Fatal("past 2^53 - 1")
	}
	if _, _, ok := far.Period(1 << 62); ok {
		t.Fatal("k overflow")
	}
	// PY-3: an offer created after 2^53 − 1 has no period (MaxNumber − created_at must not wrap to period 0).
	late := perNoteOffer(t, MaxNumber+1, nil, 3600)
	if _, _, ok := late.Period(0); ok {
		t.Fatal("created after 2^53 - 1")
	}
	if _, ok := late.PeriodOf(MaxNumber + 1); ok {
		t.Fatal("created after 2^53 - 1: PeriodOf")
	}
	// PY-3b: a period that would end past 2^53 − 1 does not exist; one ending exactly there does.
	last := perNoteOffer(t, MaxNumber, nil, 3600)
	if _, _, ok := last.Period(0); ok {
		t.Fatal("created at 2^53 - 1: period 0 would end past it")
	}
	edge := perNoteOffer(t, MaxNumber-3600, nil, 3600)
	if s, e, ok := edge.Period(0); !ok || s != MaxNumber-3600 || e != MaxNumber {
		t.Fatal("period 0 ends exactly at 2^53 - 1")
	}
	if _, ok := edge.PeriodOf(MaxNumber - 1); !ok {
		t.Fatal("the last second of the last period")
	}
	if _, ok := edge.PeriodOf(MaxNumber); ok {
		t.Fatal("period 1 would end past 2^53 - 1")
	}
	edge2 := perNoteOffer(t, MaxNumber-3601, nil, 3600)
	if _, _, ok := edge2.Period(1); ok {
		t.Fatal("period 1 starts at 2^53 - 2, ends past 2^53 - 1")
	}
	closesAt := uint64(MaxNumber)
	cut := perNoteOffer(t, MaxNumber-100, &closesAt, 3600)
	if s, e, ok := cut.Period(0); !ok || s != MaxNumber-100 || e != MaxNumber {
		t.Fatal("cut at closes = 2^53 - 1")
	}
	pot := &Offer{Pricing: &Pricing{Name: PricingPot}}
	if _, _, ok := pot.Period(0); ok {
		t.Fatal("pot has no periods")
	}
}

func TestPays(t *testing.T) {
	pn := perNoteOffer(t, 0, nil, 3600)
	if !pn.Pays() || !pn.PerNote() {
		t.Fatal("per_note by lightning")
	}
	pn.Methods = []string{"bolt12"}
	if pn.Pays() || pn.PerNote() {
		t.Fatal("an unknown method pays nothing to this reader")
	}
	if (&Offer{}).Pays() || (&Offer{Pricing: &Pricing{Name: "auction"}, Methods: []string{MethodLightning}}).Pays() {
		t.Fatal("no pricing, an unknown case: no pay")
	}
}

func TestLnGuestPay(t *testing.T) {
	w := zb(t, "20z00").Weight()
	rate := big.NewInt(1000)
	// Three shares at the offer's z and one at half its weight: 3.5 · rate = 3500, nothing carried.
	pay, rest := LnGuestPay(rate, w, new(big.Int), []*big.Int{w, w, w, new(big.Int).Quo(w, big.NewInt(2))})
	if pay.Int64() != 3500 || rest.Sign() != 0 {
		t.Fatal(pay, rest)
	}
	// A share of weight w/3000 is due 1/3 msat: 0 paid, the remainder carried until it adds up.
	third := new(big.Int).Quo(w, big.NewInt(3000))
	carry := new(big.Int)
	total := new(big.Int)
	for i := 0; i < 3; i++ {
		var p *big.Int
		p, carry = LnGuestPay(rate, w, carry, []*big.Int{third})
		total.Add(total, p)
	}
	if total.Int64() != 0 && total.Int64() != 1 {
		t.Fatal(total)
	}
	if new(big.Int).Add(new(big.Int).Mul(total, w), carry).Cmp(new(big.Int).Mul(third, big.NewInt(3000))) != 0 {
		t.Fatal("nothing lost: pay·W + carry = Σ w·rate")
	}
}

func FuzzSpendCap(f *testing.F) {
	f.Add(uint64(1000), uint64(10000), uint64(3), uint8(20), uint8(22), uint8(21))
	f.Fuzz(func(t *testing.T, rate, cp, applied uint64, z1, z2, z3 uint8) {
		w := zb(t, "20z00").Weight()
		var notes []Due
		for _, z := range []uint8{z1, z2, z3} {
			if z == 0 || z > 200 {
				return
			}
			notes = append(notes, Due{id(z % 3), snp01.ZBit{Z: z}.Weight()})
		}
		r, c, a := new(big.Int).SetUint64(rate), new(big.Int).SetUint64(cp), new(big.Int).Mul(new(big.Int).SetUint64(applied), w)
		paid, spent := SpendCap(r, c, w, a, notes)
		sum := new(big.Int)
		for _, n := range notes {
			sum.Add(sum, n.Weight)
		}
		if Spent(r, c, w, a, sum).Cmp(spent) != 0 {
			t.Fatal("Spent differs from the greedy sum")
		}
		left := new(big.Int).Sub(new(big.Int).Mul(c, w), a)
		if left.Sign() < 0 {
			left.SetInt64(0)
		}
		if spent.Cmp(left) > 0 || len(paid) != 3 {
			t.Fatal("over budget")
		}
	})
}

// JS-1: an offer whose created_at is above 2^53 − 1 is invalid (created-at-range); at 2^53 − 1 it is valid.
func TestOfferCreatedAtRange(t *testing.T) {
	for _, c := range []struct {
		at   uint64
		rule Rule
	}{{1 << 53, RuleCreatedAt}, {1<<64 - 1, RuleCreatedAt}, {1<<53 - 1, ""}} {
		ev := nip01.Event{Kind: KindOffer, CreatedAt: c.at, Tags: [][]string{{"g", "sha256d"}, {"z", "8z00"}, {"relay", "wss://relay.example"}}}
		if err := ev.Sign(sk(issuerSK)); err != nil {
			t.Fatal(err)
		}
		if _, err := ParseOffer(&ev); RuleOf(err) != c.rule {
			t.Errorf("created_at %d: %v", c.at, err)
		}
	}
	if string(RuleCreatedAt) != "created-at-range" {
		t.Fatal(RuleCreatedAt)
	}
}

// MON-02 / AUD-09 (P3F-5): one conversion from a pot's reward unit to zap msat; any other unit pays nothing.
func TestPotMsat(t *testing.T) {
	for _, c := range []struct {
		unit string
		in   int64
		want string
		ok   bool
	}{{"sat", 445, "445000", true}, {"msat", 445, "445", true}, {"SAT", 1, "", false}, {"usd", 1, "", false}, {"", 1, "", false},
		{"sat", 0, "0", true}, {"sat", -1, "", false}} {
		got, ok := PotMsat(c.unit, big.NewInt(c.in))
		if ok != c.ok || (ok && got.String() != c.want) {
			t.Errorf("%d %s: %v %v", c.in, c.unit, got, ok)
		}
	}
	if _, ok := PotMsat("sat", nil); ok {
		t.Fatal("nil")
	}
}
