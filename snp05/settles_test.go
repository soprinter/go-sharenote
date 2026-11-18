package snp05

import (
	"errors"
	"fmt"
	"math/big"
	"testing"
)

func rid(k uint64) string { return fmt.Sprintf("%064x", k+1) }

// ledger is an in-memory Ledger: receipt ids → refs, msat owed per (offer, period), periods already paid.
type ledger struct {
	refs map[string]ReceiptRef
	owed map[uint64]int64 // period → msat (offer "o")
	pot  int64
	paid map[uint64]bool
	// notFinal are periods whose final part is not published.
	notFinal map[uint64]bool
}

func (l *ledger) Receipt(id string) (ReceiptRef, bool) { r, ok := l.refs[id]; return r, ok }

// payeeKey is the identity every test ledger is kept for.
var payeeKey = fmt.Sprintf("%064x", 0xa11ce)

func (l *ledger) Payee() string { return payeeKey }

// issuerKey signs every test payout; strangerKey is anyone else.
var issuerKey, strangerKey = fmt.Sprintf("%064x", 0x155e), fmt.Sprintf("%064x", 0xbad)

func (l *ledger) Issuer() string { return issuerKey }

// AllFinal: a period is final when some receipt id names it as its final part (notFinal lists exceptions).
func (l *ledger) AllFinal(s Span) bool {
	for p := range l.notFinal {
		if p >= s.From && p <= s.To {
			return false
		}
	}
	return true
}

func (l *ledger) Owed(s Span) *big.Int {
	if s.Pot {
		return big.NewInt(l.pot)
	}
	sum := int64(0)
	for p := s.From; p <= s.To; p++ {
		sum += l.owed[p]
	}
	return big.NewInt(sum)
}

func (l *ledger) Paid(s Span) bool {
	if s.Pot {
		return l.paid[1<<63]
	}
	for p := s.From; p <= s.To; p++ {
		if l.paid[p] {
			return true
		}
	}
	return false
}

// hourly is a ledger of n hourly periods, each owing 100 msat, each with a final part rid(k).
func hourly(n uint64) *ledger {
	l := &ledger{refs: map[string]ReceiptRef{}, owed: map[uint64]int64{}, paid: map[uint64]bool{}, notFinal: map[uint64]bool{}}
	for k := uint64(0); k < n; k++ {
		l.refs[rid(k)] = ReceiptRef{Offer: "o", Period: k, Final: true}
		l.owed[k] = 100
	}
	return l
}

func zapWith(amount int64, ss []Settles) *ZapRequest {
	z := &ZapRequest{Signer: issuerKey, AmountMsat: big.NewInt(amount), Tags: [][]string{{"payee", payeeKey}}}
	for _, s := range ss {
		z.Tags = append(z.Tags, s.Tag())
	}
	return z
}

// SNP-05 §Example: a payout for 72 hourly periods each below the payee's min is one zap: one range tag over the 72.
func TestPlanSettles72(t *testing.T) {
	var owed []Due
	for k := uint64(0); k < 72; k++ {
		owed = append(owed, Due{Receipt: rid(k), Period: k, Msat: big.NewInt(100)})
	}
	ss, rest, err := PlanSettles(owed)
	if err != nil || len(rest) != 0 || len(ss) != 1 || !ss[0].IsRange() || ss[0].First != rid(0) || ss[0].Last != rid(71) || ss[0].Msat.Int64() != 7200 {
		t.Fatal(ss, rest, err)
	}
	if spans, err := CheckPayout(zapWith(7200, ss), hourly(72)); err != nil || len(spans) != 1 || spans[0].To != 71 {
		t.Fatal(spans, err)
	}
	// 24 or fewer: one tag each.
	ss, _, _ = PlanSettles(owed[:24])
	if len(ss) != 24 || ss[0].IsRange() {
		t.Fatal(ss)
	}
	if _, _, err := PlanSettles(nil); err == nil {
		t.Fatal("nothing owed")
	}
	if _, _, err := PlanSettles([]Due{owed[1], owed[0]}); err == nil {
		t.Fatal("not ascending")
	}
	if _, _, err := PlanSettles([]Due{{Receipt: rid(0), Period: 0, Msat: big.NewInt(-1)}}); err == nil {
		t.Fatal("below 0")
	}
	// P3R2-COR-01: owed {3, 31…102}: the isolated oldest period does not stall the plan; the run behind it folds.
	// One zap: a range over 31…102 and a single for 3, nothing left.
	l := hourly(103)
	gap := []Due{{Receipt: rid(3), Period: 3, Msat: big.NewInt(1)}}
	for k := uint64(31); k <= 102; k++ {
		gap = append(gap, Due{Receipt: rid(k), Period: k, Msat: big.NewInt(1)})
	}
	for k := range l.owed {
		l.owed[k] = 0
	}
	for _, d := range gap {
		l.owed[d.Period] = 1
	}
	ss, rest, err = PlanSettles(gap)
	if err != nil || len(rest) != 0 || len(ss) != 2 || ss[0].First != rid(31) || ss[0].Last != rid(102) || ss[1].First != rid(3) {
		t.Fatal(ss, rest, err)
	}
	for k := uint64(4); k <= 30; k++ {
		l.paid[k] = true
	}
	if spans, err := CheckPayout(zapWith(73, ss), l); err != nil || len(spans) != 2 {
		t.Fatal(spans, err)
	}
	// 30 isolated periods then a run of 40: the run folds, the 23 oldest isolated ones follow, 7 left.
	var iso []Due
	for k := uint64(0); k < 60; k += 2 {
		iso = append(iso, Due{Receipt: rid(k), Period: k, Msat: big.NewInt(5)})
	}
	for k := uint64(100); k < 140; k++ {
		iso = append(iso, Due{Receipt: rid(k), Period: k, Msat: big.NewInt(5)})
	}
	ss, rest, err = PlanSettles(iso)
	if err != nil || len(ss) != 24 || ss[0].First != rid(100) || ss[0].Last != rid(139) || ss[0].Msat.Int64() != 200 ||
		ss[23].First != rid(44) || len(rest) != 7 || rest[0].Period != 46 {
		t.Fatal(ss, rest, err)
	}
	// Two runs: the longer folds, the oldest on a tie.
	two := append(append([]Due{}, owed[0:30]...), owed[40:72]...)
	ss, rest, err = PlanSettles(two)
	if err != nil || ss[0].First != rid(40) || ss[0].Last != rid(71) || len(ss) != 24 || len(rest) != 30-23 {
		t.Fatal(ss[0], len(ss), len(rest), err)
	}
	tie := append(append([]Due{}, owed[0:30]...), owed[40:70]...)
	if ss, _, _ = PlanSettles(tie); ss[0].First != rid(0) || ss[0].Last != rid(29) {
		t.Fatal(ss[0])
	}
}

// P3R2-COR-03: periods owing the payee nothing join runs only inside a range: never a single tag, never a range end,
// never left over.
func TestPlanSettlesZeros(t *testing.T) {
	var owed []Due
	for k := uint64(0); k < 40; k++ {
		m := int64(10)
		if k%5 == 0 || k == 39 { // 0, 5, …, 35 and the newest owe nothing
			m = 0
		}
		owed = append(owed, Due{Receipt: rid(k), Period: k, Msat: big.NewInt(m)})
	}
	ss, rest, err := PlanSettles(owed)
	if err != nil || len(rest) != 0 || len(ss) != 1 || ss[0].First != rid(1) || ss[0].Last != rid(38) || ss[0].Msat.Int64() != 310 {
		t.Fatal(ss, rest, err)
	}
	// ≤ 24 owed something: singles only, the zeros dropped.
	ss, _, _ = PlanSettles(owed[:10])
	for _, s := range ss {
		if s.Msat.Sign() == 0 || s.IsRange() {
			t.Fatal(ss)
		}
	}
	if len(ss) != 8 {
		t.Fatal(len(ss))
	}
	if _, _, err := PlanSettles([]Due{{Receipt: rid(0), Period: 0, Msat: new(big.Int)}}); err == nil {
		t.Fatal("nothing owed")
	}
}

// FuzzPlanSettles: whatever is owed, the plan is at most MaxSettles tags with at most one range, every tag and range
// end owes something, the tags and what is left cover exactly the periods owed something, and the zap checks.
func FuzzPlanSettles(f *testing.F) {
	f.Add([]byte{1, 1, 0, 1, 2, 1, 1, 1, 0, 0, 3})
	f.Fuzz(func(t *testing.T, gaps []byte) {
		if len(gaps) > 200 {
			return
		}
		l := hourly(0)
		var owed []Due
		p := uint64(0)
		for i, g := range gaps {
			p += uint64(g%3) + 1 // 1: next, 2–3: a gap
			m := int64(g>>2) % 4
			owed = append(owed, Due{Receipt: rid(p), Period: p, Msat: big.NewInt(m)})
			l.refs[rid(p)] = ReceiptRef{Offer: "o", Period: p, Final: true}
			l.owed[p] = m
			_ = i
		}
		ss, rest, err := PlanSettles(owed)
		some := 0
		for _, d := range owed {
			if d.Msat.Sign() > 0 {
				some++
			}
		}
		if some == 0 {
			if err == nil {
				t.Fatal("nothing owed planned")
			}
			return
		}
		if err != nil || len(ss) == 0 || len(ss) > MaxSettles {
			t.Fatal(err, len(ss))
		}
		for q := uint64(0); q <= p+1; q++ {
			if _, ok := l.owed[q]; !ok {
				l.paid[q] = true // a gap: paid already
			}
		}
		for _, d := range rest {
			l.paid[d.Period] = true
		}
		covered := 0
		spans, err := CheckPayout(zapWith(sumOf(ss), ss), l)
		if err != nil {
			t.Fatal(err)
		}
		for _, sp := range spans {
			for q := sp.From; q <= sp.To; q++ {
				if l.owed[q] > 0 {
					covered++
				}
			}
		}
		if covered+len(rest) != some {
			t.Fatal(covered, len(rest), some)
		}
	})
}

func TestParseSettles(t *testing.T) {
	one := []string{"settles", rid(0), "100"}
	rng := []string{"settles", rid(1), "200", rid(2)}
	for name, c := range map[string]struct {
		tags   [][]string
		amount int64
		ok     bool
	}{
		"one":                     {[][]string{one}, 100, true},
		"one and a range":         {[][]string{one, rng}, 300, true},
		"a sum below the amount":  {[][]string{one}, 101, false},
		"a sum above the amount":  {[][]string{one, rng}, 299, false},
		"no settles":              {[][]string{{"e", rid(0)}}, 0, false},
		"two ranges":              {[][]string{rng, {"settles", rid(3), "1", rid(4)}}, 201, false},
		"a receipt named twice":   {[][]string{one, one}, 200, false},
		"a range end named twice": {[][]string{rng, {"settles", rid(2), "0"}}, 200, false},
		"not hex":                 {[][]string{{"settles", "x", "1"}}, 1, false},
		"msat not decimal":        {[][]string{{"settles", rid(0), "1.0"}}, 1, false},
		"msat negative":           {[][]string{{"settles", rid(0), "-1"}}, -1, false},
		"short":                   {[][]string{{"settles", rid(0)}}, 0, false},
		"a range end not hex":     {[][]string{{"settles", rid(0), "1", "zz"}}, 1, false},
		"25 tags":                 {tags25(), 25, false},
		"24 tags":                 {tags25()[:24], 24, true},
	} {
		_, err := ParseSettles(c.tags, big.NewInt(c.amount))
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && !errors.Is(err, ErrSettles) {
			t.Errorf("%s: %T", name, err)
		}
	}
}

func tags25() [][]string {
	var out [][]string
	for k := uint64(0); k < 25; k++ {
		out = append(out, []string{"settles", rid(k), "1"})
	}
	return out
}

func sumOf(ss []Settles) int64 {
	n := int64(0)
	for _, s := range ss {
		n += s.Msat.Int64()
	}
	return n
}

func TestCheckPayout(t *testing.T) {
	ss := func(tags ...Settles) []Settles { return tags }
	one := func(k uint64, msat int64) Settles { return Settles{First: rid(k), Msat: big.NewInt(msat)} }
	rng := func(a, b uint64, msat int64) Settles {
		return Settles{First: rid(a), Last: rid(b), Msat: big.NewInt(msat)}
	}
	sum := func(s []Settles) int64 {
		n := int64(0)
		for _, x := range s {
			n += x.Msat.Int64()
		}
		return n
	}
	cases := []struct {
		name string
		tags []Settles
		prep func(l *ledger)
		ok   bool
	}{
		{"one period, its amount", ss(one(0, 100)), nil, true},
		{"one period, 1 msat short", ss(one(0, 99)), nil, false},
		{"one period, 1 msat over", ss(one(0, 101)), nil, false},
		{"a range", ss(rng(0, 4, 500)), nil, true},
		{"a range with a single tag inside it, cut out", ss(rng(0, 4, 400), one(2, 100)), nil, true},
		{"a range counting the single inside it again", ss(rng(0, 4, 500), one(2, 100)), nil, false},
		{"a range backwards", ss(rng(4, 0, 500)), nil, false},
		{"a range of one period", ss(rng(3, 3, 100)), nil, false},
		{"a period already paid", ss(one(1, 100)), func(l *ledger) { l.paid[1] = true }, false},
		{"a range over a period already paid", ss(rng(0, 4, 500)), func(l *ledger) { l.paid[2] = true }, false},
		{"a period named twice", ss(one(1, 100), one(1, 100)), nil, false},
		{"a part that is not final", ss(one(9, 100)), func(l *ledger) { l.refs[rid(9)] = ReceiptRef{Offer: "o", Period: 9} }, false},
		{"receipts of two offers", ss(one(0, 100), one(8, 100)), func(l *ledger) { l.refs[rid(8)] = ReceiptRef{Offer: "x", Period: 8, Final: true} }, false},
		{"an unknown receipt", ss(one(99, 1)), func(l *ledger) { delete(l.refs, rid(99)) }, false},
		{"a pot receipt", ss(Settles{First: rid(50), Msat: big.NewInt(445000)}), func(l *ledger) {
			l.refs[rid(50)] = ReceiptRef{Offer: "o", Pot: true}
			l.pot = 445000
		}, true},
		{"a pot receipt as a range end", ss(Settles{First: rid(50), Last: rid(1), Msat: big.NewInt(0)}), func(l *ledger) {
			l.refs[rid(50)] = ReceiptRef{Offer: "o", Pot: true}
		}, false},
		{"a pot paid twice", ss(Settles{First: rid(50), Msat: big.NewInt(1)}), func(l *ledger) {
			l.refs[rid(50)] = ReceiptRef{Offer: "o", Pot: true}
			l.pot = 1
			l.paid[1<<63] = true
		}, false},
		// COR-03: a range over a period without its final part is refused.
		{"a range over a non-final middle period", ss(rng(0, 4, 500)), func(l *ledger) { l.notFinal[2] = true }, false},
		// AUD-08: two ids of one re-signed final part resolve to one period: naming both pays it twice.
		{"two ids of one final part", ss(one(1, 100), Settles{First: rid(77), Msat: big.NewInt(100)}), func(l *ledger) {
			l.refs[rid(77)] = ReceiptRef{Offer: "o", Period: 1, Final: true}
		}, false},
		{"the other id of a period already paid", ss(Settles{First: rid(77), Msat: big.NewInt(100)}), func(l *ledger) {
			l.refs[rid(77)] = ReceiptRef{Offer: "o", Period: 1, Final: true}
			l.paid[1] = true
		}, false},
		// COR-03: a 0-msat single tag names nothing owed; a range never ends on a period owing nothing.
		{"a single tag of 0 msat", ss(one(0, 0)), func(l *ledger) { l.owed[0] = 0 }, false},
		{"a range ending on a period owing nothing", ss(rng(0, 4, 400)), func(l *ledger) { l.owed[4] = 0 }, false},
		{"a range starting on a period owing nothing", ss(rng(0, 4, 400)), func(l *ledger) { l.owed[0] = 0 }, false},
		{"a range with a period owing nothing inside", ss(rng(0, 4, 400)), func(l *ledger) { l.owed[2] = 0 }, true},
		{"a huge range checked by spans, not by walking", ss(rng(0, 1<<40, 1<<40+1)), func(l *ledger) {
			l.refs[rid(1<<40)] = ReceiptRef{Offer: "o", Period: 1 << 40, Final: true}
			l.owed = map[uint64]int64{}
		}, true},
	}
	for _, c := range cases {
		l := hourly(10)
		if c.prep != nil {
			c.prep(l)
		}
		if c.name == "a huge range checked by spans, not by walking" {
			l2 := &spanLedger{ledger: l}
			if _, err := CheckPayout(zapWith(sum(c.tags), c.tags), l2); (err == nil) != c.ok {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		if _, err := CheckPayout(zapWith(sum(c.tags), c.tags), l); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// spanLedger answers spans in O(1): nothing owed and nothing paid outside the 10 hourly periods.
type spanLedger struct{ *ledger }

func (l *spanLedger) Owed(s Span) *big.Int { return new(big.Int).SetUint64(s.To - s.From + 1) }
func (l *spanLedger) Paid(Span) bool       { return false }
func (l *spanLedger) AllFinal(Span) bool   { return true }

// AUD-07: a payout names its payee; another payee's, none or two are refused.
func TestPayoutPayee(t *testing.T) {
	ss := []Settles{{First: rid(0), Msat: big.NewInt(100)}}
	for name, tags := range map[string][][]string{
		"none": {{"settles", rid(0), "100"}}, "another": {{"payee", fmt.Sprintf("%064x", 0xb0b)}, {"settles", rid(0), "100"}},
		"two": {{"payee", payeeKey}, {"payee", payeeKey}, {"settles", rid(0), "100"}}, "empty": {{"payee", ""}, {"settles", rid(0), "100"}},
	} {
		if _, err := CheckPayout(&ZapRequest{Signer: issuerKey, AmountMsat: big.NewInt(100), Tags: tags}, hourly(1)); !errors.Is(err, ErrPayee) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := CheckPayout(zapWith(100, ss), hourly(1)); err != nil {
		t.Fatal(err)
	}
}

// EXT-12: a 4th element always makes a range; elements past it are ignored.
func TestSettlesExtraElements(t *testing.T) {
	got, err := ParseSettles([][]string{{"settles", rid(0), "5", rid(3), "future", "x"}}, big.NewInt(5))
	if err != nil || !got[0].IsRange() || got[0].Last != rid(3) {
		t.Fatal(got, err)
	}
	if _, err := ParseSettles([][]string{{"settles", rid(0), "5", "future"}}, big.NewInt(5)); err == nil {
		t.Fatal("a 4th element is a range end")
	}
}

// lnLedger: the issuer's periods of offer with the guest's pay; paid lists (offer, start) paid by the issuer.
type lnLedger struct {
	periods map[uint64][2]int64 // start → end, msat
	offer   string
	paid    map[uint64]bool
}

func (l *lnLedger) Issuer() string { return issuerKey }
func (l *lnLedger) Owed(o string, start uint64) (uint64, *big.Int, bool) {
	p, ok := l.periods[start]
	if o != l.offer || !ok {
		return 0, nil, false
	}
	return uint64(p[0]), big.NewInt(p[1]), true
}
func (l *lnLedger) Paid(o string, start uint64) bool { return o == l.offer && l.paid[start] }

// MON-04, P3R2-MON-06, AUD-04: an ln: guest's payout names each period by its exact bounds with exactly its pay,
// is signed by the issuer, and never pays a period twice.
func TestLnGuestPayout(t *testing.T) {
	offer := rid(500)
	ps := []LnPeriod{{offer, 0, 3600, big.NewInt(1200)}, {offer, 3600, 7200, big.NewInt(800)}}
	z, err := LnGuestZap("alice@ln.example", payeeKey, ps, []string{"wss://r.example"}, 1)
	if err != nil || z.AmountMsat.Int64() != 2000 {
		t.Fatal(z, err)
	}
	z.Signer = issuerKey
	ledger := func() *lnLedger {
		return &lnLedger{offer: offer, periods: map[uint64][2]int64{0: {3600, 1200}, 3600: {7200, 800}}, paid: map[uint64]bool{}}
	}
	if got, err := CheckLnGuestPayout(z, "alice@ln.example", ledger()); err != nil || len(got) != 2 {
		t.Fatal(got, err)
	}
	if _, err := CheckLnGuestPayout(z, "bob@ln.example", ledger()); !errors.Is(err, ErrPayee) {
		t.Fatal(err)
	}
	l := ledger()
	l.paid[3600] = true
	if _, err := CheckLnGuestPayout(z, "alice@ln.example", l); !errors.Is(err, ErrSettles) {
		t.Fatal("a period paid before", err)
	}
	stranger := *z
	stranger.Signer = strangerKey
	if _, err := CheckLnGuestPayout(&stranger, "alice@ln.example", ledger()); !errors.Is(err, ErrPayoutSigner) {
		t.Fatal("a stranger's zap pays nothing", err)
	}
	for name, l := range map[string]*lnLedger{
		"owed 1 msat more":   {offer: offer, periods: map[uint64][2]int64{0: {3600, 1201}, 3600: {7200, 800}}},
		"owed 1 msat less":   {offer: offer, periods: map[uint64][2]int64{0: {3600, 1199}, 3600: {7200, 800}}},
		"another end":        {offer: offer, periods: map[uint64][2]int64{0: {3601, 1200}, 3600: {7200, 800}}},
		"not a period":       {offer: offer, periods: map[uint64][2]int64{0: {3600, 1200}}},
		"not issuer's offer": {offer: rid(501), periods: map[uint64][2]int64{0: {3600, 1200}, 3600: {7200, 800}}},
	} {
		if _, err := CheckLnGuestPayout(z, "alice@ln.example", l); !errors.Is(err, ErrSettles) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := LnGuestZap("alice@ln.example", payeeKey, []LnPeriod{{offer, 0, 3600, big.NewInt(0)}}, []string{"wss://r.example"}, 1); err == nil {
		t.Fatal("a period of 0 msat")
	}
	for name, tags := range map[string][][]string{
		"twice":        {{"period", offer, "0", "3600", "1"}, {"period", offer, "0", "3600", "1"}},
		"end <= start": {{"period", offer, "3600", "3600", "2"}},
		"with settles": {{"period", offer, "0", "3600", "1"}, {"settles", rid(0), "1"}},
		"bad msat":     {{"period", offer, "0", "3600", "01"}, {"period", offer, "3600", "7200", "1"}},
		"zero msat":    {{"period", offer, "0", "3600", "0"}, {"period", offer, "3600", "7200", "2"}},
		"none":         {},
	} {
		if _, err := ParseLnPeriods(tags, big.NewInt(2)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := ParseLnPeriods([][]string{{"period", offer, "0", "3600", "2"}}, big.NewInt(3)); err == nil {
		t.Fatal("sum differs from amount")
	}
}

// P3R2-AUD-04: a payout zap request signed by anyone but the issuer is a gift: it settles nothing.
func TestPayoutSigner(t *testing.T) {
	ss := []Settles{{First: rid(0), Msat: big.NewInt(100)}}
	for _, k := range []string{strangerKey, ""} {
		z := zapWith(100, ss)
		z.Signer = k
		if _, err := CheckPayout(z, hourly(1)); !errors.Is(err, ErrPayoutSigner) {
			t.Fatal(k, err)
		}
	}
}
