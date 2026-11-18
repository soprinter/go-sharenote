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
	z := &ZapRequest{AmountMsat: big.NewInt(amount), Tags: [][]string{{"payee", payeeKey}}}
	for _, s := range ss {
		z.Tags = append(z.Tags, s.Tag())
	}
	return z
}

// SNP-05 §Example: a payout for 72 hourly periods each below the payee's min is one zap with 24 settles tags — the
// 23 newest periods one each, the 49 before them in one range tag.
func TestPlanSettles72(t *testing.T) {
	var owed []Due
	for k := uint64(0); k < 72; k++ {
		owed = append(owed, Due{Receipt: rid(k), Period: k, Msat: big.NewInt(100)})
	}
	ss, rest, err := PlanSettles(owed)
	if err != nil || len(rest) != 0 {
		t.Fatal(err, rest)
	}
	if len(ss) != 24 || !ss[0].IsRange() || ss[0].First != rid(0) || ss[0].Last != rid(48) || ss[0].Msat.Int64() != 4900 {
		t.Fatal(ss[0], len(ss))
	}
	for i, s := range ss[1:] {
		if s.IsRange() || s.First != rid(uint64(49+i)) || s.Msat.Int64() != 100 {
			t.Fatal(i, s)
		}
	}
	l := hourly(72)
	spans, err := CheckPayout(zapWith(7200, ss), l)
	if err != nil {
		t.Fatal(err)
	}
	covered := uint64(0)
	for _, s := range spans {
		covered += s.To - s.From + 1
	}
	if covered != 72 {
		t.Fatal(spans)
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
	// COR-03: the range folds only a contiguous run. Owed {3, 31…60} (4…30 paid): the run is {3} alone, so no
	// range: the 24 oldest one each, the rest for a later zap — never a range over the paid periods 4…30.
	gap := []Due{owed[3]}
	gap = append(gap, owed[31:61]...)
	ss, rest, err = PlanSettles(gap)
	if err != nil || len(ss) != 24 || len(rest) != len(gap)-24 {
		t.Fatal(len(ss), len(rest), err)
	}
	for _, s := range ss {
		if s.IsRange() {
			t.Fatal("a range over a gap")
		}
	}
	// A run then a gap: the run folds, the periods after the gap follow one each.
	mixed := append(append([]Due{}, owed[0:30]...), owed[40:72]...)
	ss, rest, err = PlanSettles(mixed)
	if err != nil || !ss[0].IsRange() || ss[0].First != rid(0) || ss[0].Last != rid(29) || len(ss) != 24 || len(rest) != 32-23 {
		t.Fatal(ss[0], len(ss), len(rest), err)
	}
	if spans, err := CheckPayout(zapWith(sumOf(ss), ss), hourly(72)); err != nil || len(spans) != 24 {
		t.Fatal(spans, err)
	}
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
		{"a part that is not final", ss(one(9, 0)), func(l *ledger) { l.refs[rid(9)] = ReceiptRef{Offer: "o", Period: 9} }, false},
		{"receipts of two offers", ss(one(0, 100), one(8, 0)), func(l *ledger) { l.refs[rid(8)] = ReceiptRef{Offer: "x", Period: 8, Final: true} }, false},
		{"an unknown receipt", ss(one(99, 0)), func(l *ledger) { delete(l.refs, rid(99)) }, false},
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
		{"a huge range checked by spans, not by walking", ss(rng(0, 1<<40, 0)), func(l *ledger) {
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

func (l *spanLedger) Owed(Span) *big.Int { return big.NewInt(0) }
func (l *spanLedger) Paid(Span) bool     { return false }
func (l *spanLedger) AllFinal(Span) bool { return true }

// AUD-07: a payout names its payee; another payee's, none or two are refused.
func TestPayoutPayee(t *testing.T) {
	ss := []Settles{{First: rid(0), Msat: big.NewInt(100)}}
	for name, tags := range map[string][][]string{
		"none": {{"settles", rid(0), "100"}}, "another": {{"payee", fmt.Sprintf("%064x", 0xb0b)}, {"settles", rid(0), "100"}},
		"two": {{"payee", payeeKey}, {"payee", payeeKey}, {"settles", rid(0), "100"}}, "empty": {{"payee", ""}, {"settles", rid(0), "100"}},
	} {
		if _, err := CheckPayout(&ZapRequest{AmountMsat: big.NewInt(100), Tags: tags}, hourly(1)); !errors.Is(err, ErrPayee) {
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

// MON-04: an ln: guest's payout names each period; a period paid before (a retry after a crash) is refused.
func TestLnGuestPayout(t *testing.T) {
	offer := rid(500)
	ps := []LnPeriod{{offer, 0, 3600, big.NewInt(1200)}, {offer, 3600, 7200, big.NewInt(800)}}
	z, err := LnGuestZap("alice@ln.example", payeeKey, ps, []string{"wss://r.example"}, 1)
	if err != nil || z.AmountMsat.Int64() != 2000 {
		t.Fatal(z, err)
	}
	none := func(string, uint64) bool { return false }
	if got, err := CheckLnGuestPayout(z, "alice@ln.example", none); err != nil || len(got) != 2 {
		t.Fatal(got, err)
	}
	if _, err := CheckLnGuestPayout(z, "bob@ln.example", none); !errors.Is(err, ErrPayee) {
		t.Fatal(err)
	}
	paid := func(o string, s uint64) bool { return o == offer && s == 3600 }
	if _, err := CheckLnGuestPayout(z, "alice@ln.example", paid); !errors.Is(err, ErrSettles) {
		t.Fatal("a period paid before", err)
	}
	for name, tags := range map[string][][]string{
		"twice":        {{"period", offer, "0", "3600", "1"}, {"period", offer, "0", "3600", "1"}},
		"end <= start": {{"period", offer, "3600", "3600", "2"}},
		"with settles": {{"period", offer, "0", "3600", "1"}, {"settles", rid(0), "1"}},
		"bad msat":     {{"period", offer, "0", "3600", "01"}, {"period", offer, "3600", "7200", "1"}},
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
