package snp05

import (
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"

	"github.com/soprinter/go-sharenote/v3/internal/evt"
)

// MaxSettles is the most settles tags one payout zap carries.
const MaxSettles = 24

// Settles is a payout zap's `settles` tag (SNP-05 §Settling): one receipt — a pot receipt, or a period's final part —
// with the msat it pays, or with Last set, a range of periods from First's to Last's (both final parts).
type Settles struct {
	First string
	Msat  *big.Int
	Last  string // "" for one receipt
}

// IsRange reports whether the tag settles a range of periods.
func (s Settles) IsRange() bool { return s.Last != "" }

// Tag returns the settles tag.
func (s Settles) Tag() []string {
	t := []string{"settles", s.First, s.Msat.String()}
	if s.Last != "" {
		t = append(t, s.Last)
	}
	return t
}

// ErrSettles is a payout zap whose settles tags break SNP-05 §Settling.
var ErrSettles = errors.New("snp05: settles tags")

func settlesErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrSettles, fmt.Sprintf(format, a...))
}

// ParseSettles reads the settles tags of a zap request's tags: each ["settles", <receipt id>, <msat>] or
// ["settles", <first receipt id>, <msat>, <last receipt id>] with 64-hex ids and a decimal msat (a 4th element always
// makes a range; elements after it are ignored, SNP-05 §Settling); 1 to MaxSettles of
// them, at most one a range, no receipt named twice, their msat adding up to amount.
func ParseSettles(tags [][]string, amount *big.Int) ([]Settles, error) {
	var out []Settles
	sum, ranges := new(big.Int), 0
	named := map[string]bool{}
	for _, t := range tags {
		if len(t) == 0 || t[0] != "settles" {
			continue
		}
		if len(t) < 3 || !evt.IsHex64(t[1]) || !evt.IsDecimal(t[2]) || len(t) > 3 && !evt.IsHex64(t[3]) {
			return nil, settlesErr("%v not in form", t)
		}
		s := Settles{First: t[1]}
		s.Msat, _ = new(big.Int).SetString(t[2], 10)
		if len(t) > 3 {
			s.Last = t[3]
			ranges++
		}
		for _, id := range []string{s.First, s.Last} {
			if id == "" {
				continue
			}
			if named[id] {
				return nil, settlesErr("receipt %s named twice", id)
			}
			named[id] = true
		}
		sum.Add(sum, s.Msat)
		out = append(out, s)
	}
	switch {
	case len(out) == 0 || len(out) > MaxSettles:
		return nil, settlesErr("%d settles tags, want 1 to %d", len(out), MaxSettles)
	case ranges > 1:
		return nil, settlesErr("%d range tags, at most 1", ranges)
	case amount == nil || sum.Cmp(amount) != 0:
		return nil, settlesErr("settles add up to %s msat, the zap's amount is %v", sum, amount)
	}
	return out, nil
}

// Due is one settlement a payee is owed: a pot receipt, or a period (by its index) whose final part is Receipt,
// with the payee's msat over it.
type Due struct {
	Receipt string
	Period  uint64
	Msat    *big.Int
}

// PlanSettles returns the settles tags of one payout zap over owed — the payee's unpaid periods of one offer whose
// final part is published, oldest first, ascending — and the owed periods left for a later zap (SNP-05 §Settling).
// A period with nothing owed to the payee (Msat 0) may be listed to join two runs; it is only ever named inside a
// range, never by a single tag or as a range end (P3R2-COR-03), and is never left over. With at most MaxSettles
// periods owed something, one tag each and nothing left. Past that, one range folds a contiguous run (periods k,
// k+1, …: a range settles every period between its ends, so it never spans a gap — a period paid already, or one
// whose final part is not published): the run with the most periods owed something, the oldest on a tie, trimmed to
// ends owed something (P3R2-COR-01: a run behind isolated periods is still folded, so one zap carries as much as one
// zap can and a payout never stalls on the same isolated periods). The other periods owed something follow one tag
// each, oldest first, up to MaxSettles tags in all; the rest are left. A run of fewer than two periods owed
// something is no range: then the MaxSettles oldest get one tag each.
func PlanSettles(owed []Due) (tags []Settles, rest []Due, err error) {
	for i := 1; i < len(owed); i++ {
		if owed[i].Period <= owed[i-1].Period {
			return nil, nil, settlesErr("owed periods not in ascending order")
		}
	}
	for _, d := range owed {
		if d.Msat == nil || d.Msat.Sign() < 0 {
			return nil, nil, settlesErr("period %d: no msat, or below 0", d.Period)
		}
	}
	var some []int // indices of the periods owed something
	for i, d := range owed {
		if d.Msat.Sign() > 0 {
			some = append(some, i)
		}
	}
	if len(some) == 0 {
		return nil, nil, settlesErr("nothing owed")
	}
	single := func(d Due) Settles { return Settles{First: d.Receipt, Msat: new(big.Int).Set(d.Msat)} }
	if len(some) <= MaxSettles {
		for _, i := range some {
			tags = append(tags, single(owed[i]))
		}
		return tags, nil, nil
	}
	// The best run: [a, b] indices into owed, both owed something, contiguous periods between, most owed inside.
	bestA, bestB, bestN := -1, -1, 0
	for start := 0; start < len(owed); {
		end := start
		for end+1 < len(owed) && owed[end+1].Period == owed[end].Period+1 {
			end++
		}
		a, b, n := -1, -1, 0
		for i := start; i <= end; i++ {
			if owed[i].Msat.Sign() > 0 {
				if a < 0 {
					a = i
				}
				b = i
				n++
			}
		}
		if n >= 2 && n > bestN {
			bestA, bestB, bestN = a, b, n
		}
		start = end + 1
	}
	left := MaxSettles
	if bestN > 0 {
		sum := new(big.Int)
		for _, d := range owed[bestA : bestB+1] {
			sum.Add(sum, d.Msat)
		}
		tags = append(tags, Settles{First: owed[bestA].Receipt, Msat: sum, Last: owed[bestB].Receipt})
		left--
	}
	for _, i := range some {
		if bestN > 0 && i >= bestA && i <= bestB {
			continue
		}
		if left > 0 {
			tags = append(tags, single(owed[i]))
			left--
		} else {
			rest = append(rest, owed[i])
		}
	}
	return tags, rest, nil
}

// ReceiptRef is what a receipt id names for a payout check: the offer, whether it is a pot receipt, its period index
// (a part) and whether it is the period's final part.
type ReceiptRef struct {
	Offer  string
	Pot    bool
	Period uint64
	Final  bool
}

// Span names settlements of one offer: its pot (Pot, From = To = 0), or its periods From to To, both included.
type Span struct {
	Offer    string
	Pot      bool
	From, To uint64
}

// Ledger is what a payout check reads about one payee's receipts and payments. Spans let a range be checked
// without walking its periods one by one.
type Ledger interface {
	// Issuer is the key of the receipts' issuer: only a zap request it signed is a payout (P3R2-AUD-04, P3F2-8).
	Issuer() string
	// Payee is the identity the ledger is kept for: the one a payout's payee tag must name.
	Payee() string
	// Receipt resolves a receipt id the zap names to what it is — the offer, its pot or the period, and whether it is
	// the period's final part. Ids of receipts with the same tags resolve to the same thing (a part re-signed
	// unchanged is the same part, P3R1-AUD-08): paid-ness is per (offer, period, payee), never per id.
	Receipt(id string) (ReceiptRef, bool)
	// AllFinal reports whether every period of a span of periods has its final part published.
	AllFinal(s Span) bool
	// Owed is the payee's msat over a span: the pot receipt's amount converted with snp04.PotMsat (sat ×1000, msat
	// ×1; another unit is never settled by zap), or the sum of its amounts over the parts of the span's periods (0
	// for a period without any).
	Owed(s Span) *big.Int
	// Paid reports whether a received zap signed by the issuer already named any settlement of the span for this
	// payee. A zap signed by any other key is a gift: it settles nothing and blocks nothing, so it is never counted
	// here.
	Paid(s Span) bool
}

// ErrPayee is a payout zap without exactly one payee tag naming the ledger's payee.
var ErrPayee = errors.New("snp05: payee tag")

// ErrPayoutSigner is a payout zap whose zap request the receipts' issuer did not sign: a gift, which settles
// nothing and blocks nothing (SNP-05 §Settling, P3R2-AUD-04).
var ErrPayoutSigner = errors.New("snp05: a payout zap request is signed by the issuer")

// ParsePayee reads a payout zap's one ["payee", <identity>] tag: a 64-hex key, or for an ln: guest "ln:<address>".
func ParsePayee(tags [][]string) (string, error) {
	var out []string
	for _, t := range tags {
		if len(t) > 0 && t[0] == "payee" {
			if len(t) < 2 || t[1] == "" {
				return "", ErrPayee
			}
			out = append(out, t[1])
		}
	}
	if len(out) != 1 {
		return "", ErrPayee
	}
	return out[0], nil
}

// CheckPayout checks a payout zap's settles against what the payee is owed (SNP-05 §Settling): its zap request
// signed by the receipts' issuer (z.Signer, P3R2-AUD-04); exactly one payee tag, the ledger's payee (P3R1-AUD-07);
// parsed by ParseSettles for the zap's amount; every receipt of one offer; a pot receipt named only alone, a period
// only by its final part; a range from an earlier final part to a strictly later one, settling every period between
// its ends that no other tag of the zap names, both ends periods owed something (P3R2-COR-03, COR-06); each single
// tag a positive msat; each tag's msat the payee's amount over what it settles; and nothing settled twice — by two
// tags, or by a zap already received (one (offer, period, payee) is never paid twice); a range only over periods
// whose final parts are all published (P3R1-COR-03). It returns the spans the zap pays, the single tags first.
func CheckPayout(z *ZapRequest, l Ledger) ([]Span, error) {
	if z.Signer == "" || z.Signer != l.Issuer() {
		return nil, ErrPayoutSigner
	}
	if p, err := ParsePayee(z.Tags); err != nil || p != l.Payee() {
		return nil, ErrPayee
	}
	ss, err := ParseSettles(z.Tags, z.AmountMsat)
	if err != nil {
		return nil, err
	}
	offer := ""
	resolve := func(id string) (ReceiptRef, error) {
		r, ok := l.Receipt(id)
		switch {
		case !ok:
			return r, settlesErr("unknown receipt %s", id)
		case offer != "" && r.Offer != offer:
			return r, settlesErr("receipts of two offers")
		case !r.Pot && !r.Final:
			return r, settlesErr("receipt %s is not a period's final part", id)
		}
		offer = r.Offer
		return r, nil
	}
	var spans []Span
	singles := map[uint64]bool{}
	pot := false
	var rng *Settles
	for i := range ss {
		s := &ss[i]
		if s.IsRange() {
			rng = s
			continue
		}
		if s.Msat.Sign() == 0 {
			return nil, settlesErr("a single tag of 0 msat names nothing owed to the payee")
		}
		r, err := resolve(s.First)
		if err != nil {
			return nil, err
		}
		sp := Span{Offer: r.Offer, Pot: r.Pot, From: r.Period, To: r.Period}
		if r.Pot {
			sp.From, sp.To = 0, 0
			if pot {
				return nil, settlesErr("the pot settled twice")
			}
			pot = true
		} else {
			if singles[r.Period] {
				return nil, settlesErr("period %d settled twice", r.Period)
			}
			singles[r.Period] = true
		}
		if err := checkSpan(l, sp, s.Msat); err != nil {
			return nil, err
		}
		spans = append(spans, sp)
	}
	if rng != nil {
		first, err := resolve(rng.First)
		if err != nil {
			return nil, err
		}
		last, err := resolve(rng.Last)
		if err != nil {
			return nil, err
		}
		if first.Pot || last.Pot || last.Period <= first.Period {
			return nil, settlesErr("range %s..%s is not from an earlier final part to a later one", rng.First, rng.Last)
		}
		for _, p := range []uint64{first.Period, last.Period} {
			if l.Owed(Span{Offer: offer, From: p, To: p}).Sign() == 0 {
				return nil, settlesErr("range end period %d owes the payee nothing", p)
			}
		}
		owed := new(big.Int)
		var inside []uint64 // the periods single tags name are cut out of the range
		for p := range singles {
			if p >= first.Period && p <= last.Period {
				inside = append(inside, p)
			}
		}
		slices.Sort(inside)
		var cut []Span
		from := first.Period
		for _, p := range inside {
			if p > from {
				cut = append(cut, Span{Offer: offer, From: from, To: p - 1})
			}
			from = p + 1
		}
		if from <= last.Period {
			cut = append(cut, Span{Offer: offer, From: from, To: last.Period})
		}
		if !l.AllFinal(Span{Offer: offer, From: first.Period, To: last.Period}) {
			return nil, settlesErr("range %s..%s spans a period without its final part", rng.First, rng.Last)
		}
		for _, sp := range cut {
			if l.Paid(sp) {
				return nil, settlesErr("periods %d to %d already paid", sp.From, sp.To)
			}
			owed.Add(owed, l.Owed(sp))
			spans = append(spans, sp)
		}
		if owed.Cmp(rng.Msat) != 0 {
			return nil, settlesErr("range settles %s msat, the payee is owed %s", rng.Msat, owed)
		}
	}
	return spans, nil
}

// PaidMsat is what a payout zap that CheckPayout accepted adds to the guest's SNP-08 `<paid>` (P3F4-7): the payee's
// amounts over the spans it settles, each period and pot once — a range tag's msat once, never once per period it
// covers. It equals the zap's amount, the sum of its tags' msat; a zap CheckPayout refuses adds nothing.
func PaidMsat(l Ledger, spans []Span) *big.Int {
	sum := new(big.Int)
	for _, sp := range spans {
		sum.Add(sum, l.Owed(sp))
	}
	return sum
}

// LnPaidMsat is what an ln: guest's payout zap that CheckLnGuestPayout accepted adds to its SNP-08 `<paid>`: the sum
// of its period tags' msat, each tag once (P3F4-7).
func LnPaidMsat(periods []LnPeriod) *big.Int {
	sum := new(big.Int)
	for _, p := range periods {
		sum.Add(sum, p.Msat)
	}
	return sum
}

func checkSpan(l Ledger, sp Span, msat *big.Int) error {
	if l.Paid(sp) {
		return settlesErr("%+v already paid", sp)
	}
	if owed := l.Owed(sp); owed.Cmp(msat) != 0 {
		return settlesErr("settles %s msat, the payee is owed %s", msat, owed)
	}
	return nil
}

// LnPeriod is one period an ln: guest's payout zap pays (SNP-05 §Settling, P3R1-MON-04): the offer, the period's
// bounds [Start, End) and the msat paid for it.
type LnPeriod struct {
	Offer      string
	Start, End uint64
	Msat       *big.Int
}

// Tag returns ["period", <offer id>, <start>, <end>, <msat>].
func (p LnPeriod) Tag() []string {
	return []string{"period", p.Offer, strconv.FormatUint(p.Start, 10), strconv.FormatUint(p.End, 10), p.Msat.String()}
}

// LnGuestZap returns the payout zap request to an ln: guest at Lightning address guest (SNP-04 §Lightning-address
// guests): p the LNURL server's nostrPubkey, amount the periods' sum, one ["payee", "ln:<guest>"] and one period tag
// per period paid (1 to MaxSettles, each (offer, start) once, each a positive msat). The offers' issuer signs it
// (ZapRequest.Sign with the issuer's key): a zap request any other key signs pays nothing (P3R2-AUD-04).
func LnGuestZap(guest, serverKey string, periods []LnPeriod, relays []string, createdAt uint64) (*ZapRequest, error) {
	z := &ZapRequest{Payee: serverKey, AmountMsat: new(big.Int), Relays: relays, CreatedAt: createdAt,
		Tags: [][]string{{"payee", "ln:" + guest}}}
	for _, p := range periods {
		if p.Msat == nil || p.Msat.Sign() <= 0 {
			return nil, settlesErr("period without a positive msat")
		}
		z.AmountMsat.Add(z.AmountMsat, p.Msat)
		z.Tags = append(z.Tags, p.Tag())
	}
	if _, err := ParseLnPeriods(z.Tags, z.AmountMsat); err != nil {
		return nil, err
	}
	return z, nil
}

// ParseLnPeriods reads an ln: guest payout's period tags: each ["period", <offer id>, <start>, <end>, <msat>], 64-hex
// offer, start < end numbers of at most 2^53 − 1, msat a positive decimal; 1 to MaxSettles of them, no (offer,
// start) twice, adding up to amount (a positive zap amount), and no settles tag beside them.
func ParseLnPeriods(tags [][]string, amount *big.Int) ([]LnPeriod, error) {
	var out []LnPeriod
	sum := new(big.Int)
	seen := map[string]bool{}
	for _, t := range tags {
		if len(t) == 0 {
			continue
		}
		if t[0] == "settles" {
			return nil, settlesErr("an ln: payout carries no settles tag")
		}
		if t[0] != "period" {
			continue
		}
		if len(t) < 5 || !evt.IsHex64(t[1]) || !evt.IsPositiveDecimal(t[4]) {
			return nil, settlesErr("%v not in form", t)
		}
		start, ok1 := evt.ParseNumber(t[2])
		end, ok2 := evt.ParseNumber(t[3])
		if !ok1 || !ok2 || start >= end {
			return nil, settlesErr("%v not in form", t)
		}
		k := t[1] + ":" + t[2]
		if seen[k] {
			return nil, settlesErr("period %s named twice", k)
		}
		seen[k] = true
		m, _ := new(big.Int).SetString(t[4], 10)
		sum.Add(sum, m)
		out = append(out, LnPeriod{Offer: t[1], Start: start, End: end, Msat: m})
	}
	switch {
	case len(out) == 0 || len(out) > MaxSettles:
		return nil, settlesErr("%d period tags, want 1 to %d", len(out), MaxSettles)
	case amount == nil || amount.Sign() <= 0 || sum.Cmp(amount) != 0:
		return nil, settlesErr("periods add up to %s msat, the zap's amount is %v", sum, amount)
	}
	return out, nil
}

// LnLedger is what an ln: guest payout check reads about one guest's pay under one issuer's offers.
type LnLedger interface {
	// Issuer is the offers' issuer: only a zap request it signed is a payout (P3R2-AUD-04).
	Issuer() string
	// Owed returns, for the issuer's offer and a period starting at start, the period's end (SNP-04 §Per note: the
	// offer's period grid) and the guest's pay for it; ok is false when the offer is not the issuer's or start is not
	// one of its periods' starts.
	Owed(offer string, start uint64) (end uint64, msat *big.Int, ok bool)
	// Paid reports whether a received zap signed by the issuer already paid the guest this (offer, start). A zap any
	// other key signed is never counted.
	Paid(offer string, start uint64) bool
}

// CheckLnGuestPayout checks an ln: guest's payout zap (P3R1-MON-04, P3R2-MON-06, AUD-04): its zap request signed by
// the offers' issuer (z.Signer), its payee tag "ln:<guest>", its period tags (ParseLnPeriods), each naming one of the
// issuer's periods by its exact bounds with exactly the guest's pay for it — a short or long msat, or a wrong end,
// settles nothing —, and no period paid before, so an issuer that crashed between paying and recording, or retries
// a timed-out payment, never pays a period twice. It returns the periods the zap pays.
func CheckLnGuestPayout(z *ZapRequest, guest string, l LnLedger) ([]LnPeriod, error) {
	if z.Signer == "" || z.Signer != l.Issuer() {
		return nil, ErrPayoutSigner
	}
	if p, err := ParsePayee(z.Tags); err != nil || p != "ln:"+guest {
		return nil, ErrPayee
	}
	ps, err := ParseLnPeriods(z.Tags, z.AmountMsat)
	if err != nil {
		return nil, err
	}
	for _, p := range ps {
		end, owed, ok := l.Owed(p.Offer, p.Start)
		switch {
		case !ok || end != p.End:
			return nil, settlesErr("period %s:%d-%d is not one of the issuer's periods", p.Offer, p.Start, p.End)
		case owed == nil || owed.Cmp(p.Msat) != 0:
			return nil, settlesErr("period %s:%d pays %s msat, the guest is owed %v", p.Offer, p.Start, p.Msat, owed)
		case l.Paid(p.Offer, p.Start):
			return nil, settlesErr("period %s:%d already paid to %s", p.Offer, p.Start, guest)
		}
	}
	return ps, nil
}
