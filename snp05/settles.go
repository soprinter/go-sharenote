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
	// Paid reports whether a good tag of a received zap signed by the issuer (one CheckPayout settled) already settled
	// any period of the span, or the pot, for this payee (P3F5-4). A tag CheckPayout refused, or a zap refused whole,
	// settled nothing and blocks nothing; a zap signed by any other key is a gift and is never counted here.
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

// Reasons a payout tag settles nothing while the other tags of its zap are judged on their own (SNP-05 §Settling,
// P3F5-4). They are checked in this order; the first that applies is the tag's reason.
const (
	TagUnknown  = "unknown"   // names no receipt the reader holds; for an ln: guest, no period of the offer by its bounds
	TagNotFinal = "not-final" // names a period by a part that is not its final part, or a range spans such a period
	TagRangeEnd = "range-end" // a range end is a period owing the payee nothing
	TagPaid     = "paid"      // settles a period (or pot) a good tag of an earlier received issuer zap settled
	TagAmount   = "amount"    // its msat is not what the payee is owed for what it names
)

// TagRefusal is one payout tag that settles nothing: Index counts the zap's settles tags (for an ln: guest, its period
// tags) from 0 in the order they are written, and Reason is one of the Tag* reasons.
type TagRefusal struct {
	Index  int
	Reason string
}

// Payout is a payout zap judged tag by tag (P3F5-4): the spans its good tags settle — single tags first, in tag
// order, then the range's spans — and the tags that settle nothing.
type Payout struct {
	Spans   []Span
	Refused []TagRefusal
}

// CheckPayout judges a payout zap in two levels (SNP-05 §Settling, P3F5-4).
//
// Zap level — any failure is the error and the whole zap settles nothing: its zap request signed by the receipts'
// issuer (z.Signer, P3R2-AUD-04); exactly one payee tag, the ledger's payee (P3R1-AUD-07); the settles tags in form
// for the zap's amount (ParseSettles: 1 to MaxSettles, at most one range, no receipt id twice, the msat adding up to
// the amount); every single tag a positive msat; the receipts the ledger holds all of one offer; no pot or period
// named by two single tags (two ids of one re-signed final part are one period, P3R1-AUD-08); a range whose ends the
// ledger holds from an earlier period to a strictly later one, neither a pot (P3R2-COR-06).
//
// Tag level — each tag on its own, the first reason that applies (TagUnknown, TagNotFinal, TagRangeEnd, TagPaid,
// TagAmount): a single tag names a receipt the ledger holds, a pot or a period's final part, not settled before, for
// exactly the payee's amount; a range's ends are held final parts of periods owing the payee something
// (P3R2-COR-03), every period between them has its final part (P3R1-COR-03), and the periods it settles — those
// between its ends that no single tag of the zap names — are none settled before and owe the payee exactly its msat.
// A refused tag settles nothing and blocks nothing: its periods stay open for a later zap.
func CheckPayout(z *ZapRequest, l Ledger) (*Payout, error) {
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
	type held struct {
		ref ReceiptRef
		ok  bool
	}
	refs := map[string]held{}
	offer := ""
	for _, s := range ss {
		for _, id := range []string{s.First, s.Last} {
			if id == "" {
				continue
			}
			r, ok := l.Receipt(id)
			refs[id] = held{r, ok}
			if !ok {
				continue
			}
			if offer != "" && r.Offer != offer {
				return nil, settlesErr("receipts of two offers")
			}
			offer = r.Offer
		}
	}
	singles := map[uint64]bool{} // periods named by a single tag through a held final part: cut out of the range
	pot := false
	for _, s := range ss {
		if s.IsRange() {
			f, la := refs[s.First], refs[s.Last]
			if f.ok && la.ok && (f.ref.Pot || la.ref.Pot || la.ref.Period <= f.ref.Period) {
				return nil, settlesErr("range %s..%s is not from an earlier period to a later one", s.First, s.Last)
			}
			continue
		}
		if s.Msat.Sign() == 0 {
			return nil, settlesErr("a single tag of 0 msat names nothing owed to the payee")
		}
		h := refs[s.First]
		switch {
		case !h.ok:
		case h.ref.Pot:
			if pot {
				return nil, settlesErr("the pot named twice")
			}
			pot = true
		case h.ref.Final:
			if singles[h.ref.Period] {
				return nil, settlesErr("period %d named twice", h.ref.Period)
			}
			singles[h.ref.Period] = true
		}
	}
	out := &Payout{}
	var rangeAt int
	var rng *Settles
	for i := range ss {
		s := &ss[i]
		if s.IsRange() {
			rng, rangeAt = s, i
			continue
		}
		h := refs[s.First]
		sp := Span{Offer: offer, Pot: h.ref.Pot, From: h.ref.Period, To: h.ref.Period}
		if h.ref.Pot {
			sp.From, sp.To = 0, 0
		}
		reason := ""
		switch {
		case !h.ok:
			reason = TagUnknown
		case !h.ref.Pot && !h.ref.Final:
			reason = TagNotFinal
		case l.Paid(sp):
			reason = TagPaid
		case l.Owed(sp).Cmp(s.Msat) != 0:
			reason = TagAmount
		}
		if reason != "" {
			out.Refused = append(out.Refused, TagRefusal{Index: i, Reason: reason})
			continue
		}
		out.Spans = append(out.Spans, sp)
	}
	if rng != nil {
		spans, reason := checkRange(l, offer, refs[rng.First].ref, refs[rng.Last].ref,
			refs[rng.First].ok && refs[rng.Last].ok, singles, rng.Msat)
		if reason != "" {
			out.Refused = append(out.Refused, TagRefusal{Index: rangeAt, Reason: reason})
		} else {
			out.Spans = append(out.Spans, spans...)
		}
	}
	return out, nil
}

// checkRange gives a range tag's tag-level verdict: the spans it settles, or the reason it settles nothing.
func checkRange(l Ledger, offer string, first, last ReceiptRef, held bool, singles map[uint64]bool, msat *big.Int) ([]Span, string) {
	if !held {
		return nil, TagUnknown
	}
	if !first.Final || !last.Final {
		return nil, TagNotFinal
	}
	for _, p := range []uint64{first.Period, last.Period} {
		if l.Owed(Span{Offer: offer, From: p, To: p}).Sign() == 0 {
			return nil, TagRangeEnd
		}
	}
	if !l.AllFinal(Span{Offer: offer, From: first.Period, To: last.Period}) {
		return nil, TagNotFinal
	}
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
	owed := new(big.Int)
	for _, sp := range cut {
		if l.Paid(sp) {
			return nil, TagPaid
		}
		owed.Add(owed, l.Owed(sp))
	}
	if owed.Cmp(msat) != 0 {
		return nil, TagAmount
	}
	return cut, ""
}

// PaidMsat is what a payout zap adds to the guest's SNP-08 `<paid>` (P3F4-7, P3F5-4): the payee's amounts over the
// spans its good tags settle (Payout.Spans), each period and pot once — a range tag's msat once, never once per
// period it covers. It is the sum of the good tags' msat; a refused tag, or a zap refused whole, adds nothing.
func PaidMsat(l Ledger, spans []Span) *big.Int {
	sum := new(big.Int)
	for _, sp := range spans {
		sum.Add(sum, l.Owed(sp))
	}
	return sum
}

// LnPaidMsat is what an ln: guest's payout zap adds to its SNP-08 `<paid>`: the sum of the msat of the period tags
// CheckLnGuestPayout settled (LnPayout.Periods), each tag once (P3F4-7, P3F5-4).
func LnPaidMsat(periods []LnPeriod) *big.Int {
	sum := new(big.Int)
	for _, p := range periods {
		sum.Add(sum, p.Msat)
	}
	return sum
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
// offer, start < end numbers of at most 2^53 − 1, msat a positive decimal; 1 to MaxSettles of them, all of one offer
// (P3F5-5, as settles tags name receipts of one offer), no start twice, adding up to amount (a positive zap amount),
// and no settles tag beside them.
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
		if len(out) > 0 && t[1] != out[0].Offer {
			return nil, settlesErr("period tags of two offers (an ln: payout names one offer, P3F5-5)")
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
	// Paid reports whether a good period tag of a received zap signed by the issuer (one CheckLnGuestPayout settled)
	// already paid the guest this (offer, start) (P3F5-4). A refused tag, a zap refused whole, or a zap any other key
	// signed is never counted.
	Paid(offer string, start uint64) bool
}

// LnPayout is an ln: guest's payout zap judged tag by tag (P3F5-4): the periods its good tags settle, in tag order,
// and the period tags that settle nothing.
type LnPayout struct {
	Periods []LnPeriod
	Refused []TagRefusal
}

// CheckLnGuestPayout judges an ln: guest's payout zap in two levels (SNP-05 §Settling, P3F5-4). Zap level — any
// failure is the error and the zap settles nothing: its zap request signed by the offer's issuer (z.Signer); its
// payee tag "ln:<guest>"; its period tags in form for its amount, all of one offer (ParseLnPeriods, P3F5-5). Tag
// level, each period tag on its own, the first reason that applies: TagUnknown when it is not one of the issuer's
// periods by its exact bounds (a wrong end included), TagPaid when a good tag of an earlier received issuer zap paid
// it, TagAmount when its msat is not the guest's pay for it. So an issuer that crashed between paying and recording
// and retries pays the new periods of the retry and never a period twice.
func CheckLnGuestPayout(z *ZapRequest, guest string, l LnLedger) (*LnPayout, error) {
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
	out := &LnPayout{}
	for i, p := range ps {
		end, owed, ok := l.Owed(p.Offer, p.Start)
		reason := ""
		switch {
		case !ok || end != p.End:
			reason = TagUnknown
		case l.Paid(p.Offer, p.Start):
			reason = TagPaid
		case owed == nil || owed.Cmp(p.Msat) != 0:
			reason = TagAmount
		}
		if reason != "" {
			out.Refused = append(out.Refused, TagRefusal{Index: i, Reason: reason})
			continue
		}
		out.Periods = append(out.Periods, p)
	}
	return out, nil
}
