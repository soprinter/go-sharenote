package snp05

import (
	"errors"
	"fmt"
	"math/big"
	"slices"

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

// PlanSettles returns the settles tags of one payout zap over owed (oldest first, one per period, all of one offer,
// every unpaid period of the payee in that order): one tag per period while they number at most MaxSettles; past
// that the MaxSettles − 1 newest one each and the oldest folded into one range tag from the first to the last of
// them, its msat their sum. The range names every period between its ends, so owed must hold every period in it the
// payee has not been paid (a period between them with nothing owed adds 0).
func PlanSettles(owed []Due) ([]Settles, error) {
	if len(owed) == 0 {
		return nil, settlesErr("nothing owed")
	}
	for i := 1; i < len(owed); i++ {
		if owed[i].Period <= owed[i-1].Period {
			return nil, settlesErr("owed periods not in ascending order")
		}
	}
	var out []Settles
	singles := owed
	if len(owed) > MaxSettles {
		fold := owed[:len(owed)-(MaxSettles-1)]
		singles = owed[len(fold):]
		sum := new(big.Int)
		for _, d := range fold {
			sum.Add(sum, d.Msat)
		}
		out = append(out, Settles{First: fold[0].Receipt, Msat: sum, Last: fold[len(fold)-1].Receipt})
	}
	for _, d := range singles {
		out = append(out, Settles{First: d.Receipt, Msat: new(big.Int).Set(d.Msat)})
	}
	return out, nil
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
	// Receipt resolves a receipt id the zap names.
	Receipt(id string) (ReceiptRef, bool)
	// Owed is the payee's msat over a span: the pot receipt's amount, or the sum of its amounts over the parts of
	// the span's periods (0 for a period without any).
	Owed(s Span) *big.Int
	// Paid reports whether a received zap already named any settlement of the span for this payee.
	Paid(s Span) bool
}

// CheckPayout checks a payout zap's settles against what the payee is owed (SNP-05 §Settling): parsed by
// ParseSettles for the zap's amount; every receipt of one offer; a pot receipt named only alone, a period only by
// its final part; a range from an earlier final part to a later one, settling every period between its ends that no
// other tag of the zap names; each tag's msat the payee's amount over what it settles; and nothing settled twice —
// by two tags, or by a zap already received (one (offer, period, payee) is never paid twice). It returns the spans
// the zap pays, the single tags first.
func CheckPayout(z *ZapRequest, l Ledger) ([]Span, error) {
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

func checkSpan(l Ledger, sp Span, msat *big.Int) error {
	if l.Paid(sp) {
		return settlesErr("%+v already paid", sp)
	}
	if owed := l.Owed(sp); owed.Cmp(msat) != 0 {
		return settlesErr("settles %s msat, the payee is owed %s", msat, owed)
	}
	return nil
}
