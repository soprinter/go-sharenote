package snp05

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"math/big"
	"slices"

	"github.com/soprinter/go-sharenote/v3/internal/evt"
)

// SentState is what the issuer's own wallet shows of a payout payment it made (SNP-05 §Settling, P3F8-1).
type SentState uint8

const (
	// SentPending is a payment whose outcome the issuer has not seen: in flight, or not yet reconciled with its wallet
	// after a crash — and a pay call that returned an error or timed out (P3F9-3): a held HTLC can still settle after
	// the payer gave up on it. It names what its zap request names, as a settled payment does, until the wallet,
	// asked again by payment hash, shows it settled or failed.
	SentPending SentState = iota
	// SentSettled is a payment the wallet saw settle: it names what its zap request names, never judged (N2SF-29).
	SentSettled
	// SentFailed is final (P3F9-3): the wallet reports that payment hash failed with no part of it in flight. It names
	// nothing paid, whatever zap receipt later names it. A pay call that errors or times out is never SentFailed: it
	// stays SentPending until the wallet shows the outcome.
	SentFailed
)

// Sent is one payment of a payout zap that the issuer's own wallet made (SNP-05 §Settling, P3F8-1): the zap request
// it paid, the payment hash (64 lowercase hex, one Sent per hash) and what the wallet shows of it. Zap receipts never
// enter the issuer's books: a receipt is the payee's server's claim, and that server chooses its created_at.
type Sent struct {
	Zap         *ZapRequest
	PaymentHash string
	State       SentState
}

// ErrSent is a list of the issuer's payments that is not a wallet's: a payment without a zap request, a payment hash
// that is not 64 lowercase hex or listed twice, or an unknown state.
var ErrSent = errors.New("snp05: sent payments")

// checkSent checks that sent is a wallet's list of payments.
func checkSent(sent []Sent) error {
	seen := map[string]bool{}
	for i, s := range sent {
		switch {
		case s.Zap == nil:
			return fmt.Errorf("%w: payment %d has no zap request", ErrSent, i)
		case !evt.IsHex64(s.PaymentHash):
			return fmt.Errorf("%w: payment %d: payment hash not 64 lowercase hex", ErrSent, i)
		case seen[s.PaymentHash]:
			return fmt.Errorf("%w: payment hash %s listed twice (one hash is one payment)", ErrSent, s.PaymentHash)
		case s.State > SentFailed:
			return fmt.Errorf("%w: payment %d: unknown state %d", ErrSent, i, s.State)
		}
		seen[s.PaymentHash] = true
	}
	return nil
}

// issuersOwn reports whether z is a zap request the issuer signed for payee (its one payee tag).
func issuersOwn(z *ZapRequest, issuer, payee string) bool {
	if z.Signer == "" || z.Signer != issuer {
		return false
	}
	p, err := ParsePayee(z.Tags)
	return err == nil && p == payee
}

// wholeOffer is every period of an offer as one span.
func wholeOffer(offer string) Span { return Span{Offer: offer, From: 0, To: math.MaxUint64} }

// named is every span an issuer's payout zap to the ledger's payee names, for its books (SNP-05 §Settling, N2SF-29):
// each settles tag on its own, whatever the rest of the zap (its sum, its count, its e tag) — a single tag its
// receipt's pot or period, a range its periods from one end's to the other's (ends of another shape: each end
// alone). A tag naming a receipt the ledger does not hold (a ledger behind the issuer's own receipts) names the whole
// of every offer the zap names — each e tag's, each held receipt's —, pot and periods, until the ledger holds it.
func named(z *ZapRequest, l Ledger) []Span {
	if !issuersOwn(z, l.Issuer(), l.Payee()) {
		return nil
	}
	var out []Span
	offers := map[string]bool{}
	behind := false
	one := func(r ReceiptRef) Span {
		offers[r.Offer] = true
		if r.Pot {
			return Span{Offer: r.Offer, Pot: true}
		}
		return Span{Offer: r.Offer, From: r.Period, To: r.Period}
	}
	for _, t := range z.Tags {
		if len(t) < 2 || t[0] != "settles" || !evt.IsHex64(t[1]) {
			if len(t) > 1 && t[0] == "e" && evt.IsHex64(t[1]) {
				offers[t[1]] = true
			}
			continue
		}
		f, okF := l.Receipt(t[1])
		var la ReceiptRef
		okL, isRange := false, len(t) > 3 && evt.IsHex64(t[3])
		if isRange {
			la, okL = l.Receipt(t[3])
		}
		behind = behind || !okF || isRange && !okL
		switch {
		case okF && okL && !f.Pot && !la.Pot && f.Offer == la.Offer:
			offers[f.Offer] = true
			out = append(out, Span{Offer: f.Offer, From: min(f.Period, la.Period), To: max(f.Period, la.Period)})
		default:
			if okF {
				out = append(out, one(f))
			}
			if okL {
				out = append(out, one(la))
			}
		}
	}
	if behind {
		for o := range offers {
			out = append(out, Span{Offer: o, Pot: true}, wholeOffer(o))
		}
	}
	return out
}

// disjoint is spans merged into the disjoint, sorted form settled keeps (overlapping and adjacent spans joined).
func disjoint(spans []Span) *settled {
	s := newSettled()
	byOffer := map[string][]Span{}
	for _, sp := range spans {
		if sp.Pot {
			s.pot[sp.Offer] = true
			continue
		}
		byOffer[sp.Offer] = append(byOffer[sp.Offer], sp)
	}
	for offer, xs := range byOffer {
		slices.SortFunc(xs, func(a, b Span) int { return cmp.Compare(a.From, b.From) })
		set := &spanSet{}
		var last *Span
		for _, x := range xs {
			if last != nil && (x.From == 0 || x.From-1 <= last.To) { // overlapping or adjacent, To+1 never overflows
				last.To = max(last.To, x.To)
				continue
			}
			set.insert(x)
			blk := set.blocks[len(set.blocks)-1]
			last = &blk[len(blk)-1]
		}
		s.spans[offer] = set
	}
	return s
}

// PlanSettles returns the settles tags of the issuer's next payout zap to the ledger's payee, the periods left for a
// later zap, the periods held at the destination and the periods carried below the least (SNP-05 §Settling). due is
// the pot receipt alone, or the periods of one offer whose final part is published, that are unpaid to the payee and
// owe it something (each a final part the ledger holds), ascending — never a pot and periods together (ErrSettles,
// N2SF-29: a pot is no period, and no range ends at it); each pays what the ledger says the payee is owed for it
// (Ledger.Owed, P3F9-4: the amount the judges compare the tag with), a pot a positive msat (a pot in a unit not
// settled by zap is refused). A run spans the periods between two due ones that the ledger answers as all final,
// owing the payee nothing and unpaid (N2SF-27: a constant number of Ledger calls per pair of neighbours), so a payee
// owed in alternate periods folds like one owed in every period; a period owing nothing may also be listed. sent is
// every payout payment to the payee its own wallet made — the issuer's books are its wallet, never zap receipts
// (P3F8-1). The issuer never judges its own payments (N2SF-29, as N2SF-24 for ln:): every period and pot named by a
// zap request it signed for the payee whose payment the wallet does not show failed — settled or pending — is left
// out of due, each settles tag on its own whatever the rest of its zap (named: a ledger behind its own receipts
// keeps the zap's whole offers out), so a ledger that answers otherwise later never makes it pay one period twice,
// and a retry never folds a period that may be paid into a range. A failed payment names nothing.
//
// Then, of the open periods: with at most MaxSettles owed something, one tag each; past that one range folds the
// contiguous run with the most periods owed something, the oldest on a tie, trimmed to ends owed something, and the
// other periods follow one tag each, oldest first, up to MaxSettles tags in all, the rest left (planOwed).
// minSendable and maxSendable are the payee's LNURL-pay server's (zapBounds: one zap carries at least minSendable and
// at most maxSendable and MaxZapMsat, P3R14-MON-01, N2SF-1): a period owing more than the most on its own is held —
// no zap to this destination carries it, it is left out before folding, as a gap (N2SF-3): SNP-08 no-pay-address,
// the payee's action (N2SF-4; a missing or non-positive maxSendable holds every period); the range is cut and the
// other periods join only while the sum stays within the most, and what does not fit waits for a later zap (rest).
// One linear pass, at most two plans (planBounded, N2SF-10, N2SF-14, N2SF-21): a plan below minSendable is planned
// again without a range from the oldest period owing at least minSendable on its own; every other period owing
// something — each below minSendable — is carried (SNP-08 below-min). Only a period over the most, or every period
// at a server taking no zap, is held. A period owing nothing is only ever named inside the range and never in rest,
// held or carried. Nothing open owed something is no error (P3F9-5): no tags, nothing left, held or carried — a
// paid-up payee. An error is always the caller's input: books that are not a wallet's (ErrSent), or a due list that
// is not the ledger's (ErrSettles).
func PlanSettles(due []Due, sent []Sent, l Ledger, minSendable, maxSendable *big.Int) (tags []Settles, rest, held, carried []Due, err error) {
	if err := checkSent(sent); err != nil {
		return nil, nil, nil, nil, err
	}
	var blocked []Span
	for _, s := range sent {
		if s.State != SentFailed {
			blocked = append(blocked, named(s.Zap, l)...)
		}
	}
	paid := disjoint(blocked)
	var open []owedDue
	offer := ""
	for i, d := range due {
		r, ok := l.Receipt(d.Receipt)
		switch {
		case !ok || !r.Pot && (!r.Final || r.Period != d.Period):
			return nil, nil, nil, nil, settlesErr("due %s is not a held pot receipt or final part of period %d", d.Receipt, d.Period)
		case r.Pot && len(due) > 1:
			return nil, nil, nil, nil, settlesErr("due holds a pot and other receipts (a pot is planned alone)")
		case offer != "" && r.Offer != offer:
			return nil, nil, nil, nil, settlesErr("due receipts of two offers")
		case !ascending(due, i):
			return nil, nil, nil, nil, settlesErr("due periods not in ascending order")
		}
		offer = r.Offer
		sp := Span{Offer: r.Offer, Pot: r.Pot, From: d.Period, To: d.Period}
		if r.Pot {
			sp.From, sp.To = 0, 0
		}
		m := l.Owed(sp)
		switch {
		case m == nil || m.Sign() < 0:
			return nil, nil, nil, nil, settlesErr("due %s: the ledger owes no msat for it", d.Receipt)
		case r.Pot && m.Sign() == 0:
			return nil, nil, nil, nil, settlesErr("due pot %s: not settled by zap (no msat)", d.Receipt)
		}
		if !paid.has(sp) {
			open = append(open, owedDue{d, m})
		}
	}
	lo, hi := zapBounds(minSendable, maxSendable)
	next := func(a, b owedDue) bool { // b directly follows a, or every period between them folds (N2SF-27)
		if b.Period == a.Period+1 {
			return true
		}
		gap := Span{Offer: offer, From: a.Period + 1, To: b.Period - 1}
		if paid.has(gap) || !l.AllFinal(gap) {
			return false
		}
		m := l.Owed(gap)
		return m != nil && m.Sign() == 0
	}
	pb := planBounded(open, func(d owedDue) *big.Int { return d.Msat }, next, lo, hi)
	tags = []Settles{}
	if pb.a >= 0 {
		sum := new(big.Int)
		for _, d := range open[pb.a : pb.b+1] {
			sum.Add(sum, d.Msat)
		}
		tags = append(tags, Settles{First: open[pb.a].Receipt, Msat: sum, Last: open[pb.b].Receipt})
	}
	for _, i := range pb.singles {
		tags = append(tags, Settles{First: open[i].Receipt, Msat: new(big.Int).Set(open[i].Msat)})
	}
	return tags, dues(open, pb.rest), dues(open, pb.held), dues(open, pb.carried), nil
}

// dues is the Due of each period of xs at the indices given.
func dues(xs []owedDue, idx []int) []Due {
	out := make([]Due, 0, len(idx))
	for _, i := range idx {
		out = append(out, xs[i].Due)
	}
	return out
}

// pick is the periods of xs at the indices given.
func pick[T any](xs []T, idx []int) []T {
	out := make([]T, 0, len(idx))
	for _, i := range idx {
		out = append(out, xs[i])
	}
	return out
}

// ascending reports whether due[i] comes after due[i-1].
func ascending(due []Due, i int) bool { return i == 0 || due[i].Period > due[i-1].Period }

// LnDue is one ended period of an offer an issuer plans an ln: guest's payout over: the offer and the period's start
// (SNP-04 §Per note). Its end is the ledger's (LnLedger.PeriodEnd: the offer's grid), so a due entry is one period by
// construction (N2SF-25), and the guest's pay for it is the ledger's (LnLedger.Owed), never the caller's
// (P3R10-MON-02, as Due for PlanSettles).
type LnDue struct {
	Offer string
	Start uint64
}

// PlanLnPeriods returns the period tags of the issuer's next payout zap to an ln: guest (for LnGuestZap), the periods
// left for a later zap, the periods held at the destination and the periods carried below the least (SNP-05
// §Settling, P3F8-1). due is the ended periods of one offer unpaid to the guest and owing it something, by their
// starts, ascending; each pays the ledger's msat (P3R10-MON-02). A run spans the periods between two due ones that the
// ledger answers as owing the guest nothing and that no payment names (N2SF-27: one LnLedger.Owed call per pair of
// neighbours), so a guest owed in alternate periods folds like one owed in every period; a period owing nothing may
// also be listed. sent is every payout payment to the guest its own wallet made. The issuer never re-judges its own
// payments against its ledger (N2SF-24): every period named by a zap request it signed for the guest whose payment
// the wallet does not show failed — settled or pending —, each period tag on its own whatever the rest of its zap
// (lnNamed, N2SF-29), is left out of due, whatever a judge would answer for that tag now. An ended period's pay is
// fixed (SNP-04 §Lightning-address guests), so the issuer's own good tag stays good; a ledger that later changes an
// ended period's pay or un-ends a period (a replica or a restore behind the clock) can never make the issuer pay one
// period twice. A failed payment names nothing. The open periods are planned as PlanSettles plans them (planBounded, N2SF-10, N2SF-14, N2SF-21): one
// tag each, and past MaxSettles owing something one tag folds the contiguous run with the most periods owing something
// into a range (N2SF-11: ["period", <offer>, <first start>, <last end>, <sum>]); a period owing nothing joins a run and
// is never in rest, held or carried. Nothing open is no error (P3F9-5): no periods, nothing left, held or carried. An
// error is always the caller's input: books that are not a wallet's (ErrSent), or a due list that is not the ledger's
// (ErrSettles: a start that is not one of the offer's ended periods, two offers, not ascending).
func PlanLnPeriods(due []LnDue, sent []Sent, guest string, l LnLedger, minSendable, maxSendable *big.Int) (periods, rest, held, carried []LnPeriod, err error) {
	if err := checkSent(sent); err != nil {
		return nil, nil, nil, nil, err
	}
	var named []Span
	for _, s := range sent {
		if s.State != SentFailed && issuersOwn(s.Zap, l.Issuer(), "ln:"+guest) {
			named = append(named, lnNamed(s.Zap.Tags)...)
		}
	}
	out := disjoint(named)
	var open []LnPeriod
	prev := uint64(0)
	for i, d := range due {
		end, ok := l.PeriodEnd(d.Offer, d.Start)
		var owed *big.Int
		if ok && end > d.Start {
			owed, ok = l.Owed(d.Offer, d.Start, end)
		}
		switch {
		case !ok || end <= d.Start || owed == nil || owed.Sign() < 0:
			return nil, nil, nil, nil, settlesErr("due period %s:%d is not one of the issuer's ended periods", d.Offer, d.Start)
		case i > 0 && (d.Offer != due[0].Offer || d.Start <= prev):
			return nil, nil, nil, nil, settlesErr("due periods not of one offer, ascending")
		}
		prev = d.Start
		p := LnPeriod{Offer: d.Offer, Start: d.Start, End: end, Msat: new(big.Int).Set(owed)}
		if !out.has(p.span()) {
			open = append(open, p)
		}
	}
	lo, hi := zapBounds(minSendable, maxSendable)
	next := func(a, b LnPeriod) bool { // b directly follows a, or every period between them folds (N2SF-27)
		if b.Start == a.End {
			return true
		}
		if b.Start < a.End || out.has(Span{Offer: a.Offer, From: a.End, To: b.Start - 1}) {
			return false
		}
		m, ok := l.Owed(a.Offer, a.End, b.Start)
		return ok && m != nil && m.Sign() == 0
	}
	pb := planBounded(open, func(p LnPeriod) *big.Int { return p.Msat }, next, lo, hi)
	periods = []LnPeriod{}
	if pb.a >= 0 {
		sum := new(big.Int)
		for _, p := range open[pb.a : pb.b+1] {
			sum.Add(sum, p.Msat)
		}
		periods = append(periods, LnPeriod{Offer: open[pb.a].Offer, Start: open[pb.a].Start, End: open[pb.b].End, Msat: sum})
	}
	periods = append(periods, pick(open, pb.singles)...)
	return periods, pick(open, pb.rest), pick(open, pb.held), pick(open, pb.carried), nil
}

// lnNamed is every span the period tags of an issuer's ln: payout zap name, for its books (SNP-05 §Settling,
// N2SF-29): each tag on its own — <offer id> 64 lowercase hex, <start> below <end>, both numbers —, whatever the rest
// of its zap (its msat, its sum, its count, its e tag, a tag of another name beside it).
func lnNamed(tags [][]string) []Span {
	var out []Span
	for _, t := range tags {
		if len(t) < 4 || t[0] != "period" || !evt.IsHex64(t[1]) {
			continue
		}
		start, ok1 := evt.ParseNumber(t[2])
		end, ok2 := evt.ParseNumber(t[3])
		if ok1 && ok2 && start < end {
			out = append(out, Span{Offer: t[1], From: start, To: end - 1})
		}
	}
	return out
}
