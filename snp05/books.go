package snp05

import (
	"cmp"
	"errors"
	"fmt"
	"math/big"
	"slices"

	"github.com/soprinter/go-sharenote/v3/internal/evt"
)

// SentState is what the issuer's own wallet shows of a payout payment it made (SNP-05 §Settling, P3F8-1).
type SentState uint8

const (
	// SentPending is a payment whose outcome the issuer has not seen: in flight, or not yet reconciled with its wallet
	// after a crash — and a pay call that returned an error or timed out (P3F9-3): a held HTLC can still settle after
	// the payer gave up on it. Every period its zap request names is treated as paid until the wallet, asked again by
	// payment hash, shows it settled or failed.
	SentPending SentState = iota
	// SentSettled is a payment the wallet saw settle: it is judged, in the wallet's settlement order.
	SentSettled
	// SentFailed is final (P3F9-3): the wallet reports that payment hash failed with no part of it in flight. It names
	// nothing paid, whatever zap receipt later names it. A pay error or a timeout is never SentFailed: it stays
	// SentPending until the wallet shows the outcome.
	SentFailed
)

// Sent is one payment of a payout zap that the issuer's own wallet made (SNP-05 §Settling, P3F8-1): the zap request
// it paid, the payment hash (64 lowercase hex, one Sent per hash), what the wallet shows of it, and for a settled one
// SettledAt, which orders the wallet's settlements (its settle time, at most 2^53 − 1 — 0 is a time like any other,
// never "unknown"; equal times by the lower payment hash). Zap receipts never enter the issuer's books: a receipt is the payee's server's claim, and that server
// chooses its created_at.
type Sent struct {
	Zap         *ZapRequest
	PaymentHash string
	State       SentState
	SettledAt   uint64
}

// ErrSent is a list of the issuer's payments that is not a wallet's: a payment without a zap request, a payment hash
// that is not 64 lowercase hex or listed twice, an unknown state, or a settle time above 2^53 − 1.
var ErrSent = errors.New("snp05: sent payments")

// walletOrder checks sent and returns the indices of its settled payments in the wallet's settlement order.
func walletOrder(sent []Sent) ([]int, error) {
	seen := map[string]bool{}
	var idx []int
	for i, s := range sent {
		switch {
		case s.Zap == nil:
			return nil, fmt.Errorf("%w: payment %d has no zap request", ErrSent, i)
		case !evt.IsHex64(s.PaymentHash):
			return nil, fmt.Errorf("%w: payment %d: payment hash not 64 lowercase hex", ErrSent, i)
		case seen[s.PaymentHash]:
			return nil, fmt.Errorf("%w: payment hash %s listed twice (one hash is one payment)", ErrSent, s.PaymentHash)
		case s.State > SentFailed:
			return nil, fmt.Errorf("%w: payment %d: unknown state %d", ErrSent, i, s.State)
		case s.State == SentSettled && s.SettledAt > evt.MaxCreatedAt:
			return nil, fmt.Errorf("%w: payment %d: settle time above 2^53 - 1", ErrSent, i)
		}
		seen[s.PaymentHash] = true
		if s.State == SentSettled {
			idx = append(idx, i)
		}
	}
	slices.SortFunc(idx, func(i, j int) int {
		if c := cmp.Compare(sent[i].SettledAt, sent[j].SettledAt); c != 0 {
			return c
		}
		return cmp.Compare(sent[i].PaymentHash, sent[j].PaymentHash)
	})
	return idx, nil
}

// named is every span a pending payout zap names, for the issuer's books: a single tag's receipt (its pot or its
// period), a range's periods from end to end. A zap that settles nothing whatever its outcome — not the issuer's,
// not the payee's, its settles tags not in form, or without its one e tag naming the offer of the receipts it names
// (P3F10-5) — names nothing.
func named(z *ZapRequest, l Ledger) []Span {
	if z.Signer == "" || z.Signer != l.Issuer() {
		return nil
	}
	if p, err := ParsePayee(z.Tags); err != nil || p != l.Payee() {
		return nil
	}
	ss, err := ParseSettles(z.Tags, z.AmountMsat)
	if err != nil {
		return nil
	}
	offer, err := payoutOffer(z.Tags)
	if err != nil {
		return nil
	}
	for _, s := range ss {
		for _, id := range []string{s.First, s.Last} {
			if r, ok := l.Receipt(id); id != "" && ok && r.Offer != offer {
				return nil // refused whole whatever its outcome (P3F10-5)
			}
		}
	}
	var out []Span
	for _, s := range ss {
		f, ok := l.Receipt(s.First)
		if !ok {
			continue
		}
		if !s.IsRange() {
			if f.Pot {
				out = append(out, Span{Offer: f.Offer, Pot: true})
			} else {
				out = append(out, Span{Offer: f.Offer, From: f.Period, To: f.Period})
			}
			continue
		}
		la, ok := l.Receipt(s.Last)
		if ok && !f.Pot && !la.Pot && f.Offer == la.Offer && la.Period > f.Period {
			out = append(out, Span{Offer: f.Offer, From: f.Period, To: la.Period})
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
			if last != nil && x.From <= last.To+1 {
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
// the pot receipt, or the periods of one offer whose final part is published, that are unpaid to the payee and owe it
// something (each a final part the ledger holds), ascending; each pays what the ledger says the payee is owed for it
// (Ledger.Owed, P3F9-4: the amount the judges compare the tag with), a pot a positive msat (a pot in a unit not
// settled by zap is refused). A run spans the periods between two due ones that the ledger answers as all final,
// owing the payee nothing and unpaid (N2SF-27: one Ledger call per pair of neighbours), so a payee owed in alternate
// periods folds like one owed in every period; a period owing nothing may also be listed. sent is every payout payment
// to the payee its own wallet made — the issuer's books are its wallet, never zap receipts (P3F8-1). The periods the
// issuer must treat as paid are left out of due before planning:
//   - those the settled payments' good tags settle, judged as JudgePayouts judges them but in the wallet's settlement
//     order (Sent.SettledAt, then the payment hash);
//   - those named by a tag of a settled payment refused already-paid: that msat reached the payee, so the period is
//     not paid again (a range refused already-paid keeps its periods out when its msat is what they owe; a short or
//     over one names nothing paid, and its periods are owed again: P3F9P-8); a tag refused for an order-free
//     reason (unknown, not-final, range-end, amount) or a zap refused whole names nothing paid, and its periods are
//     owed again in full;
//   - every period a pending payment's zap request names (in flight, or not reconciled after a crash), so a retry never
//     folds a period that may be paid into a range, which would have the whole range refused.
//
// A failed payment names nothing, whatever receipt names it later. Then, of the open periods: with at most MaxSettles
// owed something, one tag each; past that one range folds the contiguous run with the most periods owed something,
// the oldest on a tie, trimmed to ends owed something, and the other periods follow one tag each, oldest first, up to
// MaxSettles tags in all, the rest left (planOwed). minSendable and maxSendable are the payee's LNURL-pay server's
// (zapBounds: one zap carries at least minSendable and at most maxSendable and MaxZapMsat, P3R14-MON-01, N2SF-1): a
// period owing more than the most on its own is held — no zap to this destination carries it, it is left out before
// folding, as a gap (N2SF-3): SNP-08 no-pay-address, the payee's action (N2SF-4; a missing or non-positive
// maxSendable holds every period); the range is cut and the other periods join only while the sum stays within the
// most, and what does not fit waits for a later zap (rest). One linear pass, at most two plans (planBounded, N2SF-10,
// N2SF-14, N2SF-21): a plan below minSendable is planned again without a range from the oldest period owing at least
// minSendable on its own; every other period owing something — each below minSendable — is carried (SNP-08
// below-min). Only a period over the most, or every period at a server taking no zap, is held. A period owing nothing
// is only ever named inside the range and never in rest, held or carried. Nothing open owed something
// is no error (P3F9-5): no tags, nothing left, held or carried — a paid-up payee. An error is always the caller's input: books
// that are not a wallet's (ErrSent), or a due list that is not the ledger's (ErrSettles).
func PlanSettles(due []Due, sent []Sent, l Ledger, minSendable, maxSendable *big.Int) (tags []Settles, rest, held, carried []Due, err error) {
	order, err := walletOrder(sent)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	done := newSettled()
	var blocked []Span
	for _, v := range judgeInOrder(zapsAt(sent, order), l, done) {
		blocked = append(append(blocked, v.Spans...), v.gifts...)
	}
	for _, s := range sent {
		if s.State == SentPending {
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
			open = append(open, owedDue{d, r.Pot, m})
		}
	}
	lo, hi := zapBounds(minSendable, maxSendable)
	next := func(a, b owedDue) bool { // b directly follows a, or every period between them folds (N2SF-27)
		if b.Period == a.Period+1 {
			return true
		}
		gap := Span{Offer: offer, From: a.Period + 1, To: b.Period - 1}
		if a.Pot || b.Pot || paid.has(gap) || !l.AllFinal(gap) {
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

// zapsAt is the zap requests of sent at the indices given, in that order.
func zapsAt(sent []Sent, idx []int) []*ZapRequest {
	out := make([]*ZapRequest, 0, len(idx))
	for _, i := range idx {
		out = append(out, sent[i].Zap)
	}
	return out
}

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
// payments against its ledger (N2SF-24): every period named by a zap request it signed for the guest, in form
// (ParseLnPeriods), whose payment the wallet does not show failed — settled or pending — is left out of due, whatever
// a judge would answer for that tag now. An ended period's pay is fixed (SNP-04 §Lightning-address guests), so the
// issuer's own good tag stays good; a ledger that later changes an ended period's pay or un-ends a period (a late
// share, a replica or a restore behind the clock) can never make the issuer pay one period twice. A failed payment
// names nothing. The open periods are planned as PlanSettles plans them (planBounded, N2SF-10, N2SF-14, N2SF-21): one
// tag each, and past MaxSettles owing something one tag folds the contiguous run with the most periods owing something
// into a range (N2SF-11: ["period", <offer>, <first start>, <last end>, <sum>]); a period owing nothing joins a run and
// is never in rest, held or carried. Nothing open is no error (P3F9-5): no periods, nothing left, held or carried. An
// error is always the caller's input: books that are not a wallet's (ErrSent), or a due list that is not the ledger's
// (ErrSettles: a start that is not one of the offer's ended periods, two offers, not ascending).
func PlanLnPeriods(due []LnDue, sent []Sent, guest string, l LnLedger, minSendable, maxSendable *big.Int) (periods, rest, held, carried []LnPeriod, err error) {
	if _, err := walletOrder(sent); err != nil {
		return nil, nil, nil, nil, err
	}
	var named []Span
	for _, s := range sent {
		if s.State == SentFailed || s.Zap.Signer == "" || s.Zap.Signer != l.Issuer() {
			continue
		}
		if p, err := ParsePayee(s.Zap.Tags); err != nil || p != "ln:"+guest {
			continue
		}
		if ps, err := ParseLnPeriods(s.Zap.Tags, s.Zap.AmountMsat); err == nil {
			for _, p := range ps {
				named = append(named, p.span())
			}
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
