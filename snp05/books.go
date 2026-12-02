package snp05

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"slices"

	"github.com/soprinter/go-sharenote/v2/internal/evt"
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
	// SentFailed is final (P3F9-3): the wallet reports that payment hash failed with no part of it in flight, or — once
	// the invoice has expired — does not know that payment hash at all (N2SF-42: the pay call never left the wallet,
	// refused for balance, say, and nothing can pay that invoice any more). It names nothing paid, whatever zap receipt
	// later names it. A pay call that errors or times out is never SentFailed: it stays SentPending until the wallet
	// shows the outcome — or, its invoice expired, has never heard of it.
	SentFailed
)

// Sent is one payment of a payout zap that the issuer's own wallet made (SNP-05 §Settling, P3F8-1): a payment the
// issuer's payout path recorded as a payout before its pay call (N2SF-41), never one recognised from its tags. The zap
// request it paid, the payment hash (64 lowercase hex, one Sent per hash) and what the wallet shows of it. Zap receipts never
// enter the issuer's books: a receipt is the payee's server's claim, and that server chooses its created_at.
type Sent struct {
	Zap         *ZapRequest
	PaymentHash string
	State       SentState
}

// ErrSent is a list of the issuer's payments that is not a wallet's: a payment without a zap request or whose signer
// is not 64 lowercase hex (N2SF-34, N2SF-38: the books tell the issuer's own payments by it, so a Sent built from wallet
// rows carries it in that form — an npub, upper case or an empty column would make every own payment name nothing),
// a payment hash that is not 64 lowercase hex or listed twice, an unknown state — or an issuer key (Ledger.Issuer,
// LnLedger.Issuer) that is not 64 lowercase hex.
var ErrSent = errors.New("snp05: sent payments")

// checkSent checks that sent is a wallet's list of payments.
func checkSent(sent []Sent) error {
	seen := make(map[string]bool, len(sent))
	for i, s := range sent {
		switch {
		case s.Zap == nil:
			return fmt.Errorf("%w: payment %d has no zap request", ErrSent, i)
		case !evt.IsHex64(s.Zap.Signer):
			return fmt.Errorf("%w: payment %d: zap request signer not 64 lowercase hex", ErrSent, i)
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

// SplitSent reads the issuer's wallet once for a payout round (SNP-05 §Settling, N2SF-37, N2SF-43). sent is every
// payout payment the issuer's wallet made — to any payee, never filtered by the caller. A payout payment is one the
// issuer's payout path recorded as a payout before its pay call (N2SF-41), never one recognised from its tags: a
// filter by tags drops exactly the payments it cannot read (a payee2 payout, paid twice) or takes in a payment that
// is no payout (a tip whose payee tag is mis-cased, stopping every payee). It returns the issuer's own payments that
// are not failed by payee (ReadPayee: the 64-hex key, or "ln:<address>"), each in sent's order. Call it once per round
// and give each planner its payee's bucket — PlanSettles the bucket of its ledger's payee, PlanLnPeriods the bucket of
// "ln:<guest>" (a missing bucket is a payee never paid) —, so a round costs one pass over the wallet; the whole wallet
// given to every planner call gives the same plan at O(payees × wallet). A payment another key signed, and a failed
// one, names nothing and is in no bucket. Errors: ErrSent for books that are not a wallet's (checkSent) or an issuer
// not 64 lowercase hex; a *BooksBehindError naming every own payment that is not failed and whose payee tag ReadPayee
// cannot read (none, two, renamed, mis-cased): it may have paid any payee, so the whole round — every payee, every
// offer — is refused until it clears (ErrBooksBehind).
func SplitSent(sent []Sent, issuer string) (map[string][]Sent, error) {
	out, b, err := splitSent(sent, issuer)
	if err != nil {
		return nil, err
	}
	if err := b.err(); err != nil {
		return nil, err
	}
	return out, nil
}

// splitSent is SplitSent with the unreadable own payments returned in b rather than as an error, so a planner can
// refuse a payee it cannot read before the books (N2SF-44: sent, payee form, books-behind, due).
func splitSent(sent []Sent, issuer string) (map[string][]Sent, *behind, error) {
	if err := checkSent(sent); err != nil {
		return nil, nil, err
	}
	if !evt.IsHex64(issuer) {
		return nil, nil, fmt.Errorf("%w: issuer key not 64 lowercase hex", ErrSent)
	}
	out := map[string][]Sent{}
	b := newBehind()
	for _, s := range sent {
		if s.State == SentFailed || s.Zap.Signer != issuer {
			continue
		}
		p, err := ReadPayee(s.Zap.Tags)
		if err != nil {
			b.payments[s.PaymentHash] = true
			continue
		}
		out[p] = append(out[p], s)
	}
	return out, b, nil
}

// ErrBooksBehind is a plan refused because the issuer's books cannot read one of its own payments (SNP-05 §Settling,
// N2SF-32, N2SF-34): a settled or pending payout zap it signed names a receipt its ledger does not hold (a replica or
// a restore behind its own receipts), its payee tag cannot be read (none, two, renamed, mis-cased: it may have paid
// this payee), or the msat of the tags its books read does not add up to the zap's amount (a tag of a later version,
// such as settles2, or one not in form). Planning then could pay a period that payment paid, so nothing is planned until
// it clears — an own payment whose payee tag cannot be read refuses every payee's plan (SplitSent: the books cannot
// tell whose it was), the others the payee's, on any offer; the caller alerts its operator. Receipts clear when the ledger holds them
// (re-fetch the receipt from the relays it was published to); payments clear only when an SDK reads that zap, so a
// payment whose tags no version reads (the issuer's own bug) stays books-behind for good (N2SF-35). The operator MUST
// NOT mark a payment failed, or leave it out of sent, unless its wallet shows it failed: either names nothing, so the
// next plan pays its periods again. Always a *BooksBehindError.
var ErrBooksBehind = errors.New("snp05: books behind")

// BooksBehindError names what the issuer's books cannot read (ErrBooksBehind): the receipt ids its own payments name
// that the ledger does not hold, and the payment hashes of its own payments whose tags the books read do not add up
// to their zap's amount or whose payee tag they cannot read; each ascending, each once.
type BooksBehindError struct {
	Receipts []string
	Payments []string
}

func (e *BooksBehindError) Error() string {
	return fmt.Sprintf("%v: receipts the ledger lacks %v, payments it cannot read %v", ErrBooksBehind, e.Receipts, e.Payments)
}

// Is makes errors.Is(err, ErrBooksBehind) hold.
func (e *BooksBehindError) Is(target error) bool { return target == ErrBooksBehind }

// behind collects a BooksBehindError: the receipt ids the ledger lacks and the payments it cannot read.
type behind struct{ receipts, payments map[string]bool }

func newBehind() *behind { return &behind{receipts: map[string]bool{}, payments: map[string]bool{}} }

// err is the BooksBehindError of what b collected, nil when nothing.
func (b *behind) err() error {
	if len(b.receipts)+len(b.payments) == 0 {
		return nil
	}
	return &BooksBehindError{Receipts: slices.Sorted(maps.Keys(b.receipts)), Payments: slices.Sorted(maps.Keys(b.payments))}
}

// named is every span the issuer's own payment s to the ledger's payee (its SplitSent bucket) names, for its books
// (SNP-05 §Settling, N2SF-29): each settles tag in form (readSettles) on its own, whatever the rest of the zap (its
// count, its e tag) — a single tag its receipt's pot or period, a range its periods from one end's to the other's
// (ends of another shape: each end alone). What the books cannot read goes to b (N2SF-32): a receipt id the ledger
// does not hold, and the payment when its tags in form do not add up to its zap's amount.
func named(s Sent, l Ledger, b *behind) []Span {
	z := s.Zap
	var out []Span
	sum := new(big.Int)
	held := func(id string) (ReceiptRef, bool) {
		r, ok := l.Receipt(id)
		if !ok {
			b.receipts[id] = true
		}
		return r, ok
	}
	one := func(r ReceiptRef) Span {
		if r.Pot {
			return Span{Offer: r.Offer, Pot: true}
		}
		return Span{Offer: r.Offer, From: r.Period, To: r.Period}
	}
	for _, t := range z.Tags {
		st, ok := readSettles(t)
		if !ok {
			continue
		}
		sum.Add(sum, st.Msat)
		f, okF := held(st.First)
		var la ReceiptRef
		okL := false
		if st.IsRange() {
			la, okL = held(st.Last)
		}
		switch {
		case okF && okL && !f.Pot && !la.Pot && f.Offer == la.Offer:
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
	if z.AmountMsat == nil || sum.Cmp(z.AmountMsat) != 0 {
		b.payments[s.PaymentHash] = true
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
// the ledger's payee's bucket of the round's one SplitSent call (N2SF-37, N2SF-43: one pass over the wallet per round,
// never the whole wallet per payee); the planner reads it again with SplitSent as a guard — the whole wallet gives the
// same plan, at O(wallet) per call. The issuer's books are its wallet, never zap receipts (P3F8-1). The ledger's payee is 64
// lowercase hex (else ErrSettles) and its issuer too (else ErrSent). The issuer never judges its own payments (N2SF-29, as N2SF-24 for ln:): every period and pot named by a
// zap request it signed for the payee whose payment the wallet does not show failed — settled or pending — is left
// out of due, each settles tag in form on its own whatever the rest of its zap (named), so a ledger that answers
// otherwise later never makes it pay one period twice, and a retry never folds a period that may be paid into a range.
// A failed payment names nothing. Books it cannot read refuse the plan (ErrBooksBehind, N2SF-32, N2SF-34): such a
// payment names a receipt the ledger does not hold, its payee tag cannot be read, or its tags in form do not add up to
// its zap's amount.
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
// paid-up payee. An error is always the caller's input, in this order (N2SF-44): books that are not a wallet's
// (ErrSent), a ledger payee that is not 64 lowercase hex (ErrSettles: checked before the books, so a payee in another
// form is never reported books-behind), books it cannot read (*BooksBehindError: SplitSent's, then the payee's own),
// a due list that is not the ledger's (ErrSettles).
func PlanSettles(due []Due, sent []Sent, l Ledger, minSendable, maxSendable *big.Int) (tags []Settles, rest, held, carried []Due, err error) {
	own, b, err := splitSent(sent, l.Issuer())
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if !evt.IsHex64(l.Payee()) { // ReadPayee's key form: PlanSettles pays a receipt's 64-hex pay identity (N2SF-39, N2SF-44)
		return nil, nil, nil, nil, settlesErr("the ledger's payee is not 64 lowercase hex")
	}
	var blocked []Span
	for _, s := range own[l.Payee()] {
		blocked = append(blocked, named(s, l, b)...)
	}
	if err := b.err(); err != nil {
		return nil, nil, nil, nil, err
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
// also be listed. sent is the bucket of "ln:<guest>" of the round's one SplitSent call (N2SF-37, N2SF-43), as
// for PlanSettles. A guest whose "ln:<guest>" ReadPayee does not read is ErrSettles (N2SF-39). The issuer never re-judges its own
// payments against its ledger (N2SF-24): every period named by a zap request it signed for the guest whose payment
// the wallet does not show failed — settled or pending —, each period tag on its own whatever the rest of its zap
// (lnNamed, N2SF-29), is left out of due, whatever a judge would answer for that tag now; a payment whose payee tag
// cannot be read or whose tags in form do not add up to its zap's amount refuses the plan (ErrBooksBehind, N2SF-32,
// N2SF-34). An ended period's pay is
// fixed (SNP-04 §Lightning-address guests), so the issuer's own good tag stays good; a ledger that later changes an
// ended period's pay or un-ends a period (a replica or a restore behind the clock) can never make the issuer pay one
// period twice. A failed payment names nothing. The open periods are planned as PlanSettles plans them (planBounded, N2SF-10, N2SF-14, N2SF-21): one
// tag each, and past MaxSettles owing something one tag folds the contiguous run with the most periods owing something
// into a range (N2SF-11: ["period", <offer>, <first start>, <last end>, <sum>]); a period owing nothing joins a run and
// is never in rest, held or carried. Nothing open is no error (P3F9-5): no periods, nothing left, held or carried. An
// error is always the caller's input, in this order (N2SF-44): books that are not a wallet's (ErrSent), a guest
// ReadPayee does not read (ErrSettles, before the books), books it cannot read (*BooksBehindError), a due list that is
// not the ledger's (ErrSettles: a start that is not one of the offer's ended periods, two offers, not ascending).
func PlanLnPeriods(due []LnDue, sent []Sent, guest string, l LnLedger, minSendable, maxSendable *big.Int) (periods, rest, held, carried []LnPeriod, err error) {
	own, b, err := splitSent(sent, l.Issuer())
	if err != nil {
		return nil, nil, nil, nil, err
	}
	payee, err := lnPayee(guest)
	if err != nil { // N2SF-39, N2SF-44: a guest the readers cannot read (mis-cased) — its own payments would name nothing
		return nil, nil, nil, nil, settlesErr("guest %q is not an ln: address ReadPayee reads", guest)
	}
	var named []Span
	for _, s := range own[payee] {
		named = append(named, lnNamed(s, b)...)
	}
	if err := b.err(); err != nil {
		return nil, nil, nil, nil, err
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

// lnNamed is every span the period tags of the issuer's own ln: payment s name, for its books (SNP-05 §Settling,
// N2SF-29): each tag in form (readLnPeriod) on its own, whatever the rest of its zap (its count, its e tag). When the
// tags in form do not add up to the zap's amount (a tag of a later version, or one not in form) the payment goes to b
// (N2SF-32).
func lnNamed(s Sent, b *behind) []Span {
	var out []Span
	sum := new(big.Int)
	for _, t := range s.Zap.Tags {
		if p, ok := readLnPeriod(t); ok {
			sum.Add(sum, p.Msat)
			out = append(out, p.span())
		}
	}
	if s.Zap.AmountMsat == nil || sum.Cmp(s.Zap.AmountMsat) != 0 {
		b.payments[s.PaymentHash] = true
	}
	return out
}
