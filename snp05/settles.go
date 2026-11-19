package snp05

import (
	"cmp"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"

	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/snp03"
	"github.com/soprinter/go-sharenote/v3/snp04"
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
		s, ok := readSettles(t)
		if !ok {
			return nil, settlesErr("%v not in form", t)
		}
		if s.IsRange() {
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

// readSettles reads one settles tag in form: ["settles", <receipt id>, <msat>] or ["settles", <first receipt id>,
// <msat>, <last receipt id>], 64-hex ids and a decimal msat (a 4th element always makes a range; elements after it
// are ignored). ParseSettles and the issuer's books (named) read a tag alike.
func readSettles(t []string) (Settles, bool) {
	if len(t) < 3 || t[0] != "settles" || !evt.IsHex64(t[1]) || !evt.IsDecimal(t[2]) || len(t) > 3 && !evt.IsHex64(t[3]) {
		return Settles{}, false
	}
	s := Settles{First: t[1]}
	s.Msat, _ = evt.ParseBig(t[2], evt.MaxDigits) // IsDecimal above: at most 20 digits
	if len(t) > 3 {
		s.Last = t[3]
	}
	return s, true
}

// Due is one settlement a payee is owed: a pot receipt, or a period (by its index) whose final part is Receipt. What
// it pays is the ledger's (Ledger.Owed), never the caller's (P3F9-4): a planned tag always carries what its judges
// compare it with.
type Due struct {
	Receipt string
	Period  uint64
}

// owedDue is a Due with the msat the ledger says the payee is owed for it.
type owedDue struct {
	Due
	Msat *big.Int
}

// zapPlan is one payout zap planned over a list of open periods (SNP-05 §Settling): the range [a, b] (indices into the
// list, a = -1 for none), the indices named by one tag each, oldest first, the zap's sum and the indices owing
// something it leaves for a later zap.
type zapPlan struct {
	a, b    int
	singles []int
	sum     *big.Int
	left    []int
}

// planOwed plans one payout zap over xs — the payee's open periods of one offer, oldest first, each owing at most
// zapMax (planBounded holds the others) — where msat is what a period owes and next reports whether a period directly
// follows another (a range settles every period between its ends, so it never spans a gap: a period paid already,
// held, or not open). zapMax is the most one zap to the payee carries (zapBounds). A period owing nothing (msat 0)
// may be listed to join two runs; it is only ever named inside a range, never by a single tag or as a range end
// (P3R2-COR-03), and never left over. With fold, past MaxSettles periods owed something, one range folds a contiguous
// run: the run with the most periods owed something, the oldest on a tie, trimmed to ends owed something
// (P3R2-COR-01), then cut after its last period that keeps its msat within zapMax; a run left with fewer than two
// periods owed something is no range. The other periods owed something follow one tag each, oldest first, each one
// that keeps the zap within MaxSettles tags and zapMax msat; the rest are left. Without fold there is no range.
func planOwed[T any](xs []T, msat func(T) *big.Int, next func(prev, cur T) bool, zapMax *big.Int, fold bool) zapPlan {
	p := zapPlan{a: -1, b: -1, sum: new(big.Int)}
	n := 0
	for _, x := range xs {
		if msat(x).Sign() > 0 {
			n++
		}
	}
	if fold && n > MaxSettles {
		p.a, p.b = foldRun(xs, msat, next, zapMax)
	}
	if p.a >= 0 {
		for _, x := range xs[p.a : p.b+1] {
			p.sum.Add(p.sum, msat(x))
		}
	}
	tags := 0
	if p.a >= 0 {
		tags = 1
	}
	for i, x := range xs {
		m := msat(x)
		if m.Sign() == 0 || p.a >= 0 && i >= p.a && i <= p.b {
			continue
		}
		if s := new(big.Int).Add(p.sum, m); tags < MaxSettles && s.Cmp(zapMax) <= 0 {
			p.singles, p.sum, tags = append(p.singles, i), s, tags+1
		} else {
			p.left = append(p.left, i)
		}
	}
	return p
}

// foldRun returns the range planOwed folds, as indices [a, b] into xs, or -1, -1 for none: the contiguous run with the
// most periods owed something (the oldest on a tie), from its first period owed something to its last one whose
// running msat is within zapMax, when that holds at least two periods owed something. No period of xs owes more than
// zapMax on its own (planBounded holds those), so the cut keeps the run's first period.
func foldRun[T any](xs []T, msat func(T) *big.Int, next func(prev, cur T) bool, zapMax *big.Int) (a, b int) {
	bestA, bestN := -1, 0
	for start := 0; start < len(xs); {
		end := start
		for end+1 < len(xs) && next(xs[end], xs[end+1]) {
			end++
		}
		first, n := -1, 0
		for i := start; i <= end; i++ {
			if msat(xs[i]).Sign() > 0 {
				if first < 0 {
					first = i
				}
				n++
			}
		}
		if n >= 2 && n > bestN {
			bestA, bestN = first, n
		}
		start = end + 1
	}
	if bestA < 0 {
		return -1, -1
	}
	sum, last, n := new(big.Int), -1, 0
	for i := bestA; i < len(xs) && (i == bestA || next(xs[i-1], xs[i])); i++ {
		if sum.Add(sum, msat(xs[i])).Cmp(zapMax) > 0 {
			break
		}
		if msat(xs[i]).Sign() > 0 {
			last, n = i, n+1
		}
	}
	if n < 2 {
		return -1, -1
	}
	return bestA, last
}

// zapBounds is the least and the most one zap to a payee carries (SNP-05 §Settling, P3R14-MON-01, N2SF-1, N2SF-4):
// its LNURL server's minSendable, at least 1 msat (a zap's amount is positive; a missing one is 1), and its
// maxSendable, at most MaxZapMsat. A missing or non-positive maxSendable, or a minSendable above it, is a server no
// zap can pay: hi is 0, so every period owing something is held at the destination (SNP-08 no-pay-address) — never an
// error of the caller.
func zapBounds(minSendable, maxSendable *big.Int) (lo, hi *big.Int) {
	lo, hi = big.NewInt(1), new(big.Int)
	if minSendable != nil && minSendable.Cmp(lo) > 0 {
		lo = minSendable
	}
	if maxSendable != nil && maxSendable.Sign() > 0 {
		hi = maxSendable
		if hi.Cmp(maxZapMsat) > 0 {
			hi = maxZapMsat
		}
	}
	if lo.Cmp(hi) > 0 {
		hi = new(big.Int)
	}
	return lo, hi
}

// bounded is the outcome of planBounded over a list of open periods, as indices into it: the zap's range [a, b] (a =
// -1 for none) and its periods named one tag each (none: nothing is sent), its sum, and the periods owing something it
// leaves for a later zap (rest), holds at the destination (held) or carries below the least (carried), each ascending.
type bounded struct {
	a, b                int
	singles             []int
	sum                 *big.Int
	rest, held, carried []int
}

// planBounded is SNP-05 §Settling's frame around one zap's plan (N2SF-3, N2SF-10, N2SF-14, N2SF-21): one linear pass,
// at most two plans. xs are the open periods, ascending; msat is what each owes, next whether one directly follows
// another. A period owing more than hi on its own is held — no zap to this destination carries it (hi 0, a server
// taking no zap, holds every period owing something) — and left out before planning (a gap, as a paid period). The
// zap is planned oldest first (planOwed, folding past MaxSettles); a plan reaching lo is sent, and what it leaves waits
// (rest). A plan below lo is planned again, without a range, from the oldest period owing at least lo on its own (it
// fits: none owes more than hi) and sent; with none, nothing is sent. Every other period owing something — each owes
// less than lo — is carried to a later zap (SNP-08 below-min). So whether a period is held depends only on its own
// msat and the server's bounds, never on what else is owed (N2SF-21). A period owing nothing is never in rest, held
// or carried.
func planBounded[T any](xs []T, msat func(T) *big.Int, next func(prev, cur T) bool, lo, hi *big.Int) bounded {
	out := bounded{a: -1, b: -1, sum: new(big.Int)}
	var cand []int // indices of the periods owing at most hi
	for i, x := range xs {
		if msat(x).Cmp(hi) <= 0 {
			cand = append(cand, i)
		}
	}
	from := func(k int) []T {
		ys := make([]T, 0, len(cand)-k)
		for _, i := range cand[k:] {
			ys = append(ys, xs[i])
		}
		return ys
	}
	start := -1 // the position in cand the sent zap is planned from
	p := planOwed(from(0), msat, next, hi, true)
	if p.sum.Cmp(lo) >= 0 {
		start = 0
	} else {
		for k, i := range cand {
			if msat(xs[i]).Cmp(lo) >= 0 {
				start, p = k, planOwed(from(k), msat, next, hi, false)
				break
			}
		}
	}
	held := make([]bool, len(xs))
	for i := range held {
		held[i] = true
	}
	for _, i := range cand {
		held[i] = false
	}
	left := map[int]bool{}
	if start >= 0 {
		at := func(j int) int { return cand[start+j] }
		if p.a >= 0 {
			out.a, out.b = at(p.a), at(p.b)
		}
		for _, j := range p.singles {
			out.singles = append(out.singles, at(j))
		}
		for _, j := range p.left {
			left[at(j)] = true
		}
		out.sum = p.sum
	}
	sent := map[int]bool{}
	for _, i := range out.singles {
		sent[i] = true
	}
	for i, x := range xs {
		switch {
		case msat(x).Sign() == 0 || out.a >= 0 && i >= out.a && i <= out.b || sent[i]:
		case held[i]:
			out.held = append(out.held, i)
		case left[i]:
			out.rest = append(out.rest, i)
		default:
			out.carried = append(out.carried, i)
		}
	}
	return out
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

// Ledger is what a payout judgement reads about one payee's receipts. Spans let a range be checked without walking
// its periods one by one. It holds no payments: what is paid follows from the zaps themselves (JudgePayouts).
type Ledger interface {
	// Issuer is the key of the receipts' issuer: only a zap request it signed is a payout (P3R2-AUD-04, P3F2-8).
	Issuer() string
	// ServerKey reports whether key is the nostrPubkey of an LNURL-pay server the payee's payouts are paid at (P3F9-1):
	// what the payee's Lightning address answered (LUD-06, the destination of its lightning Pay announcement), never a
	// key taken from a zap or a receipt. A reader MUST keep every server key it ever learned for the payee and never
	// drop one on a new lookup (P3F10-7): <paid> is a function of the payments, the receipts and these keys.
	ServerKey(key string) bool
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
}

// errZeroSingle is a payout zap with a single settles tag of 0 msat (zap level, SNP-05 §Settling).
var errZeroSingle = settlesErr("a single tag of 0 msat names nothing owed to the payee")

// ErrPayee is a payout zap without exactly one payee tag in form naming the ledger's payee (ReadPayee), or an ln: guest
// address ReadPayee does not read given to a builder (LnGuestZap).
var ErrPayee = errors.New("snp05: payee tag")

// ErrPayoutSigner is a payout zap whose zap request the receipts' issuer did not sign: a gift, which settles
// nothing and blocks nothing (SNP-05 §Settling, P3R2-AUD-04).
var ErrPayoutSigner = errors.New("snp05: a payout zap request is signed by the issuer")

// ReadPayee reads a payout zap's one ["payee", <identity>] tag in form — the one payee reader of the planners, the
// builders, the judges and the payer's check (SNP-05 §Settling, N2SF-34, N2SF-36, N2SF-39): exactly one payee tag
// whose value is a 64 lowercase hex key, or "ln:" and a Lightning address as SNP-04 row 3 writes it — ASCII, no byte
// A–Z, <name>@<domain> with a name of a-z 0-9 - _ . + and a lower-case DNS name, at most snp04.MaxIdentity bytes in
// all (the value snp04.ParseUsername returns for that username, never a runtime's Unicode case tables). Elements after
// the 2nd are ignored. Any other — none, two, empty, renamed (payee2), mis-cased, not an address — is ErrPayee: no
// reader or the issuer's books can read it.
func ReadPayee(tags [][]string) (string, error) {
	var out []string
	for _, t := range tags {
		if len(t) > 0 && t[0] == "payee" {
			if len(t) < 2 {
				return "", ErrPayee
			}
			out = append(out, t[1])
		}
	}
	if len(out) != 1 {
		return "", ErrPayee
	}
	p := out[0]
	if a, ok := strings.CutPrefix(p, "ln:"); ok {
		if len(p) > snp04.MaxIdentity || !snp03.IsLightningAddress(a) {
			return "", ErrPayee
		}
		return p, nil
	}
	if !evt.IsHex64(p) {
		return "", ErrPayee
	}
	return p, nil
}

// lnPayee is the payee tag value of an ln: guest at address guest, ErrPayee when ReadPayee would not read it (N2SF-39:
// a guest the readers cannot read is refused at the call, never paid or planned under a payee no reader counts).
func lnPayee(guest string) (string, error) {
	return ReadPayee([][]string{{"payee", "ln:" + guest}})
}

// ErrPayoutOffer is a payout zap without exactly one ["e", <offer id>] tag (64 lowercase hex) naming the offer of what
// it settles (SNP-05 §Settling, P3F10-5): readers find a payout's receipts by that tag, so a zap without it settles
// nothing for any reader.
var ErrPayoutOffer = errors.New("snp05: a payout zap request carries one e tag, the id of the offer it pays")

// payoutOffer reads a payout zap's one ["e", <offer id>] tag (elements after the 2nd ignored).
func payoutOffer(tags [][]string) (string, error) {
	var out []string
	for _, t := range tags {
		if len(t) > 0 && t[0] == "e" {
			if len(t) < 2 || !evt.IsHex64(t[1]) {
				return "", ErrPayoutOffer
			}
			out = append(out, t[1])
		}
	}
	if len(out) != 1 {
		return "", ErrPayoutOffer
	}
	return out[0], nil
}

// PayoutZap returns the payout zap request to payee — a 64-hex identity, the receipt's pay identity — for the settles
// tags of one offer (PlanSettles): p the payee's key (NIP-57's recipient, P3F10-4), amount the tags' sum, one
// ["payee", payee], one ["e", offer] (P3F10-5: readers fetch {"kinds":[9735],"authors":[<server keys>],"#e":[offer]}),
// then the settles tags. A sum past MaxZapMsat is refused (ErrZapAmount: no reader reads its receipt, P3R14-AUD-01),
// so it builds only what ParseZapRequest reads. The issuer signs it (ZapRequest.Sign with the issuer's key).
func PayoutZap(payee, offer string, settles []Settles, relays []string, createdAt uint64) (*ZapRequest, error) {
	if !evt.IsHex64(payee) {
		return nil, ErrPayee
	}
	if !evt.IsHex64(offer) {
		return nil, ErrPayoutOffer
	}
	z := &ZapRequest{Payee: payee, AmountMsat: new(big.Int), Relays: relays, CreatedAt: createdAt,
		Tags: [][]string{{"payee", payee}, {"e", offer}}}
	for _, st := range settles {
		if st.Msat == nil {
			return nil, settlesErr("a settles tag without msat")
		}
		z.AmountMsat.Add(z.AmountMsat, st.Msat)
		z.Tags = append(z.Tags, st.Tag())
	}
	if z.AmountMsat.Cmp(maxZapMsat) > 0 {
		return nil, ErrZapAmount
	}
	if _, err := ParseSettles(z.Tags, z.AmountMsat); err != nil {
		return nil, err
	}
	return z, nil
}

// Reasons a payout tag settles nothing while the other tags of its zap are judged on their own (SNP-05 §Settling,
// P3F5-4). They are checked in this order; the first that applies is the tag's reason.
const (
	TagUnknown     = "unknown"      // names no receipt the reader holds; for an ln: guest, no period of the offer by its bounds
	TagNotFinal    = "not-final"    // names a period by a part that is not its final part, or a range spans such a period
	TagRangeEnd    = "range-end"    // a range end is a period owing the payee nothing
	TagAlreadyPaid = "already-paid" // settles a period (or pot) a good tag of a zap earlier in the judging order settled
	TagAmount      = "amount"       // its msat is not what the payee is owed for what it names
)

// TagRefusal is one payout tag that settles nothing: Index counts the zap's settles tags (for an ln: guest, its period
// tags) from 0 in the order they are written, and Reason is one of the Tag* reasons.
type TagRefusal struct {
	Index  int
	Reason string
}

// PayoutVerdict is one payment of a payout zap as JudgePayouts judged it (P3F5-4, P3F7-4). Err is the refusal of the
// payment as a whole: its receipt does not count (a *ReceiptError, P3F8-2: the payment is not judged) or the zap
// settles nothing (zap level); otherwise Spans are what its good tags settle — single tags first, in tag order, then
// the range's spans — and Refused the tags that settle nothing. PaidMsat is what it adds to the payee's SNP-08
// `<paid>`: the good tags' msat, each tag once (a range's msat once, never once per period; P3F4-7); 0 when Err is
// set.
type PayoutVerdict struct {
	Paid     PaidZap
	Err      error
	Spans    []Span
	Refused  []TagRefusal
	PaidMsat *big.Int
}

// PaidZap is one payment of a payout zap as a reader holds it (SNP-05 §Settling, P3F7-4, P3F8-2): the zap request,
// and the zap receipt (kind:9735) published for that payment — the receipt whose description tag is the zap request
// — with its id, its signer, its created_at and the payment hash of its bolt11, read from the receipt event by
// ReadZapReceipt (P3F9-1), which checks its signature, its one description and its one bolt11. The receipt's
// created_at and id place the payment in the judging order (PaidBefore). The payee holds the payments its wallet received, each with the
// receipt whose bolt11 carries that payment hash; anyone else the receipts it holds, as claims. An issuer judges its
// own payouts from its wallet instead (Sent, PlanSettles), never from receipts. The judges trust a PaidZap's fields as
// ReadZapReceipt reads them (a payment hash of 64 lowercase hex, a created_at at most 2^53 − 1) and check neither:
// a PaidZap built from the event's fields by hand checks none of this (P3F12F-1, P3R13-AUD-02).
type PaidZap struct {
	Zap              *ZapRequest
	PaymentHash      string // the payment hash of the receipt's bolt11: 64 lowercase hex
	ReceiptID        string
	ReceiptPubkey    string // the receipt's signer: counts only as a key the ledger's ServerKey names
	ReceiptCreatedAt uint64
}

// ReceiptError is a payment whose zap receipt does not count (SNP-05 §Settling, P3F8-2): the payment is not judged,
// settles nothing and blocks nothing. Reason is one of the Receipt* reasons.
type ReceiptError struct{ Reason string }

func (e *ReceiptError) Error() string { return "snp05: zap receipt: " + e.Reason }

// Is matches by reason.
func (e *ReceiptError) Is(target error) bool {
	t, ok := target.(*ReceiptError)
	return ok && t.Reason == e.Reason
}

// The reasons a zap receipt does not count, checked in this order (SNP-05 §Settling, P3F8-2, P3F9-1); between
// ErrReceiptSigner and ErrReceiptDuplicate, a zap request the issuer did not sign is refused at zap level
// (ErrPayoutSigner) and never takes its payment hash's one receipt.
var (
	// ErrReceiptSigner: not signed by a key the ledger's ServerKey names (P3F9-1, P3F10-4: the key is the ledger's,
	// learned from the payee's Lightning address, never the zap request's p, which its signer chooses).
	ErrReceiptSigner = &ReceiptError{Reason: "receipt-signer"}
	// ErrReceiptDuplicate: another counting receipt of an issuer-signed zap request with the same payment hash comes
	// first in (created_at, id).
	ErrReceiptDuplicate = &ReceiptError{Reason: "receipt-duplicate"}
)

// readers is what the receipt rule reads of a ledger: the issuer and the payee's LNURL server keys.
type readers interface {
	Issuer() string
	ServerKey(key string) bool
}

// receiptErr is the reason pz's receipt does not count on its own, or ErrPayoutSigner for a zap request the issuer did
// not sign (ErrReceiptDuplicate is decided over the others).
func receiptErr(pz PaidZap, l readers) error {
	switch {
	case pz.Zap == nil || pz.ReceiptPubkey == "" || !l.ServerKey(pz.ReceiptPubkey):
		return ErrReceiptSigner
	case pz.Zap.Signer == "" || pz.Zap.Signer != l.Issuer():
		return ErrPayoutSigner
	}
	return nil
}

// PaidBefore reports whether payment a comes before b in the judging order of SNP-05 §Settling (P3F7-4): the payment
// order — the lower zap receipt created_at, then the lower receipt id (lowercase hex). The first zap actually paid
// settles a period, and one zap request paid twice is two payments (two payment hashes), each with its own receipt.
func PaidBefore(a, b PaidZap) bool {
	if a.ReceiptCreatedAt != b.ReceiptCreatedAt {
		return a.ReceiptCreatedAt < b.ReceiptCreatedAt
	}
	return a.ReceiptID < b.ReceiptID
}

// readerOrder returns the indices of paid in the order a reader's verdicts come back (P3F8-2): the judging order
// (PaidBefore; equal keys — one receipt held twice — keep their input order); and for each index the reason it is
// not judged (nil: it is). Of the issuer-signed payments whose receipts count on their own, only the first of each
// payment hash counts (P3F9-1: a stranger's zap request never takes a payout's hash). A PaidZap comes from
// ReadZapReceipt, so its receipt created_at is at most 2^53 − 1 (P3F12-1).
func readerOrder(paid []PaidZap, l readers) ([]int, []error) {
	idx := make([]int, len(paid))
	errs := make([]error, len(paid))
	for i := range idx {
		idx[i] = i
		errs[i] = receiptErr(paid[i], l)
	}
	slices.SortStableFunc(idx, func(i, j int) int {
		switch {
		case PaidBefore(paid[i], paid[j]):
			return -1
		case PaidBefore(paid[j], paid[i]):
			return 1
		}
		return 0
	})
	seen := map[string]bool{}
	for _, i := range idx {
		if errs[i] != nil {
			continue
		}
		if seen[paid[i].PaymentHash] {
			errs[i] = ErrReceiptDuplicate
		}
		seen[paid[i].PaymentHash] = true
	}
	return idx, errs
}

// settled is what the good tags judged so far settled: per offer, its pot and its spans of periods. The spans of one
// offer are disjoint — a span is added only once has found it free, and one zap's spans never overlap (its singles
// name distinct periods, its range is cut around them) — so they are kept sorted by From, in a chunked list
// (spanSet, P3F10-6): a lookup is two binary searches and an insert moves at most one block, whatever order the
// payments settle the periods in (newest first included), so judging n payments never costs O(n²).
type settled struct {
	pot   map[string]bool
	spans map[string]*spanSet
}

func newSettled() *settled { return &settled{pot: map[string]bool{}, spans: map[string]*spanSet{}} }

func (s *settled) has(sp Span) bool {
	if sp.Pot {
		return s.pot[sp.Offer]
	}
	return s.spans[sp.Offer].overlaps(sp)
}

func (s *settled) add(sp Span) {
	if sp.Pot {
		s.pot[sp.Offer] = true
		return
	}
	set := s.spans[sp.Offer]
	if set == nil {
		set = &spanSet{}
		s.spans[sp.Offer] = set
	}
	set.insert(sp)
}

// spanBlock is the most spans a spanSet block holds; a full block splits in two.
const spanBlock = 512

// spanSet is one offer's disjoint spans, sorted by From (and so by To), in blocks of at most spanBlock spans, every
// block non-empty. insert costs O(spanBlock + n/spanBlock), a lookup O(log n).
type spanSet struct{ blocks [][]Span }

// at is the index of the first span of xs whose To is at least from.
func at(xs []Span, from uint64) int {
	i, _ := slices.BinarySearchFunc(xs, from, func(x Span, from uint64) int {
		if x.To < from {
			return -1
		}
		return 1
	})
	return i
}

// find returns the block holding the first span whose To is at least from, and its index in that block; b is
// len(blocks) when there is none.
func (s *spanSet) find(from uint64) (b, i int) {
	b, _ = slices.BinarySearchFunc(s.blocks, from, func(x []Span, from uint64) int {
		if x[len(x)-1].To < from {
			return -1
		}
		return 1
	})
	if b == len(s.blocks) {
		return b, 0
	}
	return b, at(s.blocks[b], from)
}

// overlaps reports whether a span of s shares a period with sp (a nil set holds none).
func (s *spanSet) overlaps(sp Span) bool {
	if s == nil {
		return false
	}
	b, i := s.find(sp.From)
	return b < len(s.blocks) && s.blocks[b][i].From <= sp.To
}

// insert adds sp, which overlaps no span of s, at its sorted place.
func (s *spanSet) insert(sp Span) {
	b, i := s.find(sp.From)
	if b == len(s.blocks) {
		if b == 0 || len(s.blocks[b-1]) == spanBlock {
			s.blocks = append(s.blocks, make([]Span, 0, spanBlock))
		}
		b = len(s.blocks) - 1
		i = len(s.blocks[b])
	}
	blk := slices.Insert(s.blocks[b], i, sp)
	if len(blk) <= spanBlock {
		s.blocks[b] = blk
		return
	}
	half := len(blk) / 2
	lo := append(make([]Span, 0, spanBlock), blk[:half]...)
	hi := append(make([]Span, 0, spanBlock), blk[half:]...)
	s.blocks[b] = lo
	s.blocks = slices.Insert(s.blocks, b+1, hi)
}

// all returns the spans of s in order.
func (s *spanSet) all() []Span {
	if s == nil {
		return nil
	}
	var out []Span
	for _, blk := range s.blocks {
		out = append(out, blk...)
	}
	return out
}

// JudgePayouts judges every payment of a payout zap a reader holds for the ledger's payee, as one pure function of
// the payments and the receipts the ledger holds (SNP-05 §Settling, P3F6-4). A payment counts only through its zap
// receipt (P3F8-2, P3F9-1), read by ReadZapReceipt (created_at at most 2^53 − 1, P3F12-1; a payment hash of 64
// lowercase hex, P3R13-AUD-02): signed by a key the ledger's
// ServerKey names (ErrReceiptSigner), its zap request signed by the issuer (else
// ErrPayoutSigner, before any receipt competes for its hash), and the first such receipt of its payment hash in
// (created_at, id) (ErrReceiptDuplicate); a payment whose receipt does not count is not judged. The others are judged in the payment order (PaidBefore, P3F7-4), never in the order they arrived, and the
// verdicts come back in that order; a reader that learns a payment or a receipt judges again, so every reader holding
// the same payments and receipts gives the same verdicts and the same `<paid>`. Give it the payments that count: for
// the payee, the ones its wallet received, each with the receipt whose bolt11 carries its payment hash; for anyone
// else, the zap receipts it holds as claims. The issuer does not judge its own books with it (PlanSettles, P3F8-1).
//
// Zap level — any failure is the verdict's Err and the whole zap settles nothing: its zap request signed by the
// receipts' issuer (ErrPayoutSigner, P3R2-AUD-04); exactly one payee tag in form, the ledger's payee (ReadPayee, ErrPayee); the settles
// tags in form for the zap's amount (ParseSettles); exactly one e tag (ErrPayoutOffer, P3F10-5), and every receipt
// the ledger holds that a tag names of that offer; every single tag a positive msat; no pot or period named by two single tags; a range whose two ends the ledger both holds being from
// an earlier period to a strictly later one, neither a pot; and no range end's period named by a single tag of the
// zap, both through the period's final part (a range end that is not final is refused TagNotFinal). A single
// tag names a period only through the period's final part (two ids of one re-signed final part are one period); a
// single tag through a part that is not final names nothing — it is refused TagNotFinal, never counts as naming its
// period twice and is never cut out of a range (P3F6-4).
//
// Tag level — each tag on its own, the first reason that applies (TagUnknown, TagNotFinal, TagRangeEnd, TagAlreadyPaid,
// TagAmount): a single tag names a receipt the ledger holds, a pot or a period's final part, not settled by an
// earlier zap's good tag, for exactly the payee's amount; a range's ends are held final parts, every period between
// them has its final part (P3R1-COR-03), its ends owe the payee something (P3R2-COR-03), and the periods it settles —
// those between its ends that no single tag of the zap names — are none settled before and owe the payee exactly its
// msat. A refused tag settles nothing.
func JudgePayouts(paid []PaidZap, l Ledger) []PayoutVerdict {
	done := newSettled()
	idx, errs := readerOrder(paid, l)
	out := make([]PayoutVerdict, 0, len(paid))
	for _, i := range idx {
		if errs[i] != nil {
			out = append(out, PayoutVerdict{Paid: paid[i], Err: errs[i], PaidMsat: new(big.Int)})
			continue
		}
		v := judgePayout(paid[i].Zap, l, done)
		v.Paid, v.PaidMsat = paid[i], new(big.Int)
		for _, sp := range v.Spans {
			done.add(sp)
			v.PaidMsat.Add(v.PaidMsat, l.Owed(sp))
		}
		out = append(out, v)
	}
	return out
}

// judgePayout judges one zap against what the good tags of the zaps before it settled.
func judgePayout(z *ZapRequest, l Ledger, done *settled) PayoutVerdict {
	var v PayoutVerdict
	if z.Signer == "" || z.Signer != l.Issuer() {
		v.Err = ErrPayoutSigner
		return v
	}
	if p, err := ReadPayee(z.Tags); err != nil || p != l.Payee() || !evt.IsHex64(p) { // a key payee: ln: is JudgeLnPayouts'
		v.Err = ErrPayee
		return v
	}
	ss, err := ParseSettles(z.Tags, z.AmountMsat)
	if err != nil {
		v.Err = err
		return v
	}
	offer, err := payoutOffer(z.Tags)
	if err != nil {
		v.Err = err
		return v
	}
	type held struct {
		ref ReceiptRef
		ok  bool
	}
	refs := map[string]held{}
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
			if r.Offer != offer {
				v.Err = settlesErr("a receipt of another offer than the zap's e")
				return v
			}
		}
	}
	singles := map[uint64]bool{} // periods named by a single tag through a held final part: cut out of the range
	pot := false
	var rng *Settles
	rangeAt := 0
	for i := range ss {
		s := &ss[i]
		if s.IsRange() {
			f, la := refs[s.First], refs[s.Last]
			if f.ok && la.ok && (f.ref.Pot || la.ref.Pot || la.ref.Period <= f.ref.Period) {
				v.Err = settlesErr("range %s..%s is not from an earlier period to a later one", s.First, s.Last)
				return v
			}
			rng, rangeAt = s, i
			continue
		}
		if s.Msat.Sign() == 0 {
			v.Err = errZeroSingle
			return v
		}
		h := refs[s.First]
		switch {
		case !h.ok:
		case h.ref.Pot:
			if pot {
				v.Err = settlesErr("the pot named twice")
				return v
			}
			pot = true
		case h.ref.Final:
			if singles[h.ref.Period] {
				v.Err = settlesErr("period %d named twice", h.ref.Period)
				return v
			}
			singles[h.ref.Period] = true
		}
	}
	if rng != nil {
		for _, id := range []string{rng.First, rng.Last} {
			if h := refs[id]; h.ok && h.ref.Final && singles[h.ref.Period] {
				v.Err = settlesErr("range end period %d also named by a single tag", h.ref.Period)
				return v
			}
		}
	}
	for i := range ss {
		s := &ss[i]
		if s.IsRange() {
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
		case done.has(sp):
			reason = TagAlreadyPaid
		case l.Owed(sp).Cmp(s.Msat) != 0:
			reason = TagAmount
		}
		if reason != "" {
			v.Refused = append(v.Refused, TagRefusal{Index: i, Reason: reason})
			continue
		}
		v.Spans = append(v.Spans, sp)
	}
	if rng != nil {
		spans, reason := checkRange(l, done, offer, refs[rng.First].ref, refs[rng.Last].ref,
			refs[rng.First].ok && refs[rng.Last].ok, singles, rng.Msat)
		if reason == "" {
			v.Spans = append(v.Spans, spans...)
		} else {
			v.Refused = append(v.Refused, TagRefusal{Index: rangeAt, Reason: reason})
		}
	}
	return v
}

// checkRange gives a range tag's tag-level verdict: the spans it settles, or the reason it settles nothing. The reasons
// in SNP-05's order: unknown, not-final (an end, then a period inside), range-end, already-paid, amount.
func checkRange(l Ledger, done *settled, offer string, first, last ReceiptRef, held bool, singles map[uint64]bool, msat *big.Int) ([]Span, string) {
	if !held {
		return nil, TagUnknown
	}
	if !first.Final || !last.Final || !l.AllFinal(Span{Offer: offer, From: first.Period, To: last.Period}) {
		return nil, TagNotFinal
	}
	for _, p := range []uint64{first.Period, last.Period} {
		if l.Owed(Span{Offer: offer, From: p, To: p}).Sign() == 0 {
			return nil, TagRangeEnd
		}
	}
	var inside []uint64 // the periods single tags name are cut out of the range (never an end: zap level)
	for p := range singles {
		if p > first.Period && p < last.Period {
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
	owed, paid := new(big.Int), false
	for _, sp := range cut {
		paid = paid || done.has(sp)
		owed.Add(owed, l.Owed(sp))
	}
	switch {
	case paid:
		return nil, TagAlreadyPaid
	case owed.Cmp(msat) != 0:
		return nil, TagAmount
	}
	return cut, ""
}

// LnPeriod is what one period tag of an ln: guest's payout zap pays (SNP-05 §Settling, P3R1-MON-04): the offer, the
// bounds [Start, End) — one period's, or from the start of one period to the end of a later one, a range of
// consecutive periods (N2SF-11) — and the msat paid for them.
type LnPeriod struct {
	Offer      string
	Start, End uint64
	Msat       *big.Int
}

// span is the time the tag names as a Span (From the start, To the last second before the end).
func (p LnPeriod) span() Span { return Span{Offer: p.Offer, From: p.Start, To: p.End - 1} }

// Tag returns ["period", <offer id>, <start>, <end>, <msat>].
func (p LnPeriod) Tag() []string {
	return []string{"period", p.Offer, strconv.FormatUint(p.Start, 10), strconv.FormatUint(p.End, 10), p.Msat.String()}
}

// LnGuestZap returns the payout zap request to an ln: guest at Lightning address guest (SNP-04 §Lightning-address
// guests): p the LNURL server's nostrPubkey, amount the periods' sum, one ["payee", "ln:<guest>"], one ["e", <offer
// id>] (P3F10-5) and one period tag per period paid (1 to MaxSettles, each (offer, start) once, each a positive msat,
// the sum at most MaxZapMsat, else ErrZapAmount, P3R14-AUD-01). A guest whose "ln:<guest>" ReadPayee does not read
// (mis-cased, not SNP-04 row 3's address) is ErrPayee (N2SF-39): every reader would refuse the zap. The offers' issuer
// signs it (ZapRequest.Sign with the issuer's key): a zap request any other key signs pays nothing (P3R2-AUD-04).
func LnGuestZap(guest, serverKey string, periods []LnPeriod, relays []string, createdAt uint64) (*ZapRequest, error) {
	payee, err := lnPayee(guest)
	if err != nil {
		return nil, err
	}
	z := &ZapRequest{Payee: serverKey, AmountMsat: new(big.Int), Relays: relays, CreatedAt: createdAt,
		Tags: [][]string{{"payee", payee}}}
	if len(periods) > 0 {
		z.Tags = append(z.Tags, []string{"e", periods[0].Offer})
	}
	for _, p := range periods {
		if p.Msat == nil || p.Msat.Sign() <= 0 {
			return nil, settlesErr("period without a positive msat")
		}
		z.AmountMsat.Add(z.AmountMsat, p.Msat)
		z.Tags = append(z.Tags, p.Tag())
	}
	if z.AmountMsat.Cmp(maxZapMsat) > 0 {
		return nil, ErrZapAmount
	}
	if _, err := ParseLnPeriods(z.Tags, z.AmountMsat); err != nil {
		return nil, err
	}
	return z, nil
}

// readLnPeriod reads one period tag in form: ["period", <offer id>, <start>, <end>, <msat>], 64-hex offer, start <
// end numbers of at most 2^53 − 1, msat a positive decimal. ParseLnPeriods and the issuer's books (lnNamed) read a
// tag alike.
func readLnPeriod(t []string) (LnPeriod, bool) {
	if len(t) < 5 || t[0] != "period" || !evt.IsHex64(t[1]) || !evt.IsPositiveDecimal(t[4]) {
		return LnPeriod{}, false
	}
	start, ok1 := evt.ParseNumber(t[2])
	end, ok2 := evt.ParseNumber(t[3])
	if !ok1 || !ok2 || start >= end {
		return LnPeriod{}, false
	}
	m, _ := evt.ParseBig(t[4], evt.MaxDigits) // IsPositiveDecimal above: at most 20 digits
	return LnPeriod{Offer: t[1], Start: start, End: end, Msat: m}, true
}

// ParseLnPeriods reads an ln: guest payout's period tags: each ["period", <offer id>, <start>, <end>, <msat>], 64-hex
// offer, start < end numbers of at most 2^53 − 1, msat a positive decimal; 1 to MaxSettles of them, all of one offer
// (P3F5-5, as settles tags name receipts of one offer), no two overlapping in time (N2SF-11: a tag may name a range of
// consecutive periods, so two tags sharing a second would name one period twice), adding up to amount (a positive zap amount),
// no settles tag beside them, and exactly one e tag naming that offer (P3F10-5, ErrPayoutOffer).
func ParseLnPeriods(tags [][]string, amount *big.Int) ([]LnPeriod, error) {
	var out []LnPeriod
	sum := new(big.Int)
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
		p, ok := readLnPeriod(t)
		if !ok {
			return nil, settlesErr("%v not in form", t)
		}
		if len(out) > 0 && p.Offer != out[0].Offer {
			return nil, settlesErr("period tags of two offers (an ln: payout names one offer, P3F5-5)")
		}
		sum.Add(sum, p.Msat)
		out = append(out, p)
	}
	switch {
	case len(out) == 0 || len(out) > MaxSettles:
		return nil, settlesErr("%d period tags, want 1 to %d", len(out), MaxSettles)
	case amount == nil || amount.Sign() <= 0 || sum.Cmp(amount) != 0:
		return nil, settlesErr("periods add up to %s msat, the zap's amount is %v", sum, amount)
	}
	byStart := slices.SortedFunc(slices.Values(out), func(a, b LnPeriod) int { return cmp.Compare(a.Start, b.Start) })
	for i := 1; i < len(byStart); i++ {
		if byStart[i].Start < byStart[i-1].End {
			return nil, settlesErr("period tags %d..%d and %d..%d overlap", byStart[i-1].Start, byStart[i-1].End, byStart[i].Start, byStart[i].End)
		}
	}
	if e, err := payoutOffer(tags); err != nil || e != out[0].Offer {
		return nil, ErrPayoutOffer
	}
	return out, nil
}

// LnLedger is what an ln: guest payout judgement reads about one guest's pay under one issuer's offers. It holds no
// payments: what is paid follows from the zaps themselves (JudgeLnPayouts).
type LnLedger interface {
	// Issuer is the offers' issuer: only a zap request it signed is a payout (P3R2-AUD-04).
	Issuer() string
	// ServerKey reports whether key is the nostrPubkey of the LNURL-pay server the guest's Lightning address answered
	// (P3F9-1), never a key taken from a zap or a receipt; every key it ever learned for the guest is kept (P3F10-7).
	ServerKey(key string) bool
	// Owed returns the guest's pay over [start, end) of the issuer's offer — its msat, never nil when ok — when start
	// and end are the bounds of one of the offer's ENDED periods or of a range of its consecutive ended periods (SNP-04
	// §Per note: the offer's period grid); ok is false otherwise: another offer, bounds off the grid, or an end past
	// the last period that has ended (a period still running, or one in the future, has no pay yet). It answers in one
	// step by grid arithmetic, summing only the periods that owe the guest something, never one step per period: a
	// paid, issuer-signed range may span 2^40 periods, and every reader resolves it (N2SF-17). A share counts in the
	// period holding the time the issuer accepted it, its acceptance time the time the ledger records it; a period has
	// ended once no share accepted inside it can still be recorded, and only then does Owed answer it, so an ended
	// period's pay is fixed: the issuer's ledger never changes it and never un-ends a period (SNP-04
	// §Lightning-address guests, N2SF-24, N2SF-29).
	Owed(offer string, start, end uint64) (msat *big.Int, ok bool)
	// PeriodEnd returns the end of the offer's ended period that starts at start, by grid arithmetic (SNP-04 §Per
	// note); ok is false when start is not the start of one of the offer's ended periods (N2SF-25).
	PeriodEnd(offer string, start uint64) (end uint64, ok bool)
}

// LnPayoutVerdict is one ln: guest's payout zap as JudgeLnPayouts judged it: Err the refusal of the payment as a whole
// (its receipt does not count, a *ReceiptError, or the zap level); otherwise the periods its good tags settle, in tag
// order, and the period tags that settle nothing. PaidMsat is what it adds to the guest's SNP-08 `<paid>`: the good
// tags' msat, each once; 0 when Err is set.
type LnPayoutVerdict struct {
	Paid     PaidZap
	Err      error
	Periods  []LnPeriod
	Refused  []TagRefusal
	PaidMsat *big.Int
}

// judgeLnInOrder judges ln: payout zaps in the order given, adding every period a good tag settles to paid.
func judgeLnInOrder(zaps []*ZapRequest, guest string, l LnLedger, paid *settled) []LnPayoutVerdict {
	out := make([]LnPayoutVerdict, 0, len(zaps))
	for _, z := range zaps {
		v := judgeLnPayout(z, guest, l, paid)
		v.PaidMsat = new(big.Int)
		for _, p := range v.Periods {
			paid.add(p.span())
			v.PaidMsat.Add(v.PaidMsat, p.Msat)
		}
		out = append(out, v)
	}
	return out
}

// JudgeLnPayouts judges every payment of a payout zap a reader holds for an ln: guest, as one pure function of the
// payments and the ledger (SNP-05 §Settling, P3F6-4): a payment counts only through its zap receipt, as for
// JudgePayouts (P3F8-2, P3F9-1: signed by the guest's Lightning-address server key, the ledger's); the others in the payment order (PaidBefore, P3F7-4), the verdicts in that order. Zap level —
// any failure is the verdict's Err: its zap request signed by the offer's issuer; its one payee tag in form "ln:<guest>" (ReadPayee: a guest it does not read, mis-cased, refuses every zap ErrPayee); its
// period tags in form for its amount, all of one offer, its one e tag (ParseLnPeriods, P3F5-5, P3F10-5). Tag level, each period tag on its
// own, the first reason that applies: TagUnknown when its bounds are not those of one of the issuer's periods or of a
// range of its consecutive periods, ended (a wrong end, or one past the last ended period, included: N2SF-11,
// N2SF-17), TagAlreadyPaid when a good tag of a zap earlier in the judging order paid one of its periods, TagAmount
// when its msat is not the guest's pay over its periods. A tag is resolved in one step (LnLedger.Owed): an ln: guest's
// periods are the ledger's own, no receipt names them. The issuer does not judge its own books with it (PlanLnPeriods,
// P3F8-1).
func JudgeLnPayouts(payments []PaidZap, guest string, l LnLedger) []LnPayoutVerdict {
	paid := newSettled() // the time of each offer a good tag settled
	idx, errs := readerOrder(payments, l)
	out := make([]LnPayoutVerdict, 0, len(payments))
	for _, i := range idx {
		if errs[i] != nil {
			out = append(out, LnPayoutVerdict{Paid: payments[i], Err: errs[i], PaidMsat: new(big.Int)})
			continue
		}
		v := judgeLnInOrder([]*ZapRequest{payments[i].Zap}, guest, l, paid)[0]
		v.Paid = payments[i]
		out = append(out, v)
	}
	return out
}

func judgeLnPayout(z *ZapRequest, guest string, l LnLedger, paid *settled) LnPayoutVerdict {
	var v LnPayoutVerdict
	if z.Signer == "" || z.Signer != l.Issuer() {
		v.Err = ErrPayoutSigner
		return v
	}
	if p, err := ReadPayee(z.Tags); err != nil || p != "ln:"+guest {
		v.Err = ErrPayee
		return v
	}
	ps, err := ParseLnPeriods(z.Tags, z.AmountMsat)
	if err != nil {
		v.Err = err
		return v
	}
	for i, p := range ps {
		owed, ok := l.Owed(p.Offer, p.Start, p.End)
		reason := ""
		switch {
		case !ok || owed == nil:
			reason = TagUnknown
		case paid.has(p.span()):
			reason = TagAlreadyPaid
		case owed.Cmp(p.Msat) != 0:
			reason = TagAmount
		}
		if reason != "" {
			v.Refused = append(v.Refused, TagRefusal{Index: i, Reason: reason})
			continue
		}
		v.Periods = append(v.Periods, p)
	}
	return v
}
