package snp07

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"math/big"
	"math/bits"
	"slices"
	"strconv"

	"github.com/soprinter/go-sharenote/v2/snp07/snp07v1"
)

// Access constants (SNP-07 §Access).
const (
	// ClockMargin is the margin an order keeps below the cap, and the skew allowed for a fold (seconds).
	ClockMargin = 60
	// OldPriceGrace is how long after a newer version's effective time a payment at the older one is still credited
	// at its price (seconds; U-4).
	OldPriceGrace = 20 * 60
	// AdjustmentHeadroom is what an adjustment adds to the held credit_seq: room for the credits that arrive while it
	// is signed.
	AdjustmentHeadroom = 1 << 16
	// MinCapSeconds and MaxCapSeconds bound credit_cap_seconds when it is known (31 to 400 days).
	MinCapSeconds = 31 * 86400
	MaxCapSeconds = 400 * 86400
)

// ---------------------------------------------------------------------------------------------------- order fit

// Order is a purchase a client considers (SNP-07 §Paying): times in unix seconds on the NSP's clock.
type Order struct {
	Now        uint64
	CapSeconds uint64 // ChainInfo.credit_cap_seconds; 0 = unknown
	PaidUntil  uint64 // the entitlement's paid_until (0 = none)
	Expected   uint64 // the paid_until the client expects from payments not yet credited (0 = none)
	PriceMsat  uint64 // the version's price per hour
	MinHours   uint32
	Msat       uint64 // what the client would pay
	// Version is the version the client would pay at (its accepted version, the zap's e); Next and NextFrom the
	// entitlement's pending next ("" = none). While a next is pending (NextFrom > Now) a payment at any other
	// version would be held next-pending (SNP-07 §Crediting step 4), so it does not fit.
	Version  string
	Next     string
	NextFrom uint64
}

// FitKind is the verdict of OrderFit.
type FitKind string

// The order-fit verdicts.
const (
	FitPay            FitKind = "pay"              // the order fits: pay it
	FitOffer          FitKind = "offer"            // it does not; Hours whole hours (≥ min_hours) do
	FitRenewFrom      FitKind = "renew-from"       // less than min_hours fits now; from RenewFrom on it does
	FitCannotBeBought FitKind = "cannot-be-bought" // not even min_hours fits an empty entitlement: never
	FitCapUnknown     FitKind = "cap-unknown"      // credit_cap_seconds is 0 or outside 31…400 days: do not pay
	FitNextPending    FitKind = "next-pending"     // a next at another version is pending: renewal at this one from RenewFrom (next.from)
)

// Fit is OrderFit's answer.
type Fit struct {
	Kind      FitKind
	Paid      uint64 // time already paid, seconds
	Hours     uint64 // the whole hours that fit now (FitOffer: at least min_hours; FitRenewFrom: fewer)
	RenewFrom uint64 // FitRenewFrom: unix seconds
}

// OrderFit is the order-fit rule (SNP-07 §Paying, U-2): with paid = max(0, max(PaidUntil, Expected) − Now) and
// asked = Msat × 3600 / PriceMsat, a client pays only when paid + asked ≤ cap − 60 s (compared exactly, on integers);
// else it offers ⌊(cap − paid − 60 s) / 3600 s⌋ hours when that is at least MinHours, else renewal from
// max(PaidUntil, Expected) − cap + MinHours × 3600 s + 60 s. When ⌊(cap − 60 s) / 3600 s⌋ < MinHours nothing ever fits.
// A pending next at another version than Version comes first: next-pending, renewal from next.from.
func OrderFit(o Order) Fit {
	if o.CapSeconds < MinCapSeconds || o.CapSeconds > MaxCapSeconds {
		return Fit{Kind: FitCapUnknown} // 0, or a cap outside 31…400 days: unknown, do not pay
	}
	if o.Next != "" && o.NextFrom > o.Now && o.Version != o.Next {
		return Fit{Kind: FitNextPending, RenewFrom: o.NextFrom}
	}
	base := max(o.PaidUntil, o.Expected)
	paid := uint64(0)
	if base > o.Now {
		paid = base - o.Now
	}
	f := Fit{Paid: paid}
	fitsRoom := paid <= o.CapSeconds-ClockMargin // the cap is at least 31 d, so cap − 60 never wraps
	room := int64(0)                             // cap − 60 − paid, in seconds, below 400 d
	if fitsRoom {
		room = int64(o.CapSeconds - ClockMargin - paid)
	}
	if o.PriceMsat == 0 || o.MinHours == 0 ||
		(o.CapSeconds-ClockMargin)/3600 < uint64(o.MinHours) {
		f.Kind = FitCannotBeBought
		return f
	}
	// paid + msat × 3600 / price ≤ cap − 60  ⇔  msat × 3600 ≤ room × price (room ≥ 0)
	lhs := new(big.Int).Mul(new(big.Int).SetUint64(o.Msat), big.NewInt(3600))
	rhs := new(big.Int).Mul(big.NewInt(room), new(big.Int).SetUint64(o.PriceMsat))
	if fitsRoom && lhs.Cmp(rhs) <= 0 {
		f.Kind = FitPay
		return f
	}
	if h := uint64(room) / 3600; h >= uint64(o.MinHours) {
		f.Kind, f.Hours = FitOffer, h
		return f
	}
	f.Kind, f.Hours = FitRenewFrom, uint64(room)/3600
	// base − cap + min_hours × 3600 + 60 = base − d, d = cap − 60 − min_hours × 3600 ≥ 0 when buyable (checked
	// above): never past 2^64 − 1.
	if d := o.CapSeconds - ClockMargin - uint64(o.MinHours)*3600; base > d {
		f.RenewFrom = base - d
	}
	return f
}

// ---------------------------------------------------------------------------------------------------- crediting

// Version is one version of a group's terms as the crediting rule needs it: its order (created_at, then the lower
// event id), the time the NSP published it (its effective time) and its hourly price.
type Version struct {
	ID          string
	CreatedAt   uint64
	EffectiveAt uint64
	Hourly      bool
	PriceMsat   uint64
	MinHours    uint32
	Event       string // the signed kind:31725 event, as JSON, for HeldPayment.superseded_by
}

// Before reports whether a is older than b in the version order of SNP-03 §Versions.
func (a *Version) Before(b *Version) bool {
	return a.CreatedAt < b.CreatedAt || (a.CreatedAt == b.CreatedAt && a.ID < b.ID)
}

// Book is a group's versions, as the NSP's billing holds them, and the auto-accept relation between them for the
// group (snp03.AutoAcceptable).
type Book struct {
	Versions []Version
	// AutoAcceptable reports whether newer is auto-acceptable from old for the group. Nil: never.
	AutoAcceptable func(old, newer string) bool
}

func (b *Book) find(id string) (*Version, bool) {
	for i := range b.Versions {
		if b.Versions[i].ID == id {
			return &b.Versions[i], true
		}
	}
	return nil, false
}

// Order compares two version ids by the version order; an unknown id sorts first.
func (b *Book) Order(x, y string) int {
	vx, okx := b.find(x)
	vy, oky := b.find(y)
	switch {
	case x == y:
		return 0
	case !okx || !oky:
		return cmp.Compare(boolInt(okx), boolInt(oky))
	case vx.Before(vy):
		return -1
	}
	return 1
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Next is a newer version bought while paid time ran, in force from From.
type Next struct {
	Announcement string
	From         uint64
}

// Entitlement is a key's paid time in a group: the version it runs under, its end, and a newer version in force from
// Next.From.
type Entitlement struct {
	Announcement string
	PaidUntil    uint64
	Next         *Next
}

// Last is the version a renewal extends: Next's when set, else Announcement.
func (e *Entitlement) Last() string {
	if e.Next != nil {
		return e.Next.Announcement
	}
	return e.Announcement
}

// ZapRecord is one zap credit of a key in a group: when it settled and the seconds it credited.
type ZapRecord struct {
	SettledAt uint64 `json:"settled_at"`
	Seconds   uint64 `json:"seconds"`
}

// PaymentRecord is a payment an account took — credited, or held whole — by its hash (SNP-07 §Crediting: a payment is
// credited once, by payment hash). It is kept while settled_at + the largest cap (MaxCapSeconds; Credit refuses a
// larger one) lies ahead of the time of crediting — never by the current cap, which the NSP may raise (P3F3-6).
type PaymentRecord struct {
	Hash      [32]byte `json:"hash"`
	SettledAt uint64   `json:"settled_at"`
}

// Account is the crediting state of one (key, group).
type Account struct {
	Ent       *Entitlement // nil: no entitlement yet
	CreditSeq uint64
	Carry     uint64 // units of 1/3600 msat, applied at the next credit whatever its price
	Zaps      []ZapRecord
	GraceUsed map[string]uint64 // seconds credited in the grace of each superseding version
	Payments  []PaymentRecord   // the hashes taken, over the cap horizon (P3F2-5)
	Orders    []OrderRecord     // the orders booked, over the same horizon (SNP-07 §Crediting, Orders)
}

// OrderRecord is an order an account booked a payment of, kept as long as a PaymentRecord: a later payment of it is
// a surplus.
type OrderRecord struct {
	Order     [OrderIDSize]byte `json:"order"`
	SettledAt uint64            `json:"settled_at"`
}

func (a Account) clone() Account {
	if a.Ent != nil {
		e := *a.Ent
		if e.Next != nil {
			n := *e.Next
			e.Next = &n
		}
		a.Ent = &e
	}
	a.Zaps = slices.Clone(a.Zaps)
	a.Payments = slices.Clone(a.Payments)
	a.Orders = slices.Clone(a.Orders)
	g := make(map[string]uint64, len(a.GraceUsed))
	for k, v := range a.GraceUsed {
		g[k] = v
	}
	a.GraceUsed = g
	return a
}

// Fold folds a passed next into the entitlement: from Next.From ≤ now on, Next.Announcement is the version in force.
// It reports whether it changed anything; paid_until and credit_seq never change.
func (e *Entitlement) Fold(now uint64) bool {
	if e == nil || e.Next == nil || e.Next.From > now {
		return false
	}
	e.Announcement, e.Next = e.Next.Announcement, nil
	return true
}

// Payment is a settled zap for access: its hash, its amount — the zap request's amount, which the invoice is for —
// what the payee wallet received (at least Msat, 0 meaning exactly Msat; any more is held for refund,
// HELD_REASON_OVERPAID), the wallet's settlement time and the version its zap request's e names.
type Payment struct {
	Hash         [32]byte
	Order        [OrderIDSize]byte // the zap request's order; all zero is no order: Credit refuses it (ErrAccessZap)
	Msat         uint64
	ReceivedMsat uint64
	SettledAt    uint64
	Version      string
}

// Held is the part of a payment not credited.
type Held struct {
	Reason       snp07v1.HeldReason
	Msat         uint64
	SupersededBy *Version // version-superseded: the superseding version
	CapSeconds   uint64   // over-cap: the cap applied
	Listed       bool     // worth at least one hour at the price of the payment's version: listed in held[]
	WholePayment bool     // no credit for this hash
}

// CreditOutcome is what crediting one payment does.
type CreditOutcome struct {
	Credited       bool   // a CreditEntry is added (credit_seq + 1)
	Seconds        uint64 // the seconds credited
	UncreditedMsat uint64 // the held part of a credited payment
	Held           *Held  // nil when all of it is credited
	Excess         *Held  // the part received above the zap request's amount, HELD_REASON_OVERPAID; nil when none
	Surplus        bool   // a later payment of an order the account booked before (SNP-07 §Crediting, Orders)
	Account        Account
}

// ErrOverflow refuses a credit whose times or amounts would pass 2^64 − 1 (B-12: money math never wraps); the
// account is returned unchanged and the payment is left for the operator.
var ErrOverflow = errors.New("snp07: a time or amount of the credit passes 2^64 - 1")

// ErrUnmappable marks a payment that names no hourly version of the group (HELD_REASON_UNMAPPABLE, never sent): held
// whole, with its excess held overpaid like any other payment's. Unlike every other error, it comes with a changed
// account — the payment's hash is taken — which the caller MUST store, or the payment re-delivered is held again.
var ErrUnmappable = errors.New("snp07: the payment names no hourly version of the group")

// Payment-identity refusals (P3F2-5): the account is returned unchanged and nothing is credited or held again.
var (
	// ErrDuplicate: the account already took a payment of this hash — credited or held whole.
	ErrDuplicate = errors.New("snp07: a payment of this hash was already credited or held")
	// ErrPaymentHorizon: the payment settled a cap or more before the time of crediting, past the hashes the
	// account keeps; it cannot be told apart from a replay, and is left for the operator.
	ErrPaymentHorizon = errors.New("snp07: the payment settled before the account's payment-hash horizon")
	// ErrCapRange: the cap is outside MinCapSeconds…MaxCapSeconds (31 to 400 days): an unknown cap credits nothing
	// (P3R4-MON-02), and a larger one would outlive the hashes the account keeps.
	ErrCapRange = errors.New("snp07: the credit cap is outside 31 to 400 days")
	// ErrReceived: the wallet received less than the zap request's amount; the payment is not settled for it.
	ErrReceived = errors.New("snp07: the wallet received less than the zap request's amount")
)

// Credit applies the crediting rule of SNP-07 §Crediting to one payment for (key, group) at the time of crediting
// now, under the cap capSeconds. It is a pure function of its inputs; acc is not modified.
//
// The refusals come in one order, SNP-07 §Crediting's (P3F5-7): access-zap (no order, SPEC1-15), cap-range (a cap outside MinCapSeconds…MaxCapSeconds),
// overflow (an input outside 0…2^64−1, which a Go caller cannot pass), duplicate, payment-horizon, unmappable, then
// received. A payment is taken once, by payment hash (P3F2-5): a hash the account holds is ErrDuplicate, whatever its
// age (P3F4-4), then a payment settled a cap or more before now is ErrPaymentHorizon, each with the account
// unchanged. A payment naming no hourly version is ErrUnmappable before the received amount is weighed: it is held
// whole at what the wallet received, at most the request's amount; a mappable one received short is ErrReceived. An
// overflow of a result comes only from the arithmetic of the steps below, after every refusal. The account keeps each hash until MaxCapSeconds (400 d) after
// its settled_at — a fixed horizon, so a cap raised later
// never reopens a replay (P3F3-6). Received msat above the zap request's amount is the Excess, held for refund
// (overpaid) whatever the payment's fate — unmappable and whole holds included; below it, ErrReceived. On
// ErrUnmappable the returned account holds the new hash and MUST be stored.
//
//  0. A passed next is folded first.
//  1. Version: among the group's versions newer than e and not auto-acceptable from it, one effective earlier than
//     settled_at − 20 min holds the payment version-superseded (superseded_by the earliest-effective such version);
//     otherwise it is credited at e's price, and when such a version is already effective at settled_at, at most
//     the grace budget max(seconds of the key's last zap credit settled before that version's effective time,
//     min_hours × 3600), shared by every payment in that grace.
//  2. Seconds: s = ⌊(msat × 3600 + carry) / price⌋, carry ← the remainder.
//  3. Cap: paid_until never passes now + cap. A limit that binds credits the smaller limit: rest = msat × 3600 +
//     carry − s × price, ⌊rest / 3600⌋ msat held (over-cap, or version-superseded when the grace budget is the smaller),
//     carry ← rest mod 3600. A limit of 0 s holds the payment whole at its own msat, carry unchanged — whatever its
//     worth, a payment below price / 3600 msat included (P3F2-6); under a limit above 0 s, such a payment is credited
//     0 s into carry.
//  4. Entitlement: e = last ⇒ paid_until grows from max(paid_until, now); e older ⇒ held version-superseded; e newer
//     and paid_until passed ⇒ announcement = e; e newer, running, no next ⇒ next = {e, paid_until}; e newer than a
//     pending next ⇒ held next-pending.
//  5. A held part is listed when worth at least one hour at e's price.
func Credit(acc Account, p Payment, book Book, now, capSeconds uint64) (CreditOutcome, error) {
	orig := acc
	refuse := func(err error) (CreditOutcome, error) { return CreditOutcome{Account: orig.clone()}, err }
	overflow := func() (CreditOutcome, error) { return refuse(ErrOverflow) }
	if p.ReceivedMsat == 0 {
		p.ReceivedMsat = p.Msat
	}
	// No access payment without an order (SNP-07 §Paying: the callback refuses such a zap request, so none settles);
	// one that reaches crediting anyway is refused first, the account unchanged, left for the operator.
	if p.Order == ([OrderIDSize]byte{}) {
		return refuse(ErrAccessZap)
	}
	if capSeconds < MinCapSeconds || capSeconds > MaxCapSeconds {
		return refuse(ErrCapRange)
	}
	// A hash the account holds first, whatever its age (P3F4-4): a re-delivery past the horizon is a duplicate, never
	// a payment left for a manual credit, which would pay it twice.
	for _, r := range acc.Payments {
		if r.Hash == p.Hash {
			return refuse(ErrDuplicate)
		}
	}
	if horizon, ok := add64(p.SettledAt, capSeconds); ok && horizon <= now {
		return refuse(ErrPaymentHorizon)
	}
	e, mappable := book.find(p.Version)
	mappable = mappable && e.Hourly && e.PriceMsat != 0
	if mappable && p.ReceivedMsat < p.Msat {
		return refuse(ErrReceived)
	}
	acc = acc.clone()
	keep := uint64(MaxCapSeconds) // capSeconds ≤ MaxCapSeconds
	acc.Payments = slices.DeleteFunc(acc.Payments, func(r PaymentRecord) bool {
		h, ok := add64(r.SettledAt, keep)
		return ok && h <= now
	})
	acc.Payments = append(acc.Payments, PaymentRecord{Hash: p.Hash, SettledAt: p.SettledAt})
	// An order is fulfilled once: a later payment of a booked order is a surplus, booked by the same steps. Only a
	// mappable payment books its order (an unmappable one has no version and no receipt: the client's retry on a
	// valid version is its first real payment, SPEC1R1-DOD-02).
	surplus := false
	if mappable {
		acc.Orders = slices.DeleteFunc(acc.Orders, func(r OrderRecord) bool {
			h, ok := add64(r.SettledAt, keep)
			return ok && h <= now
		})
		surplus = slices.ContainsFunc(acc.Orders, func(r OrderRecord) bool { return r.Order == p.Order })
		if !surplus {
			acc.Orders = append(acc.Orders, OrderRecord{Order: p.Order, SettledAt: p.SettledAt})
		}
	}
	acc.Ent.Fold(now)
	out := CreditOutcome{Account: acc, Surplus: surplus}
	if p.ReceivedMsat > p.Msat { // an unmappable payment may arrive short: never a wrapped excess
		out.Excess = &Held{Reason: snp07v1.HeldReason_HELD_REASON_OVERPAID, Msat: p.ReceivedMsat - p.Msat}
	}
	if !mappable {
		// Held whole at what the wallet received, at most the request's amount: never more than arrived (P3F5-7).
		out.Held = &Held{Reason: snp07v1.HeldReason_HELD_REASON_UNMAPPABLE, Msat: min(p.Msat, p.ReceivedMsat), WholePayment: true}
		return out, ErrUnmappable // the excess, if any, is not listed: there is no price to weigh it by
	}
	if out.Excess != nil {
		out.Excess.Listed = out.Excess.Msat >= e.PriceMsat
	}
	whole := func(reason snp07v1.HeldReason, by *Version) (CreditOutcome, error) {
		out.Held = &Held{Reason: reason, Msat: p.Msat, SupersededBy: by, WholePayment: true, Listed: p.Msat >= e.PriceMsat}
		return out, nil
	}

	// 1. Version.
	var superseding, grace *Version
	for i := range book.Versions {
		v := &book.Versions[i]
		if !e.Before(v) || (book.AutoAcceptable != nil && book.AutoAcceptable(e.ID, v.ID)) {
			continue
		}
		if superseding == nil || v.EffectiveAt < superseding.EffectiveAt ||
			(v.EffectiveAt == superseding.EffectiveAt && v.Before(superseding)) {
			superseding = v
		}
	}
	if superseding != nil {
		if p.SettledAt > superseding.EffectiveAt && p.SettledAt-superseding.EffectiveAt > OldPriceGrace {
			return whole(snp07v1.HeldReason_HELD_REASON_VERSION_SUPERSEDED, superseding)
		}
		if superseding.EffectiveAt <= p.SettledAt {
			grace = superseding
		}
	}

	// 4, the holds: decided before any seconds are counted.
	type move int
	const (
		create move = iota
		extend
		replace
		setNext
	)
	m := create
	if ent := acc.Ent; ent != nil {
		last, _ := book.find(ent.Last())
		switch {
		case ent.Last() == e.ID:
			m = extend
		case last != nil && e.Before(last):
			return whole(snp07v1.HeldReason_HELD_REASON_VERSION_SUPERSEDED, last)
		case ent.PaidUntil <= now:
			m = replace
		case ent.Next == nil:
			m = setNext
		default:
			return whole(snp07v1.HeldReason_HELD_REASON_NEXT_PENDING, nil)
		}
	}

	// 2. Seconds.
	price := new(big.Int).SetUint64(e.PriceMsat)
	total := new(big.Int).Mul(new(big.Int).SetUint64(p.Msat), big.NewInt(3600))
	total.Add(total, new(big.Int).SetUint64(acc.Carry))
	s, rem := new(big.Int).QuoRem(total, price, new(big.Int))

	// 3. Cap and grace budget.
	start := now
	if acc.Ent != nil && acc.Ent.PaidUntil > now {
		start = acc.Ent.PaidUntil
	}
	if m == replace {
		start = now
	}
	horizon, ok := add64(now, capSeconds)
	if !ok {
		return overflow()
	}
	capLimit := uint64(0)
	if horizon > start {
		capLimit = horizon - start
	}
	limit, reason := capLimit, snp07v1.HeldReason_HELD_REASON_OVER_CAP
	if grace != nil {
		budget := uint64(e.MinHours) * 3600
		var last *ZapRecord
		for i := range acc.Zaps {
			z := &acc.Zaps[i]
			if z.SettledAt < grace.EffectiveAt && (last == nil || z.SettledAt >= last.SettledAt) {
				last = z
			}
		}
		if last != nil {
			budget = max(budget, last.Seconds)
		}
		left := uint64(0)
		if used := acc.GraceUsed[grace.ID]; used < budget {
			left = budget - used
		}
		if left < limit {
			limit, reason = left, snp07v1.HeldReason_HELD_REASON_VERSION_SUPERSEDED
		}
	}
	if limit == 0 {
		// Nothing fits: held whole at the payment's own msat, the carry untouched (as the other whole holds).
		h := &Held{Reason: reason, Msat: p.Msat, Listed: p.Msat >= e.PriceMsat, WholePayment: true}
		if reason == snp07v1.HeldReason_HELD_REASON_OVER_CAP {
			h.CapSeconds = capSeconds
		} else {
			h.SupersededBy = grace
		}
		out.Held = h
		return out, nil
	}
	seconds := uint64(0)
	if s.IsUint64() && s.Uint64() <= limit {
		seconds = s.Uint64()
		acc.Carry = rem.Uint64()
	} else {
		seconds = limit
		rest := new(big.Int).Sub(total, new(big.Int).Mul(new(big.Int).SetUint64(limit), price))
		heldMsat, carry := new(big.Int).QuoRem(rest, big.NewInt(3600), new(big.Int))
		if !heldMsat.IsUint64() {
			return overflow()
		}
		acc.Carry = carry.Uint64()
		h := &Held{Reason: reason, Msat: heldMsat.Uint64(), Listed: heldMsat.Cmp(price) >= 0}
		if reason == snp07v1.HeldReason_HELD_REASON_OVER_CAP {
			h.CapSeconds = capSeconds
		} else {
			h.SupersededBy = grace
		}
		out.Held = h
		out.UncreditedMsat = h.Msat
	}
	if grace != nil {
		used, ok := add64(acc.GraceUsed[grace.ID], seconds)
		if !ok {
			return overflow()
		}
		acc.GraceUsed[grace.ID] = used
	}

	// 4. Entitlement: every new paid_until is at most now + cap (the cap limit), checked anyway.
	until, ok := add64(start, seconds)
	seq, ok2 := add64(acc.CreditSeq, 1)
	if !ok || !ok2 {
		return overflow()
	}
	switch m {
	case create:
		acc.Ent = &Entitlement{Announcement: e.ID, PaidUntil: until}
	case extend:
		acc.Ent.PaidUntil = until
	case replace:
		acc.Ent.Announcement, acc.Ent.Next, acc.Ent.PaidUntil = e.ID, nil, until
	case setNext:
		acc.Ent.Next = &Next{Announcement: e.ID, From: acc.Ent.PaidUntil}
		acc.Ent.PaidUntil = until
	}
	acc.CreditSeq = seq
	acc.Zaps = append(acc.Zaps, ZapRecord{SettledAt: p.SettledAt, Seconds: seconds})
	out.Credited, out.Seconds, out.Account = true, seconds, acc
	return out, nil
}

// HeldListed reports whether a held payment of msat is listed in Prepaid.held[]: worth at least one hour at the
// price of the version it names (decided once).
func HeldListed(msat, priceMsat uint64) bool { return priceMsat > 0 && msat >= priceMsat }

// CreditPlausible is a payer's check of a ZapCredit (plan §6.10 step 1): |seconds × price − (msat − uncredited) ×
// 3600| < max(price, prevPrice), price that of the version the payment names.
func CreditPlausible(seconds int64, priceMsat, msat, uncredited, prevPriceMsat uint64) bool {
	if uncredited > msat || priceMsat == 0 {
		return false
	}
	a := new(big.Int).Mul(big.NewInt(seconds), new(big.Int).SetUint64(priceMsat))
	b := new(big.Int).Mul(new(big.Int).SetUint64(msat-uncredited), big.NewInt(3600))
	d := a.Sub(a, b)
	return d.Abs(d).Cmp(new(big.Int).SetUint64(max(priceMsat, prevPriceMsat))) < 0
}

// ---------------------------------------------------------------------------------------------------- access zaps

// AccessZapTags returns the tags of an access zap request (SNP-07 §Paying, SNP-05 §Zaps): p = the announcer, amount,
// relays (the Zap's relays first, then the payer's, at most 8 of those), e = the accepted version, group, order (the
// order id, OrderIDHex).
func AccessZapTags(announcer, version, group, order string, msat uint64, zapRelays, own []string) [][]string {
	relays := append([]string{"relays"}, zapRelays...)
	n := 0
	for _, r := range own {
		if n == 8 || slices.Contains(relays[1:], r) {
			continue
		}
		relays = append(relays, r)
		n++
	}
	return [][]string{
		{"p", announcer},
		{"amount", strconv.FormatUint(msat, 10)},
		relays,
		{"e", version},
		{"group", group},
		{"order", order},
	}
}

// NewOrderID draws an order id: 16 random bytes, not all zero (SNP-07 §Paying), once per purchase.
func NewOrderID() ([OrderIDSize]byte, error) {
	var o [OrderIDSize]byte
	for o == ([OrderIDSize]byte{}) {
		if _, err := rand.Read(o[:]); err != nil {
			return o, err
		}
	}
	return o, nil
}

// OrderIDHex is an order id as its zap request tag carries it: 32 lowercase hex characters.
func OrderIDHex(o [OrderIDSize]byte) string { return hex.EncodeToString(o[:]) }

// ParseOrderID reads an order tag's value: exactly 32 lowercase hex characters, not all zero (an all-zero id is no
// order).
func ParseOrderID(s string) ([OrderIDSize]byte, bool) {
	var o [OrderIDSize]byte
	if len(s) != 2*OrderIDSize {
		return o, false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return o, false
		}
	}
	_, err := hex.Decode(o[:], []byte(s))
	return o, err == nil && o != ([OrderIDSize]byte{})
}

// ZapTarget is what an access zap request pays for: the version (e), the group and the order.
type ZapTarget struct {
	Version string
	Group   string
	Order   [OrderIDSize]byte
}

// ErrAccessZap is returned for a zap request that does not pay for access: not exactly one p (the announcer), one e,
// one group and one order (32 lowercase hex characters).
var ErrAccessZap = errors.New("snp07: an access zap request has exactly one p (the announcer), e, group and order")

// AccessZapTarget reads what an access zap request pays for: its e, group and order, when it has exactly one p
// equal to announcer and exactly one e, one group and one order of 32 lowercase hex characters.
func AccessZapTarget(tags [][]string, announcer string) (ZapTarget, error) {
	var p, e, g, o []string
	for _, t := range tags {
		if len(t) < 2 {
			continue
		}
		switch t[0] {
		case "p":
			p = append(p, t[1])
		case "e":
			e = append(e, t[1])
		case "group":
			g = append(g, t[1])
		case "order":
			o = append(o, t[1])
		}
	}
	if len(p) != 1 || p[0] != announcer || len(e) != 1 || len(g) != 1 || len(o) != 1 {
		return ZapTarget{}, ErrAccessZap
	}
	order, ok := ParseOrderID(o[0])
	if !ok {
		return ZapTarget{}, ErrAccessZap
	}
	return ZapTarget{Version: e[0], Group: g[0], Order: order}, nil
}

// add64 is a + b, and false when it would pass 2^64 − 1.
func add64(a, b uint64) (uint64, bool) {
	s, c := bits.Add64(a, b, 0)
	return s, c == 0
}
