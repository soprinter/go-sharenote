package snp06

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/snp03"
	"github.com/soprinter/go-sharenote/v3/snp05"
)

// capMsat is the decision's cap in msat, when the service prices the order's algorithm in sat or msat.
func capMsat(d Decision) (*big.Int, bool) {
	if d.Cap == nil {
		return nil, false
	}
	switch d.Unit {
	case "sat":
		return new(big.Int).Mul(d.Cap, big.NewInt(1000)), true
	case "msat":
		return new(big.Int).Set(d.Cap), true
	}
	return nil, false
}

// PayTo is where a customer pays a provider's quote (SNP-06 §Paying, step 2): the Lightning address the provider's
// key signed, the relays its zap receipts go to, and the payee key the zap request names.
type PayTo struct {
	Payee   string
	Address string
	Relays  []string
	// Announcement is the event id of the announcement that names the address: the provider announcement version
	// the order names (a payment entry), or the provider's lightning Pay announcement.
	Announcement string
}

// ErrNoPayTo is a provider with neither a payment entry the customer knows nor a lightning Pay announcement: it can
// take only orders with nothing due.
var ErrNoPayTo = errors.New("snp06: the provider names nowhere to pay it")

// WhereToPay returns where to pay a quote for an order relying on announcement version ann (SNP-06 §Pricing,
// §Paying): the first payment entry of ann whose case the customer knows (v1: zap), its receipts to that entry's
// relays; with none, the first lightning destination of pay — the provider key's own kind:31726 with d =
// lightning (ParsePay refuses any other d), signed by the provider's key (any other is ignored), its receipts to that announcement's relays.
func WhereToPay(ann *snp03.Provider, pay *snp03.Pay) (PayTo, error) {
	if z, ok := ann.Zap(); ok {
		return PayTo{Payee: ann.PubKey, Address: z.Address, Relays: append([]string{}, z.Relays...), Announcement: ann.ID}, nil
	}
	if pay != nil && pay.PubKey == ann.PubKey {
		if d, ok := pay.Lightning(); ok {
			return PayTo{Payee: ann.PubKey, Address: d.Destination, Relays: append([]string{}, pay.Relays...), Announcement: pay.ID}, nil
		}
	}
	return PayTo{}, ErrNoPayTo
}

// OrderZap is the zap request that pays quote q at to (SNP-06 §Paying, step 2): p the provider, amount the quote's,
// relays the payee's then at most 8 of the payer's own, and exactly one ["e", <order id>]. Any key may sign it.
func OrderZap(q *Quote, to PayTo, payerRelays []string, createdAt uint64) (*snp05.ZapRequest, error) {
	relays, err := snp05.ZapRelays(to.Relays, payerRelays)
	if err != nil {
		return nil, err
	}
	if len(relays) == 0 {
		return nil, snp05.ErrZapRelays
	}
	return &snp05.ZapRequest{Payee: to.Payee, AmountMsat: new(big.Int).Set(q.AmountMsat), Relays: relays,
		Tags: [][]string{{"e", q.Order}}, CreatedAt: createdAt}, nil
}

// PaymentOutcome is what a received payment does to the provider's order book.
type PaymentOutcome int

// The outcomes of Provider.Payment.
const (
	// PaymentNone: not a payment the provider received (snp05.Received fails: a forged or invalid zap request, an
	// invoice amount or description hash that does not match, no payment hash, less received than the invoice):
	// nothing changes and nothing is recorded.
	PaymentNone PaymentOutcome = iota
	// PaymentTaken: the quote is paid — settled at or before its expiration — and the order queued. An excess the
	// payer sent above the quote is held for refund (PaymentRecord.HeldMsat).
	PaymentTaken
	// PaymentLate: settled after the quote's expiration: held for refund, the order not taken.
	PaymentLate
	// PaymentSecond: a payment for an order already paid (or ended, or never quoted): held for refund.
	PaymentSecond
	// PaymentAmount: naming the order with an amount other than its quote's: held for refund.
	PaymentAmount
	// PaymentUnknown: naming an order the provider does not hold: held for refund.
	PaymentUnknown
	// PaymentNoOrder: received, but its zap request names no single order — no e tag, an empty one, or more than
	// one: held whole for refund, its record's Order "" (P3R3-MON-04, P3F3-6).
	PaymentNoOrder
)

// String names the outcome.
func (o PaymentOutcome) String() string {
	return [...]string{"none", "taken", "late", "second", "amount", "unknown", "no-order"}[o]
}

// PaymentRecord is the provider's memory of one payment, by its payment hash (SNP-06 §Paying, step 6; P3F2-5): what
// it did, and what of it is held for the operator to refund. A provider keeps every record it made — taken, held or
// refunded — while it holds the record's order and for at least HashKeep after the later of the record's last change
// and the order being forgotten, so the same payment reported again (a wallet re-delivering it, a step-4 lookup, a
// reconciliation after a restart) changes nothing, even once it was refunded or its order forgotten.
type PaymentRecord struct {
	PaymentHash [32]byte
	// Order is the order the zap request named in its one e tag; "" for PaymentNoOrder.
	Order   string
	Outcome PaymentOutcome
	// AmountMsat is the zap request's amount: what the invoice was for.
	AmountMsat *big.Int
	// HeldMsat is what is held for refund: everything received for a payment that took no order, the excess above
	// the quote for one that took it (0: nothing held).
	HeldMsat *big.Int
	// Refunded: the operator refunded HeldMsat (Provider.Refunded).
	Refunded  bool
	SettledAt int64
	// ZapRequest is the event id of the zap request it paid.
	ZapRequest string
	// Until is the earliest time the record may be forgotten, once its order is forgotten and nothing of it is held
	// unrefunded; each change moves it to at least HashKeep after the change.
	Until int64
}

// Held reports whether the record holds money not yet refunded.
func (r *PaymentRecord) Held() bool { return r.HeldMsat != nil && r.HeldMsat.Sign() > 0 && !r.Refunded }

func cloneRecord(r PaymentRecord) PaymentRecord {
	if r.AmountMsat != nil {
		r.AmountMsat = new(big.Int).Set(r.AmountMsat)
	}
	if r.HeldMsat != nil {
		r.HeldMsat = new(big.Int).Set(r.HeldMsat)
	}
	return r
}

// HashKeep is how long a provider keeps a payment hash after its last change, and after forgetting its order: the
// order retention (Keep) plus 30 days, in all at least as long as a wallet reports a payment again (P3F2-5).
const HashKeep = 30 * 24 * time.Hour

const hashKeepSeconds = int64(HashKeep / time.Second)

// Payment applies, at now, a payment the provider's own wallet confirmed settled (snp05.Settled) for zap request
// zr (SNP-06 §Paying, steps 3, 5 and 6): it counts only when snp05.Received holds. A payment whose request names one
// order in exactly one e tag, with the quote's amount, settled at or before the quote's expiration takes the order —
// even when matched after it (a restart, a lookup in flight) — and queues it; anything received above the quote is
// held for refund. A payment settled later, a second one, one of another amount, one naming an order the provider
// does not hold, and one naming no single order (no e, an empty one, or two) is held whole for refund, never
// silently kept. A zap receipt alone credits nothing.
//
// A payment is its payment hash (P3F-4, P3F2-5): it is looked up among the provider's payment records before
// anything else of it, so the same hash matched again returns the outcome it got the first time and changes nothing
// (no message, nothing held twice) — after a restart, after it was refunded, and after its order was forgotten; a
// payment with another hash is another payment, even for the same zap request. Payment is the only way an order
// becomes paid: an order queued without a payment record would hold its own payment, matched later, as a second one.
func (p *Provider) Payment(zr *nip01.Event, s *snp05.Settled, now int64) ([]Message, PaymentOutcome, error) {
	z, excess, err := snp05.Received(zr, s)
	if err != nil {
		return nil, PaymentNone, nil
	}
	if r, ok := p.payments[s.PaymentHash]; ok {
		return nil, r.Outcome, nil
	}
	var orderID string
	n := 0
	for _, t := range z.Tags {
		if len(t) >= 1 && t[0] == "e" {
			n++
			if len(t) >= 2 {
				orderID = t[1]
			}
		}
	}
	settled := int64(s.SettledAt)
	rec := &PaymentRecord{PaymentHash: s.PaymentHash, Order: orderID, AmountMsat: new(big.Int).Set(z.AmountMsat),
		SettledAt: settled, ZapRequest: zr.ID, Until: now + hashKeepSeconds}
	hold := func(o PaymentOutcome) ([]Message, PaymentOutcome, error) {
		rec.Outcome, rec.HeldMsat = o, new(big.Int).Add(z.AmountMsat, excess)
		return nil, o, p.savePayment(rec)
	}
	if n != 1 || orderID == "" {
		rec.Order = ""
		return hold(PaymentNoOrder)
	}
	e, ok := p.orders[orderID]
	switch {
	case !ok:
		return hold(PaymentUnknown)
	case !e.quoted():
		return hold(PaymentSecond)
	case z.AmountMsat.Cmp(e.Quote.AmountMsat) != 0:
		return hold(PaymentAmount)
	case settled > e.Quote.Expiration:
		return hold(PaymentLate)
	}
	rec.Outcome, rec.HeldMsat = PaymentTaken, excess
	if err := p.savePayment(rec); err != nil {
		return nil, PaymentTaken, err
	}
	msgs, err := p.paid(orderID, now)
	return msgs, PaymentTaken, err
}

// ErrNotHeld is a refund of a payment hash the provider holds nothing for.
var ErrNotHeld = errors.New("snp06: no payment held under this payment hash")

// Refunded records, at now, that the operator refunded the payment with payment hash h — one payment, never every
// payment of an order (SNP-06 §Paying, step 6): a payment held after the operator listed the others stays held.
// The record is kept (HashKeep from now), so the same payment reported again is not held a second time. Refunding a
// payment already refunded changes nothing; one the provider holds nothing for is ErrNotHeld.
func (p *Provider) Refunded(h [32]byte, now int64) error {
	r, ok := p.payments[h]
	switch {
	case ok && r.Refunded:
		return nil
	case !ok || !r.Held():
		return ErrNotHeld
	}
	c := cloneRecord(*r)
	c.Refunded, c.Until = true, max(r.Until, now+hashKeepSeconds)
	return p.savePayment(&c)
}

// Held returns the payments held for refund and not yet refunded, oldest settled first (then by hash): what the
// operator refunds, each by its payment hash.
func (p *Provider) Held() []PaymentRecord {
	var out []PaymentRecord
	for _, r := range p.payments {
		if r.Held() {
			out = append(out, cloneRecord(*r))
		}
	}
	sortRecords(out)
	return out
}

// HeldFor returns the payments held for an order and not yet refunded (Held, of that order; "" the payments naming
// no single order), oldest settled first.
func (p *Provider) HeldFor(order string) []PaymentRecord {
	var out []PaymentRecord
	for h := range p.byOrder[order] {
		if r := p.payments[h]; r.Held() {
			out = append(out, cloneRecord(*r))
		}
	}
	sortRecords(out)
	return out
}

// heldFor reports whether an order has a payment held and not refunded.
func (p *Provider) heldFor(order string) bool {
	for h := range p.byOrder[order] {
		if p.payments[h].Held() {
			return true
		}
	}
	return false
}

func sortRecords(out []PaymentRecord) {
	sort.Slice(out, func(i, j int) bool {
		if out[i].SettledAt != out[j].SettledAt {
			return out[i].SettledAt < out[j].SettledAt
		}
		return bytes.Compare(out[i].PaymentHash[:], out[j].PaymentHash[:]) < 0
	})
}

// PaymentOf returns the provider's record of a payment hash.
func (p *Provider) PaymentOf(h [32]byte) (PaymentRecord, bool) {
	r, ok := p.payments[h]
	if !ok {
		return PaymentRecord{}, false
	}
	return cloneRecord(*r), true
}

func (p *Provider) savePayment(r *PaymentRecord) error {
	if err := p.store.SavePayment(cloneRecord(*r)); err != nil {
		return fmt.Errorf("snp06: save payment %x: %w", r.PaymentHash, err)
	}
	p.index(r)
	return nil
}

// index puts r in the payment records and the per-order index (LAT-02: Forget touches only a forgotten order's
// records). A record's order never changes.
func (p *Provider) index(r *PaymentRecord) {
	p.payments[r.PaymentHash] = r
	set := p.byOrder[r.Order]
	if set == nil {
		set = map[[32]byte]struct{}{}
		p.byOrder[r.Order] = set
	}
	set[r.PaymentHash] = struct{}{}
}

func (p *Provider) unindex(r *PaymentRecord) {
	delete(p.payments, r.PaymentHash)
	if set := p.byOrder[r.Order]; set != nil {
		delete(set, r.PaymentHash)
		if len(set) == 0 {
			delete(p.byOrder, r.Order)
		}
	}
}
