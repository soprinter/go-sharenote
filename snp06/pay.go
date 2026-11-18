package snp06

import (
	"errors"
	"math/big"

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
// lightning, signed by the provider's key (any other is ignored), its receipts to that announcement's relays.
func WhereToPay(ann *snp03.Provider, pay *snp03.Pay) (PayTo, error) {
	if z, ok := ann.Zap(); ok {
		return PayTo{Payee: ann.PubKey, Address: z.Address, Relays: append([]string{}, z.Relays...), Announcement: ann.ID}, nil
	}
	if pay != nil && pay.PubKey == ann.PubKey && pay.D == snp03.Lightning {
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
	// PaymentNone: not a payment the provider counts (not received by SNP-05 §Zaps, or naming no order in exactly
	// one e): nothing changes.
	PaymentNone PaymentOutcome = iota
	// PaymentTaken: the quote is paid — settled at or before its expiration — and the order queued.
	PaymentTaken
	// PaymentLate: settled after the quote's expiration: held for refund, the order not taken.
	PaymentLate
	// PaymentSecond: a payment for an order already paid (or ended, or never quoted): held for refund.
	PaymentSecond
	// PaymentAmount: naming the order with an amount other than its quote's: held for refund.
	PaymentAmount
	// PaymentUnknown: naming an order the provider does not hold: the caller holds it for refund.
	PaymentUnknown
)

// String names the outcome.
func (o PaymentOutcome) String() string {
	return [...]string{"none", "taken", "late", "second", "amount", "unknown"}[o]
}

// HeldPayment is a payment kept for the operator to refund: one per payment hash, so exactly that payment is
// refunded.
type HeldPayment struct {
	PaymentHash [32]byte
	Outcome     PaymentOutcome
	AmountMsat  *big.Int
	SettledAt   int64
	// ZapRequest is the event id of the zap request it paid.
	ZapRequest string
}

// Payment applies, at now, a payment the provider's own wallet confirmed settled (snp05.Settled) for zap request
// zr (SNP-06 §Paying, steps 3 and 5): it counts only when snp05.Received holds and the request names one order in
// exactly one e tag. A payment with the quote's amount settled at or before the quote's expiration takes the order —
// even when matched after it (a restart, a lookup in flight) — and queues it. A payment settled later, a second one,
// or one of another amount is held on the order for refund (Entry.Held), never silently kept; one naming an order
// the provider does not hold is PaymentUnknown for the caller to hold. A zap receipt alone credits nothing.
//
// A payment is its payment hash (P3F-4, P3R1-MON-01): the same hash matched again — a wallet re-delivering a
// notification, a lookup after a restart — returns the outcome it got the first time and changes nothing (no
// message, no second held entry); a payment with another hash is another payment, even for the same zap request.
// The hashes are kept on the entry (Entry.PaidHash, HeldPayment.PaymentHash), so this holds across a restart.
func (p *Provider) Payment(zr *nip01.Event, s *snp05.Settled, now int64) ([]Message, PaymentOutcome, error) {
	z, err := snp05.Received(zr, s)
	if err != nil {
		return nil, PaymentNone, nil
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
	if n != 1 || orderID == "" {
		return nil, PaymentNone, nil
	}
	e, ok := p.orders[orderID]
	if !ok {
		return nil, PaymentUnknown, nil
	}
	if e.HasPaidHash && e.PaidHash == s.PaymentHash {
		return nil, PaymentTaken, nil
	}
	for _, h := range e.Held {
		if h.PaymentHash == s.PaymentHash {
			return nil, h.Outcome, nil
		}
	}
	settled := int64(s.SettledAt)
	hold := func(o PaymentOutcome) ([]Message, PaymentOutcome, error) {
		e.Held = append(e.Held, HeldPayment{PaymentHash: s.PaymentHash, Outcome: o, AmountMsat: new(big.Int).Set(z.AmountMsat),
			SettledAt: settled, ZapRequest: zr.ID})
		return nil, o, p.save(e)
	}
	switch {
	case !e.quoted():
		return hold(PaymentSecond)
	case z.AmountMsat.Cmp(e.Quote.AmountMsat) != 0:
		return hold(PaymentAmount)
	case settled > e.Quote.Expiration:
		return hold(PaymentLate)
	}
	e.PaidHash, e.HasPaidHash = s.PaymentHash, true
	msgs, err := p.Paid(orderID, settled, now)
	return msgs, PaymentTaken, err
}

// Refunded clears the payments held on an order once its operator refunded them; the order may then be forgotten.
func (p *Provider) Refunded(id string) error {
	e, ok := p.orders[id]
	if !ok || len(e.Held) == 0 {
		return nil
	}
	e.Held = nil
	return p.save(e)
}
