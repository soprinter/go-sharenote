package snp05

import (
	"errors"
	"math/big"
	"strings"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip17"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
)

// KindDM is the NIP-17 direct-message rumor kind.
const KindDM = nip17.KindChatMessage

// The units a destination request may be sent for.
const (
	UnitSat  = "sat"
	UnitMsat = "msat"
)

// Errors of destination requests and invoice answers.
var (
	ErrRequest   = errors.New("snp05: not a destination request rumor")
	ErrUnit      = errors.New("snp05: a destination request needs a reward in sat or msat")
	ErrNoPay     = errors.New("snp05: the identity has no pay tag in the receipt")
	ErrReply     = errors.New("snp05: not an answer to this request")
	ErrInvoice   = errors.New("snp05: not a BOLT11 invoice on the payer's network")
	ErrAmount    = errors.New("snp05: invoice is not for exactly the amount owed")
	ErrPaidAgain = errors.New("snp05: this request was already paid")
)

// DestinationRequest is the kind:14 rumor an issuer sends an identity it cannot pay at a Pay announcement (SNP-05
// §Asking for a destination).
type DestinationRequest struct {
	ID        string // the rumor id, set by Rumor and ParseDestinationRequest
	Issuer    string
	Identity  string
	ReceiptID string
	Amount    *big.Int
	Unit      string
	Content   string
	CreatedAt uint64
}

// NewDestinationRequest is the request for identity's amount in receipt r (which must carry a pay tag for it).
func NewDestinationRequest(r *Receipt, identity, content string, createdAt uint64) (*DestinationRequest, error) {
	if r.Reward.Unit != UnitSat && r.Reward.Unit != UnitMsat {
		return nil, ErrUnit
	}
	for _, p := range r.Pays {
		if p.IdentityHex() == identity {
			return &DestinationRequest{Issuer: r.Issuer, Identity: identity, ReceiptID: r.ID, Amount: new(big.Int).Set(p.Amount),
				Unit: r.Reward.Unit, Content: content, CreatedAt: createdAt}, nil
		}
	}
	return nil, ErrNoPay
}

// Rumor returns the unsigned kind:14 rumor with its id: tags p, e and amount. It is gift-wrapped (NIP-59) to the
// identity's inbox relays.
func (d *DestinationRequest) Rumor() nip01.Event {
	ev := nip01.Event{PubKey: d.Issuer, CreatedAt: d.CreatedAt, Kind: KindDM, Content: d.Content,
		Tags: [][]string{{"p", d.Identity}, {"e", d.ReceiptID}, {"amount", d.Amount.String(), d.Unit}}}
	ev.ID = evt.ID(&ev)
	d.ID = ev.ID
	return ev
}

// ParseDestinationRequest reads a request rumor: kind 14 with its NIP-01 id, exactly one p (64 hex), e (64 hex) and
// amount (a positive decimal in sat or msat).
func ParseDestinationRequest(ev *nip01.Event) (*DestinationRequest, error) {
	if ev.Kind != KindDM || !evt.IsHex64(ev.PubKey) || !evt.CheckID(ev) {
		return nil, ErrRequest
	}
	p, e, a := evt.All(ev, "p"), evt.All(ev, "e"), evt.All(ev, "amount")
	if len(p) != 1 || len(e) != 1 || len(a) != 1 || len(p[0]) < 2 || len(e[0]) < 2 || len(a[0]) < 3 ||
		!evt.IsHex64(p[0][1]) || !evt.IsHex64(e[0][1]) || !evt.IsPositiveDecimal(a[0][1]) {
		return nil, ErrRequest
	}
	if a[0][2] != UnitSat && a[0][2] != UnitMsat {
		return nil, ErrUnit
	}
	amount, _ := new(big.Int).SetString(a[0][1], 10)
	return &DestinationRequest{ID: ev.ID, Issuer: ev.PubKey, Identity: p[0][1], ReceiptID: e[0][1], Amount: amount,
		Unit: a[0][2], Content: ev.Content, CreatedAt: ev.CreatedAt}, nil
}

// OwedMsat is the amount owed in millisatoshi.
func (d *DestinationRequest) OwedMsat() *big.Int {
	if d.Unit == UnitSat {
		return new(big.Int).Mul(d.Amount, big.NewInt(1000))
	}
	return new(big.Int).Set(d.Amount)
}

// Reply returns the identity's answer rumor: kind 14 from the identity, tagged with the request rumor's id (and the
// issuer as NIP-17 recipient), content the BOLT11 invoice.
func (d *DestinationRequest) Reply(invoice string, createdAt uint64) nip01.Event {
	ev := nip01.Event{PubKey: d.Identity, CreatedAt: createdAt, Kind: KindDM, Content: invoice,
		Tags: [][]string{{"p", d.Issuer}, {"e", d.ID}}}
	ev.ID = evt.ID(&ev)
	return ev
}

// CheckReply decides whether the issuer pays an answer: a kind:14 rumor from the identity tagged with this request's
// id, whose content is a BOLT11 invoice with network prefix network (e.g. "lnbc") for exactly the amount owed, and a
// request not paid before. It returns the invoice to pay, or why the answer is ignored.
func (d *DestinationRequest) CheckReply(reply *nip01.Event, network string, paidBefore bool) (string, error) {
	if reply.Kind != KindDM || reply.PubKey != d.Identity || !evt.CheckID(reply) {
		return "", ErrReply
	}
	tagged := false
	for _, t := range evt.All(reply, "e") {
		tagged = tagged || len(t) >= 2 && t[1] == d.ID
	}
	if !tagged {
		return "", ErrReply
	}
	msat, ok := InvoiceMsat(strings.TrimSpace(reply.Content), network)
	if !ok {
		return "", ErrInvoice
	}
	if msat == nil || msat.Cmp(d.OwedMsat()) != 0 {
		return "", ErrAmount
	}
	if paidBefore {
		return "", ErrPaidAgain
	}
	return strings.TrimSpace(reply.Content), nil
}

// InvoiceMsat reads a BOLT11 invoice's amount in millisatoshi from its human-readable part (everything before the
// last "1"). ok is false when the invoice is not on network (the HRP prefix, e.g. "lnbc" for mainnet) or malformed;
// msat is nil when it carries no amount.
func InvoiceMsat(invoice, network string) (msat *big.Int, ok bool) {
	if strings.ToUpper(invoice) == invoice {
		invoice = strings.ToLower(invoice)
	} else if strings.ToLower(invoice) != invoice {
		return nil, false // bech32 forbids mixed case
	}
	i := strings.LastIndexByte(invoice, '1')
	if i < 0 {
		return nil, false
	}
	return HRPMsat(invoice[:i], network)
}

// HRPMsat reads the amount of a BOLT11 human-readable part `<network><amount><multiplier>` in millisatoshi: a decimal
// without leading zeros, optionally followed by m (milli), u (micro), n (nano) or p (pico, which must be a whole
// number of millisatoshi). ok is false when hrp is not on network; msat is nil when there is no amount.
func HRPMsat(hrp, network string) (msat *big.Int, ok bool) {
	rest, found := strings.CutPrefix(hrp, network)
	if !found || network == "" {
		return nil, false
	}
	if rest == "" {
		return nil, true
	}
	num, perUnit := rest, big.NewInt(1_000_000_000_000) // pico-bitcoin per unit
	switch rest[len(rest)-1] {
	case 'm':
		num, perUnit = rest[:len(rest)-1], big.NewInt(1_000_000_000)
	case 'u':
		num, perUnit = rest[:len(rest)-1], big.NewInt(1_000_000)
	case 'n':
		num, perUnit = rest[:len(rest)-1], big.NewInt(1_000)
	case 'p':
		num, perUnit = rest[:len(rest)-1], big.NewInt(1)
	}
	if !evt.IsPositiveDecimal(num) {
		return nil, false // another network (e.g. lnbcrt after lnbc) or a malformed amount
	}
	pico, _ := new(big.Int).SetString(num, 10)
	pico.Mul(pico, perUnit)
	q, r := new(big.Int).QuoRem(pico, big.NewInt(10), new(big.Int)) // 1 msat = 10 pico-bitcoin
	if r.Sign() != 0 {
		return nil, false
	}
	return q, true
}
