package snp03

import (
	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/snp01"
)

// Mined is a provider's `g` tag: an algorithm and the largest Z-bit mined in it.
type Mined struct {
	Algorithm string
	Largest   snp01.ZBit
}

// Price is a provider's `price` tag: Amount (a decimal integer of Unit) buys one note of ZBit in Algorithm.
type Price struct {
	Amount    string
	Unit      string
	Algorithm string
	ZBit      snp01.ZBit
}

// Provider is a kind:31724 announcement (SNP-03 §Provider). It has no URL: the provider is reached at its author's
// NIP-17 kind:10050 inbox relays, where SNP-06 orders go as gift wraps.
type Provider struct {
	// ID is the event id, set by Parse: the version a job, an order or a receipt names (SNP-03 §Common rules).
	ID       string
	PubKey   string // set by Parse; Build signs with the key it is given
	D        string
	Mined    []Mined
	MaxNotes uint64
	// Horizon is how far ahead of its receipt an order's expiration may be, in seconds (`horizon`); DefaultHorizon
	// when the announcement has none (HasHorizon false).
	Horizon    uint64
	HasHorizon bool
	Prices     []Price
	// Payment are the `payment` tags in order of preference: where orders are paid (SNP-03 §Provider).
	Payment   []ProviderPayment
	Content   string
	CreatedAt uint64
	// Expiration is when the announcement expires (SNP-03 §Common rules), when HasExpiration.
	Expiration    uint64
	HasExpiration bool
}

// ProviderPayment is a provider's `payment` tag: the tag form of an NSP's PaymentMethod. Case is its second element;
// v1 knows "zap", with Address a Lightning address and Relays the wss:// relays its receipts go to. A tag of
// another case is kept with Rest its remaining elements, and a payer skips it.
type ProviderPayment struct {
	Case    string
	Address string
	Relays  []string
	Rest    []string
}

// Known reports whether the payment's case is one this reader knows (v1: zap).
func (p ProviderPayment) Known() bool { return p.Case == PaymentZap }

// PaymentZap is the zap case of a payment method.
const PaymentZap = "zap"

// ErrPayment is a malformed `payment` tag.
var ErrPayment = &Error{Rule: "payment tags"}

// Zap returns the first payment entry whose case the payer knows (v1: zap): where an order is paid. ok is false
// when there is none; orders are then paid at the provider key's lightning Pay announcement.
func (p *Provider) Zap() (ProviderPayment, bool) {
	for _, pm := range p.Payment {
		if pm.Known() {
			return pm, true
		}
	}
	return ProviderPayment{}, false
}

// Address returns the announcement's address, 31724:<pubkey>:<d>.
func (p *Provider) Address() Address { return Address{Kind: KindProvider, PubKey: p.PubKey, D: p.D} }

// DefaultHorizon is a provider's horizon when its announcement has none: one day.
const DefaultHorizon = 86400

// Event returns the unsigned announcement: tags d, g…, max, horizon when set, price…, payment…, expiration.
func (p *Provider) Event() nip01.Event {
	tags := [][]string{{"d", p.D}}
	for _, m := range p.Mined {
		tags = append(tags, []string{"g", m.Algorithm, m.Largest.String()})
	}
	tags = append(tags, []string{"max", formatUint(p.MaxNotes)})
	if p.HasHorizon {
		tags = append(tags, []string{"horizon", formatUint(p.Horizon)})
	}
	for _, pr := range p.Prices {
		tags = append(tags, []string{"price", pr.Amount, pr.Unit, pr.Algorithm, pr.ZBit.String()})
	}
	for _, pm := range p.Payment {
		t := []string{"payment", pm.Case}
		if pm.Known() {
			t = append(append(t, pm.Address), pm.Relays...)
		} else {
			t = append(t, pm.Rest...)
		}
		tags = append(tags, t)
	}
	tags = expirationTag(tags, p.Expiration, p.HasExpiration)
	return nip01.Event{Kind: KindProvider, CreatedAt: p.CreatedAt, Tags: tags, Content: p.Content}
}

// Build signs the announcement and checks it validates.
func (p *Provider) Build(secretKey string) (nip01.Event, error) {
	return sign(p.Event(), secretKey, ParseProvider)
}

// Expired reports whether the announcement is expired at now.
func (p *Provider) Expired(now uint64) bool {
	return expired(p.Expiration, p.HasExpiration, now)
}

// MinedIn returns the provider's `g` entry for algorithm.
func (p *Provider) MinedIn(algorithm string) (Mined, bool) {
	for _, m := range p.Mined {
		if m.Algorithm == algorithm {
			return m, true
		}
	}
	return Mined{}, false
}

// PriceIn returns the provider's price for algorithm.
func (p *Provider) PriceIn(algorithm string) (Price, bool) {
	for _, pr := range p.Prices {
		if pr.Algorithm == algorithm {
			return pr, true
		}
	}
	return Price{}, false
}

// ParseProvider validates a kind:31724 event: a valid signature, exactly one d, no url tag (ErrProviderURL: SNP-06 has no
// HTTP transport; a provider is reached at its kind:10050 inbox relays), one or more
// g (a registry id and a Z-bit, at most one per algorithm), exactly one max (a number from 1 to 2^53 − 1), at most one
// horizon (a number from 1 to 2^53 − 1; DefaultHorizon when absent), and price tags (an amount — a decimal without
// sign or leading zeros, at most 20 digits —, a unit, a registry id, a Z-bit) at most one per algorithm, each for an algorithm
// listed in g, payment tags (a zap: a Lightning address and at most 8 wss:// relays; another case is kept and
// skipped by payers), and at most one expiration.
func ParseProvider(ev *nip01.Event) (Provider, error) {
	d, err := checkHead(ev, KindProvider)
	if err != nil {
		return Provider{}, err
	}
	exp, hasExp, err := Expiration(ev)
	if err != nil {
		return Provider{}, err
	}
	p := Provider{ID: ev.ID, PubKey: ev.PubKey, D: d, Content: ev.Content, CreatedAt: ev.CreatedAt, Expiration: exp, HasExpiration: hasExp}
	if evt.Count(ev, "url") != 0 {
		return Provider{}, fail(ErrProviderURL, "a provider is reached at its kind:10050 inbox relays")
	}
	gs := evt.All(ev, "g")
	if len(gs) == 0 {
		return Provider{}, fail(ErrG, "no g tag")
	}
	for _, t := range gs {
		if len(t) < 3 || !registered(t[1]) {
			return Provider{}, fail(ErrG, "%v", t)
		}
		z, err := snp01.ParseZBit(t[2])
		if err != nil {
			return Provider{}, fail(ErrG, "%v: %v", t, err)
		}
		if _, dup := p.MinedIn(t[1]); dup {
			return Provider{}, fail(ErrG, "two g tags for %s", t[1])
		}
		p.Mined = append(p.Mined, Mined{Algorithm: t[1], Largest: z})
	}
	maxTag, err := one(ev, "max", ErrMax, evt.IsDecimal)
	if err != nil {
		return Provider{}, err
	}
	var ok bool
	if p.MaxNotes, ok = evt.ParseNumber(maxTag); !ok || p.MaxNotes < 1 {
		return Provider{}, fail(ErrMax, "max %s, want 1 to 2^53 - 1", maxTag)
	}
	p.Horizon = DefaultHorizon
	switch hs := evt.All(ev, "horizon"); len(hs) {
	case 0:
	case 1:
		if len(hs[0]) < 2 {
			return Provider{}, fail(ErrHorizon, "%v", hs[0])
		}
		if p.Horizon, ok = evt.ParseNumber(hs[0][1]); !ok || p.Horizon < 1 {
			return Provider{}, fail(ErrHorizon, "horizon %s, want 1 to 2^53 - 1", hs[0][1])
		}
		p.HasHorizon = true
	default:
		return Provider{}, fail(ErrHorizon, "%d horizon tags", len(hs))
	}
	for _, t := range evt.All(ev, "price") {
		if len(t) < 5 || !evt.IsDecimal(t[1]) || t[2] == "" || !registered(t[3]) {
			return Provider{}, fail(ErrPrice, "%v", t)
		}
		z, err := snp01.ParseZBit(t[4])
		if err != nil {
			return Provider{}, fail(ErrPrice, "%v: %v", t, err)
		}
		if _, listed := p.MinedIn(t[3]); !listed {
			return Provider{}, fail(ErrPrice, "a price for %s, which no g tag lists", t[3])
		}
		if _, dup := p.PriceIn(t[3]); dup {
			return Provider{}, fail(ErrPrice, "two prices for %s", t[3])
		}
		p.Prices = append(p.Prices, Price{Amount: t[1], Unit: t[2], Algorithm: t[3], ZBit: z})
	}
	for _, t := range evt.All(ev, "payment") {
		pm, err := parsePayment(t)
		if err != nil {
			return Provider{}, err
		}
		p.Payment = append(p.Payment, pm)
	}
	return p, nil
}

// parsePayment reads a `payment` tag: ["payment", "zap", <lightning address>, <wss url>…] with at most MaxRelays
// relays, or a case this reader does not know (kept, any elements).
func parsePayment(t []string) (ProviderPayment, error) {
	if len(t) < 2 || t[1] == "" {
		return ProviderPayment{}, fail(ErrPayment, "%v", t)
	}
	if t[1] != PaymentZap {
		return ProviderPayment{Case: t[1], Rest: append([]string{}, t[2:]...)}, nil
	}
	if len(t) < 3 || !IsLightningAddress(t[2]) {
		return ProviderPayment{}, fail(ErrPayment, "%v: not a Lightning address", t)
	}
	relays := append([]string{}, t[3:]...)
	if err := CheckRelays(relays); err != nil {
		return ProviderPayment{}, fail(ErrPayment, "%v: %v", t, err)
	}
	return ProviderPayment{Case: PaymentZap, Address: t[2], Relays: relays}, nil
}
