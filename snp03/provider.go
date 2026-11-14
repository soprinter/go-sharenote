package snp03

import (
	"github.com/nbd-wtf/go-nostr"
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
	PubKey    string // set by Parse; Build signs with the key it is given
	D         string
	Mined     []Mined
	MaxNotes  uint64
	Prices    []Price
	Content   string
	CreatedAt nostr.Timestamp
	// Expiration is when the announcement expires (SNP-03 §Common rules), when HasExpiration.
	Expiration    nostr.Timestamp
	HasExpiration bool
}

// Event returns the unsigned announcement: tags d, g…, max, price…, expiration.
func (p *Provider) Event() nostr.Event {
	tags := nostr.Tags{{"d", p.D}}
	for _, m := range p.Mined {
		tags = append(tags, nostr.Tag{"g", m.Algorithm, m.Largest.String()})
	}
	tags = append(tags, nostr.Tag{"max", formatUint(p.MaxNotes)})
	for _, pr := range p.Prices {
		tags = append(tags, nostr.Tag{"price", pr.Amount, pr.Unit, pr.Algorithm, pr.ZBit.String()})
	}
	tags = expirationTag(tags, p.Expiration, p.HasExpiration)
	return nostr.Event{Kind: KindProvider, CreatedAt: p.CreatedAt, Tags: tags, Content: p.Content}
}

// Build signs the announcement and checks it validates.
func (p *Provider) Build(secretKey string) (nostr.Event, error) {
	return sign(p.Event(), secretKey, ParseProvider)
}

// Expired reports whether the announcement is expired at now.
func (p *Provider) Expired(now nostr.Timestamp) bool {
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
// g (a registry id and a Z-bit, one per algorithm), exactly one max (decimal, at least 1), and price tags (decimal
// amount, a unit, a registry id, a Z-bit) at most one per algorithm, each for an algorithm listed in g, and at most one
// expiration.
func ParseProvider(ev *nostr.Event) (Provider, error) {
	d, err := checkHead(ev, KindProvider)
	if err != nil {
		return Provider{}, err
	}
	exp, hasExp, err := Expiration(ev)
	if err != nil {
		return Provider{}, err
	}
	p := Provider{PubKey: ev.PubKey, D: d, Content: ev.Content, CreatedAt: ev.CreatedAt, Expiration: exp, HasExpiration: hasExp}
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
	if p.MaxNotes, ok = evt.ParseDecimal(maxTag); !ok {
		return Provider{}, fail(ErrMax, "%s does not fit 64 bits", maxTag)
	}
	if p.MaxNotes < 1 {
		return Provider{}, fail(ErrMax, "max is 0, want at least 1")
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
	return p, nil
}
