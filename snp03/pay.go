package snp03

import (
	"slices"
	"strconv"
	"strings"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
)

// Destination is a `pay` tag: a method and where to pay.
type Destination struct {
	Method      string // lightning or onchain
	Destination string
}

// Min is the `min` tag: the smallest payment wanted.
type Min struct {
	Amount string
	Unit   string
}

// Pay is a kind:31726 announcement (SNP-03 §Pay): where to pay its author for one chain (D a chain id) or over
// Lightning for anything (D = "lightning").
type Pay struct {
	PubKey       string
	D            string
	Destinations []Destination // in order of preference
	Min          *Min
	Relays       []string
	Content      string // a description for people, or empty
	CreatedAt    uint64
	// Expiration is when the announcement expires (SNP-03 §Common rules), when HasExpiration.
	Expiration    uint64
	HasExpiration bool
}

// Event returns the unsigned announcement: tags d, pay…, min, relay…, expiration; content the description.
func (p *Pay) Event() nip01.Event {
	tags := [][]string{{"d", p.D}}
	for _, d := range p.Destinations {
		tags = append(tags, []string{"pay", d.Method, d.Destination})
	}
	if p.Min != nil {
		tags = append(tags, []string{"min", p.Min.Amount, p.Min.Unit})
	}
	for _, r := range p.Relays {
		tags = append(tags, []string{"relay", r})
	}
	tags = expirationTag(tags, p.Expiration, p.HasExpiration)
	return nip01.Event{Kind: KindPay, CreatedAt: p.CreatedAt, Tags: tags, Content: p.Content}
}

// Build signs the announcement and checks it validates.
func (p *Pay) Build(secretKey string) (nip01.Event, error) {
	return sign(p.Event(), secretKey, ParsePay)
}

// Expired reports whether the announcement is expired at now.
func (p *Pay) Expired(now uint64) bool { return expired(p.Expiration, p.HasExpiration, now) }

// Select returns the first destination, in the payee's order of preference, whose method the payer supports.
func (p *Pay) Select(supported ...string) (Destination, bool) {
	for _, d := range p.Destinations {
		if slices.Contains(supported, d.Method) {
			return d, true
		}
	}
	return Destination{}, false
}

// Filter is the query a payer uses to find where to pay identity for work on chain: that chain's announcement and
// the lightning one (SNP-03 §Pay). With chain empty it asks for the lightning one only.
func Filter(identity, chain string) nip01.SubscriptionFilter {
	ds := []string{Lightning}
	if chain != "" {
		ds = []string{chain, Lightning}
	}
	return nip01.SubscriptionFilter{Kinds: []int{KindPay}, Authors: []string{identity}, Tags: map[string][]string{"d": ds}}
}

// ParsePay validates a kind:31726 event: a valid signature, exactly one d (a chain id or "lightning"), one or more
// pay tags (["pay","lightning",<address or LNURL>] or ["pay","onchain",<address>]; lightning only when d is
// "lightning"; never a destination carrying a secret such as a wallet connection), at most one min (decimal amount
// and a unit), relay tags in wss and at most one expiration. Content is a description, or empty.
func ParsePay(ev *nip01.Event) (Pay, error) {
	d, err := checkHead(ev, KindPay)
	if err != nil {
		return Pay{}, err
	}
	if d != Lightning && !IsChainID(d) {
		return Pay{}, fail(ErrD, "d %q is neither a chain id nor lightning", d)
	}
	exp, hasExp, err := Expiration(ev)
	if err != nil {
		return Pay{}, err
	}
	p := Pay{PubKey: ev.PubKey, D: d, Content: ev.Content, CreatedAt: ev.CreatedAt, Expiration: exp, HasExpiration: hasExp}
	for _, t := range evt.All(ev, "pay") {
		if len(t) < 3 || t[2] == "" {
			return Pay{}, fail(ErrPayTag, "%v", t)
		}
		switch t[1] {
		case Lightning:
			if isSecret(t[2]) {
				return Pay{}, fail(ErrPayTag, "a destination carrying a secret must not be announced")
			}
		case OnChain:
			if d == Lightning {
				return Pay{}, fail(ErrPayTag, "a lightning announcement has lightning destinations only")
			}
		default:
			return Pay{}, fail(ErrPayTag, "unknown method %q", t[1])
		}
		p.Destinations = append(p.Destinations, Destination{Method: t[1], Destination: t[2]})
	}
	if len(p.Destinations) == 0 {
		return Pay{}, fail(ErrPayTag, "no pay tag")
	}
	switch mins := evt.All(ev, "min"); len(mins) {
	case 0:
	case 1:
		m := mins[0]
		if len(m) < 3 || !evt.IsDecimal(m[1]) || m[2] == "" {
			return Pay{}, fail(ErrMin, "%v", m)
		}
		p.Min = &Min{Amount: m[1], Unit: m[2]}
	default:
		return Pay{}, fail(ErrMin, "%d min tags", len(mins))
	}
	if p.Relays, err = relays(ev); err != nil {
		return Pay{}, err
	}
	return p, nil
}

// isSecret reports a Lightning destination that carries a secret: a Nostr Wallet Connect URI.
func isSecret(dest string) bool {
	l := strings.ToLower(dest)
	return strings.HasPrefix(l, "nostr+walletconnect:") || strings.Contains(l, "secret=")
}

func formatUint(v uint64) string { return strconv.FormatUint(v, 10) }
