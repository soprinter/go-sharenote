package snp03

import (
	"math/big"
	"slices"
	"strconv"
	"strings"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
)

// Destination is a `pay` tag: a method and where to pay.
type Destination struct {
	Method      string // v1: lightning; a tag of another method is kept and skipped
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
	// ID is the event id, set by ParsePay: the version a receipt names.
	ID           string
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

// Lightning returns the first lightning destination: where a payer pays by this announcement. ok is false when it
// has none: it pays nothing.
func (p *Pay) Lightning() (Destination, bool) { return p.Select(Lightning) }

// Select returns the first destination, in the payee's order of preference, whose method the payer supports.
func (p *Pay) Select(supported ...string) (Destination, bool) {
	for _, d := range p.Destinations {
		if slices.Contains(supported, d.Method) {
			return d, true
		}
	}
	return Destination{}, false
}

// Due is what a payer does with a payment to a Pay announcement, by its min (SNP-03 §Pay).
type Due int

// The dues.
const (
	// DuePay: the payment reaches min, or the announcement has none: pay it.
	DuePay Due = iota
	// DueCarry: the payment is below min: carry it over to the next payment.
	DueCarry
	// DueNone: min is in a unit the payer cannot compare with the payment's: it MUST NOT pay by this announcement.
	DueNone
)

// String returns pay, carry or none.
func (d Due) String() string {
	switch d {
	case DuePay:
		return "pay"
	case DueCarry:
		return "carry"
	default:
		return "none"
	}
}

// msatPer is the msat in one of each unit a payer compares across: sat and msat (1 sat = 1000 msat).
var msatPer = map[string]int64{"sat": 1000, "msat": 1}

// Due compares a payment of amount in unit with the announcement's min (SNP-03 §Pay): only in the same unit, or
// between sat and msat. A min in any other unit than the payment's is DueNone: the payer does not pay by this
// announcement. Units are compared exactly (SAT is not sat). A zero, negative or nil amount is nothing to pay:
// DueNone (a zap's amount is positive).
func (p *Pay) Due(amount *big.Int, unit string) Due {
	if amount == nil || amount.Sign() <= 0 {
		return DueNone
	}
	if p.Min == nil {
		return DuePay
	}
	m, ok := new(big.Int).SetString(p.Min.Amount, 10)
	if !ok {
		return DueNone // ParsePay never yields one
	}
	a := amount
	if p.Min.Unit != unit {
		mu, ok1 := msatPer[p.Min.Unit]
		au, ok2 := msatPer[unit]
		if !ok1 || !ok2 {
			return DueNone
		}
		m.Mul(m, big.NewInt(mu))
		a = new(big.Int).Mul(amount, big.NewInt(au))
	}
	if a.Cmp(m) < 0 {
		return DueCarry
	}
	return DuePay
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
// pay tags (["pay", <method>, <destination>]; v1 has lightning — a Lightning address or LNURL under
// IsLightningDestination (P3F5-10, P3F6-2), never a destination carrying a secret such as a wallet connection; the
// method compared byte for byte, so "LIGHTNING" is another method; a new destination form such as a BOLT12 offer
// comes under a new method name, never under lightning —; a tag of another method is kept and skipped by payers, so an
// announcement without a lightning destination is valid and pays nothing), at most one min (decimal amount and a
// unit), at most MaxRelays relay tags, each wss (CheckRelays), and at most one expiration. Content is a description, or empty.
func ParsePay(ev *nip01.Event) (Pay, error) {
	d, err := checkHead(ev, KindPay)
	if err != nil {
		return Pay{}, err
	}
	if d != Lightning && !IsGenesisID(d) {
		return Pay{}, fail(ErrD, "d %q is neither a chain id nor lightning", d)
	}
	exp, hasExp, err := Expiration(ev)
	if err != nil {
		return Pay{}, err
	}
	p := Pay{ID: ev.ID, PubKey: ev.PubKey, D: d, Content: ev.Content, CreatedAt: ev.CreatedAt, Expiration: exp, HasExpiration: hasExp}
	for _, t := range evt.All(ev, "pay") {
		if len(t) < 3 || t[1] == "" || t[2] == "" {
			return Pay{}, fail(ErrPayTag, "%v", t)
		}
		if isSecret(t[2]) { // whatever the method: an announcement is public
			return Pay{}, fail(ErrPayTag, "a destination carrying a secret must not be announced")
		}
		if t[1] == Lightning && !IsLightningDestination(t[2]) { // P3F5-10: never a host another reader reads apart
			return Pay{}, fail(ErrPayTag, "lightning destination %q is neither a Lightning address nor an https LNURL under the host rule", t[2])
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

// isSecret reports a destination that carries a secret, in any form (SNP-03 §Pay): one starting with a Nostr Wallet
// Connect URI scheme, or containing secret= anywhere, in any case — also once its %HH escapes are decoded
// (P3R6-ATT-04: a server decodes %73ecret= as secret=).
func isSecret(dest string) bool {
	for _, d := range []string{dest, percentDecoded(dest)} {
		l := strings.ToLower(d)
		if strings.HasPrefix(l, "nostr+walletconnect:") || strings.Contains(l, "secret=") {
			return true
		}
	}
	return false
}

// percentDecoded replaces every %HH escape of s by its byte, repeatedly until none is left (a double escape such as
// %2573 decodes to s as well); anything else is kept.
func percentDecoded(s string) string {
	for strings.IndexByte(s, '%') >= 0 {
		var b strings.Builder
		changed := false
		for i := 0; i < len(s); i++ {
			if s[i] == '%' && i+2 < len(s) && unhex(s[i+1]) >= 0 && unhex(s[i+2]) >= 0 {
				b.WriteByte(byte(unhex(s[i+1])<<4 | unhex(s[i+2])))
				i += 2
				changed = true
				continue
			}
			b.WriteByte(s[i])
		}
		if !changed {
			break
		}
		s = b.String()
	}
	return s
}

func unhex(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

func formatUint(v uint64) string { return strconv.FormatUint(v, 10) }
