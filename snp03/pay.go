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
	Method      string // v1: lightning; a tag of another method is kept and skipped
	Destination string
}

// Pay is a kind:31726 announcement (SNP-03 §Pay): where to pay its author over Lightning, for anything. Its d is
// always "lightning" (P3F13-3): an announcement with any other d is not valid in v1.
type Pay struct {
	// ID is the event id, set by ParsePay.
	ID           string
	PubKey       string
	Destinations []Destination // in order of preference
	Relays       []string
	Content      string // a description for people, or empty
	CreatedAt    uint64
	// Expiration is when the announcement expires (SNP-03 §Common rules), when HasExpiration.
	Expiration    uint64
	HasExpiration bool
}

// Event returns the unsigned announcement: tags d, pay…, relay…, expiration; content the description.
func (p *Pay) Event() nip01.Event {
	tags := [][]string{{"d", Lightning}}
	for _, d := range p.Destinations {
		tags = append(tags, []string{"pay", d.Method, d.Destination})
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

// Filter is the query a payer uses to find where to pay identity: its lightning announcement (SNP-03 §Pay).
func Filter(identity string) nip01.SubscriptionFilter {
	return nip01.SubscriptionFilter{Kinds: []int{KindPay}, Authors: []string{identity}, Tags: map[string][]string{"d": {Lightning}}}
}

// ParsePay validates a kind:31726 event: a valid signature, exactly one d, "lightning" (P3F13-3), one or more
// pay tags (["pay", <method>, <destination>]; v1 has lightning — a Lightning address or LNURL under
// IsLightningDestination (P3F5-10, P3F6-2), never a destination carrying a secret such as a wallet connection; the
// method compared byte for byte, so "LIGHTNING" is another method; a new destination form such as a BOLT12 offer
// comes under a new method name, never under lightning —; a tag of another method is kept and skipped by payers, so an
// announcement without a lightning destination is valid and pays nothing), at most MaxRelays relay tags, each wss
// (CheckRelays), and at most one expiration. Content is a description, or empty. There is no `min` tag (N2SF-1: the
// smallest payment is the payee server's minSendable, SNP-05 §Settling); a tag of another name is ignored.
func ParsePay(ev *nip01.Event) (Pay, error) {
	d, err := checkHead(ev, KindPay)
	if err != nil {
		return Pay{}, err
	}
	if d != Lightning {
		return Pay{}, fail(ErrD, "d %q is not lightning", d)
	}
	exp, hasExp, err := Expiration(ev)
	if err != nil {
		return Pay{}, err
	}
	p := Pay{ID: ev.ID, PubKey: ev.PubKey, Content: ev.Content, CreatedAt: ev.CreatedAt, Expiration: exp, HasExpiration: hasExp}
	pays := evt.All(ev, "pay")
	for _, t := range pays {
		for _, e := range t[min(len(t), 2):] { // whatever the method: bounded, then no secret (an announcement is public)
			if len(e) > MaxPayDestination {
				return Pay{}, fail(ErrPayTag, "a pay tag element of %d bytes, at most %d", len(e), MaxPayDestination)
			}
			if isSecret(e) {
				return Pay{}, fail(ErrPayTag, "a destination carrying a secret must not be announced")
			}
		}
		if len(t) < 2 || t[1] != Lightning { // another method: skipped whatever its other elements (P3R7-EXT-01)
			if len(t) >= 3 && t[1] != "" && t[2] != "" {
				p.Destinations = append(p.Destinations, Destination{Method: t[1], Destination: t[2]})
			}
			continue
		}
		if len(t) < 3 || !IsLightningDestination(t[2]) { // P3F5-10: never a host another reader reads apart
			return Pay{}, fail(ErrPayTag, "lightning destination %v is neither a Lightning address nor an https LNURL under the host rule", t[2:])
		}
		p.Destinations = append(p.Destinations, Destination{Method: t[1], Destination: t[2]})
	}
	if len(pays) == 0 {
		return Pay{}, fail(ErrPayTag, "no pay tag")
	}
	if p.Relays, err = relays(ev); err != nil {
		return Pay{}, err
	}
	return p, nil
}

// MaxPayDestination is the longest element a pay tag carries after its method, under any method (SNP-03 §Pay,
// P3F7-1): 2048 bytes, the LNURL bound. It is checked before the secret rule, so reading a tag costs at most a few
// passes over 2048 bytes.
const MaxPayDestination = 2048

// isSecret reports a destination that carries a secret, in any form (SNP-03 §Pay): one starting with a Nostr Wallet
// Connect URI scheme, or containing secret= anywhere, in any case — also once its %HH escapes are decoded (P3R6-ATT-04:
// a server decodes %73ecret= as secret=). The escapes are decoded once (P3F7-1): a destination still holding a %HH
// escape after that (a double escape such as %2573) is never a real destination and counts as one carrying a secret.
func isSecret(dest string) bool {
	dec, escaped := percentDecodedOnce(dest)
	if escaped {
		return true
	}
	for _, d := range []string{dest, dec} {
		l := strings.ToLower(d)
		if strings.HasPrefix(l, "nostr+walletconnect:") || strings.Contains(l, "secret=") {
			return true
		}
	}
	return false
}

// percentDecodedOnce replaces every %HH escape of s by its byte, in one pass; anything else is kept. escaped reports
// whether the result still holds a %HH escape.
func percentDecodedOnce(s string) (dec string, escaped bool) {
	if strings.IndexByte(s, '%') < 0 {
		return s, false
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if isEscape(s, i) {
			b = append(b, byte(unhex(s[i+1])<<4|unhex(s[i+2])))
			i += 2
			continue
		}
		b = append(b, s[i])
	}
	dec = string(b)
	for i := range len(dec) {
		if isEscape(dec, i) {
			return dec, true
		}
	}
	return dec, false
}

// isEscape reports whether s holds a %HH escape at i.
func isEscape(s string, i int) bool {
	return s[i] == '%' && i+2 < len(s) && unhex(s[i+1]) >= 0 && unhex(s[i+2]) >= 0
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
