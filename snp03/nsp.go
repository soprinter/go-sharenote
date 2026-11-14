package snp03

import (
	"slices"

	"github.com/nbd-wtf/go-nostr"
	"github.com/soprinter/go-sharenote/v2/internal/evt"
	"github.com/soprinter/go-sharenote/v2/snp02"
)

// MaxFeePPM is one million parts per million: the whole reward.
const MaxFeePPM = 1_000_000

// NSP is a kind:31725 announcement (SNP-03 §NSP).
type NSP struct {
	PubKey     string
	D          string
	Chains     []string // genesis block ids
	Algorithms []string // SNP-02 algorithms
	URL        string
	FeePPM     uint64 // 0 when HasFee is false: no fee
	HasFee     bool
	Content    string
	CreatedAt  nostr.Timestamp
}

// Event returns the unsigned announcement: tags d, c…, g…, url, fee.
func (n *NSP) Event() nostr.Event {
	tags := nostr.Tags{{"d", n.D}}
	for _, c := range n.Chains {
		tags = append(tags, nostr.Tag{"c", c})
	}
	for _, g := range n.Algorithms {
		tags = append(tags, nostr.Tag{"g", g})
	}
	tags = append(tags, nostr.Tag{"url", n.URL})
	if n.HasFee {
		tags = append(tags, nostr.Tag{"fee", formatUint(n.FeePPM)})
	}
	return nostr.Event{Kind: KindNSP, CreatedAt: n.CreatedAt, Tags: tags, Content: n.Content}
}

// Build signs the announcement and checks it validates.
func (n *NSP) Build(secretKey string) (nostr.Event, error) {
	return sign(n.Event(), secretKey, ParseNSP)
}

// Serves reports whether the NSP announces templates for chain in algorithm.
func (n *NSP) Serves(chain, algorithm string) bool {
	return slices.Contains(n.Chains, chain) && slices.Contains(n.Algorithms, algorithm)
}

// Address returns the service's address `31725:<pubkey>:<d>`.
func (n *NSP) Address() Address { return Address{Kind: KindNSP, PubKey: n.PubKey, D: n.D} }

// ParseNSP validates a kind:31725 event: a valid signature, exactly one d, one or more c (64 lowercase hex), one or
// more g (an SNP-02 algorithm), exactly one https url, and at most one fee (decimal parts per million, at most one
// million).
func ParseNSP(ev *nostr.Event) (NSP, error) {
	d, err := checkHead(ev, KindNSP)
	if err != nil {
		return NSP{}, err
	}
	n := NSP{PubKey: ev.PubKey, D: d, Content: ev.Content, CreatedAt: ev.CreatedAt}
	for _, t := range evt.All(ev, "c") {
		if len(t) < 2 || !IsChainID(t[1]) || slices.Contains(n.Chains, t[1]) {
			return NSP{}, fail(ErrChain, "%v", t)
		}
		n.Chains = append(n.Chains, t[1])
	}
	if len(n.Chains) == 0 {
		return NSP{}, fail(ErrChain, "no c tag")
	}
	for _, t := range evt.All(ev, "g") {
		if len(t) < 2 || !snp02.IsAux(t[1]) || slices.Contains(n.Algorithms, t[1]) {
			return NSP{}, fail(ErrG, "%v", t)
		}
		n.Algorithms = append(n.Algorithms, t[1])
	}
	if len(n.Algorithms) == 0 {
		return NSP{}, fail(ErrG, "no g tag")
	}
	if n.URL, err = one(ev, "url", ErrURL, evt.IsHTTPS); err != nil {
		return NSP{}, err
	}
	switch fees := evt.All(ev, "fee"); len(fees) {
	case 0:
	case 1:
		v, ok := uint64(0), len(fees[0]) >= 2
		if ok {
			v, ok = evt.ParseDecimal(fees[0][1])
		}
		if !ok || v > MaxFeePPM {
			return NSP{}, fail(ErrFee, "%v", fees[0])
		}
		n.FeePPM, n.HasFee = v, true
	default:
		return NSP{}, fail(ErrFee, "%d fee tags", len(fees))
	}
	return n, nil
}
