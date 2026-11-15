package snp05

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"sort"
	"strconv"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/snp01"
	"github.com/soprinter/go-sharenote/v3/snp04"
)

// KindReceipt is the kind of a payout receipt.
const KindReceipt = 1727

// MaxClosed is the largest `closed` value: a decimal without leading zeros, at most 2^53 − 1.
const MaxClosed = 1<<53 - 1

// Pay is a receipt's `pay` tag: one identity's amount, the weight of its counted notes and their smallest H.
type Pay struct {
	Identity [32]byte
	Amount   *big.Int
	Weight   *big.Int
	MinH     [32]byte
}

// IdentityHex returns the identity in 64 lowercase hex.
func (p *Pay) IdentityHex() string { return hex.EncodeToString(p.Identity[:]) }

// Receipt is a well-formed receipt of an offer.
type Receipt struct {
	ID        string
	Issuer    string
	CreatedAt uint64
	OfferID   string
	Reward    snp04.Reward
	Pays      []Pay
	Notes     []snp01.Key // in tag order, repeats kept (a repeat is a finding)
	// Closed is when the issuer stopped counting, Unix seconds (`closed`), for an offer without closes; nil when
	// the receipt has none.
	Closed *uint64
}

// Cutoff is when the issuer stopped counting for receipt r of offer o (SNP-05 §The receipt): the offer's closes,
// else the receipt's closed, never later than its created_at, which is the cutoff when there is neither.
func Cutoff(o *snp04.Offer, r *Receipt) uint64 {
	at := r.CreatedAt
	switch {
	case o.Closes != nil:
		at = min(at, *o.Closes)
	case r.Closed != nil:
		at = min(at, *r.Closed)
	}
	return at
}

// MalformedError is a receipt auditors ignore (SNP-05 §The receipt, Malformed).
type MalformedError struct{ Reason string }

func (e *MalformedError) Error() string { return "snp05: malformed receipt: " + e.Reason }

func malformed(format string, a ...any) error {
	return &MalformedError{Reason: fmt.Sprintf(format, a...)}
}

// Event returns the unsigned receipt: e, reward, pay…, n…, then closed when set; content empty.
func (r *Receipt) Event() nip01.Event {
	tags := [][]string{{"e", r.OfferID}, {"reward", r.Reward.Amount.String(), r.Reward.Unit}}
	for _, p := range r.Pays {
		tags = append(tags, []string{"pay", p.IdentityHex(), p.Amount.String(), p.Weight.String(), hex.EncodeToString(p.MinH[:])})
	}
	for _, k := range r.Notes {
		tags = append(tags, []string{"n", k.String()})
	}
	if r.Closed != nil {
		tags = append(tags, []string{"closed", strconv.FormatUint(*r.Closed, 10)})
	}
	return nip01.Event{Kind: KindReceipt, CreatedAt: r.CreatedAt, Tags: tags, Content: ""}
}

// NewReceipt computes the true receipt of offer o over the counted notes: the offer's reward, one pay per identity
// with its split amount, weight and smallest H, and one n per counted note. It fails when nothing is counted (a
// receipt exists only once a note is) or the offer has no reward. For an offer without closes, set Closed to when
// counting stopped (SNP-05: the issuer SHOULD).
func NewReceipt(o *snp04.Offer, counted *snp04.Contributions, createdAt uint64) (*Receipt, error) {
	shares, err := counted.Split()
	if err != nil {
		return nil, err
	}
	r := &Receipt{Issuer: o.Issuer, CreatedAt: createdAt, OfferID: o.ID, Reward: *o.Reward, Notes: counted.Keys()}
	for _, s := range shares {
		r.Pays = append(r.Pays, Pay{Identity: s.Contribution.Identity, Amount: s.Amount, Weight: s.Contribution.Weight(), MinH: s.Contribution.MinH()})
	}
	return r, nil
}

// Build signs the receipt with the issuer's key and parses the result against o.
func (r *Receipt) Build(secretKey string, o *snp04.Offer) (nip01.Event, *Receipt, error) {
	ev := r.Event()
	if err := ev.Sign(secretKey); err != nil {
		return nip01.Event{}, nil, err
	}
	parsed, err := ParseReceipt(&ev, o)
	if err != nil {
		return nip01.Event{}, nil, err
	}
	return ev, parsed, nil
}

// ParseReceipt reads a receipt of offer o (a valid SNP-04 offer, see snp04.ParseOffer) and returns a
// *MalformedError for a receipt auditors ignore: not a kind:1727 event signed by the offer's issuer, non-empty
// content, an offer without a reward, or a tag missing, repeated where it must be unique, or not in form — e exactly
// once and the offer's id; reward exactly once, a positive decimal and a unit; pay one or more, each a valid x-only
// identity, a decimal amount, a decimal weight of at least 1 and a 64-hex min H, no two sharing an identity or a min
// H; n one or more, each `<algorithm>:<64 hex H>`; closed at most once, only when the offer has no closes, a
// decimal without leading zeros of at most MaxClosed. Extra elements and unlisted tags are ignored.
func ParseReceipt(ev *nip01.Event, o *snp04.Offer) (*Receipt, error) {
	if ev.Kind != KindReceipt {
		return nil, malformed("kind %d", ev.Kind)
	}
	if o == nil || o.Reward == nil {
		return nil, malformed("e is not a valid SNP-04 offer with a reward")
	}
	if err := evt.CheckSigned(ev); err != nil {
		return nil, malformed("%v", err)
	}
	if ev.PubKey != o.Issuer {
		return nil, malformed("not signed by the offer's issuer")
	}
	if ev.Content != "" {
		return nil, malformed("content is not empty")
	}
	r := &Receipt{ID: ev.ID, Issuer: ev.PubKey, CreatedAt: ev.CreatedAt}
	es := evt.All(ev, "e")
	if len(es) != 1 || len(es[0]) < 2 || es[0][1] != o.ID {
		return nil, malformed("e is not exactly one tag naming the offer")
	}
	r.OfferID = es[0][1]
	rw := evt.All(ev, "reward")
	if len(rw) != 1 || len(rw[0]) < 3 || !evt.IsPositiveDecimal(rw[0][1]) || rw[0][2] == "" {
		return nil, malformed("reward is not exactly one [reward, amount, unit]")
	}
	amount, _ := new(big.Int).SetString(rw[0][1], 10)
	r.Reward = snp04.Reward{Amount: amount, Unit: rw[0][2]}
	ids, minHs := map[[32]byte]bool{}, map[[32]byte]bool{}
	for _, t := range evt.All(ev, "pay") {
		p, err := parsePay(t)
		if err != nil {
			return nil, err
		}
		if ids[p.Identity] || minHs[p.MinH] {
			return nil, malformed("two pay tags share an identity or a min H")
		}
		ids[p.Identity], minHs[p.MinH] = true, true
		r.Pays = append(r.Pays, p)
	}
	if len(r.Pays) == 0 {
		return nil, malformed("no pay tag")
	}
	for _, t := range evt.All(ev, "n") {
		if len(t) < 2 {
			return nil, malformed("n tag without a key")
		}
		k, err := snp01.ParseKey(t[1])
		if err != nil {
			return nil, malformed("n %q: %v", t[1], err)
		}
		r.Notes = append(r.Notes, k)
	}
	if len(r.Notes) == 0 {
		return nil, malformed("no n tag")
	}
	switch cl := evt.All(ev, "closed"); {
	case len(cl) == 0:
	case o.Closes != nil:
		return nil, malformed("closed while the offer has closes")
	case len(cl) > 1:
		return nil, malformed("closed repeated")
	default:
		v, ok := uint64(0), len(cl[0]) >= 2
		if ok {
			v, ok = evt.ParseDecimal(cl[0][1])
		}
		if !ok || v > MaxClosed {
			return nil, malformed("closed is not a decimal of at most 2^53 - 1")
		}
		r.Closed = &v
	}
	return r, nil
}

func parsePay(t []string) (Pay, error) {
	if len(t) < 5 || !evt.IsDecimal(t[2]) || !evt.IsPositiveDecimal(t[3]) {
		return Pay{}, malformed("pay tag not in form: %v", t)
	}
	var p Pay
	var okID, okH bool
	p.Identity, okID = evt.ParseHex32(t[1])
	p.MinH, okH = evt.ParseHex32(t[4])
	if !okID || !okH {
		return Pay{}, malformed("pay tag not in form: %v", t)
	}
	if !snp01.ValidIdentity(p.Identity[:]) {
		return Pay{}, malformed("pay identity is not a BIP-340 x-only key")
	}
	p.Amount, _ = new(big.Int).SetString(t[2], 10)
	p.Weight, _ = new(big.Int).SetString(t[3], 10)
	return p, nil
}

// Filter is the query for an issuer's receipts of an offer.
func Filter(issuer, offerID string) nip01.SubscriptionFilter {
	return nip01.SubscriptionFilter{Kinds: []int{KindReceipt}, Authors: []string{issuer}, Tags: map[string][]string{"e": {offerID}}}
}

// Equivocates reports whether two receipts of offer o by one issuer equivocate (SNP-05 §Auditing): their reward,
// pay or n tags differ, compared as sets on their listed elements, or their cutoffs differ (Cutoff: closed, or the
// created_at that sets it). The same event twice, or identical tags with the same cutoff, is not equivocation;
// receipts of different offers or issuers are not compared.
func Equivocates(o *snp04.Offer, a, b *Receipt) bool {
	if a.OfferID != b.OfferID || a.Issuer != b.Issuer {
		return false
	}
	if Cutoff(o, a) != Cutoff(o, b) {
		return true
	}
	sa, sb := tagSet(a), tagSet(b)
	if len(sa) != len(sb) {
		return true
	}
	for k := range sa {
		if !sb[k] {
			return true
		}
	}
	return false
}

// LatestCutoff is the cutoff an auditor holding several receipts of offer o audits each of them against (AuditAt):
// the latest of their cutoffs, so republishing an earlier cutoff turns no omission late. It panics on no receipt.
func LatestCutoff(o *snp04.Offer, rs ...*Receipt) uint64 {
	at := Cutoff(o, rs[0])
	for _, r := range rs[1:] {
		at = max(at, Cutoff(o, r))
	}
	return at
}

func tagSet(r *Receipt) map[string]bool {
	ev := r.Event()
	s := map[string]bool{}
	for _, t := range ev.Tags {
		if t[0] == "reward" || t[0] == "pay" || t[0] == "n" {
			s[fmt.Sprintf("%q", t)] = true
		}
	}
	return s
}

func sortedKeys(m map[snp01.Key]bool) []snp01.Key {
	out := make([]snp01.Key, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}
