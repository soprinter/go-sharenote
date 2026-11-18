package snp05

import (
	"bytes"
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

// MaxTime is the largest time a receipt carries: a decimal without leading zeros, at most 2^53 − 1.
const MaxTime = 1<<53 - 1

// MaxNotes is the most n tags one receipt lists.
const MaxNotes = 700

// Pay is a receipt's `pay` tag: one identity's amount, the weight of its notes in this receipt and their smallest H.
type Pay struct {
	Identity [32]byte
	Amount   *big.Int
	Weight   *big.Int
	MinH     [32]byte
}

// IdentityHex returns the identity in 64 lowercase hex.
func (p *Pay) IdentityHex() string { return hex.EncodeToString(p.Identity[:]) }

// Period is a per_note receipt part's `period` tag: one of the offer's periods, [Start, End), with its index.
type Period struct {
	Start, End uint64
	Index      uint64
}

// Receipt is a well-formed receipt of an offer: a pot receipt (Reward set) or a per_note part (Period set).
type Receipt struct {
	ID        string
	Issuer    string
	CreatedAt uint64
	OfferID   string

	// Reward is the pot receipt's reward; nil for a part.
	Reward *snp04.Reward
	// Closed is when the issuer stopped counting (`closed`), for a pot offer without closes; nil when absent.
	Closed *uint64

	// Period is the part's period; nil for a pot receipt.
	Period *Period
	// Part is the part's index, from 1.
	Part uint64
	// Final marks the period's last part.
	Final bool
	// CapApplied is the units of the cap the period's earlier parts spent.
	CapApplied *big.Int

	Pays  []Pay
	Notes []snp01.Key // in tag order, repeats kept (a repeat is a finding)
}

// IsPart reports whether r is a per_note part.
func (r *Receipt) IsPart() bool { return r.Period != nil }

// PayOf returns the pay tag of identity.
func (r *Receipt) PayOf(identity [32]byte) (Pay, bool) {
	for _, p := range r.Pays {
		if p.Identity == identity {
			return p, true
		}
	}
	return Pay{}, false
}

// Cutoff is when the issuer stopped counting for pot receipt r of offer o (SNP-05 §Pot): the offer's closes, else
// the receipt's closed, never later than its created_at, which is the cutoff when there is neither.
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

// MalformedError is a receipt auditors ignore (SNP-05 §Malformed and false).
type MalformedError struct{ Reason string }

func (e *MalformedError) Error() string { return "snp05: malformed receipt: " + e.Reason }

func malformed(format string, a ...any) error {
	return &MalformedError{Reason: fmt.Sprintf(format, a...)}
}

func u64(v uint64) string { return strconv.FormatUint(v, 10) }

// Event returns the unsigned receipt; content empty. A pot receipt: e, reward, closed when set, pay…, n…. A part:
// e, period, part, final when set, cap_applied, pay…, n….
func (r *Receipt) Event() nip01.Event {
	tags := [][]string{{"e", r.OfferID}}
	if r.Period == nil {
		if r.Reward != nil {
			tags = append(tags, []string{"reward", r.Reward.Amount.String(), r.Reward.Unit})
		}
		if r.Closed != nil {
			tags = append(tags, []string{"closed", u64(*r.Closed)})
		}
	} else {
		tags = append(tags, []string{"period", u64(r.Period.Start), u64(r.Period.End)}, []string{"part", u64(r.Part)})
		if r.Final {
			tags = append(tags, []string{"final"})
		}
		ca := r.CapApplied
		if ca == nil {
			ca = new(big.Int)
		}
		tags = append(tags, []string{"cap_applied", ca.String()})
	}
	for _, p := range r.Pays {
		tags = append(tags, []string{"pay", p.IdentityHex(), p.Amount.String(), p.Weight.String(), hex.EncodeToString(p.MinH[:])})
	}
	for _, k := range r.Notes {
		tags = append(tags, []string{"n", k.String()})
	}
	return nip01.Event{Kind: KindReceipt, CreatedAt: r.CreatedAt, Tags: tags, Content: ""}
}

// NewReceipt computes the true pot receipt of offer o over the counted notes: the offer's reward, one pay per
// identity with its split amount, weight and smallest H, and one n per counted note. It fails when nothing is
// counted (a pot receipt exists only once a note is) or o is not a pot offer. For an offer without closes, set
// Closed to when counting stopped (the issuer SHOULD).
func NewReceipt(o *snp04.Offer, counted *snp04.Contributions, createdAt uint64) (*Receipt, error) {
	if o.Pricing.Case() != snp04.PricingPot {
		return nil, fmt.Errorf("snp05: a pot receipt needs an offer priced pot")
	}
	shares, err := counted.Split()
	if err != nil {
		return nil, err
	}
	rw := *o.Reward
	r := &Receipt{Issuer: o.Issuer, CreatedAt: createdAt, OfferID: o.ID, Reward: &rw, Notes: counted.Keys()}
	for _, s := range shares {
		r.Pays = append(r.Pays, Pay{Identity: s.Contribution.Identity, Amount: s.Amount, Weight: s.Contribution.Weight(), MinH: s.Contribution.MinH()})
	}
	return r, nil
}

// Listed is a note a part lists, with the created_at of the event the issuer's stratum minted it in: the time that
// places it in a period and in list order.
type Listed struct {
	Note      snp01.Note
	CreatedAt uint64
}

// Before reports whether a is before b in list order: (created_at, H).
func Before(a, b *Listed) bool {
	if a.CreatedAt != b.CreatedAt {
		return a.CreatedAt < b.CreatedAt
	}
	return bytes.Compare(a.Note.H[:], b.Note.H[:]) < 0
}

// NewPart computes the true part number part of offer o's period k: notes sorted into (created_at, H) order, each
// identity's amount for its notes spending the cap from capApplied on (snp04.PartAmounts), its weight and smallest
// H. It returns the part and the units it spent: the next part's cap_applied is capApplied plus that. It refuses an
// offer that is not per_note, a period that is not the offer's, more than MaxNotes notes, a note outside the period
// or in another algorithm, and a note listed twice.
func NewPart(o *snp04.Offer, k, part uint64, final bool, capApplied *big.Int, notes []Listed, createdAt uint64) (*Receipt, *big.Int, error) {
	if !o.PerNote() {
		return nil, nil, fmt.Errorf("snp05: a part needs a per_note offer this reader settles")
	}
	start, end, ok := o.Period(k)
	if !ok || part < 1 || len(notes) > MaxNotes {
		return nil, nil, fmt.Errorf("snp05: period %d, part %d or %d notes out of range", k, part, len(notes))
	}
	ns := append([]Listed{}, notes...)
	sort.SliceStable(ns, func(i, j int) bool { return Before(&ns[i], &ns[j]) })
	seen := map[snp01.Key]bool{}
	dues := make([]snp04.Due, len(ns))
	r := &Receipt{Issuer: o.Issuer, CreatedAt: createdAt, OfferID: o.ID, Period: &Period{Start: start, End: end, Index: k},
		Part: part, Final: final, CapApplied: new(big.Int).Set(capApplied)}
	for i, n := range ns {
		if n.CreatedAt < start || n.CreatedAt >= end || n.Note.Algorithm != o.Algorithm || seen[n.Note.Key()] {
			return nil, nil, fmt.Errorf("snp05: note %s outside the period, in another algorithm or listed twice", n.Note.Key())
		}
		seen[n.Note.Key()] = true
		dues[i] = snp04.Due{Identity: n.Note.Identity, Weight: n.Note.Weight()}
		r.Notes = append(r.Notes, n.Note.Key())
	}
	owed, spent := snp04.PartAmounts(o.Pricing.Rate, o.Pricing.Cap, o.W(), capApplied, dues)
	for _, ow := range owed {
		p := Pay{Identity: ow.Identity, Amount: ow.Amount, Weight: new(big.Int)}
		first := true
		for _, n := range ns {
			if n.Note.Identity != ow.Identity {
				continue
			}
			p.Weight.Add(p.Weight, n.Note.Weight())
			if first || bytes.Compare(n.Note.H[:], p.MinH[:]) < 0 {
				p.MinH, first = n.Note.H, false
			}
		}
		r.Pays = append(r.Pays, p)
	}
	sort.Slice(r.Pays, func(i, j int) bool { return bytes.Compare(r.Pays[i].Identity[:], r.Pays[j].Identity[:]) < 0 })
	return r, spent, nil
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

// The tags of each case: a receipt carrying a tag of the other case is malformed.
var (
	potTags  = []string{"reward", "closed"}
	partTags = []string{"period", "part", "final", "cap_applied"}
)

// ParseReceipt reads a receipt of offer o (a valid SNP-04 offer) and returns a *MalformedError for one auditors
// ignore (SNP-05 §Malformed and false): not a kind:1727 signed by the offer's issuer; non-empty content; o not priced
// pot or per_note; e not exactly one tag naming the offer; a tag of the other case; for a pot, reward not exactly one
// positive decimal and a unit, closed repeated, malformed or present while the offer has closes, or no pay or no n;
// for a part, period not exactly one of the offer's periods, part not exactly one number from 1, final repeated,
// cap_applied not exactly one decimal, or pay without n or n without pay; pay tags each a valid x-only identity, a
// decimal amount, a weight of at least 1 and a 64-hex min H, no two sharing an identity or a min H; n tags each
// `<algorithm>:<64 hex H>`, at most MaxNotes. Extra elements and unlisted tags are ignored.
func ParseReceipt(ev *nip01.Event, o *snp04.Offer) (*Receipt, error) {
	if ev.Kind != KindReceipt {
		return nil, malformed("kind %d", ev.Kind)
	}
	if o == nil || !o.Pricing.Known() {
		return nil, malformed("e is not a valid SNP-04 offer priced pot or per_note")
	}
	if evt.CheckCreatedAt(ev) != nil {
		return nil, malformed("%s: created_at %d", evt.CreatedAtRange, ev.CreatedAt)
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
	pot := o.Pricing.Case() == snp04.PricingPot
	other := partTags
	if !pot {
		other = potTags
	}
	for _, name := range other {
		if evt.Count(ev, name) > 0 {
			return nil, malformed("a %s tag on a receipt of a %s offer", name, o.Pricing.Case())
		}
	}
	var err error
	if pot {
		err = r.parsePot(ev, o)
	} else {
		err = r.parsePart(ev, o)
	}
	if err != nil {
		return nil, err
	}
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
	ns := evt.All(ev, "n")
	if len(ns) > MaxNotes {
		return nil, malformed("%d n tags, at most %d", len(ns), MaxNotes)
	}
	for _, t := range ns {
		if len(t) < 2 {
			return nil, malformed("n tag without a key")
		}
		k, err := snp01.ParseKey(t[1])
		if err != nil {
			return nil, malformed("n %q: %v", t[1], err)
		}
		r.Notes = append(r.Notes, k)
	}
	switch {
	case pot && (len(r.Pays) == 0 || len(r.Notes) == 0):
		return nil, malformed("a pot receipt without pay or n")
	case !pot && (len(r.Pays) == 0) != (len(r.Notes) == 0):
		return nil, malformed("a part with pay and no n, or n and no pay")
	}
	return r, nil
}

func (r *Receipt) parsePot(ev *nip01.Event, o *snp04.Offer) error {
	if o.Reward == nil {
		return malformed("e is not a valid pot offer: no reward")
	}
	rw := evt.All(ev, "reward")
	if len(rw) != 1 || len(rw[0]) < 3 || rw[0][2] == "" {
		return malformed("reward is not exactly one [reward, amount, unit]")
	}
	amount, ok := evt.ParsePositiveBig(rw[0][1], evt.MaxDigits)
	if !ok {
		return malformed("reward is not exactly one [reward, amount, unit]")
	}
	r.Reward = &snp04.Reward{Amount: amount, Unit: rw[0][2]}
	switch cl := evt.All(ev, "closed"); {
	case len(cl) == 0:
	case o.Closes != nil:
		return malformed("closed while the offer has closes")
	case len(cl) > 1:
		return malformed("closed repeated")
	default:
		v, ok := uint64(0), len(cl[0]) >= 2
		if ok {
			v, ok = evt.ParseDecimal(cl[0][1])
		}
		if !ok || v > MaxTime {
			return malformed("closed is not a decimal of at most 2^53 - 1")
		}
		r.Closed = &v
	}
	return nil
}

func (r *Receipt) parsePart(ev *nip01.Event, o *snp04.Offer) error {
	ps := evt.All(ev, "period")
	if len(ps) != 1 || len(ps[0]) < 3 {
		return malformed("period is not exactly one [period, start, end]")
	}
	start, ok1 := evt.ParseNumber(ps[0][1])
	end, ok2 := evt.ParseNumber(ps[0][2])
	if !ok1 || !ok2 {
		return malformed("period start or end is not a time")
	}
	k, ok := o.IsPeriod(start, end)
	if !ok {
		return malformed("period [%d, %d) is not one of the offer's periods", start, end)
	}
	r.Period = &Period{Start: start, End: end, Index: k}
	pt := evt.All(ev, "part")
	if len(pt) != 1 || len(pt[0]) < 2 {
		return malformed("part is not exactly one [part, i]")
	}
	i, ok := evt.ParseNumber(pt[0][1])
	if !ok || i < 1 {
		return malformed("part index is not a number from 1")
	}
	r.Part = i
	switch evt.Count(ev, "final") {
	case 0:
	case 1:
		r.Final = true
	default:
		return malformed("final repeated")
	}
	ca := evt.All(ev, "cap_applied")
	if len(ca) != 1 || len(ca[0]) < 2 {
		return malformed("cap_applied is not exactly one decimal")
	}
	var okCap bool
	if r.CapApplied, okCap = evt.ParseBig(ca[0][1], evt.MaxWeightDigits); !okCap {
		return malformed("cap_applied is not a decimal of at most %d digits", evt.MaxWeightDigits)
	}
	return nil
}

func parsePay(t []string) (Pay, error) {
	if len(t) < 5 {
		return Pay{}, malformed("pay tag not in form: %v", t)
	}
	var p Pay
	var okA, okW, okID, okH bool
	// SNP-01 §Decimals: an amount at most 20 digits, a weight at most 160, by length before converting (P3F11-1).
	p.Amount, okA = evt.ParseBig(t[2], evt.MaxDigits)
	p.Weight, okW = evt.ParsePositiveBig(t[3], evt.MaxWeightDigits)
	if !okA || !okW {
		return Pay{}, malformed("pay tag not in form: %v", t)
	}
	p.Identity, okID = evt.ParseHex32(t[1])
	p.MinH, okH = evt.ParseHex32(t[4])
	if !okID || !okH {
		return Pay{}, malformed("pay tag not in form: %v", t)
	}
	if !snp01.ValidIdentity(p.Identity[:]) {
		return Pay{}, malformed("pay identity is not a BIP-340 x-only key")
	}
	return p, nil
}

// Filter is the query for an issuer's receipts of an offer.
func Filter(issuer, offerID string) nip01.SubscriptionFilter {
	return nip01.SubscriptionFilter{Kinds: []int{KindReceipt}, Authors: []string{issuer}, Tags: map[string][]string{"e": {offerID}}}
}

// Equivocates reports whether two receipts of offer o by one issuer equivocate (SNP-05 §Auditing). Two pot receipts
// equivocate when their reward, pay or n tags differ as sets on their listed elements, or their cutoffs differ;
// identical tags with the same cutoff do not. Two parts of one period equivocate when they share an index and differ
// in their tags, or when both are final and are not the same part (another index, or other tags). The same event
// twice never equivocates; receipts of different offers, issuers, cases or periods are not compared.
func Equivocates(o *snp04.Offer, a, b *Receipt) bool {
	if a.OfferID != b.OfferID || a.Issuer != b.Issuer || a.ID == b.ID && a.ID != "" || a.IsPart() != b.IsPart() {
		return false
	}
	if !a.IsPart() {
		return Cutoff(o, a) != Cutoff(o, b) || !sameTags(a, b, "reward", "pay", "n")
	}
	if a.Period.Start != b.Period.Start || a.Period.End != b.Period.End {
		return false
	}
	same := a.Part == b.Part && a.Final == b.Final && sameTags(a, b, "cap_applied", "pay", "n")
	if a.Part == b.Part {
		return !same
	}
	return a.Final && b.Final
}

func sameTags(a, b *Receipt, names ...string) bool {
	sa, sb := tagSet(a, names), tagSet(b, names)
	if len(sa) != len(sb) {
		return false
	}
	for k := range sa {
		if !sb[k] {
			return false
		}
	}
	return true
}

// LatestCutoff is the cutoff an auditor holding several pot receipts of offer o audits each of them against
// (AuditAt): the latest of their cutoffs, so republishing an earlier cutoff turns no omission late. It panics on no
// receipt.
func LatestCutoff(o *snp04.Offer, rs ...*Receipt) uint64 {
	at := Cutoff(o, rs[0])
	for _, r := range rs[1:] {
		at = max(at, Cutoff(o, r))
	}
	return at
}

func tagSet(r *Receipt, names []string) map[string]bool {
	ev := r.Event()
	s := map[string]bool{}
	for _, t := range ev.Tags {
		for _, n := range names {
			if t[0] == n {
				s[fmt.Sprintf("%q", t)] = true
			}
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
