package snp04

import (
	"errors"
	"math/big"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/snp01"
)

// The pricing cases SNP-04 defines (§Pricing).
const (
	PricingPot     = "pot"
	PricingPerNote = "per_note"
)

// MinPeriod is the shortest per_note settlement period, in seconds.
const MinPeriod = 3600

// MaxNumber is the largest count of seconds or items: 2^53 − 1.
const MaxNumber = 1<<53 - 1

// Pricing is an offer's `pricing` tag. For per_note, Rate and Cap are in the unit the offer's one method fixes
// (lightning: Lightning msat) and Period is in seconds. A case this reader does not know keeps its name and Rest, its
// remaining elements; no rule of §Pricing is checked for it and it pays nothing to this reader.
type Pricing struct {
	Name   string
	Rate   *big.Int
	Cap    *big.Int
	Period uint64
	Rest   []string
}

// Case returns the pricing case; "" for a nil Pricing (no pricing tag).
func (p *Pricing) Case() string {
	if p == nil {
		return ""
	}
	return p.Name
}

// Known reports whether the case is pot or per_note.
func (p *Pricing) Known() bool { return p.Case() == PricingPot || p.Case() == PricingPerNote }

// Tag returns the pricing tag.
func (p *Pricing) Tag() []string {
	switch p.Name {
	case PricingPot:
		return []string{"pricing", PricingPot}
	case PricingPerNote:
		return []string{"pricing", PricingPerNote, p.Rate.String(), p.Cap.String(), strconv.FormatUint(p.Period, 10)}
	}
	return append([]string{"pricing", p.Name}, p.Rest...)
}

var errPricing = errors.New("snp04: pricing tag not in form")

// parsePricing reads ["pricing", "pot"], ["pricing", "per_note", <rate>, <cap>, <period>] — rate and cap positive
// decimals without leading zeros, unbounded; period a number from MinPeriod to 2^53 − 1 — or another case.
func parsePricing(t []string) (*Pricing, error) {
	if len(t) < 2 || t[1] == "" {
		return nil, errPricing
	}
	switch t[1] {
	case PricingPot:
		return &Pricing{Name: PricingPot}, nil
	case PricingPerNote:
		if len(t) < 5 || !evt.IsPositiveDecimal(t[2]) || !evt.IsPositiveDecimal(t[3]) {
			return nil, errPricing
		}
		period, ok := evt.ParseNumber(t[4])
		if !ok || period < MinPeriod {
			return nil, errPricing
		}
		rate, _ := new(big.Int).SetString(t[2], 10)
		cp, _ := new(big.Int).SetString(t[3], 10)
		return &Pricing{Name: PricingPerNote, Rate: rate, Cap: cp, Period: period}, nil
	}
	return &Pricing{Name: t[1], Rest: append([]string{}, t[2:]...)}, nil
}

// Pays reports whether the offer promises this reader pay it can count on (SNP-04 §The offer, §Pricing): a pricing
// case it knows and a method it knows (lightning) — for a pot, a reward in sat or msat, the units a zap pays
// (PotMsat). Any other offer pays it nothing; its contributions still count.
func (o *Offer) Pays() bool {
	if !o.Pricing.Known() {
		return false
	}
	lightning := false
	for _, m := range o.Methods {
		lightning = lightning || m == MethodLightning
	}
	if !lightning {
		return false
	}
	if o.Pricing.Case() == PricingPot {
		if o.Reward == nil {
			return false
		}
		_, ok := PotMsat(o.Reward.Unit, o.Reward.Amount)
		return ok
	}
	return true
}

// PotMsat converts an amount of a pot's reward unit to the msat a zap pays it in (SNP-04 §Pot, SNP-05 §Settling):
// ×1000 for "sat", ×1 for "msat" (exactly those names). ok is false for any other unit — a pot in it is not paid over
// Lightning — or a nil or negative amount. Every payout planner and checker converts with it (P3F-5).
func PotMsat(unit string, amount *big.Int) (*big.Int, bool) {
	if amount == nil || amount.Sign() < 0 {
		return nil, false
	}
	switch unit {
	case "sat":
		return new(big.Int).Mul(amount, big.NewInt(1000)), true
	case "msat":
		return new(big.Int).Set(amount), true
	}
	return nil, false
}

// PerNote reports whether the offer is a per_note offer this reader can settle: per_note with its one method known
// (lightning, so rate and cap are Lightning msat).
func (o *Offer) PerNote() bool { return o.Pricing.Case() == PricingPerNote && o.Pays() }

// W is the weight of a note of exactly the offer's z: a per_note unit is 1/W of the method's unit.
func (o *Offer) W() *big.Int { return o.Min.Weight() }

// Period returns the bounds [start, end) of the offer's period k (SNP-04 §Per note): start = created_at + k·period,
// end = start + period, the last cut at closes. ok is false for a non-per_note offer, an offer created after
// 2^53 − 1, or a period that starts at or after closes, or starts or ends past 2^53 − 1.
func (o *Offer) Period(k uint64) (start, end uint64, ok bool) {
	if o.Pricing.Case() != PricingPerNote {
		return 0, 0, false
	}
	p := o.Pricing.Period
	if o.CreatedAt > MaxNumber || k > (MaxNumber-o.CreatedAt)/p {
		return 0, 0, false
	}
	start = o.CreatedAt + k*p
	end = start + p
	if o.Closes != nil {
		if start >= *o.Closes {
			return 0, 0, false
		}
		end = min(end, *o.Closes)
	}
	if end > MaxNumber { // no period starts or ends past 2^53 − 1 (start + period < 2^54: no overflow)
		return 0, 0, false
	}
	return start, end, true
}

// PeriodOf returns the index of the period holding a note created at t; ok is false when no period holds it
// (before the offer's created_at, at or after closes, or not per_note).
func (o *Offer) PeriodOf(t uint64) (k uint64, ok bool) {
	if o.Pricing.Case() != PricingPerNote || t < o.CreatedAt || o.CreatedAt > MaxNumber {
		return 0, false
	}
	k = (t - o.CreatedAt) / o.Pricing.Period
	_, end, ok := o.Period(k)
	return k, ok && t < end
}

// IsPeriod reports whether [start, end) is one of the offer's periods, and returns its index.
func (o *Offer) IsPeriod(start, end uint64) (k uint64, ok bool) {
	k, ok = o.PeriodOf(start)
	if !ok {
		return 0, false
	}
	s, e, _ := o.Period(k)
	return k, s == start && e == end
}

// Due is one note in a period's list order for the cap: whom it credits and its SNP-01 weight.
type Due struct {
	Identity [32]byte
	Weight   *big.Int
}

// SpendCap applies SNP-04 §Per note to notes in list order, the period's earlier notes having spent capApplied
// units: note k gets p_k = min(w_k·rate, max(0, cap·W − spent)), in units of 1/W of the method's unit (the guest cap
// function, in msat × W(z) for lightning). It returns each note's p_k and the units this run spent. Exact integers.
func SpendCap(rate, cp, w, capApplied *big.Int, notes []Due) (paid []*big.Int, spent *big.Int) {
	budget := new(big.Int).Mul(cp, w)
	used := new(big.Int).Set(capApplied)
	spent = new(big.Int)
	paid = make([]*big.Int, len(notes))
	for i, n := range notes {
		due := new(big.Int).Mul(n.Weight, rate)
		left := new(big.Int).Sub(budget, used)
		if left.Sign() < 0 {
			left.SetInt64(0)
		}
		if due.Cmp(left) > 0 {
			due = left
		}
		paid[i] = due
		used.Add(used, due)
		spent.Add(spent, due)
	}
	return paid, spent
}

// Spent is the units notes of total weight sum spend from capApplied on: min(rate·sum, max(0, cap·W − capApplied)).
// It needs no list order: the cap is spent in full or not at all by the notes together.
func Spent(rate, cp, w, capApplied, sum *big.Int) *big.Int {
	left := new(big.Int).Sub(new(big.Int).Mul(cp, w), capApplied)
	if left.Sign() < 0 {
		left.SetInt64(0)
	}
	due := new(big.Int).Mul(rate, sum)
	if due.Cmp(left) < 0 {
		return due
	}
	return left
}

// Owed is one identity's amount in a receipt part.
type Owed struct {
	Identity [32]byte
	Amount   *big.Int
}

// PartAmounts returns each identity's amount for its notes in one receipt part (SNP-04 §Per note): ⌊Σ p_k / W⌋ over
// its notes, in the method's unit, the remainder dropped, never carried — in order of each identity's first note —
// and the units the part spent.
func PartAmounts(rate, cp, w, capApplied *big.Int, notes []Due) ([]Owed, *big.Int) {
	paid, spent := SpendCap(rate, cp, w, capApplied, notes)
	var out []Owed
	idx := map[[32]byte]int{}
	sums := []*big.Int{}
	for i, n := range notes {
		j, ok := idx[n.Identity]
		if !ok {
			j = len(out)
			idx[n.Identity] = j
			out = append(out, Owed{Identity: n.Identity})
			sums = append(sums, new(big.Int))
		}
		sums[j].Add(sums[j], paid[i])
	}
	for j := range out {
		out[j].Amount = new(big.Int).Quo(sums[j], w)
	}
	return out, spent
}

// LnGuestPay is an ln: guest's pay for one period (SNP-04 §Lightning-address guests): ⌊(carry + Σ w_s·rate) / W⌋
// over the weights of the targets its accepted shares were sent for, on jobs with a parent chain; the remainder, in
// units of 1/W, is carried to its next period. It draws on no cap.
func LnGuestPay(rate, w, carry *big.Int, shares []*big.Int) (pay, rest *big.Int) {
	sum := new(big.Int).Set(carry)
	for _, s := range shares {
		sum.Add(sum, new(big.Int).Mul(s, rate))
	}
	return new(big.Int).QuoRem(sum, w, new(big.Int))
}

// NoteWeight is a note's SNP-01 weight, the w of SNP-04 §Per note.
func NoteWeight(n *snp01.Note) *big.Int { return n.Weight() }

// Stratum is an offer's `stratum` tag: an endpoint of the issuer's mining server and the BIP-340 x-only key (64
// lowercase hex) of the rig behind it.
type Stratum struct {
	URL    string
	RigKey string
}

var errStratum = errors.New("snp04: stratum tag not in form")

// parseStratum reads ["stratum", <url>, <rig key>].
func parseStratum(t []string) (Stratum, error) {
	if len(t) < 3 || !IsStratumURL(t[1]) {
		return Stratum{}, errStratum
	}
	k, ok := evt.ParseHex32(t[2])
	if !ok || !snp01.ValidIdentity(k[:]) {
		return Stratum{}, errStratum
	}
	return Stratum{URL: t[1], RigKey: t[2]}, nil
}

// IsStratumURL reports whether s is `stratum+tcp://<host>:<port>` or `stratum+ssl://<host>:<port>`: a host (a DNS
// name or an IP address, IPv6 in brackets) and a port from 1 to 65535, nothing else.
func IsStratumURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "stratum+tcp" && u.Scheme != "stratum+ssl") || u.User != nil || u.Path != "" ||
		u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || u.Opaque != "" {
		return false
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil || host == "" {
		return false
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 || strconv.FormatUint(p, 10) != port {
		return false
	}
	return net.ParseIP(host) != nil || isHostname(host)
}

func isHostname(h string) bool {
	if len(h) > 253 {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}
