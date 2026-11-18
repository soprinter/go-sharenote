package snp03

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/soprinter/go-sharenote/v3/snp03/snp03v1"
	"github.com/soprinter/go-sharenote/v3/types"
)

// AskError is why a new version is not auto-acceptable for a client's group: the user is asked (SNP-03
// §Auto-accept). Code is the stable reason code of the first condition that fails (one of the Ask constants).
type AskError struct {
	Group string
	Code  string
}

func (e *AskError) Error() string {
	return fmt.Sprintf("snp03: new terms for group %q need the user's acceptance: %s (%s)", e.Group, e.Code, AskText(e.Code))
}

// Is matches an *AskError of the target's code, or any when the target has none.
func (e *AskError) Is(target error) bool {
	t, ok := target.(*AskError)
	return ok && (t.Code == "" || t.Code == e.Code)
}

// ErrAsk matches every *AskError.
var ErrAsk = &AskError{}

// Why AutoAccept asks: the stable reason codes of SNP-03 §Auto-accept, as AskError.Code, in the order AutoAccept
// checks them.
const (
	AskOldUnusable  = "old-unusable"
	AskRemoved      = "removed"
	AskUnknown      = "unknown"
	AskUnusable     = "unusable"
	AskHigherFee    = "higher-fee"
	AskPricing      = "pricing"
	AskPriceUnit    = "price-unit"
	AskHigherPrice  = "higher-price"
	AskChanged      = "changed"
	AskScript       = "script"
	AskEndpoints    = "endpoints"
	AskCapabilities = "capabilities"
	AskPayment      = "payment"
)

var askText = map[string]string{
	AskOldUnusable:  "the accepted version's group is not usable",
	AskRemoved:      "group removed",
	AskUnknown:      "an unknown in the compared scope",
	AskUnusable:     "group unusable in the new version",
	AskHigherFee:    "a fee raised or added",
	AskPricing:      "pricing case changed",
	AskPriceUnit:    "price in another unit or chain",
	AskHigherPrice:  "price or min_hours raised",
	AskChanged:      "id, parent, algorithm or aux set changed",
	AskScript:       "a fee script changed",
	AskEndpoints:    "endpoints changed (url, priority or required capabilities)",
	AskCapabilities: "required capabilities changed",
	AskPayment:      "payment methods changed",
}

// AskText is the English sentence for an auto-accept reason code ("" for a code this SDK does not define): a UI keys
// its own translations by the code.
func AskText(code string) string { return askText[code] }

// AutoAcceptable reports whether next applies to a client that accepted old for group without asking the user
// (AutoAccept returns nil).
func AutoAcceptable(old, next *NSP, group string, r *Reader) bool {
	return AutoAccept(old, next, group, r) == nil
}

// AutoAccept decides SNP-03 §Auto-accept for a client that accepted old for group: nil when next applies without
// asking, else an *AskError with the first condition that fails. It compares only the client's own group and what
// scopes over it — the group's subtree (endpoints included), the payment list and the top-level
// required_capabilities:
//
//  1. no unknown field, enum value or oneof case inside that scope, except one old carries at the same path with a
//     JSON-equal value (a payment entry: an entry of old JSON-equal to it); the group usable in next;
//  2. each chain's ppm not raised (no_fee = 0), the pricing case the same, an hourly price of the same unit and
//     chain and a value and min_hours not raised;
//  3. id, parent, algorithm, aux set, each fee script, the endpoints as the set of (url, priority,
//     required_capabilities), the group's and the top-level required_capabilities unchanged;
//  4. the multiset of (payment case, lightning_address) unchanged — a reorder is unchanged; an entry added or
//     removed (a second zap included) or a changed address is not.
//
// Other groups, info, the label, endpoint weight and receipt_pubkey, offered capabilities and Zap.relays are never
// compared.
func AutoAccept(old, next *NSP, group string, r *Reader) error {
	ask := func(why string) error { return &AskError{Group: group, Code: why} }
	og, ok := old.Group(group)
	if !ok || og.Proto == nil {
		return ask(AskOldUnusable)
	}
	ng, ok := next.Group(group)
	if !ok {
		return ask(AskRemoved)
	}
	if ng.Proto != nil && !unknownsCovered(ng.Unknowns, og.Unknowns) {
		return ask(AskUnknown)
	}
	for _, p := range next.Payment {
		if len(p.Unknowns) > 0 && !slices.ContainsFunc(old.Payment, func(q Payment) bool { return q.JSON == p.JSON }) {
			return ask(AskUnknown)
		}
	}
	if _, err := next.Usable(group, r); err != nil {
		return ask(AskUnusable)
	}
	o, n := og.Proto, ng.Proto
	os, ns := o.GetService(), n.GetService()
	if os == nil {
		return ask(AskOldUnusable)
	}
	// 2. Lower or equal terms.
	oldFee, newFee := feeMap(os), feeMap(ns)
	for chain, nf := range newFee {
		of, had := oldFee[chain]
		if !had {
			continue // a chain not in old changes the aux set: rule 3
		}
		if ppmOf(nf) > ppmOf(of) {
			return ask(AskHigherFee)
		}
	}
	switch {
	case os.GetFeeOnly() != nil && ns.GetFeeOnly() == nil, os.GetHourly() != nil && ns.GetHourly() == nil:
		return ask(AskPricing)
	}
	if oh, nh := os.GetHourly(), ns.GetHourly(); oh != nil {
		op, err1 := types.ParseAmount(oh.GetPrice())
		np, err2 := types.ParseAmount(nh.GetPrice())
		if err1 != nil || err2 != nil {
			return ask(AskOldUnusable)
		}
		cmp, err := np.Cmp(op)
		if err != nil {
			return ask(AskPriceUnit)
		}
		if cmp > 0 || nh.MinHours > oh.MinHours {
			return ask(AskHigherPrice)
		}
	}
	// 3. Unchanged.
	if n.Id != o.Id || n.Parent != o.Parent || n.Algorithm != o.Algorithm || !sameSet(n.Aux, o.Aux) {
		return ask(AskChanged)
	}
	for chain, nf := range newFee {
		of := oldFee[chain]
		if np, op := nf.GetPpmFee(), of.GetPpmFee(); np != nil && op != nil && string(np.Script) != string(op.Script) {
			return ask(AskScript)
		}
	}
	if !sameSet(endpointKeys(n), endpointKeys(o)) {
		return ask(AskEndpoints)
	}
	if !sameSet(dedup(n.RequiredCapabilities), dedup(o.RequiredCapabilities)) ||
		!sameSet(dedup(next.RequiredCapabilities), dedup(old.RequiredCapabilities)) {
		return ask(AskCapabilities)
	}
	// 4. Same payment method.
	if !slices.Equal(paymentKeys(next), paymentKeys(old)) {
		return ask(AskPayment)
	}
	return nil
}

// unknownsCovered reports whether every unknown of nu is in ou at the same path with the same JSON.
func unknownsCovered(nu, ou []Unknown) bool {
	for _, u := range nu {
		if !slices.Contains(ou, u) {
			return false
		}
	}
	return true
}

func feeMap(s *snp03v1.ServiceTerms) map[string]*snp03v1.ChainFee {
	m := map[string]*snp03v1.ChainFee{}
	for _, f := range s.GetFees() {
		m[f.Chain] = f
	}
	return m
}

// ppmOf is a fee's parts per million: no_fee is 0; an unset fee compares as the whole value, never as free.
func ppmOf(f *snp03v1.ChainFee) uint64 {
	switch {
	case f.GetNoFee() != nil:
		return 0
	case f.GetPpmFee() != nil:
		return uint64(f.GetPpmFee().Ppm)
	}
	return MaxFeePPM + 1
}

func endpointKeys(g *snp03v1.Group) []string {
	var out []string
	for _, e := range g.Endpoints {
		caps := dedup(e.RequiredCapabilities)
		sort.Strings(caps)
		k := strconv.Quote(e.Url) + " " + strconv.FormatUint(uint64(e.Priority), 10) + " " + strings.Join(caps, ",")
		out = append(out, k)
	}
	return dedup(out)
}

// paymentKeys is the sorted multiset of (case, lightning_address) of the payment list; an entry of an unknown case
// is keyed by its JSON.
func paymentKeys(n *NSP) []string {
	var out []string
	for _, p := range n.Payment {
		if z := p.Proto.GetZap(); z != nil {
			out = append(out, "zap "+z.LightningAddress)
		} else {
			out = append(out, "? "+p.JSON)
		}
	}
	sort.Strings(out)
	return out
}

func dedup(s []string) []string {
	out := slices.Clone(s)
	sort.Strings(out)
	return slices.Compact(out)
}
