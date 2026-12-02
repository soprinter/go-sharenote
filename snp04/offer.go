package snp04

import (
	"encoding/hex"
	"math/big"
	"slices"
	"strconv"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v2/internal/evt"
	"github.com/soprinter/go-sharenote/v2/snp01"
	_ "github.com/soprinter/go-sharenote/v2/snp02" // registers the -aux ids in the SNP-01 registry
	"github.com/soprinter/go-sharenote/v2/snp03"
)

// KindOffer is the kind of a work offer.
const KindOffer = 1726

// MaxVia is the largest kind a via tag may name.
const MaxVia = 65535

// MethodLightning is the one payment method SNP-04 defines: a zap (SNP-05 §Zaps) to each worker's SNP-03 lightning
// Pay announcement. Its unit is the Lightning millisatoshi.
const MethodLightning = "lightning"

// MaxStratum is the most stratum tags an offer may carry.
const MaxStratum = 8

// Rule is a validity condition of an offer (SNP-04 §The offer). Its text is the condition, as the vectors name it.
type Rule string

// The validity rules, in the order Parse checks them.
const (
	RuleSigned       Rule = "a signed kind:1726 event"
	RuleCreatedAt    Rule = evt.CreatedAtRange // created_at at most 2^53 − 1
	RuleOneG         Rule = "exactly one g"
	RuleOneZ         Rule = "exactly one z"
	RuleRelay        Rule = "at least one relay"
	RuleMaxRelays    Rule = "at most 8 relays" // snp03.MaxRelays
	RuleOnePricing   Rule = "at most one pricing"
	RuleOneReward    Rule = "at most one reward"
	RuleOneCloses    Rule = "at most one closes"
	RuleOneTarget    Rule = "at most one target"
	RuleMaxStratum   Rule = "at most 8 stratum"
	RuleWellFormed   Rule = "every listed tag well-formed"
	RuleOnePerMethod Rule = "one method tag per method"
	RuleOnePerVia    Rule = "one via tag per kind"
	RuleReward       Rule = "reward exactly once with pricing pot, never with per_note or without pricing"
	RuleMethod       Rule = "method with pricing only, one or more"
	RulePerNote      Rule = "per_note with a stratum and exactly one method"
	RuleStratumMode  Rule = "stratum only without target and via"
	RuleViaTarget    Rule = "via with target only"
)

// InvalidError is an invalid offer: the first rule it breaks.
type InvalidError struct {
	Rule   Rule
	Detail string
}

func (e *InvalidError) Error() string {
	if e.Detail == "" {
		return "snp04: invalid offer: " + string(e.Rule)
	}
	return "snp04: invalid offer: " + string(e.Rule) + ": " + e.Detail
}

func invalid(r Rule, detail string) error { return &InvalidError{Rule: r, Detail: detail} }

// RuleOf returns the rule an error of ParseOffer names, or "" for nil or another error.
func RuleOf(err error) Rule {
	if e, ok := err.(*InvalidError); ok {
		return e.Rule
	}
	return ""
}

// Reward is the offer's reward: Amount units of Unit, the smallest indivisible unit.
type Reward struct {
	Amount *big.Int
	Unit   string
}

// Offer is a work offer. ID and Issuer are set by ParseOffer; Build signs with the key it is given.
type Offer struct {
	ID        string
	Issuer    string
	CreatedAt uint64
	Algorithm string
	Min       snp01.ZBit
	// Pricing is the offer's pricing tag; nil when it has none (it promises no pay).
	Pricing  *Pricing
	Reward   *Reward
	Methods  []string
	Stratum  []Stratum
	Closes   *uint64 // Unix seconds; nil when the offer has no close time
	Target   string  // 64 hex event id; "" when the offer rewards work bound to itself
	Via      []int
	Relays   []string
	Template string
}

// Event returns the unsigned offer: tags g, z, pricing, reward, method…, closes, target, via…, stratum…, relay…;
// content the template.
func (o *Offer) Event() nip01.Event {
	tags := [][]string{{"g", o.Algorithm}, {"z", o.Min.String()}}
	if o.Pricing != nil {
		tags = append(tags, o.Pricing.Tag())
	}
	if o.Reward != nil {
		tags = append(tags, []string{"reward", o.Reward.Amount.String(), o.Reward.Unit})
	}
	for _, m := range o.Methods {
		tags = append(tags, []string{"method", m})
	}
	if o.Closes != nil {
		tags = append(tags, []string{"closes", strconv.FormatUint(*o.Closes, 10)})
	}
	if o.Target != "" {
		tags = append(tags, []string{"target", o.Target})
	}
	for _, v := range o.Via {
		tags = append(tags, []string{"via", strconv.Itoa(v)})
	}
	for _, st := range o.Stratum {
		tags = append(tags, []string{"stratum", st.URL, st.RigKey})
	}
	for _, r := range o.Relays {
		tags = append(tags, []string{"relay", r})
	}
	return nip01.Event{Kind: KindOffer, CreatedAt: o.CreatedAt, Tags: tags, Content: o.Template}
}

// Build signs the offer and parses the result, so it never returns an invalid offer.
func (o *Offer) Build(secretKey string) (nip01.Event, *Offer, error) {
	ev := o.Event()
	if err := ev.Sign(secretKey); err != nil {
		return nip01.Event{}, nil, err
	}
	parsed, err := ParseOffer(&ev)
	if err != nil {
		return nip01.Event{}, nil, err
	}
	return ev, parsed, nil
}

// ParseOffer validates a kind:1726 event and returns the offer, or an *InvalidError naming the first rule it breaks:
// a signed kind:1726 event; exactly one g (a registry id) and one z (a canonical Z-bit); 1 to 8 relays (wss); at
// most one pricing (pot, per_note with rate, cap and period, or a case this reader does not know), reward (positive
// decimal and a unit), closes (decimal Unix seconds, at most 2^53 − 1) and target (a 64-hex event id); a reward
// exactly once with pricing pot, never with per_note or without pricing (a pricing case this reader does not know
// leaves it unchecked); method tags (any method name, one tag per method) with pricing only, one or more; a per_note
// offer with at least one stratum tag and exactly one method; via tags (decimal kinds up to 65535), one per kind, with
// target only; at most 8 stratum tags (a stratum+tcp or stratum+ssl URL and a rig key), only without target and via.
// Tags not listed, and elements past those listed, do not affect validity.
func ParseOffer(ev *nip01.Event) (*Offer, error) {
	if ev.Kind != KindOffer {
		return nil, invalid(RuleSigned, "kind "+strconv.Itoa(ev.Kind))
	}
	if evt.CheckCreatedAt(ev) != nil {
		return nil, invalid(RuleCreatedAt, strconv.FormatUint(ev.CreatedAt, 10))
	}
	if err := evt.CheckSigned(ev); err != nil {
		return nil, invalid(RuleSigned, err.Error())
	}
	counts := []struct {
		name string
		ok   func(int) bool
		rule Rule
	}{
		{"g", func(n int) bool { return n == 1 }, RuleOneG},
		{"z", func(n int) bool { return n == 1 }, RuleOneZ},
		{"relay", func(n int) bool { return n >= 1 }, RuleRelay},
		{"relay", func(n int) bool { return n <= snp03.MaxRelays }, RuleMaxRelays},
		{"pricing", func(n int) bool { return n <= 1 }, RuleOnePricing},
		{"reward", func(n int) bool { return n <= 1 }, RuleOneReward},
		{"stratum", func(n int) bool { return n <= MaxStratum }, RuleMaxStratum},
		{"closes", func(n int) bool { return n <= 1 }, RuleOneCloses},
		{"target", func(n int) bool { return n <= 1 }, RuleOneTarget},
	}
	for _, c := range counts {
		if n := evt.Count(ev, c.name); !c.ok(n) {
			return nil, invalid(c.rule, strconv.Itoa(n)+" "+c.name+" tags")
		}
	}
	o := &Offer{ID: ev.ID, Issuer: ev.PubKey, CreatedAt: ev.CreatedAt, Template: ev.Content}
	bad := func(t []string) error { return invalid(RuleWellFormed, fmtTag(t)) }
	for _, t := range ev.Tags {
		if len(t) == 0 {
			continue
		}
		switch t[0] {
		case "g":
			if len(t) < 2 {
				return nil, bad(t)
			}
			if _, ok := snp01.Lookup(t[1]); !ok {
				return nil, bad(t)
			}
			o.Algorithm = t[1]
		case "z":
			z, err := zbit(t)
			if err != nil {
				return nil, bad(t)
			}
			o.Min = z
		case "reward":
			if len(t) < 3 || !evt.IsPositiveDecimal(t[1]) || t[2] == "" {
				return nil, bad(t)
			}
			amount, _ := evt.ParseBig(t[1], evt.MaxDigits) // IsPositiveDecimal above: at most 20 digits
			o.Reward = &Reward{Amount: amount, Unit: t[2]}
		case "pricing":
			p, err := parsePricing(t)
			if err != nil {
				return nil, bad(t)
			}
			o.Pricing = p
		case "stratum":
			st, err := parseStratum(t)
			if err != nil {
				return nil, bad(t)
			}
			o.Stratum = append(o.Stratum, st)
		case "method":
			if len(t) < 2 || t[1] == "" {
				return nil, bad(t)
			}
			if slices.Contains(o.Methods, t[1]) {
				return nil, invalid(RuleOnePerMethod, t[1])
			}
			o.Methods = append(o.Methods, t[1])
		case "closes":
			if len(t) < 2 {
				return nil, bad(t)
			}
			v, ok := evt.ParseNumber(t[1]) // Unix seconds, at most 2^53 − 1
			if !ok {
				return nil, bad(t)
			}
			o.Closes = &v
		case "target":
			if len(t) < 2 || !evt.IsHex64(t[1]) {
				return nil, bad(t)
			}
			o.Target = t[1]
		case "via":
			if len(t) < 2 {
				return nil, bad(t)
			}
			v, ok := evt.ParseDecimal(t[1])
			if !ok || v > MaxVia {
				return nil, bad(t)
			}
			if slices.Contains(o.Via, int(v)) {
				return nil, invalid(RuleOnePerVia, t[1])
			}
			o.Via = append(o.Via, int(v))
		case "relay":
			if len(t) < 2 || !evt.IsWSS(t[1]) {
				return nil, bad(t)
			}
			o.Relays = append(o.Relays, t[1])
		}
	}
	if len(o.Via) > 0 && o.Target == "" {
		return nil, invalid(RuleViaTarget, "")
	}
	if len(o.Stratum) > 0 && o.Target != "" {
		return nil, invalid(RuleStratumMode, "")
	}
	if (o.Pricing == nil) != (len(o.Methods) == 0) {
		return nil, invalid(RuleMethod, "")
	}
	switch o.Pricing.Case() {
	case "":
		if o.Reward != nil {
			return nil, invalid(RuleReward, "a reward without pricing")
		}
	case PricingPot:
		if o.Reward == nil {
			return nil, invalid(RuleReward, "pricing pot without a reward")
		}
	case PricingPerNote:
		if o.Reward != nil {
			return nil, invalid(RuleReward, "a reward with pricing per_note")
		}
		if len(o.Stratum) == 0 || len(o.Methods) != 1 {
			return nil, invalid(RulePerNote, "")
		}
	}
	return o, nil
}

func zbit(t []string) (snp01.ZBit, error) {
	if len(t) < 2 {
		return snp01.ZBit{}, snp01.ErrZBitSyntax
	}
	return snp01.ParseZBit(t[1])
}

func fmtTag(t []string) string { return "[" + joinQuoted(t) + "]" }

func joinQuoted(t []string) string {
	s := ""
	for i, x := range t {
		if i > 0 {
			s += ","
		}
		s += strconv.Quote(x)
	}
	return s
}

// Rewards reports what the offer rewards: work bound to the offer itself (neither target nor via), to its target
// (target only), or to events of a via kind referencing the target.
func (o *Offer) Rewards() Mode {
	switch {
	case o.Target == "":
		return ModeOffer
	case len(o.Via) == 0:
		return ModeTarget
	}
	return ModeVia
}

// Mode is what an offer rewards work bound to.
type Mode int

// The three modes of SNP-04 §Answering an offer.
const (
	ModeOffer Mode = iota
	ModeTarget
	ModeVia
)

// Binding returns the binding a note must commit for ModeOffer (the offer's id) and ModeTarget (the target's id).
// For ModeVia the binding is each referencing event's own id, so ok is false.
func (o *Offer) Binding() (b []byte, ok bool) {
	var id string
	switch o.Rewards() {
	case ModeOffer:
		id = o.ID
	case ModeTarget:
		id = o.Target
	default:
		return nil, false
	}
	b, err := hex.DecodeString(id)
	return b, err == nil
}

// Expected is the offer's z target: notes must have a target at most this one.
func (o *Offer) Expected() *big.Int { return o.Min.Target() }
