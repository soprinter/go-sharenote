package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v2/internal/evt"
	"github.com/soprinter/go-sharenote/v2/internal/vectors"
	"github.com/soprinter/go-sharenote/v2/snp01"
	"github.com/soprinter/go-sharenote/v2/snp03"
	"github.com/soprinter/go-sharenote/v2/snp04"
	"github.com/soprinter/go-sharenote/v2/snp05"
	"github.com/soprinter/go-sharenote/v2/snp06"
)

// The legacy port: the snps vector files for SNP-04, SNP-05 and SNP-06 as they stood before the P3 specs (frozen in
// internal/vectors/legacy) covered answering an offer, via events, contributions and the split; pot receipts (the
// cutoff, the audit, equivocation, the malformed rules); orders, statuses, the provider's and the customer's
// scripts and the delivery checks. Their inputs predate the current rules — offers carry a reward without
// ["pricing", "pot"], quotes an invoice — so each case is ported: every offer gains the pricing tag (and a method)
// and is re-signed by its issuer, every note bound to a re-signed offer is re-mined to the new id, every receipt is
// re-signed with the new ids, and every invoice becomes the amount its human-readable part states. Each expected
// outcome is the legacy file's, except where the rule changed (legacyRules, and quote cases whose refusal was the
// invoice itself, which are dropped: no message carries an invoice).

func loadLegacy(name string, v any) {
	b, err := os.ReadFile(filepath.Join(vectors.LegacyDir(), name))
	must(err)
	must(json.Unmarshal(b, v))
}

type migration struct {
	ids map[string]string // old offer id → new
	hs  map[string]string // old note H → new
	who map[string]string // new note H → identity
}

func newMigration() *migration {
	return &migration{ids: map[string]string{}, hs: map[string]string{}, who: map[string]string{}}
}

func hasTag(ev *nip01.Event, name string) bool {
	return slices.ContainsFunc(ev.Tags, func(t []string) bool { return len(t) > 0 && t[0] == name })
}

// offer adds ["pricing", "pot"] (and ["method", "lightning"] when it has none) to an offer with a reward and no
// pricing, and re-signs it by the issuer; a broken signature stays broken.
func (m *migration) offer(ev nip01.Event) nip01.Event {
	if !hasTag(&ev, "reward") || hasTag(&ev, "pricing") {
		return ev
	}
	bad := func() bool { e := ev; return e.Verify() != nil }()
	old := ev.ID
	ev.Tags = append([][]string{{"pricing", "pot"}}, ev.Tags...)
	if !hasTag(&ev, "method") {
		ev.Tags = append(ev.Tags, []string{"method", "lightning"})
	}
	must(ev.Sign(sk(issuerSK)))
	if bad {
		ev.Sig = "00" + ev.Sig[2:]
	}
	m.ids[old] = ev.ID
	return ev
}

// note re-mines a record bound to an old offer id of only to the new id; others are returned unchanged.
func (m *migration) note(raw string, only map[string]string) string {
	b, _ := hex.DecodeString(raw)
	r, err := snp01.ParseRecord(b)
	if err != nil {
		return raw
	}
	fresh, ok := only[hex.EncodeToString(r.Binding)]
	if !ok {
		return raw
	}
	var oldH snp01.Note
	_ = snp01.Hash(&oldH, b)
	r.Binding, _ = hex.DecodeString(fresh)
	out, err := snp01.Mine(context.Background(), r, 0)
	must(err)
	n, err := snp01.Verify(out)
	must(err)
	m.hs[hex.EncodeToString(oldH.H[:])] = hex.EncodeToString(n.H[:])
	m.who[hex.EncodeToString(n.H[:])] = hex.EncodeToString(n.Identity[:])
	return hex.EncodeToString(out)
}

// receipt re-signs a receipt with the new offer id and note keys, and each pay tag's min H recomputed over the
// re-mined notes of the identity that owned the old one.
func (m *migration) receipt(ev nip01.Event) nip01.Event {
	var key uint64
	switch ev.PubKey {
	case pub(issuerSK):
		key = issuerSK
	case pub(mallorySK):
		key = mallorySK
	default:
		return ev
	}
	bad := func() bool { e := ev; return e.Verify() != nil }()
	tags := make([][]string, len(ev.Tags))
	listed := map[string]string{}
	for i, t := range ev.Tags {
		t = append([]string{}, t...)
		switch {
		case len(t) >= 2 && t[0] == "e":
			if n, ok := m.ids[t[1]]; ok {
				t[1] = n
			}
		case len(t) >= 2 && t[0] == "n":
			if alg, h, ok := strings.Cut(t[1], ":"); ok {
				if n, ok := m.hs[h]; ok {
					t[1] = alg + ":" + n
					if id := m.who[n]; listed[id] == "" || n < listed[id] {
						listed[id] = n
					}
				}
			}
		}
		tags[i] = t
	}
	for _, t := range tags {
		if len(t) >= 5 && t[0] == "pay" {
			if n, ok := m.hs[t[4]]; ok && listed[m.who[n]] != "" {
				t[4] = listed[m.who[n]]
			}
		}
	}
	ev.Tags = tags
	must(ev.Sign(sk(key)))
	if bad {
		ev.Sig = "00" + ev.Sig[2:]
	}
	return ev
}

// ----------------------------------------------------------------------------------------------- SNP-04

var legacyRules = map[string]any{
	"method not lightning or onchain": nil,                      // any method name is valid now
	"method without reward":           string(snp04.RuleMethod), // a method needs a pricing tag
}

func legacySNP04(f *file) {
	var v struct {
		Offer         nip01.Event
		InvalidOffers []struct {
			Case, Rule string
			Offer      nip01.Event
		} `json:"invalid_offers"`
		OfferEdges []struct {
			Case  string
			Offer nip01.Event
			Valid bool
		} `json:"offer_edges"`
		Notes []struct {
			Worker, Record string
		}
		NotAnswering []struct {
			Case, Record string
			FailsCheck   string `json:"fails_check"`
		} `json:"not_answering"`
		Duplicate struct{ Case, Record string }
		Contrib   map[string]struct{ Identity, Weight, ZBit string } `json:"contributions"`
		Split     struct{ Amounts map[string]int64 }
		OnTarget  struct {
			Offer     nip01.Event
			Answering []struct {
				Record  string
				Answers bool
			}
		} `json:"on_target"`
		ViaEvents struct {
			Offer     nip01.Event
			Answering []struct {
				Event  *nip01.Event
				Record string
			}
			NotAnswering []struct {
				Case, Fails string
				Event       *nip01.Event
				Record      string
			} `json:"not_answering"`
		} `json:"via_events"`
	}
	loadLegacy("snp04.json", &v)
	m := newMigration()
	offer := m.offer(v.Offer)
	only := map[string]string{v.Offer.ID: offer.ID}
	for _, c := range v.InvalidOffers {
		rule := any(c.Rule)
		if r, ok := legacyRules[c.Case]; ok {
			rule = r
		}
		ev := m.offer(c.Offer)
		pays := rule == nil && slices.ContainsFunc(ev.Tags, func(t []string) bool { return len(t) > 1 && t[0] == "method" && t[1] == "lightning" })
		f.add("offer: "+c.Case, "offer", obj{"event": ev}, obj{"valid": rule == nil, "rule": rule, "pays": pays, "per_note": false})
	}
	for _, c := range v.OfferEdges {
		ev := m.offer(c.Offer)
		var rule any
		if !c.Valid {
			_, err := snp04.ParseOffer(&ev)
			rule = string(snp04.RuleOf(err)) // the legacy file states validity only; the rule broken is the parser's
		}
		f.add("offer: "+c.Case, "offer", obj{"event": ev}, obj{"valid": c.Valid, "rule": rule, "pays": c.Valid, "per_note": false})
	}
	var records []any
	for _, n := range v.Notes {
		rec := m.note(n.Record, only)
		records = append(records, rec)
		f.add("answer: "+n.Worker+"'s note", "answer", obj{"offer": offer, "record": rec, "via_event": nil}, obj{"answers": true, "fails": nil})
	}
	for _, c := range v.NotAnswering {
		rec := c.Record
		if c.FailsCheck == string(snp04.CheckZ) { // fails a check after the binding: bound to the new id
			rec = m.note(rec, only)
		}
		f.add("answer: "+c.Case, "answer", obj{"offer": offer, "record": rec, "via_event": nil}, obj{"answers": false, "fails": c.FailsCheck})
	}
	ids := map[string]string{} // worker name → identity
	for name, c := range v.Contrib {
		ids[name] = c.Identity
	}
	var workers []any
	names := make([]string, 0, len(v.Contrib))
	for name := range v.Contrib {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool { return v.Contrib[names[i]].Identity < v.Contrib[names[j]].Identity })
	var split []any
	for _, name := range names {
		c := v.Contrib[name]
		count := 0
		for _, n := range v.Notes {
			if n.Worker == name {
				count++
			}
		}
		workers = append(workers, []any{c.Identity, c.Weight, c.ZBit, count})
		split = append(split, []any{c.Identity, big.NewInt(v.Split.Amounts[name]).String()})
	}
	f.add("contributions and the split (429 / 571), a duplicate counted once", "contributions",
		obj{"offer": offer, "records": append(records, records[0])}, obj{"workers": workers, "split": split})
	target := m.offer(v.OnTarget.Offer)
	for i, c := range v.OnTarget.Answering {
		f.add("answer: on a target, note "+string(rune('1'+i)), "answer", obj{"offer": target, "record": c.Record, "via_event": nil},
			obj{"answers": c.Answers, "fails": nil})
	}
	f.add("answer: a note bound to another offer's id, on a target", "answer", obj{"offer": target, "record": records[0], "via_event": nil},
		obj{"answers": false, "fails": string(snp04.CheckBindingTarget)})
	via := m.offer(v.ViaEvents.Offer)
	for i, c := range v.ViaEvents.Answering {
		f.add("answer: through a via event, note "+string(rune('1'+i)), "answer", obj{"offer": via, "record": c.Record, "via_event": c.Event},
			obj{"answers": true, "fails": nil})
	}
	for _, c := range v.ViaEvents.NotAnswering {
		f.add("answer: via — "+c.Case, "answer", obj{"offer": via, "record": c.Record, "via_event": c.Event}, obj{"answers": false, "fails": c.Fails})
	}
}

// ----------------------------------------------------------------------------------------------- SNP-05

func sortedKinds(k []string) []any {
	s := append([]string{}, k...)
	sort.Strings(s)
	return strs(s)
}

func strs(s []string) []any {
	out := []any{}
	for _, x := range s {
		out = append(out, x)
	}
	return out
}

func legacySNP05(f *file) {
	var v struct {
		Offer      nip01.Event
		RelayNotes []string  `json:"relay_notes"`
		ShownAt    []*uint64 `json:"relay_shown_at"`
		Receipts   []struct {
			Case    string
			Receipt nip01.Event
			Expect  []string
		}
		Cutoffs []struct {
			Case    string
			Receipt nip01.Event
			ShownAt []*uint64 `json:"shown_at"`
			Cutoff  uint64
			Expect  []string
		}
		Malformed []struct {
			Case      string
			Offer     *nip01.Event
			Receipt   nip01.Event
			Malformed bool
		}
		Equivocation struct {
			Receipts []nip01.Event
			Alone    []string `json:"second_receipt_alone"`
		}
		EquivocationPairs []struct {
			Case         string
			Receipts     []nip01.Event
			Equivocation bool
			Cutoff       uint64
			ShownAt      []*uint64 `json:"shown_at"`
			Expect       [][]string
		} `json:"equivocation_pairs"`
	}
	loadLegacy("snp05.json", &v)
	m := newMigration()
	offer := m.offer(v.Offer)
	for i := range v.Malformed {
		if v.Malformed[i].Offer != nil {
			o := m.offer(*v.Malformed[i].Offer)
			v.Malformed[i].Offer = &o
		}
	}
	only := map[string]string{}
	for old, fresh := range m.ids {
		only[old] = fresh
	}
	for i := range v.RelayNotes {
		v.RelayNotes[i] = m.note(v.RelayNotes[i], only)
	}
	found := func(shown []*uint64) []any {
		var out []any
		for i, r := range v.RelayNotes {
			out = append(out, obj{"record": r, "shown": shown[i]})
		}
		return out
	}
	o, err := snp04.ParseOffer(&offer)
	must(err)
	for _, c := range v.Receipts {
		r := m.receipt(c.Receipt)
		pr, err := snp05.ParseReceipt(&r, o)
		must(err)
		f.add("pot audit: "+c.Case, "pot_audit", obj{"offer": offer, "receipt": r, "found": found(v.ShownAt)},
			obj{"cutoff": snp05.Cutoff(o, pr), "findings": sortedKinds(c.Expect)})
	}
	for _, c := range v.Cutoffs {
		r := m.receipt(c.Receipt)
		f.add("pot cutoff: "+c.Case, "pot_audit", obj{"offer": offer, "receipt": r, "found": found(c.ShownAt)},
			obj{"cutoff": c.Cutoff, "findings": sortedKinds(c.Expect)})
	}
	for _, c := range v.Malformed {
		of := offer
		if c.Offer != nil {
			of = *c.Offer
		}
		f.add("pot receipt: "+c.Case, "receipt", obj{"offer": of, "receipt": m.receipt(c.Receipt)}, obj{"malformed": c.Malformed})
	}
	// P3F11-1 (SNP-01 §Decimals): reward and pay amounts at most 20 digits, a pay weight at most 160, each refused by
	// its length before it is converted.
	good := m.receipt(v.Receipts[0].Receipt)
	for _, c := range []struct {
		name      string
		tag       string
		i         int
		v         string
		malformed bool
	}{
		{"a reward of 21 digits", "reward", 1, digits(21), true},
		{"a reward of 4400 digits", "reward", 1, digits(longDigits), true},
		{"a pay amount of 21 digits", "pay", 2, digits(21), true},
		{"a pay amount of 4400 digits", "pay", 2, digits(longDigits), true},
		{"a pay weight of 161 digits", "pay", 3, digits(161), true},
		{"a pay weight of 4400 digits", "pay", 3, digits(longDigits), true},
	} {
		ev := good
		ev.Tags = append([][]string{}, good.Tags...)
		for k, t := range ev.Tags {
			if t[0] == c.tag {
				ev.Tags[k] = append([]string{}, t...)
				ev.Tags[k][c.i] = c.v
				break
			}
		}
		f.add("pot receipt: "+c.name, "receipt", obj{"offer": offer, "receipt": sign(ev, issuerSK)}, obj{"malformed": c.malformed})
	}
	a, b := m.receipt(v.Equivocation.Receipts[0]), m.receipt(v.Equivocation.Receipts[1])
	pb, err := snp05.ParseReceipt(&b, o)
	must(err)
	_ = pb
	f.add("pot equivocation: a pair, and the second receipt audited alone", "pot_equivocation", obj{"offer": offer, "pair": []any{a, b},
		"found": found(v.ShownAt)}, obj{"equivocates": true, "second_alone": sortedKinds(v.Equivocation.Alone)})
	for _, c := range v.EquivocationPairs {
		var fs []any
		for _, e := range c.Expect {
			fs = append(fs, sortedKinds(e))
		}
		f.add("pot pair: "+c.Case, "pot_pair", obj{"offer": offer, "pair": []any{m.receipt(c.Receipts[0]), m.receipt(c.Receipts[1])},
			"found": found(c.ShownAt)}, obj{"equivocates": c.Equivocation, "cutoff": c.Cutoff, "findings": fs})
	}
}

// ----------------------------------------------------------------------------------------------- SNP-06

// legacyMsat reads the amount of a BOLT11 invoice's human-readable part, the way the earlier draft compared it.
func legacyMsat(invoice string) (string, bool) {
	s := strings.ToLower(invoice)
	i := strings.LastIndexByte(s, '1')
	if i < 0 {
		return "", false
	}
	for _, n := range []string{"lnbcrt", "lntbs", "lntb", "lnbc"} {
		rest, ok := strings.CutPrefix(s[:i], n)
		if !ok {
			continue
		}
		if rest == "" {
			return "", false
		}
		num, per := rest, big.NewInt(1_000_000_000_000)
		switch rest[len(rest)-1] {
		case 'm':
			num, per = rest[:len(rest)-1], big.NewInt(1_000_000_000)
		case 'u':
			num, per = rest[:len(rest)-1], big.NewInt(1_000_000)
		case 'n':
			num, per = rest[:len(rest)-1], big.NewInt(1_000)
		case 'p':
			num, per = rest[:len(rest)-1], big.NewInt(1)
		}
		if !evt.IsPositiveDecimal(num) {
			return "", false
		}
		p, _ := new(big.Int).SetString(num, 10)
		p.Mul(p, per)
		q, r := new(big.Int).QuoRem(p, big.NewInt(10), new(big.Int))
		if r.Sign() != 0 {
			return "", false
		}
		return q.String(), true
	}
	return "", false
}

// legacyQuote turns a quote rumor's invoice tags into amount tags (an invoice without an amount into no tag).
func legacyQuote(r *nip01.Event) {
	if r == nil || r.Kind != 1725 {
		return
	}
	var tags [][]string
	for _, t := range r.Tags {
		if len(t) >= 2 && t[0] == "invoice" {
			if a, ok := legacyMsat(t[1]); ok {
				tags = append(tags, []string{"amount", a})
			}
			continue
		}
		tags = append(tags, t)
	}
	r.Tags = tags
	r.ID = evt.ID(r)
}

func legacySNP06(f *file) {
	type step struct {
		Case   string          `json:"case"`
		Order  string          `json:"order,omitempty"`
		Input  map[string]any  `json:"input"`
		Expect json.RawMessage `json:"expect"`
	}
	var v struct {
		Announcement     nip01.Event `json:"announcement"`
		AnnouncementFree nip01.Event `json:"announcement_free"`
		Order            nip01.Event `json:"order"`
		Cost             struct {
			Amount int64
			Unit   string
		}
		Decisions []struct {
			Case   string
			Rumor  nip01.Event
			Now    int64
			Expect obj
		}
		ProviderScript struct {
			MaxOpen  int    `json:"max_open"`
			QuoteTTL int64  `json:"quote_ttl"`
			Steps    []step `json:"steps"`
		} `json:"provider_script"`
		Quotes []struct {
			Case         string
			Order        nip01.Event
			Quote        nip01.Event
			Announcement nip01.Event
			Now          int64
			Margin       int64
			PaidBefore   bool `json:"paid_before"`
			Expect       struct {
				Pay    bool
				Reason *string
			}
		}
		Statuses []struct {
			Case  string
			Rumor nip01.Event
			Valid bool
		}
		StatusMerge []struct {
			Case           string
			Earlier, Later nip01.Event
			Expect         any
		} `json:"status_merge"`
		StatusSplit []struct {
			Case     string
			Rumor    nip01.Event
			MaxBytes *int `json:"max_bytes"`
			Expect   any
		} `json:"status_split"`
		CustomerScript struct {
			Orders map[string]nip01.Event `json:"orders"`
			Margin int64                  `json:"margin"`
			Steps  []step                 `json:"steps"`
		} `json:"customer_script"`
		Delivered []struct {
			Record string
			Passes bool
		}
		Rejected []struct {
			Case   string
			Check  int
			Record string
		}
	}
	loadLegacy("snp06.json", &v)
	anns := []any{v.Announcement, v.AnnouncementFree}
	f.add("cost: the worked example's cap (1 sat)", "cost", obj{"order": v.Order, "announcement": v.Announcement},
		obj{"cost": big.NewInt(v.Cost.Amount).String(), "unit": v.Cost.Unit})
	// long reads a legacy rumor with one tag's value replaced by a 4400-digit decimal (P3R12-PAR-L03, SNP-01
	// §Decimals): refused by its length, as 2^53 is by its value — no SDK converts it.
	long := func(r nip01.Event, name string) nip01.Event {
		ev := r
		ev.Tags = nil
		for _, t := range r.Tags {
			if len(t) == 2 && t[0] == name {
				t = []string{name, digits(longDigits)}
			}
			ev.Tags = append(ev.Tags, append([]string{}, t...))
		}
		ev.ID = evt.ID(&ev)
		return ev
	}
	for _, c := range v.Decisions {
		f.add("order: "+c.Case, "order_decision", obj{"rumor": c.Rumor, "announcements": anns, "now": c.Now},
			obj{"action": c.Expect["action"], "reason": c.Expect["reason"]})
		for from, to := range map[string][2]string{"count 2^53: invalid-tag": {"count", "order: count of 4400 digits: invalid-tag"},
			"expiration 2^53: dropped": {"expiration", "order: expiration of 4400 digits: dropped"}} {
			if c.Case == from {
				f.add(to[1], "order_decision", obj{"rumor": long(c.Rumor, to[0]), "announcements": anns, "now": c.Now},
					obj{"action": c.Expect["action"], "reason": c.Expect["reason"]})
			}
		}
		if c.Case != "a relay not wss: invalid-relays" {
			continue
		}
		// P3R6-PAR-02 (P3F4-11): an order's relays follow the host rule: a shorthand or upper-case host is refused
		// invalid-relays like a URL that is not wss.
		for _, r := range []string{"wss://0x7f.1", "wss://R.example"} {
			ev := c.Rumor
			ev.Tags = nil
			for _, t := range c.Rumor.Tags {
				if len(t) == 2 && t[0] == "relay" && t[1] == "https://r.example" {
					t = []string{"relay", r}
				}
				ev.Tags = append(ev.Tags, append([]string{}, t...))
			}
			id, err := ev.HashID()
			must(err)
			ev.ID = hex.EncodeToString(id)
			f.add("order: a relay at "+r+": invalid-relays", "order_decision", obj{"rumor": ev, "announcements": anns, "now": c.Now},
				obj{"action": c.Expect["action"], "reason": c.Expect["reason"]})
		}
	}
	for _, c := range v.Quotes {
		if c.Expect.Reason != nil && *c.Expect.Reason == "invoice" {
			continue // the invoice's own form, network or expiry: no message carries one now
		}
		legacyQuote(&c.Quote)
		var reason any
		if c.Expect.Reason != nil {
			reason = *c.Expect.Reason
		}
		in := obj{"order": c.Order, "quote": c.Quote, "announcement": c.Announcement, "now": c.Now, "margin": c.Margin,
			"paid_before": c.PaidBefore}
		if c.Expect.Pay && unpricedFor(&c.Order, &c.Announcement) {
			// ATT-03: an unpriced quote is paid only under the customer's own limit, set before ordering.
			f.add("quote: "+c.Case+" — no limit set: not paid (unpriced)", "quote", in, obj{"pay": false, "reason": "unpriced"})
			q, err := snp06.ParseQuote(&c.Quote)
			must(err)
			lim := obj{"max_msat": q.AmountMsat.String()}
			for k, v := range in {
				lim[k] = v
			}
			f.add("quote: "+c.Case+" — under the customer's limit", "quote", lim, obj{"pay": true, "reason": nil})
			lim2 := obj{"max_msat": new(big.Int).Sub(q.AmountMsat, big.NewInt(1)).String()}
			for k, v := range in {
				lim2[k] = v
			}
			f.add("quote: "+c.Case+" — 1 msat over the customer's limit", "quote", lim2, obj{"pay": false, "reason": "over-own-limit"})
			continue
		}
		f.add("quote: "+c.Case, "quote", in, obj{"pay": c.Expect.Pay, "reason": reason})
	}
	if len(v.Statuses) > 0 { // JS-1: a rumor's created_at above 2^53 − 1 makes it invalid
		for _, at := range []uint64{1 << 53, 1<<53 - 1} {
			r := v.Statuses[0].Rumor
			r.CreatedAt = at
			r.ID = evt.ID(&r)
			f.add(fmt.Sprintf("status: created_at %d", at), "status", obj{"rumor": r}, obj{"valid": at < 1<<53 && v.Statuses[0].Valid})
		}
	}
	for _, c := range v.Statuses {
		f.add("status: "+c.Case, "status", obj{"rumor": c.Rumor}, obj{"valid": c.Valid})
		if c.Case == "mining from 2^53" {
			f.add("status: mining from 4400 digits", "status", obj{"rumor": long(c.Rumor, "from")}, obj{"valid": false})
		}
	}
	for _, c := range v.StatusMerge {
		f.add("status merge: "+c.Case, "status_merge", obj{"earlier": c.Earlier, "later": c.Later}, obj{"merged": c.Expect})
	}
	for _, c := range v.StatusSplit {
		f.add("status split: "+c.Case, "status_split", obj{"rumor": c.Rumor, "max_bytes": c.MaxBytes}, obj{"parts": c.Expect})
	}
	// The provider script: each order step's invoice becomes its amount; each expected quote states the amount.
	var steps, expects []any
	doneAt := -1
	for _, s := range v.ProviderScript.Steps {
		if inv, ok := s.Input["invoice"].(string); ok {
			a, _ := legacyMsat(inv)
			delete(s.Input, "invoice")
			s.Input["amount"] = a
		}
		var exp any
		must(json.Unmarshal(s.Expect, &exp))
		if msgs, ok := exp.([]any); ok {
			for _, m := range msgs {
				if mm, ok := m.(map[string]any); ok {
					if inv, ok := mm["invoice"].(string); ok {
						delete(mm, "invoice")
						mm["amount"], _ = legacyMsat(inv)
					}
				}
			}
		}
		// P3R3-MON-03: a "paid" step is a payment through Provider.Payment; one that takes no order is held for
		// refund, and an order with a payment held is never forgotten.
		if r, ok := heldRenames[s.Case]; ok {
			s.Case = r
		}
		if s.Case == heldReplay {
			exp = expects[doneAt]
		}
		if s.Input["kind"] == "mined" && strings.Contains(s.Case, "third note") {
			doneAt = len(expects)
		}
		steps = append(steps, obj{"case": s.Case, "input": s.Input})
		expects = append(expects, exp)
	}
	f.add("provider script: orders, resends, payments, mining, a stop, quotes expiring, forgetting", "provider_script",
		obj{"announcements": anns, "max_open": v.ProviderScript.MaxOpen, "quote_ttl": v.ProviderScript.QuoteTTL, "steps": steps},
		obj{"messages": expects})
	steps, expects = nil, nil
	for _, s := range v.CustomerScript.Steps {
		if r, ok := s.Input["rumor"]; ok && r != nil {
			b, _ := json.Marshal(r)
			var ev nip01.Event
			must(json.Unmarshal(b, &ev))
			legacyQuote(&ev)
			s.Input["rumor"] = ev
		}
		delete(s.Input, "network")
		var exp any
		must(json.Unmarshal(s.Expect, &exp))
		steps = append(steps, obj{"case": s.Case, "order": s.Order, "input": s.Input})
		expects = append(expects, exp)
	}
	f.add("customer script: quotes, payment, statuses, parts, a gap, a re-delivery", "customer_script",
		obj{"announcement": v.Announcement, "orders": v.CustomerScript.Orders, "margin": v.CustomerScript.Margin, "steps": steps},
		obj{"results": expects})
	var dels []any
	var checks []any
	for _, d := range v.Delivered {
		dels = append(dels, obj{"order": 0, "record": d.Record})
		if d.Passes {
			checks = append(checks, nil)
		} else {
			checks = append(checks, "fails")
		}
	}
	f.add("delivery: three notes that pass", "delivery", obj{"orders": []any{v.Order}, "count": nil, "deliveries": dels}, obj{"checks": checks})
	for _, r := range v.Rejected {
		d := append(append([]any{}, dels...), obj{"order": 1, "record": r.Record})
		want := append(append([]any{}, checks...), r.Check)
		f.add("delivery: "+r.Case, "delivery", obj{"orders": []any{v.Order, v.Order}, "count": []any{nil, 10}, "deliveries": d},
			obj{"checks": want})
	}
}

// The provider script's cases whose payment is now held (P3R3-MON-03, P3R3-MON-04): a "paid" step goes through
// Provider.Payment, so a payment that takes no order is held whole for refund, and an order with a payment held is
// not forgotten. heldReplay is the replay that now finds O held: answered with its done status.
var heldRenames = map[string]string{
	"a second payment matched to O: nothing":                                                      "a second payment matched to O: held for refund, nothing sent",
	"a payment to P settled after its quote expired: nothing (it does not count)":                 "a payment to P settled after its quote expired: held for refund, nothing sent (it does not count)",
	"a payment to P settled in time but matched after P ended: nothing (failed is final)":         "a payment to P settled in time but matched after P ended: held for refund, nothing sent (failed is final)",
	"O replayed: not held, expired, dropped":                                                      heldReplay,
	"30 days after O ended the provider forgets O and P, keeps F (ended later) and T (not ended)": "30 days after O ended the provider forgets neither O nor P (each has a payment held for refund), keeps F (ended later) and T (not ended)",
}

const heldReplay = "O replayed: still held (a payment held for it is not refunded), its done status"

// unpricedFor reports a provider announcement whose terms do not price the order's algorithm.
func unpricedFor(order, ann *nip01.Event) bool {
	p, err := snp03.ParseProvider(ann)
	must(err)
	o, err := snp06.ParseOrder(order)
	must(err)
	_, priced, _ := snp06.CapMsat(snp06.TermsOf(&p), &o)
	return !priced
}
