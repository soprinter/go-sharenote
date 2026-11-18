package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"sort"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/snp01"
	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp03"
	"github.com/soprinter/go-sharenote/v3/snp04"
	"github.com/soprinter/go-sharenote/v3/snp05"
	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v3/snp08"
	"github.com/soprinter/go-sharenote/v3/snp09"
)

func unhex(s string) ([]byte, error) { return hex.DecodeString(s) }

// nullable returns nil for the zero value, for JSON null.
func checkOrNull(n int) any {
	if n == 0 {
		return nil
	}
	return n
}

// verdict runs SNP-01 checks 1–5 on raw: the verdict, the deciding check (null when ATTRIBUTED) and H.
func verdict(raw []byte) (string, any, any) {
	n, err := snp01.Verify(raw)
	if err == nil {
		return snp01.Attributed.String(), nil, hex.EncodeToString(n.H[:])
	}
	var e *snp01.Error
	check := any(nil)
	if errors.As(err, &e) {
		check = e.Check
	}
	return snp01.VerdictOf(err).String(), check, nil
}

func eventVerdict(ev *nip01.Event) (string, any) {
	_, err := snp01.AcceptEvent(ev)
	if err == nil {
		return snp01.Attributed.String(), nil
	}
	var e *snp01.Error
	check := any(nil)
	if errors.As(err, &e) {
		check = e.Check
	}
	return snp01.VerdictOf(err).String(), check
}

// ---------------------------------------------------------------------------------------------------- snp01

func snp01File(b []byte) (obj, error) {
	var v struct {
		ZBits []struct {
			ZBit string `json:"zbit"`
		} `json:"zbits"`
		Readback []struct{ Target string }       `json:"readback"`
		Adding   []struct{ Notes []string }      `json:"adding"`
		Records  []struct{ Case, Record string } `json:"records"`
		Worked   struct{ Record string }         `json:"worked_example"`
		Events   []struct {
			Case  string
			Event nip01.Event
		} `json:"events"`
		Split []struct {
			Reward int64
			Notes  []string
		} `json:"split"`
		OneAlgorithm []struct {
			Case  string
			Notes []string
		} `json:"one_algorithm"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	out := obj{}
	var zbits, readback, adding, records, events, split []any
	for _, c := range v.ZBits {
		z, err := snp01.ParseZBit(c.ZBit)
		if err != nil {
			return nil, err
		}
		zbits = append(zbits, obj{"zbit": z.String(), "target": fmt.Sprintf("%064x", z.Target()), "weight": z.Weight().String()})
	}
	for _, c := range v.Readback {
		t, _ := new(big.Int).SetString(c.Target, 16)
		z, err := snp01.FromTarget(t)
		if err != nil {
			return nil, err
		}
		readback = append(readback, obj{"zbit": z.String()})
	}
	for _, c := range v.Adding {
		sum := new(big.Int)
		for _, s := range c.Notes {
			z, err := snp01.ParseZBit(s)
			if err != nil {
				return nil, err
			}
			sum.Add(sum, z.Weight())
		}
		z, err := snp01.FromWeight(sum)
		if err != nil {
			return nil, err
		}
		adding = append(adding, obj{"weight": sum.String(), "zbit": z.String()})
	}
	for _, c := range v.Records {
		raw, err := unhex(c.Record)
		if err != nil {
			return nil, err
		}
		vd, check, h := verdict(raw)
		records = append(records, obj{"case": c.Case, "verdict": vd, "check": check, "H": h})
	}
	raw, err := unhex(v.Worked.Record)
	if err != nil {
		return nil, err
	}
	vd, _, h := verdict(raw)
	out["worked_example"] = obj{"verdict": vd, "H": h}
	for _, c := range v.Events {
		ev := c.Event
		vd, check := eventVerdict(&ev)
		events = append(events, obj{"case": c.Case, "verdict": vd, "check": check})
	}
	for _, c := range v.Split {
		rs := make([]snp01.Recipient, len(c.Notes))
		for i, s := range c.Notes {
			z, err := snp01.ParseZBit(s)
			if err != nil {
				return nil, err
			}
			rs[i] = snp01.Recipient{Weight: z.Weight()}
			big.NewInt(int64(i)).FillBytes(rs[i].MinH[:])
		}
		shares, err := snp01.Split(big.NewInt(c.Reward), rs)
		if err != nil {
			return nil, err
		}
		ns := make([]any, len(shares))
		for i, s := range shares {
			ns[i] = s.Int64()
		}
		split = append(split, obj{"shares": ns})
	}
	oneAlg := []any{}
	for _, c := range v.OneAlgorithm {
		res, err := tallyOut(c.Notes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", c.Case, err)
		}
		res["case"] = c.Case
		oneAlg = append(oneAlg, res)
	}
	out["zbits"], out["readback"], out["adding"], out["records"], out["events"], out["split"] = zbits, readback, adding, records, events, split
	out["one_algorithm"] = oneAlg
	return out, nil
}

// tallyOut sums verified notes in order in a Tally of the first note's algorithm (SNP-01 §Adding notes): the weight,
// or the error mixed-algorithms for a note in another algorithm.
func tallyOut(notes []string) (obj, error) {
	var t *snp01.Tally
	for _, r := range notes {
		raw, err := unhex(r)
		if err != nil {
			return nil, err
		}
		n, err := snp01.Verify(raw)
		if err != nil {
			return nil, err
		}
		if t == nil {
			t = snp01.NewTally(n.Algorithm)
		}
		if _, err := t.Add(&n); errors.Is(err, snp01.ErrMixedAlgorithms) {
			return obj{"weight": nil, "error": "mixed-algorithms"}, nil
		} else if err != nil {
			return nil, err
		}
	}
	return obj{"weight": t.Weight().String(), "error": nil}, nil
}

// ---------------------------------------------------------------------------------------------------- snp02

func snp02File(b []byte) (obj, error) {
	var v struct {
		Vectors []struct {
			Record  string
			Rejects []struct{ Case, Record string }
		}
		Skip struct{ Record string }
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	var vecs []any
	for _, c := range v.Vectors {
		raw, err := unhex(c.Record)
		if err != nil {
			return nil, err
		}
		n, err := snp01.Verify(raw)
		if err != nil {
			return nil, err
		}
		zh, err := snp02.ZChainHash(n.Record)
		if err != nil {
			return nil, err
		}
		p, err := snp02.UnpackProof(n.Nonce)
		if err != nil {
			return nil, err
		}
		root := p.AuxBranch.Root(zh, p.AuxMask)
		var rejects []any
		for _, r := range c.Rejects {
			rr, err := unhex(r.Record)
			if err != nil {
				return nil, err
			}
			_, err = snp01.Verify(rr)
			rejects = append(rejects, obj{"case": r.Case, "verdict": snp01.VerdictOf(err).String(),
				"check": fmt.Sprintf("5.%d", snp02.StepOf(err))})
		}
		vecs = append(vecs, obj{"algorithm": n.Algorithm, "verdict": snp01.Attributed.String(), "H": hex.EncodeToString(n.H[:]),
			"zchain_hash": hex.EncodeToString(zh[:]), "slot": p.AuxMask, "aux_root": hex.EncodeToString(root[:]), "rejects": rejects})
	}
	raw, err := unhex(v.Skip.Record)
	if err != nil {
		return nil, err
	}
	vd, _, _ := verdict(raw)
	return obj{"vectors": vecs, "skip": obj{"verdict": vd}}, nil
}

// ---------------------------------------------------------------------------------------------------- snp03

func providerOut(ev *nip01.Event) obj {
	p, err := snp03.ParseProvider(ev)
	if err != nil {
		return obj{"valid": false}
	}
	g := []any{}
	for _, m := range p.Mined {
		g = append(g, []any{m.Algorithm, m.Largest.String()})
	}
	price := []any{}
	for _, pr := range p.Prices {
		price = append(price, []any{pr.Amount, pr.Unit, pr.Algorithm, pr.ZBit.String()})
	}
	return obj{"valid": true, "address": snp03.AddressOf(ev).String(), "max": p.MaxNotes, "g": g, "price": price}
}

// nspOut is an NSP announcement parsed (SNP-03 §NSP) and the ids of the groups a v1 reader uses in it.
func nspOut(ev *nip01.Event) obj {
	n, err := snp03.ParseNSP(ev)
	if err != nil {
		return obj{"valid": false, "address": nil, "usable": nil}
	}
	usable := append([]string{}, n.UsableGroups(snp03.DefaultReader())...)
	return obj{"valid": true, "address": n.Address().String(), "usable": usable}
}

func payOut(ev *nip01.Event) obj {
	p, err := snp03.ParsePay(ev)
	if err != nil {
		return obj{"valid": false}
	}
	pay := []any{}
	for _, d := range p.Destinations {
		pay = append(pay, []any{d.Method, d.Destination})
	}
	var least any
	if p.Min != nil {
		least = []any{p.Min.Amount, p.Min.Unit}
	}
	relays := []string{}
	relays = append(relays, p.Relays...)
	return obj{"valid": true, "address": snp03.AddressOf(ev).String(), "d": p.D, "pay": pay, "min": least, "relays": relays, "content": p.Content}
}

// announcementValid validates an announcement by its kind.
func announcementValid(ev *nip01.Event) bool {
	var err error
	switch ev.Kind {
	case snp03.KindProvider:
		_, err = snp03.ParseProvider(ev)
	case snp03.KindNSP:
		_, err = snp03.ParseNSP(ev)
	default:
		_, err = snp03.ParsePay(ev)
	}
	return err == nil
}

// withdrawalOut is the SNP-03 §Withdrawal outcome of an announcement against the deletions a client holds, at now.
func withdrawalOut(ev *nip01.Event, deletions []nip01.Event, now uint64) obj {
	at, has, err := snp03.Expiration(ev)
	return obj{"withdrawn": snp03.Withdrawn(ev, deletions), "expired": err == nil && has && now >= at,
		"live": snp03.Live(ev, deletions, now)}
}

func snp03File(b []byte) (obj, error) {
	var v struct {
		Provider, NSP, Pay nip01.Event
		PayLightning       nip01.Event `json:"pay_lightning"`
		Withdrawal         []struct {
			Case         string        `json:"case"`
			Announcement nip01.Event   `json:"announcement"`
			Deletions    []nip01.Event `json:"deletions"`
			Now          uint64        `json:"now"`
		} `json:"withdrawal"`
		ExpirationEdges []struct {
			Case         string      `json:"case"`
			Announcement nip01.Event `json:"announcement"`
		} `json:"expiration_edges"`
		ProviderURL []struct {
			Case         string      `json:"case"`
			Announcement nip01.Event `json:"announcement"`
		} `json:"provider_url"`
		TagEdges []struct {
			Case         string      `json:"case"`
			Announcement nip01.Event `json:"announcement"`
		} `json:"tag_edges"`
		Versions []struct {
			Case    string        `json:"case"`
			Address string        `json:"address"`
			Events  []nip01.Event `json:"events"`
		} `json:"versions"`
		MinPayments []struct {
			Case         string      `json:"case"`
			Announcement nip01.Event `json:"announcement"`
			Payment      [2]string   `json:"payment"`
		} `json:"min_payments"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	versions, err := versionsOut(v.Versions)
	if err != nil {
		return nil, err
	}
	mins := []any{}
	for _, c := range v.MinPayments {
		p, err := snp03.ParsePay(&c.Announcement)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", c.Case, err)
		}
		amount, ok := new(big.Int).SetString(c.Payment[0], 10)
		if !ok {
			return nil, fmt.Errorf("%s: payment amount %q", c.Case, c.Payment[0])
		}
		mins = append(mins, obj{"case": c.Case, "due": p.Due(amount, c.Payment[1]).String()})
	}
	withdrawal := []any{}
	for _, c := range v.Withdrawal {
		res := withdrawalOut(&c.Announcement, c.Deletions, c.Now)
		res["case"] = c.Case
		withdrawal = append(withdrawal, res)
	}
	edges := []any{}
	for _, c := range v.ExpirationEdges {
		edges = append(edges, obj{"case": c.Case, "valid": announcementValid(&c.Announcement)})
	}
	urls := []any{}
	for _, c := range v.ProviderURL {
		urls = append(urls, obj{"case": c.Case, "valid": announcementValid(&c.Announcement)})
	}
	tags := []any{}
	for _, c := range v.TagEdges {
		tags = append(tags, obj{"case": c.Case, "valid": announcementValid(&c.Announcement)})
	}
	return obj{"provider": providerOut(&v.Provider), "nsp": nspOut(&v.NSP), "pay": payOut(&v.Pay), "pay_lightning": payOut(&v.PayLightning),
		"withdrawal": withdrawal, "expiration_edges": edges, "provider_url": urls, "tag_edges": tags,
		"versions": versions, "min_payments": mins}, nil
}

// versionsOut is, per case, the newest version at the address (its id, null when none) and whether the address has
// a valid announcement (SNP-03 §Common rules).
func versionsOut(cases []struct {
	Case    string        `json:"case"`
	Address string        `json:"address"`
	Events  []nip01.Event `json:"events"`
}) ([]any, error) {
	out := []any{}
	for _, c := range cases {
		a, err := snp03.ParseAddress(c.Address)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", c.Case, err)
		}
		var newest any
		if ev, ok := snp03.Newest(c.Events, a); ok {
			newest = ev.ID
		}
		_, err = snp03.Current(c.Events, a)
		out = append(out, obj{"case": c.Case, "newest": newest, "valid": err == nil})
	}
	return out, nil
}

// ---------------------------------------------------------------------------------------------------- snp04

var modes = map[snp04.Mode]string{snp04.ModeOffer: "offer", snp04.ModeTarget: "target", snp04.ModeVia: "via"}

func answer(o *snp04.Offer, record string, via *nip01.Event) (bool, any, any, error) {
	raw, err := unhex(record)
	if err != nil {
		return false, nil, nil, err
	}
	n, err := snp04.Answer(o, raw, via)
	if err != nil {
		return false, string(snp04.CheckOf(err)), nil, nil
	}
	return true, nil, hex.EncodeToString(n.H[:]), nil
}

func snp04File(b []byte) (obj, error) {
	type viaCase struct {
		Case   string
		Event  *nip01.Event
		Record string
	}
	var v struct {
		Offer         nip01.Event
		InvalidOffers []struct {
			Case  string
			Offer nip01.Event
		} `json:"invalid_offers"`
		OfferEdges []struct {
			Case  string      `json:"case"`
			Offer nip01.Event `json:"offer"`
		} `json:"offer_edges"`
		Notes        []struct{ Worker, Record string }
		NotAnswering []struct{ Case, Record string } `json:"not_answering"`
		Duplicate    struct{ Record string }
		OnTarget     struct {
			Offer     nip01.Event
			Answering []viaCase
		} `json:"on_target"`
		ViaEvents struct {
			Offer        nip01.Event
			Answering    []viaCase
			NotAnswering []viaCase `json:"not_answering"`
		} `json:"via_events"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	out := obj{}
	o, err := snp04.ParseOffer(&v.Offer)
	if err != nil {
		// The file's offers predate the pricing tag (a reward without ["pricing", "pot"]): not valid now.
		return obj{"offer": obj{"valid": false, "rule": string(snp04.RuleOf(err))}, "invalid_offers": nil, "offer_edges": nil,
			"notes": nil, "not_answering": nil, "duplicate": nil, "contributions": nil, "split": nil, "on_target": nil,
			"via_events": nil}, nil
	}
	var reward any
	if o.Reward != nil {
		reward = []any{o.Reward.Amount.String(), o.Reward.Unit}
	}
	out["offer"] = obj{"valid": true, "mode": modes[o.Rewards()], "algorithm": o.Algorithm, "z": o.Min.String(), "reward": reward}
	var invalid, notes, notAnswering []any
	for _, c := range v.InvalidOffers {
		_, err := snp04.ParseOffer(&c.Offer)
		invalid = append(invalid, obj{"case": c.Case, "rule": string(snp04.RuleOf(err))})
	}
	for _, c := range v.Notes {
		ok, _, h, err := answer(o, c.Record, nil)
		if err != nil {
			return nil, err
		}
		notes = append(notes, obj{"worker": c.Worker, "answers": ok, "H": h})
	}
	for _, c := range v.NotAnswering {
		ok, fails, _, err := answer(o, c.Record, nil)
		if err != nil {
			return nil, err
		}
		notAnswering = append(notAnswering, obj{"case": c.Case, "answers": ok, "fails": fails})
	}
	out["invalid_offers"], out["notes"], out["not_answering"] = invalid, notes, notAnswering
	offerEdges := []any{}
	for _, c := range v.OfferEdges {
		_, err := snp04.ParseOffer(&c.Offer)
		offerEdges = append(offerEdges, obj{"case": c.Case, "valid": err == nil})
	}
	out["offer_edges"] = offerEdges
	cs := snp04.NewContributions(o)
	for _, c := range v.Notes {
		raw, _ := unhex(c.Record)
		if _, err := cs.Add(raw, nil); err != nil {
			return nil, err
		}
	}
	dup, _ := unhex(v.Duplicate.Record)
	counted, err := cs.Add(dup, nil)
	if err != nil {
		return nil, err
	}
	out["duplicate"] = obj{"counted": counted}
	contrib := obj{}
	for _, w := range cs.Workers() {
		z, err := w.ZBit()
		if err != nil {
			return nil, err
		}
		contrib[w.IdentityHex()] = obj{"weight": w.Weight().String(), "zbit": z.String(), "count": w.Count()}
	}
	out["contributions"] = contrib
	shares, err := cs.Split()
	if err != nil {
		return nil, err
	}
	split := obj{}
	for _, s := range shares {
		split[s.Contribution.IdentityHex()] = s.Amount.Int64()
	}
	out["split"] = split
	cases := func(o *snp04.Offer, cs []viaCase, named bool) ([]any, error) {
		var res []any
		for _, c := range cs {
			ok, fails, _, err := answer(o, c.Record, c.Event)
			if err != nil {
				return nil, err
			}
			if named {
				res = append(res, obj{"case": c.Case, "answers": ok, "fails": fails})
			} else {
				res = append(res, obj{"answers": ok})
			}
		}
		return res, nil
	}
	ot, err := snp04.ParseOffer(&v.OnTarget.Offer)
	if err != nil {
		return nil, err
	}
	ans, err := cases(ot, v.OnTarget.Answering, false)
	if err != nil {
		return nil, err
	}
	out["on_target"] = obj{"mode": modes[ot.Rewards()], "answering": ans}
	ov, err := snp04.ParseOffer(&v.ViaEvents.Offer)
	if err != nil {
		return nil, err
	}
	ans, err = cases(ov, v.ViaEvents.Answering, false)
	if err != nil {
		return nil, err
	}
	nans, err := cases(ov, v.ViaEvents.NotAnswering, true)
	if err != nil {
		return nil, err
	}
	out["via_events"] = obj{"mode": modes[ov.Rewards()], "answering": ans, "not_answering": nans}
	return out, nil
}

// ---------------------------------------------------------------------------------------------------- snp05

func snp05File(b []byte) (obj, error) {
	var v struct {
		Offer      nip01.Event
		RelayNotes []string  `json:"relay_notes"`
		ShownAt    []*uint64 `json:"relay_shown_at"`
		Receipts   []struct {
			Case    string
			Receipt nip01.Event
		}
		Cutoffs []struct {
			Case    string
			Receipt nip01.Event
			ShownAt []*uint64 `json:"shown_at"`
		}
		Malformed []struct {
			Case    string
			Offer   *nip01.Event
			Receipt nip01.Event
		}
		Equivocation      struct{ Receipts []nip01.Event }
		EquivocationPairs []struct {
			Case     string        `json:"case"`
			Receipts []nip01.Event `json:"receipts"`
			ShownAt  []*uint64     `json:"shown_at"`
		} `json:"equivocation_pairs"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	o, err := snp04.ParseOffer(&v.Offer)
	if err != nil || o.Pricing.Case() != snp04.PricingPot {
		// The file's offer predates the pricing tag: no receipt of it is well-formed.
		return obj{"offer_valid": err == nil, "receipts": nil, "cutoffs": nil, "malformed": nil, "equivocation": nil, "equivocation_pairs": nil}, nil
	}
	foundAt := func(shown []*uint64) ([]snp05.Found, error) {
		if len(shown) != len(v.RelayNotes) {
			return nil, fmt.Errorf("%d shown times for %d relay notes", len(shown), len(v.RelayNotes))
		}
		found := make([]snp05.Found, len(v.RelayNotes))
		for i, h := range v.RelayNotes {
			if found[i].Record, err = unhex(h); err != nil {
				return nil, err
			}
			found[i].Shown = shown[i]
		}
		return found, nil
	}
	found, err := foundAt(v.ShownAt)
	if err != nil {
		return nil, err
	}
	auditAt := func(r *snp05.Receipt, found []snp05.Found, cutoff uint64) []string {
		k := snp05.AuditAt(o, r, found, cutoff).Kinds()
		sort.Strings(k)
		return k
	}
	audit := func(r *snp05.Receipt, found []snp05.Found) []string { return auditAt(r, found, snp05.Cutoff(o, r)) }
	kinds := func(r *snp05.Receipt) []string { return audit(r, found) }
	var receipts []any
	for _, c := range v.Receipts {
		r, err := snp05.ParseReceipt(&c.Receipt, o)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", c.Case, err)
		}
		receipts = append(receipts, obj{"case": c.Case, "findings": kinds(r)})
	}
	var cutoffs []any
	for _, c := range v.Cutoffs {
		r, err := snp05.ParseReceipt(&c.Receipt, o)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", c.Case, err)
		}
		fs, err := foundAt(c.ShownAt)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", c.Case, err)
		}
		cutoffs = append(cutoffs, obj{"case": c.Case, "cutoff": snp05.Cutoff(o, r), "findings": audit(r, fs)})
	}
	var malformed []any
	for _, c := range v.Malformed {
		of := o
		if c.Offer != nil {
			if of, err = snp04.ParseOffer(c.Offer); err != nil {
				return nil, fmt.Errorf("%s: %w", c.Case, err)
			}
		}
		_, err := snp05.ParseReceipt(&c.Receipt, of)
		var me *snp05.MalformedError
		if err != nil && !errors.As(err, &me) {
			return nil, fmt.Errorf("%s: %w", c.Case, err)
		}
		malformed = append(malformed, obj{"case": c.Case, "malformed": err != nil})
	}
	a, err := snp05.ParseReceipt(&v.Equivocation.Receipts[0], o)
	if err != nil {
		return nil, err
	}
	bb, err := snp05.ParseReceipt(&v.Equivocation.Receipts[1], o)
	if err != nil {
		return nil, err
	}
	pairs := []any{}
	for _, c := range v.EquivocationPairs {
		var rs []*snp05.Receipt
		for i := range c.Receipts {
			r, err := snp05.ParseReceipt(&c.Receipts[i], o)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", c.Case, err)
			}
			rs = append(rs, r)
		}
		fs, err := foundAt(c.ShownAt)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", c.Case, err)
		}
		cut := snp05.LatestCutoff(o, rs...)
		findings := []any{}
		for _, r := range rs {
			findings = append(findings, auditAt(r, fs, cut))
		}
		pairs = append(pairs, obj{"case": c.Case, "equivocation": snp05.Equivocates(o, rs[0], rs[1]), "cutoff": cut, "findings": findings})
	}
	return obj{
		"offer_valid":        true,
		"receipts":           receipts,
		"cutoffs":            cutoffs,
		"malformed":          malformed,
		"equivocation":       obj{"equivocated": snp05.Equivocates(o, a, bb), "second_receipt_alone": kinds(bb)},
		"equivocation_pairs": pairs,
	}, nil
}

// ---------------------------------------------------------------------------------------------------- snp07

type jsonTemplate struct {
	ID             string   `json:"id"`
	Announcement   string   `json:"announcement"`
	Height         uint64   `json:"height"`
	Version        int32    `json:"version"`
	PrevBlock      string   `json:"prev_block"`
	Time           uint32   `json:"time"`
	Bits           uint32   `json:"bits"`
	VersionMask    uint32   `json:"version_mask"`
	Clean          bool     `json:"clean"`
	CoinbaseHead   string   `json:"coinbase_head"`
	CoinbaseMiddle string   `json:"coinbase_middle"`
	CoinbaseTail   string   `json:"coinbase_tail"`
	ExtranonceSize uint32   `json:"extranonce_size"`
	CoinbaseBranch []string `json:"coinbase_branch"`
	TreeSize       uint32   `json:"tree_size"`
	MerkleNonce    uint32   `json:"merkle_nonce"`
	Slot           uint32   `json:"slot"`
	AuxBranch      []string `json:"aux_branch"`
}

func (j jsonTemplate) proto() (*snp07v1.Template, error) {
	var err error
	h := func(s string) []byte {
		b, e := unhex(s)
		if e != nil {
			err = e
		}
		return b
	}
	hs := func(ss []string) [][]byte {
		out := make([][]byte, len(ss))
		for i, s := range ss {
			out[i] = h(s)
		}
		return out
	}
	m := &snp07v1.Template{Id: j.ID, Announcement: j.Announcement, Height: j.Height, Version: j.Version,
		PrevBlock: h(j.PrevBlock), Time: j.Time, Bits: j.Bits, VersionMask: j.VersionMask, Clean: j.Clean,
		CoinbaseHead: h(j.CoinbaseHead), CoinbaseMiddle: h(j.CoinbaseMiddle), CoinbaseTail: h(j.CoinbaseTail),
		ExtranonceSize: j.ExtranonceSize, CoinbaseBranch: hs(j.CoinbaseBranch), TreeSize: j.TreeSize,
		MerkleNonce: j.MerkleNonce, Slot: j.Slot, AuxBranch: hs(j.AuxBranch)}
	return m, err
}

func snp07File(b []byte) (obj, error) {
	var v struct {
		FeePPM       uint64       `json:"announcement_fee_ppm"`
		PayoutScript string       `json:"payout_script"`
		Tip          string       `json:"tip"`
		Template     jsonTemplate `json:"template"`
		Job          struct {
			Identity, ZBit, Binding, Algorithm, Extranonce, Header string
		} `json:"job"`
		Dropped []struct {
			Case     string
			Template jsonTemplate
		}
		Accepted string `json:"accepted_announcement"`
		Versions []struct {
			Case     string
			Accepted string
			FeePPM   uint64 `json:"fee_ppm"`
			Template jsonTemplate
		}
		NSP          nspVectors `json:"nsp"`
		ShareTargets []struct {
			Case string
			Bits uint32
			ZBit string
		} `json:"share_targets"`
		Headers []struct {
			Case string
			Bits uint32
			ZBit string
			H    string
		} `json:"headers"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	submissions, err := nspOutcomes(v.NSP)
	if err != nil {
		return nil, err
	}
	payout, err := unhex(v.PayoutScript)
	if err != nil {
		return nil, err
	}
	terms := snp07.Terms{Announcement: v.Accepted, FeePPM: v.FeePPM, PayoutScript: payout}
	tip, err := unhex(v.Tip)
	if err != nil || len(tip) != 32 {
		return nil, fmt.Errorf("tip: %v", err)
	}
	copy(terms.Tip[:], tip)
	checkUnder := func(j jsonTemplate, terms snp07.Terms) (any, error) {
		m, err := j.proto()
		if err != nil {
			return nil, err
		}
		return checkOrNull(snp07.CheckOf(snp07.Check(m, terms))), nil
	}
	check := func(j jsonTemplate) (any, error) { return checkUnder(j, terms) }
	good, err := check(v.Template)
	if err != nil {
		return nil, err
	}
	var dropped []any
	for _, d := range v.Dropped {
		c, err := check(d.Template)
		if err != nil {
			return nil, err
		}
		dropped = append(dropped, obj{"case": d.Case, "check": c})
	}
	versions := []any{}
	for _, c := range v.Versions {
		under := terms
		under.Announcement, under.FeePPM = c.Accepted, c.FeePPM
		got, err := checkUnder(c.Template, under)
		if err != nil {
			return nil, err
		}
		versions = append(versions, obj{"case": c.Case, "check": got})
	}
	m, err := v.Template.proto()
	if err != nil {
		return nil, err
	}
	tpl, err := snp07.FromProto(m)
	if err != nil {
		return nil, err
	}
	j := v.Job
	z, err := snp01.ParseZBit(j.ZBit)
	if err != nil {
		return nil, err
	}
	rec := snp01.Record{Algorithm: j.Algorithm, ZBit: z}
	if rec.Binding, err = unhex(j.Binding); err != nil {
		return nil, err
	}
	id, err := unhex(j.Identity)
	if err != nil {
		return nil, err
	}
	copy(rec.Identity[:], id)
	job, err := snp07.NewJob(&tpl, rec)
	if err != nil {
		return nil, err
	}
	en, err := unhex(j.Extranonce)
	if err != nil {
		return nil, err
	}
	cb, err := job.Coinbase(en)
	if err != nil {
		return nil, err
	}
	mr := job.MerkleRoot(cb)
	hdrIn, err := unhex(j.Header)
	if err != nil || len(hdrIn) != 80 {
		return nil, fmt.Errorf("header: %v", err)
	}
	nonce := uint32(hdrIn[76]) | uint32(hdrIn[77])<<8 | uint32(hdrIn[78])<<16 | uint32(hdrIn[79])<<24
	hdr, err := job.Header(mr, tpl.Version, nonce)
	if err != nil {
		return nil, err
	}
	note, err := job.Note(cb, hdr)
	if err != nil {
		return nil, err
	}
	vd, _, h := verdict(note)
	var isBlock bool
	if n, err := snp01.Verify(note); err == nil {
		isBlock = snp02.IsBlock(n.H, tpl.Bits)
	}
	shareTarget, err := job.ShareTarget()
	if err != nil {
		return nil, err
	}
	targets := []any{}
	for _, c := range v.ShareTargets {
		z, err := snp01.ParseZBit(c.ZBit)
		if err != nil {
			return nil, err
		}
		st, err := snp07.ShareTarget(z, c.Bits)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", c.Case, err)
		}
		targets = append(targets, obj{"case": c.Case, "share_target": fmt.Sprintf("%064x", st),
			"block_target": fmt.Sprintf("%064x", snp02.CompactTarget(c.Bits))})
	}
	headers := []any{}
	for _, c := range v.Headers {
		z, err := snp01.ParseZBit(c.ZBit)
		if err != nil {
			return nil, err
		}
		raw, err := unhex(c.H)
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("%s: H %v", c.Case, err)
		}
		var h [32]byte
		copy(h[:], raw)
		o, err := snp07.ClassifyHeader(&h, z, c.Bits)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", c.Case, err)
		}
		headers = append(headers, obj{"case": c.Case, "share": o.Share, "block": o.Block, "submit": o.Submit()})
	}
	return obj{
		"share_targets": targets,
		"headers":       headers,
		"template":      obj{"check": good},
		"dropped":       dropped,
		"versions":      versions,
		"job": obj{"zchain_hash": hex.EncodeToString(job.ZChainHash[:]), "aux_root": hex.EncodeToString(job.AuxRoot[:]),
			"commitment": hex.EncodeToString(job.Commitment[:]), "coinbase": hex.EncodeToString(cb),
			"merkle_root": hex.EncodeToString(mr[:]), "header": hex.EncodeToString(hdr[:]), "note": hex.EncodeToString(note),
			"verdict": vd, "H": h, "is_block": isBlock, "share_target": fmt.Sprintf("%064x", shareTarget)},
		"nsp": submissions,
	}, nil
}

type nspVectors struct {
	Templates   map[string]jsonTemplate `json:"templates"`
	Submissions []struct {
		Case       string   `json:"case"`
		TemplateID string   `json:"template_id"`
		Record     string   `json:"record"`
		Served     []string `json:"served"`
	} `json:"submissions"`
}

// nspOutcomes answers the submissions in order as an NSP (SNP-07 §Blocks): a record that fails ParseBlock is
// INVALID_ARGUMENT; a block already submitted answers its earlier result (earlier), whatever its template; an
// unserved template is NOT_FOUND; Template.CheckSubmission's failures are INVALID_ARGUMENT; else submit. block is the
// block id in display order and share whether it is also a share, for submit and earlier, else null.
func nspOutcomes(v nspVectors) ([]any, error) {
	out := []any{}
	submitted := map[[32]byte]bool{}
	for _, c := range v.Submissions {
		rec, err := unhex(c.Record)
		if err != nil {
			return nil, err
		}
		res := obj{"case": c.Case, "answer": "INVALID_ARGUMENT", "block": nil, "share": nil}
		out = append(out, res)
		blk, err := snp07.ParseBlock(rec)
		if err != nil {
			continue
		}
		if submitted[blk.ID] {
			res["answer"], res["block"], res["share"] = "earlier", snp07.BlockIDToDisplay(blk.ID), blk.Share()
			continue
		}
		jt, ok := v.Templates[c.TemplateID]
		if !ok || !slices.Contains(c.Served, c.TemplateID) {
			res["answer"] = "NOT_FOUND"
			continue
		}
		m, err := jt.proto()
		if err != nil {
			return nil, err
		}
		tpl, err := snp07.FromProto(m)
		if err != nil {
			return nil, err
		}
		if blk, err = tpl.CheckSubmission(rec); err != nil {
			continue
		}
		submitted[blk.ID] = true
		res["answer"], res["block"], res["share"] = "submit", snp07.BlockIDToDisplay(blk.ID), blk.Share()
	}
	return out, nil
}

// ---------------------------------------------------------------------------------------------------- snp08

type rigFile struct {
	Rig struct {
		Owners     map[string]int
		Algorithms []string
		DefaultZ   string `json:"default_z"`
		MaxQueue   int    `json:"max_queue"`
		MaxAhead   int64  `json:"max_ahead"`
	}
	Steps []struct {
		Case  string
		Input struct {
			Kind   string
			Now    int64
			Rumor  *nip01.Event
			Weight string
			Owner  string
			D      string
		}
	}
}

func statusOut(s snp08.Status) obj {
	m := obj{"d": s.D, "e": s.E, "state": string(s.State)}
	if s.G != "" {
		m["g"] = s.G
	}
	if s.Z != "" {
		m["z"] = s.Z
	}
	if s.Queue > 0 {
		m["queue"] = s.Queue
	}
	if s.Progress != nil {
		if z, ok := s.Progress.ZBit(); ok {
			m["progress"] = []any{s.Progress.Notes, z.String()}
		}
	}
	if s.Rate != nil {
		m["rate"] = s.Rate.String()
	}
	if s.Reason != "" {
		m["reason"] = string(s.Reason)
	}
	return m
}

func runRig(v rigFile) ([]any, error) {
	z, err := snp01.ParseZBit(v.Rig.DefaultZ)
	if err != nil {
		return nil, err
	}
	rig, err := snp08.NewRig(snp08.Config{Owners: v.Rig.Owners, Algorithms: v.Rig.Algorithms, DefaultZ: z, MaxQueue: v.Rig.MaxQueue, MaxAhead: v.Rig.MaxAhead})
	if err != nil {
		return nil, err
	}
	var steps []any
	for _, s := range v.Steps {
		var got []snp08.Status
		var err error
		switch in := s.Input; in.Kind {
		case "ask":
			got, err = rig.Ask(in.Rumor, in.Now)
		case "tick":
			got, err = rig.Tick(in.Now)
		case "mined":
			w, ok := new(big.Int).SetString(in.Weight, 10)
			if !ok {
				return nil, fmt.Errorf("%s: weight %q", s.Case, in.Weight)
			}
			got, err = rig.Mined(w, in.Now)
		case "stop":
			got, err = rig.Stop(in.Owner, in.D, in.Now)
		case "forget":
			err = rig.Prune(in.Now)
		case "progress":
			if st, ok := rig.Progress(); ok {
				got = []snp08.Status{st}
			}
		default:
			return nil, fmt.Errorf("%s: input kind %q", s.Case, in.Kind)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.Case, err)
		}
		sts := []any{}
		for _, st := range got {
			sts = append(sts, statusOut(st))
		}
		steps = append(steps, obj{"case": s.Case, "statuses": sts})
	}
	return steps, nil
}

// requestAnswer is what a rig does with a report request at now: valid, invalid or expired (both dropped).
func requestAnswer(r *nip01.Event, now int64) string {
	_, err := snp08.ParseReportRequest(r, now)
	switch {
	case errors.Is(err, snp08.ErrRequestExpired):
		return "expired"
	case err != nil:
		return "invalid"
	}
	return "valid"
}

func snp08File(b []byte) (obj, error) {
	var v rigFile
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	var e struct {
		AskEdges []struct {
			Case  string      `json:"case"`
			Rumor nip01.Event `json:"rumor"`
		} `json:"ask_edges"`
		ReportRequests []struct {
			Case  string      `json:"case"`
			Rumor nip01.Event `json:"rumor"`
			Now   int64       `json:"now"`
		} `json:"report_requests"`
		Reports []struct {
			Case  string      `json:"case"`
			Rumor nip01.Event `json:"rumor"`
		} `json:"reports"`
		QueueBounds []struct {
			Case string
			rigFile
		} `json:"queue_bounds"`
		AheadBounds []struct {
			Case string
			rigFile
		} `json:"ahead_bounds"`
	}
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, err
	}
	steps, err := runRig(v)
	if err != nil {
		return nil, err
	}
	asks, requests, reports := []any{}, []any{}, []any{}
	for _, c := range e.AskEdges {
		_, err := snp08.ParseAsk(&c.Rumor)
		asks = append(asks, obj{"case": c.Case, "valid": err == nil})
	}
	for _, c := range e.ReportRequests {
		requests = append(requests, obj{"case": c.Case, "answer": requestAnswer(&c.Rumor, c.Now)})
	}
	for _, c := range e.Reports {
		_, err := snp08.ParseReport(&c.Rumor, snp08.ScopeOwner)
		reports = append(reports, obj{"case": c.Case, "valid": err == nil})
	}
	bounds := []any{}
	for _, c := range e.QueueBounds {
		st, err := runRig(c.rigFile)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", c.Case, err)
		}
		bounds = append(bounds, obj{"case": c.Case, "steps": st})
	}
	ahead := []any{}
	for _, c := range e.AheadBounds {
		st, err := runRig(c.rigFile)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", c.Case, err)
		}
		ahead = append(ahead, obj{"case": c.Case, "steps": st})
	}
	return obj{"steps": steps, "ask_edges": asks, "report_requests": requests, "reports": reports, "queue_bounds": bounds,
		"ahead_bounds": ahead}, nil
}

// ---------------------------------------------------------------------------------------------------- snp09

func priceOut(o snp09.Offer) obj {
	prices := []any{}
	for _, p := range o.Prices {
		prices = append(prices, []any{p.Algorithm, p.ZBit.String()})
	}
	return obj{"valid": true, "prices": prices, "epoch": o.Epoch, "until": o.Until, "period": o.Period, "max": o.Max,
		"size": o.Size, "keyed": o.Keyed, "session": o.Session}
}

// payOutcome is one call's answer: status, Sharenote-Error and the check that answered.
func payOutcome(ver *snp09.Verifier, o *snp09.Offer, epoch uint32, notes []string) (obj, error) {
	_, err := ver.Pay(context.Background(), o, snp09.Window{Epoch: epoch, Accepting: true}, &snp09.Call{Notes: notes}, time.Unix(1731000000, 0))
	return refusalOut(err)
}

// refusalOut is a call's answer from Pay's or Charge's error: status, Sharenote-Error and the check that answered.
func refusalOut(err error) (obj, error) {
	var r *snp09.Refusal
	switch {
	case err == nil:
		return obj{"status": 200, "error": nil, "check": nil}, nil
	case errors.Is(err, snp09.ErrUnpaid):
		return obj{"status": 402, "error": nil, "check": nil}, nil
	case errors.As(err, &r):
		return obj{"status": 402, "error": r.Reason, "check": checkOrNull(r.Check)}, nil
	}
	return nil, err
}

// epochStep is one step on an epoch state: a recovery from h, or the window at now (Unix seconds).
type epochStep struct {
	Now     *int64  `json:"now"`
	Recover *uint32 `json:"recover"`
}

// runEpochs feeds steps to e in order. A recovery gives {"ok"}, whether it was taken; a window gives {"advertised"},
// {epoch, until, accepting} or null when there is none to advertise. Each step also gives the highest epoch issued
// after it.
func runEpochs(e *snp09.Epochs, steps []epochStep) []obj {
	out := []obj{}
	for _, st := range steps {
		var res obj
		if st.Recover != nil {
			res = obj{"ok": e.Recover(*st.Recover) == nil}
		} else {
			res = obj{"advertised": nil}
			if w, err := e.Window(time.Unix(*st.Now, 0)); err == nil {
				res["advertised"] = obj{"epoch": w.Epoch, "until": w.Until, "accepting": w.Accepting}
			}
		}
		res["highest"] = e.Highest
		out = append(out, res)
	}
	return out
}

func snp09File(b []byte) (obj, error) {
	var v struct {
		PriceHeader string `json:"price_header"`
		PriceEdges  []struct {
			Case   string
			Header string
		} `json:"price_edges"`
		ScheduleEdges []struct {
			Case    string
			E0      int64
			Period  int64
			Epoch   *uint32
			Now     *int64
			Recover *uint32
		} `json:"schedule_edges"`
		Origin  string
		Binding struct {
			Origin string
			Epoch  uint32
		}
		Payments []struct {
			Case     string
			Notes    []string
			NowEpoch uint32 `json:"now_epoch"`
			Size     uint64
		}
		NoPrice struct {
			E0     int64
			Period int64
			Price  struct {
				G   string
				Z   string
				Max uint64
			}
			Calls []struct {
				Case  string
				Now   int64
				Notes []string
			}
		} `json:"no_price"`
		MCPErrors []struct {
			Case string
			JSON string
		} `json:"mcp_errors"`
		Keyed struct {
			PriceHeader string `json:"price_header"`
			Calls       []struct {
				Case   string   `json:"case"`
				Notes  []string `json:"notes"`
				Auth   string   `json:"auth"`
				Target string   `json:"target"`
				Method string   `json:"method"`
				Body   *string  `json:"body"`
				Now    int64    `json:"now"`
			} `json:"calls"`
		} `json:"keyed"`
		Sessions struct {
			PriceHeader string `json:"price_header"`
			Calls       []struct {
				Case      string   `json:"case"`
				Now       int64    `json:"now"`
				Notes     []string `json:"notes"`
				Token     *string  `json:"token"`
				TokenFrom *int     `json:"token_from"`
			} `json:"calls"`
		} `json:"sessions"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	o, err := snp09.ParsePrice(v.PriceHeader)
	if err != nil {
		return nil, err
	}
	price := priceOut(o)
	price["header"] = o.String()
	edges := []any{}
	for _, c := range v.PriceEdges {
		_, err := snp09.ParsePrice(c.Header)
		edges = append(edges, obj{"case": c.Case, "valid": err == nil})
	}
	sched := []any{}
	for _, c := range v.ScheduleEdges {
		s := snp09.Schedule{E0: c.E0, Period: c.Period}
		res := obj{"case": c.Case, "valid": s.Validate() == nil}
		switch {
		case c.Epoch != nil:
			res["until"] = nil
			if u, err := s.End(*c.Epoch); err == nil {
				res["until"] = u
			}
		case c.Now != nil:
			// A refused recovery leaves no epoch to advertise (SNP-09 §Epochs).
			res["advertised"] = nil
			e := &snp09.Epochs{Schedule: s}
			if c.Recover == nil || e.Recover(*c.Recover) == nil {
				res["advertised"] = runEpochs(e, []epochStep{{Now: c.Now}})[0]["advertised"]
			}
		default:
			return nil, fmt.Errorf("schedule edge %q: neither epoch nor now", c.Case)
		}
		sched = append(sched, res)
	}
	bind := snp09.Binding(v.Binding.Origin, v.Binding.Epoch)
	origin, err := snp09.Origin(v.Origin + "/v1/call?x=1")
	if err != nil {
		return nil, err
	}
	ver := &snp09.Verifier{Origin: v.Origin, Spent: &snp09.MemorySpentSet{}}
	var payments []any
	for _, c := range v.Payments {
		oc := o
		oc.Size, oc.Epoch = c.Size, c.NowEpoch
		res, err := payOutcome(ver, &oc, c.NowEpoch, c.Notes)
		if err != nil {
			return nil, err
		}
		res["case"] = c.Case
		payments = append(payments, res)
	}
	// A service past its last epoch: Window refusing gives a nil offer, so ErrNoPrice and StatusNoPrice.
	np := v.NoPrice
	z, err := snp01.ParseZBit(np.Price.Z)
	if err != nil {
		return nil, err
	}
	ep := &snp09.Epochs{Schedule: snp09.Schedule{E0: np.E0, Period: np.Period}}
	npVer := &snp09.Verifier{Origin: v.Origin, Spent: &snp09.MemorySpentSet{}}
	calls := []any{}
	for _, c := range np.Calls {
		var off *snp09.Offer
		w, err := ep.Window(time.Unix(c.Now, 0))
		if err == nil {
			off = &snp09.Offer{Prices: []snp09.Price{{Algorithm: np.Price.G, ZBit: z}}, Service: snp09.Service{Epoch: w.Epoch,
				Until: w.Until, Period: uint64(np.Period), Max: np.Price.Max, Size: snp09.DefaultSize}}
		}
		res := obj{"case": c.Case, "status": snp09.StatusNoPrice, "price_header": nil}
		if off != nil {
			if res, err = payOutcome(npVer, off, w.Epoch, c.Notes); err != nil {
				return nil, err
			}
			delete(res, "error")
			delete(res, "check")
			res["case"], res["price_header"] = c.Case, nil
			if res["status"] == 402 {
				res["price_header"] = off.String()
			}
		} else if _, err := npVer.Pay(context.Background(), nil, w, &snp09.Call{Notes: c.Notes}, time.Unix(c.Now, 0)); !errors.Is(err, snp09.ErrNoPrice) {
			return nil, fmt.Errorf("no price: %v", err)
		}
		calls = append(calls, res)
	}
	mcpErrors := []any{}
	for _, c := range v.MCPErrors {
		mcpErrors = append(mcpErrors, mcpErrorOut(c.Case, []byte(c.JSON)))
	}
	keyed := []any{}
	if v.Keyed.PriceHeader != "" {
		ko, err := snp09.ParsePrice(v.Keyed.PriceHeader)
		if err != nil {
			return nil, err
		}
		kver := &snp09.Verifier{Origin: v.Origin, Spent: &snp09.MemorySpentSet{}}
		for _, c := range v.Keyed.Calls {
			call := &snp09.Call{Notes: c.Notes, Auth: c.Auth, Target: c.Target, Method: c.Method}
			if c.Body != nil {
				if call.Body, err = unhex(*c.Body); err != nil {
					return nil, err
				}
			}
			_, perr := kver.Pay(context.Background(), &ko, snp09.Window{Epoch: ko.Epoch, Accepting: true}, call, time.Unix(c.Now, 0))
			res, err := refusalOut(perr)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", c.Case, err)
			}
			res["case"] = c.Case
			keyed = append(keyed, res)
		}
	}
	sessions := []any{}
	if v.Sessions.PriceHeader != "" {
		so, err := snp09.ParsePrice(v.Sessions.PriceHeader)
		if err != nil {
			return nil, err
		}
		sver := &snp09.Verifier{Origin: v.Origin, Spent: &snp09.MemorySpentSet{}}
		store := &snp09.MemorySessions{}
		issued := map[int]string{}
		for i, c := range v.Sessions.Calls {
			token := ""
			switch {
			case c.TokenFrom != nil:
				token = issued[*c.TokenFrom]
			case c.Token != nil:
				token = *c.Token
			}
			ch, cerr := sver.Charge(context.Background(), &so, snp09.Window{Epoch: so.Epoch, Accepting: true}, &snp09.Call{Notes: c.Notes}, token, store, time.Unix(c.Now, 0))
			res, err := refusalOut(cerr)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", c.Case, err)
			}
			delete(res, "check")
			res["case"], res["issued"], res["covered"] = c.Case, ch != nil && ch.Session != "", ch != nil && ch.Covered
			if ch != nil && ch.Session != "" {
				issued[i] = ch.Session
			}
			sessions = append(sessions, res)
		}
	}
	return obj{"price": price, "price_edges": edges, "schedule_edges": sched, "binding": hex.EncodeToString(bind[:]), "origin": origin, "payments": payments,
		"no_price": obj{"status": snp09.StatusNoPrice, "mcp": snp09.NewMCPNoPrice(), "calls": calls}, "mcp_errors": mcpErrors,
		"keyed": keyed, "sessions": sessions}, nil
}

// mcpErrorOut reads a JSON-RPC error as a client does: no_price, or the usable price as a header and its data.error.
func mcpErrorOut(name string, b []byte) obj {
	e, o, err := snp09.ParseMCPError(b)
	out := obj{"case": name, "no_price": errors.Is(err, snp09.ErrNoPrice), "price_header": nil, "error": nil}
	if err == nil {
		out["price_header"] = o.String()
		if e.Data.Error != "" {
			out["error"] = e.Data.Error
		}
	}
	return out
}
