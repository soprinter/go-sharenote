package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/soprinter/go-sharenote/v2/snp01"
	"github.com/soprinter/go-sharenote/v2/snp02"
	"github.com/soprinter/go-sharenote/v2/snp03"
	"github.com/soprinter/go-sharenote/v2/snp04"
	"github.com/soprinter/go-sharenote/v2/snp05"
	"github.com/soprinter/go-sharenote/v2/snp06"
	"github.com/soprinter/go-sharenote/v2/snp07"
	"github.com/soprinter/go-sharenote/v2/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v2/snp08"
	"github.com/soprinter/go-sharenote/v2/snp09"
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

func eventVerdict(ev *nostr.Event) (string, any) {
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
			Event nostr.Event
		} `json:"events"`
		Split []struct {
			Reward int64
			Notes  []string
		} `json:"split"`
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
	out["zbits"], out["readback"], out["adding"], out["records"], out["events"], out["split"] = zbits, readback, adding, records, events, split
	return out, nil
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

func providerOut(ev *nostr.Event) obj {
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
	return obj{"valid": true, "address": snp03.AddressOf(ev).String(), "url": p.URL, "max": p.MaxNotes, "g": g, "price": price}
}

func nspOut(ev *nostr.Event) obj {
	n, err := snp03.ParseNSP(ev)
	if err != nil {
		return obj{"valid": false}
	}
	var fee any
	if n.HasFee {
		fee = n.FeePPM
	}
	return obj{"valid": true, "address": n.Address().String(), "chains": n.Chains, "g": n.Algorithms, "url": n.URL, "fee": fee}
}

func payOut(ev *nostr.Event) obj {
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
func announcementValid(ev *nostr.Event) bool {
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
func withdrawalOut(ev *nostr.Event, deletions []nostr.Event, now nostr.Timestamp) obj {
	at, has, err := snp03.Expiration(ev)
	return obj{"withdrawn": snp03.Withdrawn(ev, deletions), "expired": err == nil && has && now >= at,
		"live": snp03.Live(ev, deletions, now)}
}

func snp03File(b []byte) (obj, error) {
	var v struct {
		Provider, NSP, Pay nostr.Event
		PayLightning       nostr.Event `json:"pay_lightning"`
		Withdrawal         []struct {
			Case         string          `json:"case"`
			Announcement nostr.Event     `json:"announcement"`
			Deletions    []nostr.Event   `json:"deletions"`
			Now          nostr.Timestamp `json:"now"`
		} `json:"withdrawal"`
		ExpirationEdges []struct {
			Case         string      `json:"case"`
			Announcement nostr.Event `json:"announcement"`
		} `json:"expiration_edges"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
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
	return obj{"provider": providerOut(&v.Provider), "nsp": nspOut(&v.NSP), "pay": payOut(&v.Pay), "pay_lightning": payOut(&v.PayLightning),
		"withdrawal": withdrawal, "expiration_edges": edges}, nil
}

// ---------------------------------------------------------------------------------------------------- snp04

var modes = map[snp04.Mode]string{snp04.ModeOffer: "offer", snp04.ModeTarget: "target", snp04.ModeVia: "via"}

func answer(o *snp04.Offer, record string, via *nostr.Event) (bool, any, any, error) {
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
		Event  *nostr.Event
		Record string
	}
	var v struct {
		Offer         nostr.Event
		InvalidOffers []struct {
			Case  string
			Offer nostr.Event
		} `json:"invalid_offers"`
		Notes        []struct{ Worker, Record string }
		NotAnswering []struct{ Case, Record string } `json:"not_answering"`
		Duplicate    struct{ Record string }
		OnTarget     struct {
			Offer     nostr.Event
			Answering []viaCase
		} `json:"on_target"`
		ViaEvents struct {
			Offer        nostr.Event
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
		return nil, err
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
		Offer      nostr.Event
		RelayNotes []string `json:"relay_notes"`
		Receipts   []struct {
			Case    string
			Receipt nostr.Event
		}
		Equivocation struct{ Receipts []nostr.Event }
		Destination  struct {
			Request  nostr.Event
			Invoices []struct{ Case, HRP string }
		} `json:"destination_request"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	o, err := snp04.ParseOffer(&v.Offer)
	if err != nil {
		return nil, err
	}
	found := make([]snp05.Found, len(v.RelayNotes))
	for i, h := range v.RelayNotes {
		if found[i].Record, err = unhex(h); err != nil {
			return nil, err
		}
	}
	kinds := func(r *snp05.Receipt) []string {
		k := snp05.Audit(o, r, found).Kinds()
		sort.Strings(k)
		return k
	}
	var receipts []any
	for _, c := range v.Receipts {
		r, err := snp05.ParseReceipt(&c.Receipt, o)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", c.Case, err)
		}
		receipts = append(receipts, obj{"case": c.Case, "findings": kinds(r)})
	}
	a, err := snp05.ParseReceipt(&v.Equivocation.Receipts[0], o)
	if err != nil {
		return nil, err
	}
	bb, err := snp05.ParseReceipt(&v.Equivocation.Receipts[1], o)
	if err != nil {
		return nil, err
	}
	rumor := v.Destination.Request
	rumor.ID = rumor.GetID()
	req, err := snp05.ParseDestinationRequest(&rumor)
	if err != nil {
		return nil, err
	}
	owed := req.OwedMsat()
	var invoices []any
	for _, c := range v.Destination.Invoices {
		msat, ok := snp05.HRPMsat(c.HRP, "lnbc")
		invoices = append(invoices, obj{"case": c.Case, "pay": ok && msat != nil && msat.Cmp(owed) == 0})
	}
	return obj{
		"receipts":            receipts,
		"equivocation":        obj{"equivocated": snp05.Equivocated(a, bb), "second_receipt_alone": kinds(bb)},
		"destination_request": obj{"owed_msat": owed.Int64(), "invoices": invoices},
	}, nil
}

// ---------------------------------------------------------------------------------------------------- snp06

// termsOf is the SNP-06 terms of a provider announcement read by the SNP-03 code.
func termsOf(ev *nostr.Event) (snp06.Terms, error) {
	p, err := snp03.ParseProvider(ev)
	if err != nil {
		return snp06.Terms{}, err
	}
	t := snp06.Terms{Largest: map[string]snp01.ZBit{}, Max: p.MaxNotes, Prices: map[string]snp06.Price{}}
	for _, m := range p.Mined {
		t.Largest[m.Algorithm] = m.Largest
	}
	for _, pr := range p.Prices {
		a, _ := new(big.Int).SetString(pr.Amount, 10)
		t.Prices[pr.Algorithm] = snp06.Price{Amount: a, Unit: pr.Unit, ZBit: pr.ZBit}
	}
	return t, nil
}

func deliveryCheck(c *snp06.Checker, record string) (any, string, error) {
	raw, err := unhex(record)
	if err != nil {
		return nil, "", err
	}
	n, err := c.Check(raw)
	if err == nil {
		return nil, hex.EncodeToString(n.H[:]), nil
	}
	var de *snp06.DeliveryError
	if errors.As(err, &de) {
		return de.Check, "", nil
	}
	if errors.Is(err, snp06.ErrOrderFilled) {
		return "filled", "", nil
	}
	return nil, "", err
}

func snp06File(b []byte) (obj, error) {
	var v struct {
		Announcement nostr.Event
		Order        snp06.Order
		Delivered    []struct{ Record string }
		Rejected     []struct{ Case, Record string }
		OrderBodies  []struct{ Case, Body string } `json:"order_bodies"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	t, err := termsOf(&v.Announcement)
	if err != nil {
		return nil, err
	}
	order := obj{"valid": v.Order.Validate(t) == nil}
	cost, unit, ok := t.Cap(&v.Order)
	if ok {
		order["cost"], order["unit"] = cost.Int64(), unit
	} else {
		order["cost"], order["unit"] = nil, nil
	}
	recv := &snp06.MemoryReceived{}
	c, err := snp06.NewChecker(&v.Order, recv)
	if err != nil {
		return nil, err
	}
	var delivered, rejected []any
	for _, d := range v.Delivered {
		check, h, err := deliveryCheck(c, d.Record)
		if err != nil {
			return nil, err
		}
		delivered = append(delivered, obj{"passes": check == nil, "H": nullStr(h)})
	}
	for _, r := range v.Rejected {
		o := v.Order
		o.Count = 10
		fresh, err := snp06.NewChecker(&o, recv)
		if err != nil {
			return nil, err
		}
		check, _, err := deliveryCheck(fresh, r.Record)
		if err != nil {
			return nil, err
		}
		rejected = append(rejected, obj{"case": r.Case, "check": check})
	}
	bodies := []any{}
	for _, c := range v.OrderBodies {
		o, err := snp06.ParseOrder([]byte(c.Body))
		bodies = append(bodies, obj{"case": c.Case, "valid": err == nil && o.Validate(t) == nil})
	}
	return obj{"order": order, "delivered": delivered, "rejected": rejected, "order_bodies": bodies}, nil
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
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
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	payout, err := unhex(v.PayoutScript)
	if err != nil {
		return nil, err
	}
	terms := snp07.Terms{FeePPM: v.FeePPM, PayoutScript: payout}
	tip, err := unhex(v.Tip)
	if err != nil || len(tip) != 32 {
		return nil, fmt.Errorf("tip: %v", err)
	}
	copy(terms.Tip[:], tip)
	check := func(j jsonTemplate) (any, error) {
		m, err := j.proto()
		if err != nil {
			return nil, err
		}
		return checkOrNull(snp07.CheckOf(snp07.Check(m, terms))), nil
	}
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
	return obj{
		"template": obj{"check": good},
		"dropped":  dropped,
		"job": obj{"zchain_hash": hex.EncodeToString(job.ZChainHash[:]), "aux_root": hex.EncodeToString(job.AuxRoot[:]),
			"commitment": hex.EncodeToString(job.Commitment[:]), "coinbase": hex.EncodeToString(cb),
			"merkle_root": hex.EncodeToString(mr[:]), "header": hex.EncodeToString(hdr[:]), "note": hex.EncodeToString(note),
			"verdict": vd, "H": h, "is_block": isBlock},
	}, nil
}

// ---------------------------------------------------------------------------------------------------- snp08

type rigFile struct {
	Rig struct {
		Owners     map[string]int
		Algorithms []string
		DefaultZ   string `json:"default_z"`
		MaxQueue   int    `json:"max_queue"`
	}
	Steps []struct {
		Case  string
		Input struct {
			Kind   string
			Now    int64
			Rumor  *nostr.Event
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
	rig, err := snp08.NewRig(snp08.Config{Owners: v.Rig.Owners, Algorithms: v.Rig.Algorithms, DefaultZ: z, MaxQueue: v.Rig.MaxQueue})
	if err != nil {
		return nil, err
	}
	var steps []any
	for _, s := range v.Steps {
		var got []snp08.Status
		switch in := s.Input; in.Kind {
		case "ask":
			got = rig.Ask(in.Rumor, in.Now)
		case "tick":
			got = rig.Tick(in.Now)
		case "mined":
			w, ok := new(big.Int).SetString(in.Weight, 10)
			if !ok {
				return nil, fmt.Errorf("%s: weight %q", s.Case, in.Weight)
			}
			got = rig.Mined(w, in.Now)
		case "stop":
			got = rig.Stop(in.Owner, in.D, in.Now)
		case "forget":
			rig.Prune(in.Now)
		case "progress":
			if st, ok := rig.Progress(); ok {
				got = []snp08.Status{st}
			}
		default:
			return nil, fmt.Errorf("%s: input kind %q", s.Case, in.Kind)
		}
		sts := []any{}
		for _, st := range got {
			sts = append(sts, statusOut(st))
		}
		steps = append(steps, obj{"case": s.Case, "statuses": sts})
	}
	return steps, nil
}

func snp08File(b []byte) (obj, error) {
	var v rigFile
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	steps, err := runRig(v)
	if err != nil {
		return nil, err
	}
	return obj{"steps": steps}, nil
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

// memSpent is an in-memory SpentSet.
type memSpent map[[32]byte]bool

func (s memSpent) ContainsAny(_ context.Context, keys [][32]byte) (bool, error) {
	for _, k := range keys {
		if s[k] {
			return true, nil
		}
	}
	return false, nil
}

func (s memSpent) AddAll(_ context.Context, keys [][32]byte) (bool, error) {
	for _, k := range keys {
		if s[k] {
			return false, nil
		}
	}
	for _, k := range keys {
		s[k] = true
	}
	return true, nil
}

// payOutcome is one call's answer: status, Sharenote-Error and the check that answered.
func payOutcome(ver *snp09.Verifier, o *snp09.Offer, epoch uint32, notes []string) (obj, error) {
	_, err := ver.Pay(context.Background(), o, snp09.Window{Epoch: epoch, Accepting: true}, &snp09.Call{Notes: notes}, time.Unix(1731000000, 0))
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
	ver := &snp09.Verifier{Origin: v.Origin, Spent: memSpent{}}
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
	npVer := &snp09.Verifier{Origin: v.Origin, Spent: memSpent{}}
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
	return obj{"price": price, "price_edges": edges, "schedule_edges": sched, "binding": hex.EncodeToString(bind[:]), "origin": origin, "payments": payments,
		"no_price": obj{"status": snp09.StatusNoPrice, "mcp": snp09.NewMCPNoPrice(), "calls": calls}, "mcp_errors": mcpErrors}, nil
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
