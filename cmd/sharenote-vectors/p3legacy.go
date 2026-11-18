package main

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/snp03"
	"github.com/soprinter/go-sharenote/v3/snp04"
	"github.com/soprinter/go-sharenote/v3/snp05"
	"github.com/soprinter/go-sharenote/v3/snp06"
)

// p3Legacy computes the case kinds p3gen ports from the pre-P3 snps files: answering an offer, contributions, pot
// receipts and their audits, orders, statuses, the provider's and the customer's scripts, deliveries. ok is false
// for another kind.
func p3Legacy(c *p3Case) (obj, bool, error) {
	o, err := p3LegacyOutcome(c)
	if errors.Is(err, errNotLegacy) {
		return nil, false, nil
	}
	return o, true, err
}

var errNotLegacy = errors.New("not a legacy kind")

func (c *p3Case) potFound() ([]snp05.Found, error) {
	var out []snp05.Found
	for _, f := range c.Found {
		raw, err := unhex(f.Record)
		if err != nil {
			return nil, err
		}
		out = append(out, snp05.Found{Record: raw, Shown: f.Shown, CreatedAt: f.CreatedAt, Minted: f.Minted})
	}
	return out, nil
}

func p3LegacyOutcome(c *p3Case) (obj, error) {
	switch c.Kind {
	case "answer":
		o, err := snp04.ParseOffer(c.Offer)
		if err != nil {
			return nil, err
		}
		raw, err := unhex(c.Record)
		if err != nil {
			return nil, err
		}
		_, aerr := snp04.Answer(o, raw, c.ViaEvent)
		if aerr != nil {
			return obj{"answers": false, "fails": string(snp04.CheckOf(aerr))}, nil
		}
		return obj{"answers": true, "fails": nil}, nil
	case "contributions":
		o, err := snp04.ParseOffer(c.Offer)
		if err != nil {
			return nil, err
		}
		cs := snp04.NewContributions(o)
		for _, r := range c.Records {
			raw, err := unhex(r)
			if err != nil {
				return nil, err
			}
			if _, err := cs.Add(raw, nil); err != nil {
				return nil, err
			}
		}
		workers := []any{}
		for _, w := range cs.Workers() {
			z, err := w.ZBit()
			if err != nil {
				return nil, err
			}
			workers = append(workers, []any{w.IdentityHex(), w.Weight().String(), z.String(), w.Count()})
		}
		shares, err := cs.Split()
		if err != nil {
			return nil, err
		}
		split := []any{}
		for _, s := range shares {
			split = append(split, []any{s.Contribution.IdentityHex(), s.Amount.String()})
		}
		return obj{"workers": workers, "split": split}, nil
	case "receipt":
		o, err := snp04.ParseOffer(c.Offer)
		if err != nil {
			return nil, err
		}
		rc, err := c.receiptEvent()
		if err != nil {
			return nil, err
		}
		_, err = snp05.ParseReceipt(rc, o)
		var me *snp05.MalformedError
		if err != nil && !errors.As(err, &me) {
			return nil, err
		}
		return obj{"malformed": err != nil}, nil
	case "pot_audit":
		o, err := snp04.ParseOffer(c.Offer)
		if err != nil {
			return nil, err
		}
		rc, err := c.receiptEvent()
		if err != nil {
			return nil, err
		}
		r, err := snp05.ParseReceipt(rc, o)
		if err != nil {
			return nil, err
		}
		found, err := c.potFound()
		if err != nil {
			return nil, err
		}
		return obj{"cutoff": snp05.Cutoff(o, r), "findings": strs(snp05.Audit(o, r, found).Kinds())}, nil
	case "pot_pair", "pot_equivocation":
		o, err := snp04.ParseOffer(c.Offer)
		if err != nil {
			return nil, err
		}
		var rs []*snp05.Receipt
		for i := range c.Pair {
			r, err := snp05.ParseReceipt(&c.Pair[i], o)
			if err != nil {
				return nil, err
			}
			rs = append(rs, r)
		}
		found, err := c.potFound()
		if err != nil {
			return nil, err
		}
		eq := snp05.Equivocates(o, rs[0], rs[1])
		if c.Kind == "pot_equivocation" {
			return obj{"equivocates": eq, "second_alone": strs(snp05.Audit(o, rs[1], found).Kinds())}, nil
		}
		cut := snp05.LatestCutoff(o, rs...)
		fs := []any{}
		for _, r := range rs {
			fs = append(fs, strs(snp05.AuditAt(o, r, found, cut).Kinds()))
		}
		return obj{"equivocates": eq, "cutoff": cut, "findings": fs}, nil
	case "cost":
		t, err := termsOf(c.Announcement)
		if err != nil {
			return nil, err
		}
		ord, err := snp06.ParseOrder(c.Order)
		if err != nil {
			return nil, err
		}
		cost, unit, ok := t.Cap(&ord)
		if !ok {
			return obj{"cost": nil, "unit": nil}, nil
		}
		return obj{"cost": cost.String(), "unit": unit}, nil
	case "order_decision":
		cfg, err := providerConfig(c)
		if err != nil {
			return nil, err
		}
		d := snp06.Decide(&cfg, false, c.Rumor, c.Now, 0)
		return obj{"action": actions[d.Action], "reason": reasonOut(d.Reason)}, nil
	case "status":
		_, err := snp06.ParseStatus(c.Rumor)
		return obj{"valid": err == nil}, nil
	case "status_merge":
		out, err := statusMerges([]struct {
			Case           string
			Earlier, Later nip01.Event
		}{{Case: c.Case, Earlier: *c.Earlier, Later: *c.Later}})
		if err != nil {
			return nil, err
		}
		return obj{"merged": out[0].(obj)["merged"]}, nil
	case "status_split":
		out, err := statusSplits([]struct {
			Case     string
			Rumor    nip01.Event
			MaxBytes *int `json:"max_bytes"`
		}{{Case: c.Case, Rumor: *c.Rumor, MaxBytes: c.MaxBytes}})
		if err != nil {
			return nil, err
		}
		return obj{"parts": out[0].(obj)["parts"]}, nil
	case "provider_script":
		cfg, err := providerConfig(c)
		if err != nil {
			return nil, err
		}
		cfg.MaxOpen, cfg.QuoteTTL = c.MaxOpen, c.QuoteTTL
		p, err := snp06.NewProvider(cfg)
		if err != nil {
			return nil, err
		}
		var steps []scriptStep
		if err := json.Unmarshal(c.Steps, &steps); err != nil {
			return nil, err
		}
		msgs := []any{}
		for _, s := range steps {
			m, err := providerStep(p, s)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", s.Case, err)
			}
			msgs = append(msgs, m)
		}
		return obj{"messages": msgs}, nil
	case "customer_script":
		t, err := termsOf(c.Announcement)
		if err != nil {
			return nil, err
		}
		var orders map[string]nip01.Event
		if err := json.Unmarshal(c.Orders, &orders); err != nil {
			return nil, err
		}
		recv := &snp06.MemoryReceived{}
		customers := map[string]*snp06.Customer{}
		for name, r := range orders {
			o, err := snp06.ParseOrder(&r)
			if err != nil {
				return nil, err
			}
			if customers[name], err = snp06.NewCustomer(&o, t, recv, c.Margin, nil); err != nil {
				return nil, err
			}
		}
		var steps []scriptStep
		if err := json.Unmarshal(c.Steps, &steps); err != nil {
			return nil, err
		}
		results := []any{}
		for _, s := range steps {
			cu, ok := customers[s.Order]
			if !ok {
				return nil, fmt.Errorf("%s: no order %q", s.Case, s.Order)
			}
			res, err := customerStep(cu, s)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", s.Case, err)
			}
			results = append(results, res)
		}
		return obj{"results": results}, nil
	case "delivery":
		var orders []nip01.Event
		if err := json.Unmarshal(c.Orders, &orders); err != nil {
			return nil, err
		}
		recv := &snp06.MemoryReceived{}
		var checkers []*snp06.Checker
		for i := range orders {
			o, err := snp06.ParseOrder(&orders[i])
			if err != nil {
				return nil, err
			}
			if i < len(c.Count) && c.Count[i] != nil {
				o.Count = *c.Count[i]
			}
			ch, err := snp06.NewChecker(&o, recv, nil)
			if err != nil {
				return nil, err
			}
			checkers = append(checkers, ch)
		}
		checks := []any{}
		for _, d := range c.Deliveries {
			if d.Order >= len(checkers) {
				return nil, fmt.Errorf("delivery to order %d", d.Order)
			}
			check, _, err := deliveryCheck(checkers[d.Order], d.Record)
			if err != nil {
				return nil, err
			}
			checks = append(checks, check)
		}
		return obj{"checks": checks}, nil
	}
	return nil, errNotLegacy
}

// providerConfig is a provider of the case's announcements (one service per d), keyed by their author.
func providerConfig(c *p3Case) (snp06.Config, error) {
	cfg := snp06.Config{Services: map[string]snp06.Terms{}, QuoteTTL: 600}
	for i := range c.Announcements {
		p, err := snp03.ParseProvider(&c.Announcements[i])
		if err != nil {
			return cfg, err
		}
		cfg.PubKey = p.PubKey
		cfg.Services[p.D] = snp06.TermsOf(&p)
	}
	return cfg, nil
}
