package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/snp03"
	"github.com/soprinter/go-sharenote/v3/snp05"
	"github.com/soprinter/go-sharenote/v3/snp06"
)

// scriptPayment is a provider script's "paid" step: the provider's wallet confirms, at now, a new payment (its hash
// from the order, settled_at and now) settled at settledAt, of the order's quoted amount (1 msat when it has none),
// whose zap request names the order in one e. It goes through Provider.Payment, the only way an order becomes paid
// (P3R3-MON-03); a payment that takes no order is held, which sends nothing.
func scriptPayment(p *snp06.Provider, order string, settledAt, now int64) ([]snp06.Message, error) {
	amount := big.NewInt(1)
	if e, ok := p.Get(order); ok && e.Quote != nil {
		amount = e.Quote.AmountMsat
	}
	z := &snp05.ZapRequest{Payee: p.PubKey(), AmountMsat: amount, Relays: []string{"wss://r.example"},
		Tags: [][]string{{"e", order}}, CreatedAt: uint64(settledAt)}
	zr, err := z.Sign(fmt.Sprintf("%064x", 0x5c41))
	if err != nil {
		return nil, err
	}
	dh, err := snp05.DescriptionHash(&zr)
	if err != nil {
		return nil, err
	}
	s := &snp05.Settled{PaymentHash: sha256.Sum256(fmt.Appendf(nil, "%s/%d/%d", order, settledAt, now)), AmountMsat: amount,
		ReceivedMsat: amount, DescriptionHash: dh, SettledAt: uint64(settledAt)}
	msgs, _, err := p.Payment(&zr, s, now)
	return msgs, err
}

// ---------------------------------------------------------------------------------------------------- snp06

func termsOf(ev *nip01.Event) (snp06.Terms, error) {
	p, err := snp03.ParseProvider(ev)
	if err != nil {
		return snp06.Terms{}, err
	}
	return snp06.TermsOf(&p), nil
}

// deliveryCheck is one note through a checker: the failing check (1–4), "filled", or nil and its H when it passes.
func deliveryCheck(c *snp06.Checker, record string) (any, string, error) {
	raw, err := unhex(record)
	if err != nil {
		return nil, "", err
	}
	n, err := c.Check(raw)
	return checkOf(err), hex.EncodeToString(n.H[:]), errIfOther(err)
}

func checkOf(err error) any {
	var de *snp06.DeliveryError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &de):
		return de.Check
	case errors.Is(err, snp06.ErrOrderFilled):
		return "filled"
	}
	return err.Error()
}

func errIfOther(err error) error {
	var de *snp06.DeliveryError
	if err == nil || errors.As(err, &de) || errors.Is(err, snp06.ErrOrderFilled) {
		return nil
	}
	return err
}

var actions = map[snp06.Action]string{snp06.Drop: "drop", snp06.Repeat: "repeat", snp06.Refuse: "refuse", snp06.QuoteIt: "quote", snp06.Take: "take"}

func reasonOut(r snp06.Reason) any {
	if r == "" {
		return nil
	}
	return string(r)
}

// message is a provider message as the vectors write it.
func message(m snp06.Message) obj {
	if m.Quote != nil {
		return obj{"kind": snp06.KindQuote, "e": m.Quote.Order, "amount": m.Quote.AmountMsat.String(), "expiration": m.Quote.Expiration}
	}
	s := m.Status
	out := obj{"kind": snp06.KindStatus, "e": s.Order, "state": string(s.State), "notes": append([]string{}, s.Notes...)}
	if s.From != 0 {
		out["from"] = s.From
	}
	if s.Reason != "" {
		out["reason"] = string(s.Reason)
	}
	return out
}

type scriptStep struct {
	Case  string `json:"case"`
	Order string `json:"order"`
	Input struct {
		Kind  string       `json:"kind"`
		Now   int64        `json:"now"`
		Rumor *nip01.Event `json:"rumor"`
		// Amount is an order step's price in msat (decimal); Invoice marks a step of a file that predates SNP-06's
		// zap payment (its quotes carried an invoice).
		Amount  string  `json:"amount"`
		Invoice *string `json:"invoice"`
		Order   string  `json:"order"`
		Record  string  `json:"record"`
		Reason  string  `json:"reason"`
		// SettledAt is a paid step's settle time.
		SettledAt int64 `json:"settled_at"`
	} `json:"input"`
}

func providerStep(p *snp06.Provider, s scriptStep) ([]any, error) {
	in := s.Input
	var out []snp06.Message
	var err error
	switch in.Kind {
	case "order":
		out, err = p.Receive(in.Rumor, in.Now, func(snp06.Decision) (*big.Int, error) {
			a, ok := new(big.Int).SetString(in.Amount, 10)
			if !ok {
				return nil, fmt.Errorf("amount %q", in.Amount)
			}
			return a, nil
		})
	case "paid":
		out, err = scriptPayment(p, in.Order, in.SettledAt, in.Now)
	case "start":
		out, err = p.Start(in.Order, in.Now)
	case "mined":
		var raw []byte
		if raw, err = unhex(in.Record); err == nil {
			out, err = p.Mined(in.Order, raw, in.Now)
		}
	case "stop":
		out, err = p.Stop(in.Order, snp06.Reason(in.Reason), in.Now)
	case "expired":
		ids := []any{}
		for _, id := range p.Expired(in.Now) {
			ids = append(ids, id)
		}
		return ids, nil
	case "unpaid":
		out, err = p.Unpaid(in.Order, in.Now)
	case "forget":
		err = p.Forget(in.Now)
	default:
		return nil, fmt.Errorf("step kind %q", in.Kind)
	}
	if err != nil {
		return nil, err
	}
	msgs := []any{}
	for _, m := range out {
		msgs = append(msgs, message(m))
	}
	return msgs, nil
}

func quoteOut(err error) obj {
	var qe *snp06.QuoteError
	if errors.As(err, &qe) {
		return obj{"pay": false, "reason": qe.Reason}
	}
	return obj{"pay": err == nil, "reason": nil}
}

func customerStep(c *snp06.Customer, s scriptStep) (any, error) {
	switch s.Input.Kind {
	case "quote":
		_, err := c.Quote(s.Input.Rumor, s.Input.Now)
		out := quoteOut(err)
		if out["reason"] == nil {
			delete(out, "reason")
		}
		out["state"] = string(c.Phase())
		return out, nil
	case "paid":
		if err := c.Paid(); err != nil {
			return nil, err
		}
		return obj{"state": string(c.Phase())}, nil
	}
	res, ok, err := c.Status(s.Input.Rumor)
	if err != nil || !ok {
		return nil, err
	}
	checks := []any{}
	for _, n := range res.Notes {
		checks = append(checks, checkOf(n.Err))
	}
	out := obj{"state": string(res.Phase), "checks": checks}
	if res.Reason != "" {
		out["reason"] = string(res.Reason)
	}
	if res.Resend {
		out["resend"] = true
	}
	return out, nil
}

func snp06File(b []byte) (obj, error) {
	var v struct {
		Announcement     nip01.Event `json:"announcement"`
		AnnouncementFree nip01.Event `json:"announcement_free"`
		Provider         string      `json:"provider"`
		Order            nip01.Event `json:"order"`
		Decisions        []struct {
			Case  string      `json:"case"`
			Rumor nip01.Event `json:"rumor"`
			Now   int64       `json:"now"`
		} `json:"decisions"`
		ProviderScript struct {
			MaxOpen  int          `json:"max_open"`
			QuoteTTL int64        `json:"quote_ttl"`
			Steps    []scriptStep `json:"steps"`
		} `json:"provider_script"`
		Quotes []struct {
			Case         string      `json:"case"`
			Order        nip01.Event `json:"order"`
			Quote        nip01.Event `json:"quote"`
			Announcement nip01.Event `json:"announcement"`
			Now          int64       `json:"now"`
			Margin       int64       `json:"margin"`
			PaidBefore   bool        `json:"paid_before"`
			MaxMsat      string      `json:"max_msat"`
		} `json:"quotes"`
		Statuses []struct {
			Case  string      `json:"case"`
			Rumor nip01.Event `json:"rumor"`
		} `json:"statuses"`
		StatusMerge []struct {
			Case           string
			Earlier, Later nip01.Event
		} `json:"status_merge"`
		StatusSplit []struct {
			Case     string
			Rumor    nip01.Event
			MaxBytes *int `json:"max_bytes"`
		} `json:"status_split"`
		CustomerScript struct {
			Orders map[string]nip01.Event `json:"orders"`
			Margin int64                  `json:"margin"`
			Steps  []scriptStep           `json:"steps"`
		} `json:"customer_script"`
		Delivered []struct{ Record string }
		Rejected  []struct{ Case, Record string }
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	main, err := termsOf(&v.Announcement)
	if err != nil {
		return nil, err
	}
	free, err := termsOf(&v.AnnouncementFree)
	if err != nil {
		return nil, err
	}
	o, err := snp06.ParseOrder(&v.Order)
	if err != nil {
		return nil, err
	}
	order := obj{"id": o.ID, "valid": o.Validate(v.Provider, map[string]snp06.Terms{"main": main}) == nil, "cost": nil, "unit": nil}
	if cost, unit, ok := main.Cap(&o); ok {
		order["cost"], order["unit"] = cost.Int64(), unit
	}
	cfg := snp06.Config{PubKey: v.Provider, Services: map[string]snp06.Terms{"main": main, "free": free}}
	decisions := []any{}
	for _, c := range v.Decisions {
		d := snp06.Decide(&cfg, false, &c.Rumor, c.Now, 0)
		decisions = append(decisions, obj{"case": c.Case, "action": actions[d.Action], "reason": reasonOut(d.Reason)})
	}
	cfg.MaxOpen, cfg.QuoteTTL = v.ProviderScript.MaxOpen, v.ProviderScript.QuoteTTL
	p, err := snp06.NewProvider(cfg)
	if err != nil {
		return nil, err
	}
	var pSteps any
	if !predatesZap(v.ProviderScript.Steps) {
		pSteps, err = providerScript(p, v.ProviderScript.Steps)
		if err != nil {
			return nil, err
		}
	}
	var quotes any
	if !quotesPredateZap(v.Quotes) {
		qs := []any{}
		for _, c := range v.Quotes {
			t, err := termsOf(&c.Announcement)
			if err != nil {
				return nil, err
			}
			qo, err := snp06.ParseOrder(&c.Order)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", c.Case, err)
			}
			_, qerr := snp06.CheckQuote(&c.Quote, &qo, t, c.Now, c.Margin, c.PaidBefore, maxMsatOf(c.MaxMsat))
			if errors.Is(qerr, snp06.ErrTermsVersion) {
				return nil, fmt.Errorf("%s: %w", c.Case, qerr)
			}
			res := quoteOut(qerr)
			res["case"] = c.Case
			qs = append(qs, res)
		}
		quotes = qs
	}
	statuses := []any{}
	for _, c := range v.Statuses {
		_, err := snp06.ParseStatus(&c.Rumor)
		statuses = append(statuses, obj{"case": c.Case, "valid": err == nil})
	}
	merges, err := statusMerges(v.StatusMerge)
	if err != nil {
		return nil, err
	}
	splits, err := statusSplits(v.StatusSplit)
	if err != nil {
		return nil, err
	}
	recv := &snp06.MemoryReceived{}
	customers := map[string]*snp06.Customer{}
	for name, r := range v.CustomerScript.Orders {
		co, err := snp06.ParseOrder(&r)
		if err != nil {
			return nil, err
		}
		if customers[name], err = snp06.NewCustomer(&co, main, recv, v.CustomerScript.Margin, nil); err != nil {
			return nil, err
		}
	}
	var cSteps any
	cs := []any{}
	for _, s := range v.CustomerScript.Steps {
		if s.Input.Kind == "quote" && hasTag(s.Input.Rumor, "invoice") {
			cs = nil
			break
		}
		c, ok := customers[s.Order]
		if !ok {
			return nil, fmt.Errorf("%s: no order %q", s.Case, s.Order)
		}
		res, err := customerStep(c, s)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.Case, err)
		}
		cs = append(cs, obj{"case": s.Case, "result": res})
	}
	if cs != nil {
		cSteps = cs
	}
	dRecv := &snp06.MemoryReceived{}
	ch, err := snp06.NewChecker(&o, dRecv, nil)
	if err != nil {
		return nil, err
	}
	var delivered, rejected []any
	for _, d := range v.Delivered {
		check, h, err := deliveryCheck(ch, d.Record)
		if err != nil {
			return nil, err
		}
		delivered = append(delivered, obj{"passes": check == nil, "H": h})
	}
	for _, r := range v.Rejected {
		o10 := o
		o10.Count = 10
		fresh, err := snp06.NewChecker(&o10, dRecv, nil)
		if err != nil {
			return nil, err
		}
		check, _, err := deliveryCheck(fresh, r.Record)
		if err != nil {
			return nil, err
		}
		rejected = append(rejected, obj{"case": r.Case, "check": check})
	}
	return obj{"order": order, "decisions": decisions, "provider_script": pSteps, "quotes": quotes, "statuses": statuses,
		"status_merge": merges, "status_split": splits, "customer_script": cSteps, "delivered": delivered, "rejected": rejected}, nil
}

// statusMerges is, per case, the status that replaces earlier by later (SNP-06 §Statuses) — state, reason, from and
// notes — or null when they do not merge.
func statusMerges(cases []struct {
	Case           string
	Earlier, Later nip01.Event
}) ([]any, error) {
	out := []any{}
	for _, c := range cases {
		a, err := snp06.ParseStatus(&c.Earlier)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", c.Case, err)
		}
		b, err := snp06.ParseStatus(&c.Later)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", c.Case, err)
		}
		var merged any
		m, err := a.Merge(b)
		switch {
		case errors.Is(err, snp06.ErrMerge):
		case err != nil:
			return nil, fmt.Errorf("%s: %w", c.Case, err)
		default:
			notes := append([]string{}, m.Notes...)
			merged = obj{"state": string(m.State), "reason": reasonOut(m.Reason), "from": m.From, "notes": notes}
		}
		out = append(out, obj{"case": c.Case, "merged": merged})
	}
	return out, nil
}

// statusSplits is, per case, the rumors the status is sent as under max_bytes (null: no limit): per part its from,
// part [i, n] (null when unsplit) and number of notes; null when one note alone does not fit.
func statusSplits(cases []struct {
	Case     string
	Rumor    nip01.Event
	MaxBytes *int `json:"max_bytes"`
}) ([]any, error) {
	out := []any{}
	for _, c := range cases {
		s, err := snp06.ParseStatus(&c.Rumor)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", c.Case, err)
		}
		limit := 0
		if c.MaxBytes != nil {
			limit = *c.MaxBytes
		}
		var parts any
		if rs, err := s.Rumors(limit); err == nil {
			ps := []any{}
			for _, r := range rs {
				p, err := snp06.ParseStatus(&r)
				if err != nil {
					return nil, fmt.Errorf("%s: a part: %w", c.Case, err)
				}
				var part any
				if p.Parts > 0 {
					part = []int{p.Part, p.Parts}
				}
				ps = append(ps, obj{"from": p.From, "part": part, "notes": len(p.Notes)})
			}
			parts = ps
		}
		out = append(out, obj{"case": c.Case, "parts": parts})
	}
	return out, nil
}

// providerScript runs the provider steps in order on p.
func providerScript(p *snp06.Provider, steps []scriptStep) ([]any, error) {
	out := []any{}
	for _, s := range steps {
		msgs, err := providerStep(p, s)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.Case, err)
		}
		out = append(out, obj{"case": s.Case, "messages": msgs})
	}
	return out, nil
}

// predatesZap reports a provider script written before SNP-06 quotes carried an amount (an order step with an
// invoice): its outcome is null until the snps vectors are regenerated.
func predatesZap(steps []scriptStep) bool {
	for _, s := range steps {
		if s.Input.Invoice != nil {
			return true
		}
	}
	return false
}

// quotesPredateZap reports quote cases written before SNP-06 quotes carried an amount (a quote with an invoice tag).
func quotesPredateZap[T any](cases []T) bool {
	for i := range cases {
		b, _ := json.Marshal(cases[i])
		var c struct{ Quote nip01.Event }
		_ = json.Unmarshal(b, &c)
		if hasTag(&c.Quote, "invoice") {
			return true
		}
	}
	return false
}

func hasTag(ev *nip01.Event, name string) bool {
	if ev == nil {
		return false
	}
	for _, t := range ev.Tags {
		if len(t) > 0 && t[0] == name {
			return true
		}
	}
	return false
}
