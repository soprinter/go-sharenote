package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/snp01"
	"github.com/soprinter/go-sharenote/v3/snp03"
	"github.com/soprinter/go-sharenote/v3/snp04"
	"github.com/soprinter/go-sharenote/v3/snp05"
	"github.com/soprinter/go-sharenote/v3/snp06"
	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp08"
	"github.com/soprinter/go-sharenote/v3/snp09"
)

// extraCase is one cross-SDK case of scripts/parity/extra.json; Kind selects the fields used.
type extraCase struct {
	Case       string        `json:"case"`
	Kind       string        `json:"kind"`
	Hex        string        `json:"hex"`
	Event      *nip01.Event  `json:"event"`
	URL        string        `json:"url"`
	Header     []string      `json:"header"`
	Closes     *uint64       `json:"closes"`
	FirstSeen  uint64        `json:"first_seen"`
	Published  uint64        `json:"published"`
	Orders     []nip01.Event `json:"orders"`
	Deliveries []struct {
		Order  int    `json:"order"`
		Record string `json:"record"`
	} `json:"deliveries"`
	Rumor        *nip01.Event    `json:"rumor"`
	Rig          json.RawMessage `json:"rig"`
	Steps        json.RawMessage `json:"steps"`
	HRP          string          `json:"hrp"`
	Network      string          `json:"network"`
	OwedMsat     int64           `json:"owed_msat"`
	PriceHeader  string          `json:"price_header"`
	Bits         uint32          `json:"bits"`
	ZBit         string          `json:"zbit"`
	TemplateTime uint32          `json:"template_time"`
	Time         uint32          `json:"time"`
	Origin       string          `json:"origin"`
	Target       string          `json:"target"`
	E0           int64           `json:"e0"`
	Period       int64           `json:"period"`
	JSON         string          `json:"json"`
	Announcement *nip01.Event    `json:"announcement"`
	Deletions    []nip01.Event   `json:"deletions"`
	Now          uint64          `json:"now"`
	Quote        *nip01.Event    `json:"quote"`
	Order        *nip01.Event    `json:"order"`
	Margin       int64           `json:"margin"`
	PaidBefore   bool            `json:"paid_before"`
	Receipt      *nip01.Event    `json:"receipt"`
	Offer        *nip01.Event    `json:"offer"`
	Notes        []string        `json:"notes"`
	Auth         string          `json:"auth"`
	Method       string          `json:"method"`
	Body         *string         `json:"body"`
	Address      string          `json:"address"`
	Events       []nip01.Event   `json:"events"`
	Payment      [2]string       `json:"payment"`
	Templates    json.RawMessage `json:"templates"`
	Submissions  json.RawMessage `json:"submissions"`
}

// callerProofOK reports whether the notes share one identity and auth is a valid Sharenote-Auth for that identity
// on the call (SNP-09 §Caller proof).
func callerProofOK(c extraCase) bool {
	if len(c.Notes) == 0 {
		return false
	}
	raws := make([][]byte, len(c.Notes))
	var id string
	for i, h := range c.Notes {
		raw, err := unhex(h)
		if err != nil {
			return false
		}
		r, err := snp01.ParseRecord(raw)
		if err != nil {
			return false
		}
		if i > 0 && hex.EncodeToString(r.Identity[:]) != id {
			return false
		}
		id, raws[i] = hex.EncodeToString(r.Identity[:]), raw
	}
	req := snp09.AuthRequest{Origin: c.Origin, Target: c.Target, Method: c.Method}
	if c.Body != nil {
		b, err := unhex(*c.Body)
		if err != nil {
			return false
		}
		req.Body = b
	}
	signer, err := snp09.VerifyAuth(c.Auth, req, raws, time.Unix(int64(c.Now), 0))
	return err == nil && signer == id
}

func extraFile(b []byte) (obj, error) {
	var v struct {
		Cases []extraCase `json:"cases"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	var out []any
	for _, c := range v.Cases {
		res, err := extraCaseOut(c)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", c.Case, err)
		}
		res["case"], res["kind"] = c.Case, c.Kind
		out = append(out, res)
	}
	return obj{"cases": out}, nil
}

func extraCaseOut(c extraCase) (obj, error) {
	switch c.Kind {
	case "record":
		raw, err := unhex(c.Hex)
		if err != nil {
			return nil, err
		}
		vd, check, _ := verdict(raw)
		return obj{"verdict": vd, "check": check}, nil
	case "readback":
		t, ok := new(big.Int).SetString(c.Target, 16)
		if !ok {
			return nil, fmt.Errorf("target %q", c.Target)
		}
		z, err := snp01.FromTarget(t)
		if err != nil {
			return obj{"zbit": nil}, nil
		}
		return obj{"zbit": z.String()}, nil
	case "note_event":
		vd, check := eventVerdict(c.Event)
		return obj{"verdict": vd, "check": check}, nil
	case "origin":
		o, err := snp09.Origin(c.URL)
		if err != nil {
			return obj{"origin": nil}, nil
		}
		return obj{"origin": o}, nil
	case "price":
		o, err := snp09.ParsePrice(c.Header...)
		if err != nil {
			return obj{"valid": false}, nil
		}
		res := priceOut(o)
		res["header"] = o.String()
		res["mcp"] = snp09.NewMCPError("https://api.example", &o, "").Data.Prices
		return res, nil
	case "offer":
		_, err := snp04.ParseOffer(c.Event)
		return obj{"valid": err == nil}, nil
	case "ask":
		_, err := snp08.ParseAsk(c.Rumor)
		return obj{"valid": err == nil}, nil
	case "report":
		_, err := snp08.ParseReport(c.Rumor)
		return obj{"valid": err == nil}, nil
	case "receipt":
		o, err := snp04.ParseOffer(c.Offer)
		if err != nil {
			return nil, err
		}
		_, err = snp05.ParseReceipt(c.Receipt, o)
		var me *snp05.MalformedError
		if err != nil && !errors.As(err, &me) {
			return nil, err
		}
		return obj{"malformed": err != nil}, nil
	case "caller_proof":
		return obj{"ok": callerProofOK(c)}, nil
	case "provider":
		_, err := snp03.ParseProvider(c.Event)
		return obj{"valid": err == nil}, nil
	case "nsp":
		_, err := snp03.ParseNSP(c.Event)
		return obj{"valid": err == nil}, nil
	case "pay":
		_, err := snp03.ParsePay(c.Event)
		return obj{"valid": err == nil}, nil
	case "withdrawal":
		return withdrawalOut(c.Announcement, c.Deletions, c.Now), nil
	case "deletion":
		w, err := snp03.ParseWithdrawal(c.Event)
		if err != nil {
			return obj{"valid": false, "addresses": nil}, nil
		}
		addrs := []string{}
		for _, a := range w.Addresses {
			addrs = append(addrs, a.String())
		}
		return obj{"valid": true, "addresses": addrs}, nil
	case "counts_for_reward":
		return obj{"counts": snp04.CountsForReward(&snp04.Offer{Closes: c.Closes}, c.FirstSeen, c.Published)}, nil
	case "delivery":
		recv := &snp06.MemoryReceived{}
		checkers := make([]*snp06.Checker, len(c.Orders))
		for i := range c.Orders {
			o, err := snp06.ParseOrder(&c.Orders[i])
			if err != nil {
				return nil, err
			}
			ch, err := snp06.NewChecker(&o, recv, nil)
			if err != nil {
				return nil, err
			}
			checkers[i] = ch
		}
		checks := []any{}
		for _, d := range c.Deliveries {
			check, _, err := deliveryCheck(checkers[d.Order], d.Record)
			if err != nil {
				return nil, err
			}
			checks = append(checks, check)
		}
		return obj{"checks": checks}, nil
	case "order_decision":
		t, err := termsOf(c.Announcement)
		if err != nil {
			return nil, err
		}
		d, _ := snp03.ParseProvider(c.Announcement)
		cfg := snp06.Config{PubKey: c.Announcement.PubKey, Services: map[string]snp06.Terms{d.D: t}}
		dec := snp06.Decide(&cfg, false, c.Rumor, int64(c.Now), 0)
		return obj{"action": actions[dec.Action], "reason": reasonOut(dec.Reason)}, nil
	case "order_quote":
		t, err := termsOf(c.Announcement)
		if err != nil {
			return nil, err
		}
		o, err := snp06.ParseOrder(c.Order)
		if err != nil {
			return nil, err
		}
		_, qerr := snp06.CheckQuote(c.Quote, &o, t, int64(c.Now), c.Margin, c.Network, c.PaidBefore)
		if errors.Is(qerr, snp06.ErrTermsVersion) {
			return nil, qerr
		}
		return quoteOut(qerr), nil
	case "order_status":
		_, err := snp06.ParseStatus(c.Rumor)
		return obj{"valid": err == nil}, nil
	case "status":
		_, err := snp08.ParseStatus(c.Rumor)
		return obj{"valid": err == nil}, nil
	case "report_request":
		_, err := snp08.ParseReportRequest(c.Rumor, 0)
		return obj{"valid": err == nil || errors.Is(err, snp08.ErrRequestExpired)}, nil
	case "rig":
		var v rigFile
		if err := json.Unmarshal(c.Rig, &v.Rig); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(c.Steps, &v.Steps); err != nil {
			return nil, err
		}
		steps, err := runRig(v)
		if err != nil {
			return nil, err
		}
		return obj{"steps": steps}, nil
	case "invoice":
		msat, ok := snp05.HRPMsat(c.HRP, c.Network)
		return obj{"pay": ok && msat != nil && msat.IsInt64() && msat.Int64() == c.OwedMsat}, nil
	case "block_zbit":
		out := obj{"max": nil, "clamped": nil}
		if m, err := snp07.MaxZBitForBits(c.Bits); err == nil {
			out["max"] = m.String()
		}
		z, err := snp01.ParseZBit(c.ZBit)
		if err != nil {
			return nil, err
		}
		if cl, err := snp07.ClampZBit(z, c.Bits); err == nil {
			out["clamped"] = cl.String()
		}
		return out, nil
	case "versions":
		a, err := snp03.ParseAddress(c.Address)
		if err != nil {
			return nil, err
		}
		var newest any
		if ev, ok := snp03.Newest(c.Events, a); ok {
			newest = ev.ID
		}
		_, err = snp03.Current(c.Events, a)
		return obj{"newest": newest, "valid": err == nil}, nil
	case "min_due":
		p, err := snp03.ParsePay(c.Announcement)
		if err != nil {
			return nil, err
		}
		amount, ok := new(big.Int).SetString(c.Payment[0], 10)
		if !ok {
			return nil, fmt.Errorf("payment amount %q", c.Payment[0])
		}
		return obj{"due": p.Due(amount, c.Payment[1]).String()}, nil
	case "submissions":
		var v nspVectors
		if err := json.Unmarshal(c.Templates, &v.Templates); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(c.Submissions, &v.Submissions); err != nil {
			return nil, err
		}
		out, err := nspOutcomes(v)
		if err != nil {
			return nil, err
		}
		return obj{"submissions": out}, nil
	case "time_roll":
		t := snp07.Template{Time: c.TemplateTime}
		return obj{"in_range": t.CheckTime(c.Time) == nil}, nil
	case "epochs":
		e := &snp09.Epochs{Schedule: snp09.Schedule{E0: c.E0, Period: c.Period}}
		if e.Validate() != nil {
			return obj{"valid": false, "steps": []any{}}, nil
		}
		var steps []epochStep
		if err := json.Unmarshal(c.Steps, &steps); err != nil {
			return nil, err
		}
		for i, st := range steps {
			if (st.Now == nil) == (st.Recover == nil) {
				return nil, fmt.Errorf("step %d: exactly one of now and recover", i)
			}
		}
		return obj{"valid": true, "steps": runEpochs(e, steps)}, nil
	case "mcp_error":
		out := mcpErrorOut(c.Case, []byte(c.JSON))
		delete(out, "case")
		return out, nil
	case "unpaid":
		o, err := snp09.ParsePrice(c.PriceHeader)
		if err != nil {
			return nil, err
		}
		ver := &snp09.Verifier{Origin: c.Origin, Spent: &snp09.MemorySpentSet{}}
		res, err := payOutcome(ver, &o, o.Epoch, nil)
		if err != nil {
			return nil, err
		}
		delete(res, "check")
		return res, nil
	}
	return nil, fmt.Errorf("unknown kind %q", c.Kind)
}
