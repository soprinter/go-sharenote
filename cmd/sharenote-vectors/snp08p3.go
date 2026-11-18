package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"

	"github.com/ohstr/nmilat/nip01"

	"github.com/soprinter/go-sharenote/v3/snp01"
	"github.com/soprinter/go-sharenote/v3/snp08"
	"github.com/soprinter/go-sharenote/v3/types"
)

// p3SNP08 computes the kinds of snp08-reports.json and snp08-asks.json; ok is false for another kind.
func p3SNP08(c *p3Case) (obj, bool, error) {
	o, err := p3SNP08Outcome(c)
	if errors.Is(err, errNotLegacy) {
		return nil, false, nil
	}
	return o, true, err
}

func scopeOf(s string) (snp08.Scope, error) {
	switch s {
	case "owner":
		return snp08.ScopeOwner, nil
	case "guest":
		return snp08.ScopeGuest, nil
	}
	return 0, fmt.Errorf("scope %q", s)
}

func orNil[T comparable](v T) any {
	var zero T
	if v == zero {
		return nil
	}
	return v
}

func p3SNP08Outcome(c *p3Case) (obj, error) {
	switch c.Kind {
	case "report":
		scope, err := scopeOf(c.Scope)
		if err != nil {
			return nil, err
		}
		rp, err := snp08.ParseReport(c.Rumor, scope)
		if err != nil {
			return obj{"valid": false, "state": nil, "work": nil, "workers": nil, "balances": nil, "found": nil, "skipped": nil}, nil
		}
		workers, balances, found, skipped := []any{}, []any{}, []any{}, []any{}
		for _, w := range rp.Workers {
			workers = append(workers, w.Name)
		}
		for _, b := range rp.Balances {
			flags := []any{}
			for _, f := range b.Flags {
				flags = append(flags, string(f))
			}
			balances = append(balances, []any{b.Offer, snp08.UnitName(b.Unit), string(b.Chain), b.Earned.String(), b.Paid.String(), b.Unpaid.String(), flags})
		}
		for _, f := range rp.Found {
			fb := []any{string(f.Chain), f.Hash, string(f.State)}
			if f.Reason != "" {
				fb = append(fb, f.Reason)
			}
			found = append(found, fb)
		}
		for _, t := range rp.Skipped {
			skipped = append(skipped, t[0])
		}
		return obj{"valid": true, "state": orNil(string(rp.State)), "work": orNil(string(rp.Work)), "workers": workers,
			"balances": balances, "found": found, "skipped": skipped}, nil
	case "report_request":
		return obj{"answer": requestAnswer(c.Rumor, c.Now)}, nil
	case "ask":
		_, err := snp08.ParseAsk(c.Rumor)
		return obj{"valid": err == nil}, nil
	case "ask_status":
		// The SNP-08 status as an owner's client reads it (P3R3-PAR-04): its fields, or not valid.
		p, err := snp08.ParseStatus(c.Rumor)
		if err != nil {
			return obj{"valid": false}, nil
		}
		st := statusOut(p.Status)
		if p.ProgressNotes > 0 {
			st["progress"] = []any{p.ProgressNotes, p.ProgressZ}
		}
		return obj{"valid": true, "status": st}, nil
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
	case "authorize":
		owners := map[string]int{}
		for _, k := range c.Owners {
			owners[k] = 1
		}
		guests := map[string]bool{}
		for _, k := range c.Guests {
			guests[k] = true
		}
		scope, ok := snp08.Authorize(&snp08.Config{Owners: owners}, c.Rumor, func(k string) bool { return guests[k] })
		if !ok {
			return obj{"from": nil}, nil
		}
		return obj{"from": scope.String()}, nil
	case "interval":
		scope, err := scopeOf(c.Scope)
		if err != nil {
			return nil, err
		}
		return obj{"interval": snp08.Interval(c.Every, scope, c.Own)}, nil
	case "subscriptions":
		return subscriptionsOut(c)
	case "rig_report":
		scope, err := scopeOf(c.Scope)
		if err != nil {
			return nil, err
		}
		v, err := rigView(c.Rig)
		if err != nil {
			return nil, err
		}
		rp, err := v.Report(c.E, c.Requester, scope)
		if err != nil {
			return nil, err
		}
		rs, err := rp.Rumors(c.Requester, 0, 0)
		if err != nil {
			return nil, err
		}
		tags := []any{}
		for _, t := range rs[0].Tags {
			tags = append(tags, strs(t))
		}
		return obj{"tags": tags}, nil
	case "report_split":
		scope, err := scopeOf(c.Scope)
		if err != nil {
			return nil, err
		}
		v, err := rigView(c.Rig)
		if err != nil {
			return nil, err
		}
		rp, err := v.Report(c.E, c.Requester, scope)
		if err != nil {
			return nil, err
		}
		rs, err := rp.Rumors(c.Requester, 0, *c.MaxBytes)
		if errors.Is(err, snp08.ErrReportItemSize) {
			return obj{"error": "report-item-size", "parts": nil}, nil
		} else if err != nil {
			return nil, err
		}
		parts := []any{}
		for _, r := range rs {
			items := []any{}
			for _, t := range r.Tags {
				switch t[0] {
				case "worker":
					items = append(items, t[1])
				case "found":
					items = append(items, t[2])
				}
			}
			parts = append(parts, items)
		}
		return obj{"error": nil, "parts": parts}, nil
	case "found":
		_, err := snp08.VerifyFound(c.Event, types.Default())
		return obj{"valid": err == nil, "error": orNil(snp08.FoundErrorCode(err))}, nil
	}
	return nil, errNotLegacy
}

func subscriptionsOut(c *p3Case) (obj, error) {
	var steps []struct {
		Op       string           `json:"op"`
		Rumor    *nip01.Event     `json:"rumor"`
		Scope    string           `json:"scope"`
		Now      int64            `json:"now"`
		LastSeen map[string]int64 `json:"last_seen"`
	}
	if err := json.Unmarshal(c.Steps, &steps); err != nil {
		return nil, err
	}
	s := snp08.Subscriptions{GuestEvery: c.GuestEvery}
	results := []any{}
	for _, st := range steps {
		switch st.Op {
		case "add":
			q, err := snp08.ParseReportRequest(st.Rumor, st.Now)
			if err != nil {
				return nil, err
			}
			scope, err := scopeOf(st.Scope)
			if err != nil {
				return nil, err
			}
			results = append(results, s.Add(q, scope, st.Now))
		case "due":
			keys := []any{}
			for _, d := range s.Due(st.Now, func(k string) int64 {
				if v, ok := st.LastSeen[k]; ok {
					return v
				}
				return -1
			}) {
				keys = append(keys, d.Request.From)
			}
			results = append(results, keys)
		default:
			return nil, fmt.Errorf("op %q", st.Op)
		}
	}
	return obj{"results": results}, nil
}

// rigView decodes a rig_report case's rig: its state and work, the running ask, the queue, workers (identity, name,
// algorithm, rate, last_share and the optional since, shares, reject, diff), balances by identity (the balance tag's
// elements after its name) and found blocks with their identities.
func rigView(raw json.RawMessage) (*snp08.RigView, error) {
	var in struct {
		State    string `json:"state"`
		Since    int64  `json:"since"`
		Work     string `json:"work"`
		AskOwner string `json:"ask_owner"`
		AskD     string `json:"ask_d"`
		Queue    int    `json:"queue"`
		Workers  []struct {
			Identity  string               `json:"identity"`
			Name      string               `json:"name"`
			Algorithm string               `json:"algorithm"`
			Rate      string               `json:"rate"`
			LastShare int64                `json:"last_share"`
			Since     int64                `json:"since"`
			Shares    []uint64             `json:"shares"`
			Reject    [][2]json.RawMessage `json:"reject"`
			Diff      string               `json:"diff"`
		} `json:"workers"`
		Balances map[string][][]string `json:"balances"`
		Found    []struct {
			Identities []string `json:"identities"`
			Chain      string   `json:"chain"`
			Hash       string   `json:"hash"`
			State      string   `json:"state"`
			Reason     string   `json:"reason"`
		} `json:"found"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, err
	}
	v := &snp08.RigView{State: snp08.RigState(in.State), Since: in.Since, Work: snp08.Work(in.Work), AskOwner: in.AskOwner, AskD: in.AskD,
		Queue: in.Queue, Balances: map[string][]snp08.Balance{}}
	for _, w := range in.Workers {
		rate, err := bigOf(w.Rate)
		if err != nil {
			return nil, err
		}
		rw := snp08.RigWorker{Identity: w.Identity, Worker: snp08.Worker{Name: w.Name, Algorithm: w.Algorithm, Rate: rate, LastShare: w.LastShare, Since: w.Since}}
		if len(w.Shares) == 3 {
			rw.Shares = &snp08.Shares{Accepted: w.Shares[0], Rejected: w.Shares[1], Stale: w.Shares[2]}
		}
		for _, r := range w.Reject {
			var rj snp08.Reject
			if err := errors.Join(json.Unmarshal(r[0], &rj.Reason), json.Unmarshal(r[1], &rj.Count)); err != nil {
				return nil, err
			}
			rw.Rejects = append(rw.Rejects, rj)
		}
		if w.Diff != "" {
			z, err := snp01.ParseZBit(w.Diff)
			if err != nil {
				return nil, err
			}
			rw.Diff = &z
		}
		v.Workers = append(v.Workers, rw)
	}
	for id, bs := range in.Balances {
		for _, t := range bs {
			if len(t) < 6 {
				return nil, fmt.Errorf("balance %v", t)
			}
			unit, ok := snp08.ParseUnitName(t[1])
			if !ok {
				return nil, fmt.Errorf("balance %v", t)
			}
			b := snp08.Balance{Offer: t[0], Unit: unit, Chain: types.ChainID(t[2])}
			for i, p := range []**big.Int{&b.Earned, &b.Paid, &b.Unpaid} {
				var err error
				if *p, err = bigOf(t[3+i]); err != nil {
					return nil, err
				}
			}
			for _, f := range t[6:] {
				b.Flags = append(b.Flags, snp08.Flag(f))
			}
			v.Balances[id] = append(v.Balances[id], b)
		}
	}
	for _, f := range in.Found {
		v.Found = append(v.Found, snp08.RigFound{FoundBlock: snp08.FoundBlock{Chain: types.ChainID(f.Chain), Hash: f.Hash,
			State: snp08.BlockState(f.State), Reason: f.Reason}, Identities: f.Identities})
	}
	return v, nil
}
