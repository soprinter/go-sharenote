package snp05

import (
	"bytes"
	"math/big"
	"sort"

	"github.com/soprinter/go-sharenote/v2/snp01"
	"github.com/soprinter/go-sharenote/v2/snp04"
)

// AmountsFollowWeights reports, for part r of per_note offer o, whether the cap binds and, when it does not, whether
// every pay amount follows from its weight alone (SNP-05 §Auditing): the cap does not bind when cap_applied plus rate
// times the part's total weight is at most cap·W, and each amount is then ⌊rate·weight / W⌋. When the cap binds,
// the amounts need the notes in list order and ok is true.
func AmountsFollowWeights(o *snp04.Offer, r *Receipt) (binds, ok bool) {
	rate, cp, w := o.Pricing.Rate, o.Pricing.Cap, o.W()
	sum := new(big.Int)
	for _, p := range r.Pays {
		sum.Add(sum, p.Weight)
	}
	total := new(big.Int).Add(r.CapApplied, new(big.Int).Mul(rate, sum))
	if total.Cmp(new(big.Int).Mul(cp, w)) > 0 {
		return true, true
	}
	for _, p := range r.Pays {
		if p.Amount.Cmp(new(big.Int).Quo(new(big.Int).Mul(rate, p.Weight), w)) != 0 {
			return false, false
		}
	}
	return false, true
}

// PartSpent is the units part r spent, from its pay weights: snp04.Spent from its cap_applied.
func PartSpent(o *snp04.Offer, r *Receipt) *big.Int {
	sum := new(big.Int)
	for _, p := range r.Pays {
		sum.Add(sum, p.Weight)
	}
	return snp04.Spent(o.Pricing.Rate, o.Pricing.Cap, o.W(), r.CapApplied, sum)
}

// AuditPeriod audits the parts an auditor holds of one period of per_note offer o (well-formed, by ParseReceipt)
// against the notes it found, and returns one report per part, in part order (parts sharing an index are audited
// each; Equivocates names such a pair). Findings:
//   - amounts that do not follow from the weights where the cap does not bind (no notes needed);
//   - cap_applied not 0 on part 1, or not the previous part's plus the units it spent (no notes needed);
//   - a key listed twice in the period's parts; a listed note found that does not answer the offer;
//   - when every listed note of a part is found with its created_at: a note outside the period, out of
//     (created_at, H) order, or not after every note an earlier part listed (FalseOrder); weights and tie-breakers
//     differing from the notes (FalsePay); amounts differing from the notes in list order (FalseAmounts);
//   - a listed note found nowhere, or without a created_at: unverified;
//   - with a final part held, a note the auditor minted on the issuer's stratum (Found.Minted), answering the offer,
//     inside the period and listed by no part: an omission, in its minter's word.
func AuditPeriod(o *snp04.Offer, parts []*Receipt, found []Found) []*Report {
	ps := append([]*Receipt{}, parts...)
	sort.SliceStable(ps, func(i, j int) bool { return ps[i].Part < ps[j].Part })
	pool := map[snp01.Key]pooledNote{}
	for _, f := range found {
		var n snp01.Note
		if snp01.Hash(&n, f.Record) != nil {
			continue
		}
		k := n.Key()
		if prev, ok := pool[k]; ok && prev.answers {
			if prev.createdAt == nil {
				prev.createdAt = f.CreatedAt
			}
			prev.minted = prev.minted || f.Minted
			pool[k] = prev
			continue
		}
		v, err := snp04.Answer(o, f.Record, f.ViaEvent)
		if err == nil {
			n = v
		}
		pool[k] = pooledNote{note: n, answers: err == nil, createdAt: f.CreatedAt, minted: f.Minted}
	}
	reports := make([]*Report, len(ps))
	listedIn := map[snp01.Key]int{}
	var prevLast *Listed // the last note, in list order, of the parts before the current index
	final := false
	for i, r := range ps {
		rep := &Report{}
		reports[i] = rep
		add := func(k FindingKind, key snp01.Key) { rep.Findings = append(rep.Findings, Finding{Kind: k, Key: key}) }
		final = final || r.Final
		if _, ok := AmountsFollowWeights(o, r); !ok {
			add(FalseAmounts, snp01.Key{})
		}
		switch {
		case r.Part == 1 && r.CapApplied.Sign() != 0:
			add(FalseCap, snp01.Key{})
		case i > 0 && ps[i-1].Part == r.Part-1:
			want := new(big.Int).Add(ps[i-1].CapApplied, PartSpent(o, ps[i-1]))
			if want.Cmp(r.CapApplied) != 0 {
				add(FalseCap, snp01.Key{})
			}
		}
		listed := map[snp01.Key]bool{}
		var notes []Listed
		complete := true
		for _, k := range r.Notes {
			if listed[k] || listedIn[k] != 0 && listedIn[k] != int(r.Part) {
				add(FalseNotes, k)
			}
			listed[k] = true
			listedIn[k] = int(r.Part)
			p, ok := pool[k]
			switch {
			case !ok || p.answers && p.createdAt == nil:
				complete = false
				add(Unverified, k)
			case !p.answers:
				complete = false
				add(FalseNotes, k)
			default:
				notes = append(notes, Listed{Note: p.note, CreatedAt: *p.createdAt})
			}
		}
		if complete && len(notes) > 0 {
			ordered := true
			for j := range notes {
				n := &notes[j]
				if n.CreatedAt < r.Period.Start || n.CreatedAt >= r.Period.End ||
					j > 0 && !Before(&notes[j-1], n) || j == 0 && prevLast != nil && !Before(prevLast, n) {
					ordered = false
				}
			}
			if !ordered {
				add(FalseOrder, snp01.Key{})
			}
			if !partPaysMatch(r, notes) {
				add(FalsePay, snp01.Key{})
			} else if !partAmountsMatch(o, r, notes) {
				add(FalseAmounts, snp01.Key{})
			}
		}
		if len(notes) > 0 {
			last := notes[len(notes)-1]
			if prevLast == nil || Before(prevLast, &last) {
				prevLast = &last
			}
		}
	}
	if final && len(reports) > 0 {
		keys := make([]snp01.Key, 0, len(pool))
		for k := range pool {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
		last := reports[len(reports)-1]
		for _, k := range keys {
			p := pool[k]
			if p.answers && p.minted && listedIn[k] == 0 && p.createdAt != nil &&
				*p.createdAt >= ps[0].Period.Start && *p.createdAt < ps[0].Period.End {
				last.Findings = append(last.Findings, Finding{Kind: Omission, Key: k})
			}
		}
	}
	return reports
}

type pooledNote struct {
	note      snp01.Note
	answers   bool
	createdAt *uint64
	minted    bool
}

// partPaysMatch recomputes weight and smallest H per identity over a part's notes and compares them with its pay
// tags, both ways.
func partPaysMatch(r *Receipt, notes []Listed) bool {
	type acc struct {
		w    *big.Int
		minH [32]byte
	}
	per := map[[32]byte]*acc{}
	for _, l := range notes {
		a, ok := per[l.Note.Identity]
		if !ok {
			a = &acc{w: new(big.Int), minH: l.Note.H}
			per[l.Note.Identity] = a
		}
		a.w.Add(a.w, l.Note.Weight())
		if bytes.Compare(l.Note.H[:], a.minH[:]) < 0 {
			a.minH = l.Note.H
		}
	}
	if len(per) != len(r.Pays) {
		return false
	}
	for _, p := range r.Pays {
		a, ok := per[p.Identity]
		if !ok || a.w.Cmp(p.Weight) != 0 || a.minH != p.MinH {
			return false
		}
	}
	return true
}

// partAmountsMatch recomputes the part's amounts from its notes in list order (the receipt's n order).
func partAmountsMatch(o *snp04.Offer, r *Receipt, notes []Listed) bool {
	dues := make([]snp04.Due, len(notes))
	for i, l := range notes {
		dues[i] = snp04.Due{Identity: l.Note.Identity, Weight: l.Note.Weight()}
	}
	owed, _ := snp04.PartAmounts(o.Pricing.Rate, o.Pricing.Cap, o.W(), r.CapApplied, dues)
	for _, ow := range owed {
		p, ok := r.PayOf(ow.Identity)
		if !ok || p.Amount.Cmp(ow.Amount) != 0 {
			return false
		}
	}
	return true
}
