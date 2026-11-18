package snp05

import (
	"bytes"
	"math/big"
	"sort"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/snp01"
	"github.com/soprinter/go-sharenote/v3/snp04"
)

// FindingKind is one outcome of an audit (SNP-05 §Auditing), named as the vectors name it.
type FindingKind string

// The audit findings.
const (
	FalseReward  FindingKind = "provably false: reward"      // reward differs from the offer's
	FalseAmounts FindingKind = "provably false: amounts"     // pay amounts do not follow from the receipt's weights (or a part's notes in list order)
	FalseCap     FindingKind = "provably false: cap_applied" // a part's cap_applied does not follow from the part before it
	FalseOrder   FindingKind = "provably false: order"       // a part lists a note outside its period, out of order, or before an earlier part's
	FalseNotes   FindingKind = "provably false: notes"       // a listed note does not answer the offer, or a key is listed twice
	FalsePay     FindingKind = "provably false: pay"         // pay weights or tie-breakers differ from the listed notes
	Unverified   FindingKind = "unverified"                  // a listed note is found nowhere
	Omission     FindingKind = "omission"                    // a note that answers the offer, on its relays before the cutoff, is not listed
	Late         FindingKind = "late"                        // a note that answers the offer, not known on its relays before the cutoff, is not listed
	Consistent   FindingKind = "consistent"                  // no finding
	Equivocation FindingKind = "equivocated"                 // see Equivocates
)

// Finding is one audit outcome; Key names the note for Omission, Late, FalseNotes and Unverified.
type Finding struct {
	Kind FindingKind
	Key  snp01.Key
}

// ProvablyFalse reports whether the finding proves the receipt false.
func (f Finding) ProvablyFalse() bool {
	switch f.Kind {
	case FalseReward, FalseAmounts, FalseNotes, FalsePay, FalseCap, FalseOrder:
		return true
	default:
		return false
	}
}

// Report is the outcome of an audit.
type Report struct{ Findings []Finding }

// Consistent reports whether the audit found nothing.
func (r *Report) Consistent() bool { return len(r.Findings) == 0 }

// ProvablyFalse reports whether any finding proves the receipt false.
func (r *Report) ProvablyFalse() bool {
	for _, f := range r.Findings {
		if f.ProvablyFalse() {
			return true
		}
	}
	return false
}

// Kinds returns the distinct finding kinds, sorted; ["consistent"] when there is none.
func (r *Report) Kinds() []string {
	if len(r.Findings) == 0 {
		return []string{string(Consistent)}
	}
	seen := map[string]bool{}
	var out []string
	for _, f := range r.Findings {
		if !seen[string(f.Kind)] {
			seen[string(f.Kind)] = true
			out = append(out, string(f.Kind))
		}
	}
	sort.Strings(out)
	return out
}

// Omitted returns the keys of the omitted notes.
func (r *Report) Omitted() []snp01.Key { return r.keys(Omission) }

// Late returns the keys of the late notes: left out, and not known on the offer's relays before the cutoff.
func (r *Report) Late() []snp01.Key { return r.keys(Late) }

func (r *Report) keys(kind FindingKind) []snp01.Key {
	var out []snp01.Key
	for _, f := range r.Findings {
		if f.Kind == kind {
			out = append(out, f.Key)
		}
	}
	return out
}

// Found is a note an auditor holds — from the offer's relays or from a worker — with, for an offer with via, the event
// it is bound to, and Shown: the earliest time, Unix seconds, the auditor knows it was on one of the offer's relays (a
// relay's OK when it was published there, or a fetch from there); nil when it does not know. For a per_note offer,
// CreatedAt is the created_at of the kind:1723 event the issuer published the note in (nil when unknown), and Minted
// is the auditor's own claim, as the note's minter, that it mined it on the issuer's stratum.
type Found struct {
	Record    []byte
	ViaEvent  *nip01.Event
	Shown     *uint64
	CreatedAt *uint64
	Minted    bool
}

type pooled struct {
	note    snp01.Note
	answers bool
	shown   *uint64 // the earliest of the note's known times
}

// Audit checks receipt r of offer o against the notes the auditor found, and returns every finding:
//   - amounts recomputed from the receipt's own reward, weights and tie-breakers must equal its pay amounts;
//   - its reward must equal the offer's;
//   - no key may be listed twice, and every listed note found must answer the offer;
//   - when every listed note is found, the weights and smallest H recomputed per identity must equal the pay tags;
//     a listed note found nowhere leaves the receipt unverified instead;
//   - each found note that answers the offer and is not listed is an omission when shown on the offer's relays before
//     the receipt's Cutoff, else late: no auditor can know when the issuer first saw it.
//
// An auditor holding several receipts of the offer audits each with AuditAt at their LatestCutoff.
func Audit(o *snp04.Offer, r *Receipt, found []Found) *Report {
	return AuditAt(o, r, found, Cutoff(o, r))
}

// AuditAt is Audit with omissions and late notes judged against cutoff instead of the receipt's own Cutoff.
func AuditAt(o *snp04.Offer, r *Receipt, found []Found, cutoff uint64) *Report {
	rep := &Report{}
	add := func(k FindingKind, key snp01.Key) { rep.Findings = append(rep.Findings, Finding{Kind: k, Key: key}) }
	if r.Reward == nil || o.Reward == nil || r.Reward.Amount.Cmp(o.Reward.Amount) != 0 || r.Reward.Unit != o.Reward.Unit {
		add(FalseReward, snp01.Key{})
	}
	if !amountsFollow(r) {
		add(FalseAmounts, snp01.Key{})
	}
	listed := map[snp01.Key]bool{}
	for _, k := range r.Notes {
		if listed[k] {
			add(FalseNotes, k)
		}
		listed[k] = true
	}
	pool := map[snp01.Key]pooled{}
	for _, f := range found {
		var n snp01.Note
		if snp01.Hash(&n, f.Record) != nil {
			continue // not a canonical record: it has no key
		}
		_, err := snp04.Answer(o, f.Record, f.ViaEvent)
		k := n.Key()
		prev, ok := pool[k]
		shown := earliest(prev.shown, f.Shown)
		if ok && prev.answers {
			pool[k] = pooled{note: prev.note, answers: true, shown: shown}
			continue
		}
		pool[k] = pooled{note: n, answers: err == nil, shown: shown}
	}
	missing := false
	for _, k := range sortedKeys(listed) {
		p, ok := pool[k]
		switch {
		case !ok:
			missing = true
			add(Unverified, k)
		case !p.answers:
			add(FalseNotes, k)
		}
	}
	if !missing && !paysMatch(r, listed, pool) {
		add(FalsePay, snp01.Key{})
	}
	keys := make([]snp01.Key, 0, len(pool))
	for k := range pool {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
	for _, k := range keys {
		p := pool[k]
		switch {
		case !p.answers || listed[k]:
		case p.shown != nil && *p.shown < cutoff:
			add(Omission, k)
		default:
			add(Late, k)
		}
	}
	return rep
}

func earliest(a, b *uint64) *uint64 {
	if a == nil || b != nil && *b < *a {
		return b
	}
	return a
}

// amountsFollow recomputes the split of the receipt's reward over its own weights and min H.
func amountsFollow(r *Receipt) bool {
	rs := make([]snp01.Recipient, len(r.Pays))
	for i, p := range r.Pays {
		rs[i] = snp01.Recipient{Weight: p.Weight, MinH: p.MinH}
	}
	if r.Reward == nil {
		return false
	}
	want, err := snp01.Split(r.Reward.Amount, rs)
	if err != nil {
		return false
	}
	for i, p := range r.Pays {
		if p.Amount.Cmp(want[i]) != 0 {
			return false
		}
	}
	return true
}

// paysMatch recomputes weight and min H per identity over the listed notes and compares them with the pay tags,
// both ways: every identity with a listed note has its pay tag and every pay tag has listed notes.
func paysMatch(r *Receipt, listed map[snp01.Key]bool, pool map[snp01.Key]pooled) bool {
	type acc struct {
		w    *big.Int
		minH [32]byte
	}
	per := map[[32]byte]*acc{}
	for k := range listed {
		n := pool[k].note
		a, ok := per[n.Identity]
		if !ok {
			a = &acc{w: new(big.Int), minH: n.H}
			per[n.Identity] = a
		}
		a.w.Add(a.w, n.ZBit.Weight())
		if bytes.Compare(n.H[:], a.minH[:]) < 0 {
			a.minH = n.H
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
