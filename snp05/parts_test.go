package snp05

import (
	"context"
	"encoding/hex"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/snp01"
	"github.com/soprinter/go-sharenote/v3/snp04"
)

const created = 1731000000

// perNoteOffer is a signed per_note offer: 8z00 sha256d notes, rate 1000 msat, cap cp msat per hourly period.
func perNoteOffer(t testing.TB, cp string) (*snp04.Offer, nip01.Event) {
	t.Helper()
	rig := pubOf(0x919)
	ev := nip01.Event{Kind: snp04.KindOffer, CreatedAt: created, Tags: [][]string{
		{"g", "sha256d"}, {"z", "8z00"}, {"pricing", "per_note", "1000", cp, "3600"}, {"method", "lightning"},
		{"stratum", "stratum+tcp://pool.example.com:3333", rig}, {"relay", "wss://relay.example"},
	}}
	if err := ev.Sign(sk(issuerSK)); err != nil {
		t.Fatal(err)
	}
	o, err := snp04.ParseOffer(&ev)
	if err != nil {
		t.Fatal(err)
	}
	return o, ev
}

func identity(t testing.TB, n uint64) [32]byte {
	b, _ := hex.DecodeString(pubOf(n))
	var id [32]byte
	copy(id[:], b)
	return id
}

// mine is a note of z for identity, bound to the offer, the nonce search starting at start.
func mine(t testing.TB, o *snp04.Offer, who uint64, z string, start uint64) snp01.Note {
	t.Helper()
	zb, _ := snp01.ParseZBit(z)
	b, _ := hex.DecodeString(o.ID)
	raw, err := snp01.Mine(context.Background(), snp01.Record{Algorithm: "sha256d", Identity: identity(t, who), ZBit: zb, Binding: b}, start)
	if err != nil {
		t.Fatal(err)
	}
	n, err := snp01.Verify(raw)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

const aliceK, bobK, carolK = 0xA11CE, 0xB0B, 0xCA401

// periodNotes is SNP-04's example scaled to 8z00: Alice 8z00, Bob 10z00, Alice 9z00, Carol 10z00, created in that
// order in period 0, then two more of Alice's.
func periodNotes(t testing.TB, o *snp04.Offer) []Listed {
	spec := []struct {
		who uint64
		z   string
	}{{aliceK, "8z00"}, {bobK, "10z00"}, {aliceK, "9z00"}, {carolK, "10z00"}, {aliceK, "8z00"}, {aliceK, "8z00"}}
	var out []Listed
	for i, s := range spec {
		out = append(out, Listed{Note: mine(t, o, s.who, s.z, uint64(i)<<32), CreatedAt: created + 10 + uint64(i)})
	}
	return out
}

func buildPart(t testing.TB, o *snp04.Offer, k, part uint64, final bool, ca *big.Int, notes []Listed) (*Receipt, nip01.Event, *big.Int) {
	t.Helper()
	r, spent, err := NewPart(o, k, part, final, ca, notes, created+5000)
	if err != nil {
		t.Fatal(err)
	}
	ev, parsed, err := r.Build(sk(issuerSK), o)
	if err != nil {
		t.Fatal(err)
	}
	return parsed, ev, spent
}

func foundOf(ns []Listed) []Found {
	var out []Found
	for _, n := range ns {
		at := n.CreatedAt
		out = append(out, Found{Record: n.Note.Raw, CreatedAt: &at})
	}
	return out
}

func amountOf(r *Receipt, id [32]byte) int64 {
	p, ok := r.PayOf(id)
	if !ok {
		return -1
	}
	return p.Amount.Int64()
}

func TestPartExample(t *testing.T) {
	o, _ := perNoteOffer(t, "10000")
	notes := periodNotes(t, o)
	p1, _, spent := buildPart(t, o, 0, 1, false, new(big.Int), notes[:4])
	if amountOf(p1, identity(t, aliceK)) != 3000 || amountOf(p1, identity(t, bobK)) != 4000 || amountOf(p1, identity(t, carolK)) != 3000 {
		t.Fatal(p1.Pays)
	}
	if spent.Cmp(new(big.Int).Mul(big.NewInt(10000), o.W())) != 0 {
		t.Fatal(spent)
	}
	p2, _, _ := buildPart(t, o, 0, 2, true, spent, notes[4:])
	if amountOf(p2, identity(t, aliceK)) != 0 || p2.CapApplied.Cmp(spent) != 0 || !p2.Final {
		t.Fatal(p2.Pays)
	}
	reps := AuditPeriod(o, []*Receipt{p2, p1}, foundOf(notes))
	for i, r := range reps {
		if !r.Consistent() {
			t.Errorf("part %d: %v", i+1, r.Kinds())
		}
	}
	// The cap does not bind in part 1 of a period with a larger cap: amounts follow from the weights alone.
	big1, _ := perNoteOffer(t, "100000")
	q, _, _ := buildPart(t, big1, 0, 1, true, new(big.Int), periodNotes(t, big1)[:4])
	if binds, ok := AmountsFollowWeights(big1, q); binds || !ok {
		t.Fatal(binds, ok)
	}
	if binds, _ := AmountsFollowWeights(o, p1); !binds {
		t.Fatal("the cap binds in part 1")
	}
	// An empty part: no pay, no n.
	e, _, _ := buildPart(t, o, 1, 1, true, new(big.Int), nil)
	if len(e.Pays) != 0 || len(e.Notes) != 0 {
		t.Fatal(e)
	}
}

func TestNewPartRefusals(t *testing.T) {
	o, _ := perNoteOffer(t, "10000")
	notes := periodNotes(t, o)
	out := notes[0]
	out.CreatedAt = created + 3600
	for name, f := range map[string]func() error{
		"a note outside the period": func() error { _, _, err := NewPart(o, 0, 1, false, new(big.Int), []Listed{out}, 1); return err },
		"a note listed twice": func() error {
			_, _, err := NewPart(o, 0, 1, false, new(big.Int), []Listed{notes[0], notes[0]}, 1)
			return err
		},
		"part 0":             func() error { _, _, err := NewPart(o, 0, 0, false, new(big.Int), nil, 1); return err },
		"more than 700":      func() error { _, _, err := NewPart(o, 0, 1, false, new(big.Int), make([]Listed, 701), 1); return err },
		"a period past 2^53": func() error { _, _, err := NewPart(o, 1<<60, 1, false, new(big.Int), nil, 1); return err },
	} {
		if f() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	pot := *o
	pot.Pricing = &snp04.Pricing{Name: snp04.PricingPot}
	if _, _, err := NewPart(&pot, 0, 1, false, new(big.Int), nil, 1); err == nil {
		t.Fatal("a pot offer has no parts")
	}
}

func TestPartMalformed(t *testing.T) {
	o, offerEv := perNoteOffer(t, "10000")
	notes := periodNotes(t, o)
	_, base, _ := buildPart(t, o, 0, 1, false, new(big.Int), notes[:2])
	re := func(f func(tags [][]string) [][]string) nip01.Event {
		e := base
		e.Tags = f(slices.Clone(base.Tags))
		if err := e.Sign(sk(issuerSK)); err != nil {
			t.Fatal(err)
		}
		return e
	}
	replace := func(name string, tag []string) nip01.Event {
		return re(func(tags [][]string) [][]string {
			for i, tg := range tags {
				if tg[0] == name {
					tags[i] = tag
				}
			}
			return tags
		})
	}
	drop := func(name string) nip01.Event {
		return re(func(tags [][]string) [][]string {
			return slices.DeleteFunc(tags, func(tg []string) bool { return tg[0] == name })
		})
	}
	add := func(tag ...[]string) nip01.Event {
		return re(func(tags [][]string) [][]string { return append(tags, tag...) })
	}
	many := func() nip01.Event {
		return re(func(tags [][]string) [][]string {
			for i := 0; i < 700; i++ {
				tags = append(tags, []string{"n", "sha256d:" + strings.Repeat("0", 60) + hex.EncodeToString([]byte{byte(i >> 8), byte(i)})})
			}
			return tags
		})
	}
	other := base
	if err := other.Sign(sk(malorySK)); err != nil {
		t.Fatal(err)
	}
	cases := map[string]nip01.Event{
		"signed by another key":           other,
		"no period":                       drop("period"),
		"a period not of the offer":       replace("period", []string{"period", u64(created + 1), u64(created + 3601)}),
		"a period of the wrong length":    replace("period", []string{"period", u64(created), u64(created + 3599)}),
		"a period not in digits":          replace("period", []string{"period", "x", u64(created + 3600)}),
		"two periods":                     add([]string{"period", u64(created + 3600), u64(created + 7200)}),
		"no part":                         drop("part"),
		"part 0":                          replace("part", []string{"part", "0"}),
		"part a leading zero":             replace("part", []string{"part", "01"}),
		"two parts":                       add([]string{"part", "2"}),
		"two finals":                      add([]string{"final"}, []string{"final"}),
		"no cap_applied":                  drop("cap_applied"),
		"cap_applied negative":            replace("cap_applied", []string{"cap_applied", "-1"}),
		"a reward tag (the other case)":   add([]string{"reward", "1", "sat"}),
		"a closed tag (the other case)":   add([]string{"closed", "1"}),
		"pay without n":                   drop("n"),
		"n without pay":                   drop("pay"),
		"more than 700 n tags":            many(),
		"content not empty":               func() nip01.Event { e := base; e.Content = "x"; _ = e.Sign(sk(issuerSK)); return e }(),
		"e naming another offer":          replace("e", []string{"e", strings.Repeat("ab", 32)}),
		"a pay identity not on the curve": replace("pay", []string{"pay", strings.Repeat("f", 64), "1", "1", strings.Repeat("0", 64)}),
	}
	for name, ev := range cases {
		var me *MalformedError
		if _, err := ParseReceipt(&ev, o); !errors.As(err, &me) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A pot receipt on a per_note offer, and a part on a pot offer, are each a tag of the other case.
	potEv := offerEv
	potEv.Tags = [][]string{{"g", "sha256d"}, {"z", "8z00"}, {"pricing", "pot"}, {"reward", "1000", "sat"}, {"method", "lightning"}, {"relay", "wss://relay.example"}}
	_ = potEv.Sign(sk(issuerSK))
	pot, err := snp04.ParseOffer(&potEv)
	if err != nil {
		t.Fatal(err)
	}
	bad := replace("e", []string{"e", pot.ID})
	if _, err := ParseReceipt(&bad, pot); err == nil {
		t.Fatal("a part of a pot offer")
	}
	// An offer whose pricing case this reader does not know has no receipt.
	unk := *o
	unk.Pricing = &snp04.Pricing{Name: "auction"}
	if _, err := ParseReceipt(&base, &unk); err == nil {
		t.Fatal("unknown pricing")
	}
	// Valid edges: a cap_applied of 60 digits, an extra element on final, an unlisted tag.
	for name, ev := range map[string]nip01.Event{
		"a huge cap_applied": replace("cap_applied", []string{"cap_applied", strings.Repeat("9", 60)}),
		"final with a value": add([]string{"final", "x"}),
		"an unlisted tag":    add([]string{"t", "x"}),
		"a part 2^53 - 1":    replace("part", []string{"part", "9007199254740991"}),
	} {
		if _, err := ParseReceipt(&ev, o); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPartEquivocation(t *testing.T) {
	o, _ := perNoteOffer(t, "10000")
	notes := periodNotes(t, o)
	p1, _, s := buildPart(t, o, 0, 1, false, new(big.Int), notes[:2])
	p1b, _, _ := buildPart(t, o, 0, 1, false, new(big.Int), notes[:3])
	f2, _, _ := buildPart(t, o, 0, 2, true, s, notes[2:4])
	f3, _, _ := buildPart(t, o, 0, 3, true, s, notes[4:])
	other, _, _ := buildPart(t, o, 1, 1, true, new(big.Int), nil)
	same := *p1
	same.ID = "different-id"
	cases := []struct {
		name string
		a, b *Receipt
		want bool
	}{
		{"one index, other tags", p1, p1b, true},
		{"two finals", f2, f3, true},
		{"one index, the same tags (a re-signed copy)", p1, &same, false},
		{"the same event twice", p1, p1, false},
		{"consecutive parts", p1, f2, false},
		{"another period", f2, other, false},
	}
	for _, c := range cases {
		if Equivocates(o, c.a, c.b) != c.want {
			t.Errorf("%s: want %v", c.name, c.want)
		}
	}
}

func TestAuditPeriodFindings(t *testing.T) {
	o, _ := perNoteOffer(t, "10000")
	notes := periodNotes(t, o)
	all := foundOf(notes)
	p1, _, spent := buildPart(t, o, 0, 1, false, new(big.Int), notes[:4])
	p2, _, _ := buildPart(t, o, 0, 2, true, spent, notes[4:])
	kinds := func(parts []*Receipt, found []Found) [][]string {
		var out [][]string
		for _, r := range AuditPeriod(o, parts, found) {
			out = append(out, r.Kinds())
		}
		return out
	}
	mutated := func(r *Receipt, f func(c *Receipt)) *Receipt {
		c := *r
		c.Pays = slices.Clone(r.Pays)
		c.Notes = slices.Clone(r.Notes)
		f(&c)
		return &c
	}
	alice := identity(t, aliceK)
	// Amounts that do not follow the notes in list order: Alice paid her due in full past the cap.
	greedy := mutated(p1, func(c *Receipt) {
		for i := range c.Pays {
			if c.Pays[i].Identity == alice {
				c.Pays[i].Amount = big.NewInt(3001)
			}
		}
	})
	if k := kinds([]*Receipt{greedy, p2}, all); !slices.Contains(k[0], string(FalseAmounts)) {
		t.Fatal(k)
	}
	// cap_applied that does not follow from part 1.
	wrongCap := mutated(p2, func(c *Receipt) { c.CapApplied = big.NewInt(0) })
	if k := kinds([]*Receipt{p1, wrongCap}, all); !slices.Contains(k[1], string(FalseCap)) {
		t.Fatal(k)
	}
	// cap_applied not 0 on part 1.
	start := mutated(p1, func(c *Receipt) { c.CapApplied = big.NewInt(1) })
	if k := kinds([]*Receipt{start}, all); !slices.Contains(k[0], string(FalseCap)) {
		t.Fatal(k)
	}
	// Out of order: part 1's n tags reversed.
	rev := mutated(p1, func(c *Receipt) { slices.Reverse(c.Notes) })
	if k := kinds([]*Receipt{rev}, all); !slices.Contains(k[0], string(FalseOrder)) {
		t.Fatal(k)
	}
	// A note of part 2 before a note part 1 listed.
	early := notes[4]
	early.CreatedAt = created + 1
	ea := early.CreatedAt
	foundEarly := append(foundOf(notes[:4]), Found{Record: early.Note.Raw, CreatedAt: &ea}, all[5])
	p2early, _, _ := buildPart(t, o, 0, 2, true, spent, []Listed{early, notes[5]})
	if k := kinds([]*Receipt{p1, p2early}, foundEarly); !slices.Contains(k[1], string(FalseOrder)) {
		t.Fatal(k)
	}
	// A note outside the period.
	late := notes[5]
	late.CreatedAt = created + 3600
	la := late.CreatedAt
	foundLate := append(foundOf(notes[:5]), Found{Record: late.Note.Raw, CreatedAt: &la})
	if k := kinds([]*Receipt{p1, p2}, foundLate); !slices.Contains(k[1], string(FalseOrder)) {
		t.Fatal(k)
	}
	// A key listed in two parts.
	twice := mutated(p2, func(c *Receipt) { c.Notes = append(c.Notes, p1.Notes[0]) })
	if k := kinds([]*Receipt{p1, twice}, all); !slices.Contains(k[1], string(FalseNotes)) {
		t.Fatal(k)
	}
	// A weight that differs from the notes.
	heavy := mutated(p1, func(c *Receipt) { c.Pays[0].Weight = new(big.Int).Add(c.Pays[0].Weight, big.NewInt(1)) })
	if k := kinds([]*Receipt{heavy}, all); !slices.Contains(k[0], string(FalsePay)) {
		t.Fatal(k)
	}
	// A listed note found nowhere, and one found without a created_at: unverified.
	if k := kinds([]*Receipt{p1}, all[1:]); !slices.Contains(k[0], string(Unverified)) {
		t.Fatal(k)
	}
	noTime := slices.Clone(all)
	noTime[0].CreatedAt = nil
	if k := kinds([]*Receipt{p1}, noTime); !slices.Contains(k[0], string(Unverified)) {
		t.Fatal(k)
	}
	// A note its minter mined on the stratum, left out of a period whose final part is held: an omission.
	extra := Listed{Note: mine(t, o, carolK, "8z00", 99<<32), CreatedAt: created + 100}
	ex := extra.CreatedAt
	claimed := append(slices.Clone(all), Found{Record: extra.Note.Raw, CreatedAt: &ex, Minted: true})
	if k := kinds([]*Receipt{p1, p2}, claimed); !slices.Contains(k[1], string(Omission)) {
		t.Fatal(k)
	}
	// Without the final part, it is no omission yet; without the minter's claim, none.
	if k := kinds([]*Receipt{p1}, claimed); slices.Contains(k[0], string(Omission)) {
		t.Fatal(k)
	}
	claimed[len(claimed)-1].Minted = false
	if k := kinds([]*Receipt{p1, p2}, claimed); slices.Contains(k[1], string(Omission)) {
		t.Fatal(k)
	}
	// A listed note that does not answer the offer (bound elsewhere).
	foreign, _ := perNoteOffer(t, "20000")
	stray := Listed{Note: mine(t, foreign, aliceK, "8z00", 0), CreatedAt: created + 50}
	sp, _, _ := buildPart(t, foreign, 0, 1, true, new(big.Int), []Listed{stray})
	sp.OfferID = o.ID
	st := stray.CreatedAt
	if k := kinds([]*Receipt{sp}, []Found{{Record: stray.Note.Raw, CreatedAt: &st}}); !slices.Contains(k[0], string(FalseNotes)) {
		t.Fatal(k)
	}
}
