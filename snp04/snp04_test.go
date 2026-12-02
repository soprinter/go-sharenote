package snp04

import (
	"context"
	"encoding/hex"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v2/internal/vectors"
	"github.com/soprinter/go-sharenote/v2/snp01"
)

type noteCase struct {
	Worker, Record, H string
	Answers           bool
	Case              string
	FailsCheck        string `json:"fails_check"`
}

type viaCase struct {
	Case, Fails string
	Event       *nip01.Event
	Record      string
	Answers     bool
}

type vecFile struct {
	Offer         nip01.Event
	InvalidOffers []struct {
		Rule, Case string
		Offer      nip01.Event
	} `json:"invalid_offers"`
	OfferEdges []struct {
		Case  string
		Offer nip01.Event
		Valid bool
	} `json:"offer_edges"`
	Notes        []noteCase
	NotAnswering []noteCase `json:"not_answering"`
	Duplicate    struct{ Case, Record string }
	Contribution map[string]struct{ Identity, Weight, ZBit string } `json:"contributions"`
	Split        struct {
		Reward  int64
		Amounts map[string]int64
	}
	OnTarget struct {
		Target, Offer nip01.Event
		Answering     []viaCase
	} `json:"on_target"`
	ViaEvents struct {
		Target, Offer nip01.Event
		Answering     []viaCase
		NotAnswering  []viaCase `json:"not_answering"`
	} `json:"via_events"`
}

func load(t testing.TB) vecFile {
	var v vecFile
	vectors.LoadLegacy(t, "snp04.json", &v)
	migrate(t, &v)
	return v
}

func unhex(t testing.TB, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func sk(n uint64) string { return fmt.Sprintf("%064x", n) }

const issuerSK, carolSK, aliceSK, bobSK = 0x155E, 0xCA401, 0xA11CE, 0xB0B

func mustOffer(t testing.TB, ev nip01.Event) *Offer {
	o, err := ParseOffer(&ev)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestVectorOffer(t *testing.T) {
	v := load(t)
	o := mustOffer(t, v.Offer)
	if o.Algorithm != "sha256d" || o.Min.String() != "8z00" || o.Reward.Amount.Int64() != 1000 || o.Reward.Unit != "sat" ||
		len(o.Methods) != 1 || o.Closes != nil || o.Rewards() != ModeOffer || o.Template != "count words in a text" {
		t.Fatalf("%+v", o)
	}
	// Rebuilding the typed offer gives an equivalent offer (the vector lists relay before method; tag order is free).
	ev, back, err := o.Build(sk(issuerSK))
	if err != nil || ev.PubKey != v.Offer.PubKey || back.Algorithm != o.Algorithm || back.Reward.Amount.Cmp(o.Reward.Amount) != 0 ||
		len(back.Methods) != 1 || len(back.Relays) != 1 || back.Template != o.Template {
		t.Fatalf("rebuild %+v %v", back, err)
	}
}

func TestVectorInvalidOffers(t *testing.T) {
	for _, c := range load(t).InvalidOffers {
		_, err := ParseOffer(&c.Offer)
		if got := RuleOf(err); string(got) != c.Rule {
			t.Errorf("%s: %v, want rule %q", c.Case, err, c.Rule)
		}
	}
}

// closes (at most 2^53 - 1) and reward (at most 20 digits) at the edges of their rules.
func TestVectorOfferEdges(t *testing.T) {
	v := load(t)
	if len(v.OfferEdges) == 0 {
		t.Fatal("no offer_edges")
	}
	for _, c := range v.OfferEdges {
		if _, err := ParseOffer(&c.Offer); (err == nil) != c.Valid {
			t.Errorf("%s: %v, want valid %v", c.Case, err, c.Valid)
		}
	}
}

func TestVectorNotes(t *testing.T) {
	v := load(t)
	o := mustOffer(t, v.Offer)
	for _, c := range v.Notes {
		n, err := Answer(o, unhex(t, c.Record), nil)
		if err != nil || hex.EncodeToString(n.H[:]) != c.H {
			t.Errorf("%s: %v", c.Worker, err)
		}
	}
	for _, c := range v.NotAnswering {
		_, err := Answer(o, unhex(t, c.Record), nil)
		if got := CheckOf(err); string(got) != c.FailsCheck {
			t.Errorf("%s: failed %q (%v), want %q", c.Case, got, err, c.FailsCheck)
		}
	}
}

func TestVectorContributionsAndSplit(t *testing.T) {
	v := load(t)
	o := mustOffer(t, v.Offer)
	c := NewContributions(o)
	for _, n := range v.Notes {
		if ok, err := c.Add(unhex(t, n.Record), nil); !ok || err != nil {
			t.Fatal(err)
		}
	}
	if ok, err := c.Add(unhex(t, v.Duplicate.Record), nil); ok || err != nil || c.Len() != len(v.Notes) {
		t.Fatalf("duplicate counted: %v %v", ok, err)
	}
	byID := map[string]string{}
	for name, want := range v.Contribution {
		var id [32]byte
		copy(id[:], unhex(t, want.Identity))
		w, ok := c.Of(id)
		if !ok {
			t.Fatalf("%s missing", name)
		}
		z, _ := w.ZBit()
		if w.Weight().String() != want.Weight || z.String() != want.ZBit || w.IdentityHex() != want.Identity {
			t.Errorf("%s: %s %s", name, w.Weight(), z)
		}
		byID[want.Identity] = name
	}
	shares, err := c.Split()
	if err != nil {
		t.Fatal(err)
	}
	sum := int64(0)
	for _, s := range shares {
		name := byID[s.Contribution.IdentityHex()]
		if s.Amount.Int64() != v.Split.Amounts[name] {
			t.Errorf("%s gets %s, want %d", name, s.Amount, v.Split.Amounts[name])
		}
		sum += s.Amount.Int64()
	}
	if sum != v.Split.Reward {
		t.Fatal("split does not add up")
	}
}

func TestVectorOnTarget(t *testing.T) {
	v := load(t).OnTarget
	o := mustOffer(t, v.Offer)
	if o.Rewards() != ModeTarget || o.Target != v.Target.ID {
		t.Fatal(o)
	}
	for _, c := range v.Answering {
		if _, err := Answer(o, unhex(t, c.Record), nil); (err == nil) != c.Answers {
			t.Errorf("answering: %v", err)
		}
	}
	// A note bound to the offer's own id does not answer an offer on a target.
	off := mustOffer(t, load(t).Offer)
	if _, err := Answer(o, unhex(t, load(t).Notes[0].Record), nil); CheckOf(err) != CheckBindingTarget || off == nil {
		t.Fatal(err)
	}
}

func TestVectorVia(t *testing.T) {
	v := load(t).ViaEvents
	o := mustOffer(t, v.Offer)
	if o.Rewards() != ModeVia {
		t.Fatal(o.Rewards())
	}
	for _, c := range v.Answering {
		if _, err := Answer(o, unhex(t, c.Record), c.Event); err != nil {
			t.Errorf("answering: %v", err)
		}
	}
	for _, c := range v.NotAnswering {
		_, err := Answer(o, unhex(t, c.Record), c.Event)
		if c.Answers || string(CheckOf(err)) != c.Fails {
			t.Errorf("%s: %q (%v), want %q", c.Case, CheckOf(err), err, c.Fails)
		}
	}
	f := o.EventsFilter()
	if f.Kinds[0] != 7 || f.Tags["e"][0] != o.Target || len(o.NotesFilter().Kinds) != 0 {
		t.Fatal(f)
	}
	if _, ok := o.Binding(); ok {
		t.Fatal("via offers have no single binding")
	}
}

func TestFilters(t *testing.T) {
	v := load(t)
	o := mustOffer(t, v.Offer)
	f := o.NotesFilter()
	if f.Kinds[0] != snp01.KindNote || f.Tags["b"][0] != o.ID {
		t.Fatal(f)
	}
	tg := mustOffer(t, v.OnTarget.Offer)
	if tg.NotesFilter().Tags["b"][0] != tg.Target {
		t.Fatal("target filter")
	}
	if NotesFilterFor("a", "b").Tags["b"][1] != "b" {
		t.Fatal()
	}
}

// offerWith re-signs the vector offer with other tags.
func offerWith(t testing.TB, tags ...[]string) nip01.Event {
	ev := nip01.Event{Kind: KindOffer, CreatedAt: 1731000000, Tags: tags, Content: "x"}
	if err := ev.Sign(sk(issuerSK)); err != nil {
		t.Fatal(err)
	}
	return ev
}

func TestRules(t *testing.T) {
	g, z, rw, rl := []string{"g", "sha256d"}, []string{"z", "8z00"}, []string{"reward", "1000", "sat"}, []string{"relay", "wss://relay.example"}
	target := []string{"target", fmt.Sprintf("%064x", 7)}
	pot, ln := []string{"pricing", "pot"}, []string{"method", "lightning"}
	rig := fmt.Sprintf("%x", snp01Key(t))
	st := []string{"stratum", "stratum+tcp://pool.example.com:3333", rig}
	pn := []string{"pricing", "per_note", "1000", "10000", "3600"}
	cases := []struct {
		name string
		tags [][]string
		want Rule
	}{
		{"two g", [][]string{g, g, z, rl}, RuleOneG},
		{"no z", [][]string{g, rl}, RuleOneZ},
		{"two targets", [][]string{g, z, rl, target, target}, RuleOneTarget},
		{"g unregistered", [][]string{{"g", "blake3"}, z, rl}, RuleWellFormed},
		{"g empty", [][]string{{"g"}, z, rl}, RuleWellFormed},
		{"z uppercase", [][]string{g, {"z", "8Z00"}, rl}, RuleWellFormed},
		{"z zero", [][]string{g, {"z", "0z00"}, rl}, RuleWellFormed},
		{"z above 255", [][]string{g, {"z", "256z00"}, rl}, RuleWellFormed},
		{"z one-digit cc", [][]string{g, {"z", "8z0"}, rl}, RuleWellFormed},
		{"z empty", [][]string{g, {"z"}, rl}, RuleWellFormed},
		{"reward leading zero", [][]string{g, z, pot, ln, {"reward", "01", "sat"}, rl}, RuleWellFormed},
		{"reward no unit", [][]string{g, z, pot, ln, {"reward", "1"}, rl}, RuleWellFormed},
		{"reward without pricing", [][]string{g, z, rw, rl}, RuleReward},
		{"pricing pot without a reward", [][]string{g, z, pot, ln, rl}, RuleReward},
		{"pricing pot without a method", [][]string{g, z, pot, rw, rl}, RuleMethod},
		{"a method without pricing", [][]string{g, z, ln, rl}, RuleMethod},
		{"two pricing tags", [][]string{g, z, pot, pot, rw, ln, rl}, RuleOnePricing},
		{"pricing empty", [][]string{g, z, {"pricing"}, rw, ln, rl}, RuleWellFormed},
		{"per_note with a reward", [][]string{g, z, pn, rw, ln, st, rl}, RuleReward},
		{"per_note without a stratum", [][]string{g, z, pn, ln, rl}, RulePerNote},
		{"per_note with two methods", [][]string{g, z, pn, ln, {"method", "bolt12"}, st, rl}, RulePerNote},
		{"per_note rate 0", [][]string{g, z, {"pricing", "per_note", "0", "1", "3600"}, ln, st, rl}, RuleWellFormed},
		{"per_note cap 0", [][]string{g, z, {"pricing", "per_note", "1", "0", "3600"}, ln, st, rl}, RuleWellFormed},
		{"per_note rate a leading zero", [][]string{g, z, {"pricing", "per_note", "01", "1", "3600"}, ln, st, rl}, RuleWellFormed},
		{"per_note period 3599", [][]string{g, z, {"pricing", "per_note", "1", "1", "3599"}, ln, st, rl}, RuleWellFormed},
		{"per_note period 2^53", [][]string{g, z, {"pricing", "per_note", "1", "1", "9007199254740992"}, ln, st, rl}, RuleWellFormed},
		{"per_note missing its period", [][]string{g, z, {"pricing", "per_note", "1", "1"}, ln, st, rl}, RuleWellFormed},
		{"stratum with a target", [][]string{g, z, target, st, rl}, RuleStratumMode},
		{"stratum ws scheme", [][]string{g, z, {"stratum", "ws://pool.example.com:3333", rig}, rl}, RuleWellFormed},
		{"stratum without a port", [][]string{g, z, {"stratum", "stratum+tcp://pool.example.com", rig}, rl}, RuleWellFormed},
		{"stratum port 0", [][]string{g, z, {"stratum", "stratum+tcp://pool.example.com:0", rig}, rl}, RuleWellFormed},
		{"stratum port 65536", [][]string{g, z, {"stratum", "stratum+tcp://pool.example.com:65536", rig}, rl}, RuleWellFormed},
		{"stratum with a path", [][]string{g, z, {"stratum", "stratum+tcp://pool.example.com:3333/x", rig}, rl}, RuleWellFormed},
		{"stratum rig key uppercase", [][]string{g, z, {"stratum", "stratum+tcp://pool.example.com:3333", strings.ToUpper(rig)}, rl}, RuleWellFormed},
		{"stratum rig key not on the curve", [][]string{g, z, {"stratum", "stratum+tcp://pool.example.com:3333", strings.Repeat("f", 64)}, rl}, RuleWellFormed},
		{"stratum without a rig key", [][]string{g, z, {"stratum", "stratum+tcp://pool.example.com:3333"}, rl}, RuleWellFormed},
		{"9 stratum tags", append([][]string{g, z, rl}, slices.Repeat([][]string{st}, 9)...), RuleMaxStratum},
		{"closes leading zero", [][]string{g, z, {"closes", "01"}, rl}, RuleWellFormed},
		{"closes empty", [][]string{g, z, {"closes"}, rl}, RuleWellFormed},
		{"target uppercase", [][]string{g, z, {"target", fmt.Sprintf("%064X", 0xab)}, rl}, RuleWellFormed},
		{"target empty", [][]string{g, z, {"target"}, rl}, RuleWellFormed},
		{"via above 65535", [][]string{g, z, target, {"via", "65536"}, rl}, RuleWellFormed},
		{"via not decimal", [][]string{g, z, target, {"via", "x"}, rl}, RuleWellFormed},
		{"via empty", [][]string{g, z, target, {"via"}, rl}, RuleWellFormed},
		{"relay ws", [][]string{g, z, {"relay", "ws://relay.example"}}, RuleWellFormed},
		{"relay empty", [][]string{g, z, {"relay"}}, RuleWellFormed},
		{"method empty", [][]string{g, z, pot, rw, {"method"}, rl}, RuleWellFormed},
		{"method twice", [][]string{g, z, pot, rw, {"method", "bolt12"}, {"method", "bolt12"}, rl}, RuleOnePerMethod},
		{"via twice", [][]string{g, z, target, {"via", "7"}, {"via", "7"}, rl}, RuleOnePerVia},
		{"via without target", [][]string{g, z, {"via", "7"}, rl}, RuleViaTarget},
	}
	for _, c := range cases {
		ev := offerWith(t, c.tags...)
		if _, err := ParseOffer(&ev); RuleOf(err) != c.want {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	// Valid: every optional tag, an -aux algorithm, unknown tags ignored, empty template.
	ok := offerWith(t, []string{"g", "scrypt-aux"}, z, pot, rw, []string{"method", "lightning"}, []string{"method", "onchain"},
		[]string{"closes", "1731003600"}, target, []string{"via", "7"}, []string{"via", "65535"}, rl, []string{"t", "x"}, []string{})
	o, err := ParseOffer(&ok)
	if err != nil || *o.Closes != 1731003600 || len(o.Via) != 2 || len(o.Methods) != 2 {
		t.Fatal(err)
	}
	// Event rebuilds every tag the offer has.
	o.CreatedAt = ok.CreatedAt
	if _, back, err := o.Build(sk(issuerSK)); err != nil || len(back.Via) != 2 {
		t.Fatal(err)
	}
	// Valid edges of the new rules: an unknown pricing case (no rule of §Pricing checked, pays nothing), per_note at
	// its bounds, 8 stratum tags, a stratum on a pot offer, an IPv6 and an ssl endpoint.
	for name, tags := range map[string][][]string{
		"unknown pricing case":       {g, z, {"pricing", "auction", "x"}, ln, rl},
		"unknown pricing, a reward":  {g, z, {"pricing", "auction"}, rw, ln, rl},
		"per_note period 3600":       {g, z, pn, ln, st, rl},
		"per_note period 2^53 - 1":   {g, z, {"pricing", "per_note", "1", strings.Repeat("9", 20), "9007199254740991"}, ln, st, rl},
		"per_note an unknown method": {g, z, pn, {"method", "bolt12"}, st, rl},
		"8 stratum tags":             append([][]string{g, z, rl}, slices.Repeat([][]string{st}, 8)...),
		"a stratum on a pot offer":   {g, z, pot, rw, ln, st, rl},
		"stratum ssl and IPv6":       {g, z, {"stratum", "stratum+ssl://[2001:db8::1]:443", rig}, rl},
		"stratum IPv4":               {g, z, {"stratum", "stratum+tcp://192.0.2.1:3333", rig}, rl},
	} {
		ev := offerWith(t, tags...)
		if _, err := ParseOffer(&ev); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if RuleOf(nil) != "" || CheckOf(nil) != "" || (&InvalidError{Rule: RuleOneG}).Error() == "" {
		t.Fatal()
	}
	bad := &Offer{Algorithm: "sha256d", Min: snp01.ZBit{Z: 1}}
	if _, _, err := bad.Build(sk(issuerSK)); RuleOf(err) != RuleRelay {
		t.Fatal(err)
	}
}

func TestAnswerEdges(t *testing.T) {
	v := load(t)
	via := mustOffer(t, v.ViaEvents.Offer)
	good := v.ViaEvents.Answering[0]
	// The event checks are exposed on their own.
	identity := good.Event.PubKey
	if c := CheckViaEvent(via, good.Event, identity); c != "" {
		t.Fatal(c)
	}
	if c := CheckViaEvent(mustOffer(t, v.Offer), good.Event, identity); c != CheckBindingVia {
		t.Fatal(c)
	}
	tampered := *good.Event
	tampered.Content = "changed"
	if c := CheckViaEvent(via, &tampered, identity); c != CheckEventSigned {
		t.Fatal(c)
	}
	// Without the event, a via note cannot answer.
	if _, err := Answer(via, unhex(t, good.Record), nil); CheckOf(err) != CheckBindingVia {
		t.Fatal(err)
	}
	// A note that answers a via offer but is below z fails z before any event check.
	ev := nip01.Event{Kind: 7, CreatedAt: 1, Tags: [][]string{{"e", via.Target}}}
	if err := ev.Sign(sk(aliceSK)); err != nil {
		t.Fatal(err)
	}
	var alice [32]byte
	copy(alice[:], unhex(t, ev.PubKey))
	small, err := snp01.Mine(context.Background(), snp01.Record{Algorithm: "sha256d", Identity: alice, ZBit: snp01.ZBit{Z: 7}, Binding: unhex(t, ev.ID)}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Answer(via, small, &ev); CheckOf(err) != CheckZ {
		t.Fatal(err)
	}
	big8, _ := snp01.Mine(context.Background(), snp01.Record{Algorithm: "sha256d", Identity: alice, ZBit: snp01.ZBit{Z: 8}, Binding: unhex(t, ev.ID)}, 0)
	if _, err := Answer(via, big8, &ev); err != nil {
		t.Fatal(err)
	}
	// Contributions refuse a note that does not answer.
	c := NewContributions(mustOffer(t, v.Offer))
	if _, err := c.Add(unhex(t, v.NotAnswering[1].Record), nil); CheckOf(err) != CheckAlgorithm {
		t.Fatal(err)
	}
	if _, err := c.Split(); err != ErrNoNotes {
		t.Fatal(err)
	}
	if _, err := c.Add(unhex(t, v.Notes[0].Record), nil); err != nil {
		t.Fatal(err)
	}
	if len(c.Keys()) != 1 || !c.Has(c.Keys()[0]) || c.Workers()[0].Count() != 1 {
		t.Fatal("keys")
	}
	noReward := mustOffer(t, offerWith(t, []string{"g", "sha256d"}, []string{"z", "8z00"}, []string{"relay", "wss://r.example"}))
	if _, err := NewContributions(noReward).Split(); err != ErrNoReward {
		t.Fatal(err)
	}
	if mustOffer(t, v.Offer).Expected().Cmp(snp01.MustParseZBit("8z00").Target()) != 0 {
		t.Fatal("expected")
	}
	if (&AnswerError{Check: CheckZ, Err: fmt.Errorf("x")}).Error() == "" {
		t.Fatal()
	}
	_ = big.NewInt
}

func FuzzParseOffer(f *testing.F) {
	f.Add("g", "sha256d", "z", "8z00", "relay", "wss://r.example", "via", "7")
	f.Fuzz(func(t *testing.T, a, b, c, d, e, g, h, i string) {
		ev := nip01.Event{Kind: KindOffer, Tags: [][]string{{a, b}, {c, d}, {e, g}, {h, i}, {"target", i}, {"reward", b, d}}}
		if err := ev.Sign(sk(issuerSK)); err != nil {
			t.Fatal(err)
		}
		o, err := ParseOffer(&ev)
		if err != nil {
			if RuleOf(err) == "" {
				t.Fatalf("unnamed error %v", err)
			}
			return
		}
		again := o.Event()
		again.PubKey, again.CreatedAt = ev.PubKey, ev.CreatedAt
		if err := again.Sign(sk(issuerSK)); err != nil {
			t.Fatal(err)
		}
		if _, err := ParseOffer(&again); err != nil {
			t.Fatalf("rebuilt offer invalid: %v", err)
		}
	})
}

func TestCountsForReward(t *testing.T) {
	closes := uint64(200)
	o, open := &Offer{Closes: &closes}, &Offer{}
	cases := []struct {
		o         *Offer
		seen, pub uint64
		want      bool
	}{
		{o, 99, 100, false},  // before publishing
		{o, 100, 100, true},  // at publishing
		{o, 199, 100, true},  // before closes
		{o, 200, 100, false}, // at closes
		{open, 1 << 40, 100, true},
		{open, 99, 100, false},
	}
	for _, c := range cases {
		if got := CountsForReward(c.o, c.seen, c.pub); got != c.want {
			t.Errorf("seen %d published %d: %v", c.seen, c.pub, got)
		}
	}
}

// TestR3A03OfferRelays: an offer lists 1 to 8 relays; one with more breaks "at most 8 relays" (never truncated).
func TestR3A03OfferRelays(t *testing.T) {
	v := load(t)
	var seen int
	for _, c := range v.InvalidOffers {
		if c.Case == "9 relays" {
			if _, err := ParseOffer(&c.Offer); RuleOf(err) != RuleMaxRelays {
				t.Fatal(err)
			}
			seen++
		}
	}
	for _, c := range v.OfferEdges {
		if c.Case == "8 relays, the most" {
			if o, err := ParseOffer(&c.Offer); err != nil || len(o.Relays) != 8 {
				t.Fatal(err)
			}
			seen++
		}
	}
	if seen != 2 {
		t.Fatal("relay cases missing")
	}
}

// snp01Key is a valid x-only key: alice's.
func snp01Key(t testing.TB) []byte {
	ev := nip01.Event{Kind: 1}
	if err := ev.Sign(sk(aliceSK)); err != nil {
		t.Fatal(err)
	}
	b, _ := hex.DecodeString(ev.PubKey)
	return b
}
