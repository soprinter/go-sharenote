package snp04

import (
	"context"
	"encoding/hex"
	"fmt"
	"math/big"
	"testing"

	"github.com/nbd-wtf/go-nostr"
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
	Event       *nostr.Event
	Record      string
	Answers     bool
}

type vecFile struct {
	Offer         nostr.Event
	InvalidOffers []struct {
		Rule, Case string
		Offer      nostr.Event
	} `json:"invalid_offers"`
	Notes        []noteCase
	NotAnswering []noteCase `json:"not_answering"`
	Duplicate    struct{ Case, Record string }
	Contribution map[string]struct{ Identity, Weight, ZBit string } `json:"contributions"`
	Split        struct {
		Reward  int64
		Amounts map[string]int64
	}
	OnTarget struct {
		Target, Offer nostr.Event
		Answering     []viaCase
	} `json:"on_target"`
	ViaEvents struct {
		Target, Offer nostr.Event
		Answering     []viaCase
		NotAnswering  []viaCase `json:"not_answering"`
	} `json:"via_events"`
}

func load(t testing.TB) vecFile {
	var v vecFile
	vectors.Load(t, "snp04.json", &v)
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

func mustOffer(t testing.TB, ev nostr.Event) *Offer {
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
func offerWith(t testing.TB, tags ...nostr.Tag) nostr.Event {
	ev := nostr.Event{Kind: KindOffer, CreatedAt: 1731000000, Tags: tags, Content: "x"}
	if err := ev.Sign(sk(issuerSK)); err != nil {
		t.Fatal(err)
	}
	return ev
}

func TestRules(t *testing.T) {
	g, z, rw, rl := nostr.Tag{"g", "sha256d"}, nostr.Tag{"z", "8z00"}, nostr.Tag{"reward", "1000", "sat"}, nostr.Tag{"relay", "wss://relay.example"}
	target := nostr.Tag{"target", fmt.Sprintf("%064x", 7)}
	cases := []struct {
		name string
		tags []nostr.Tag
		want Rule
	}{
		{"two g", []nostr.Tag{g, g, z, rl}, RuleOneG},
		{"no z", []nostr.Tag{g, rl}, RuleOneZ},
		{"two targets", []nostr.Tag{g, z, rl, target, target}, RuleOneTarget},
		{"g unregistered", []nostr.Tag{{"g", "blake3"}, z, rl}, RuleWellFormed},
		{"g empty", []nostr.Tag{{"g"}, z, rl}, RuleWellFormed},
		{"z uppercase", []nostr.Tag{g, {"z", "8Z00"}, rl}, RuleWellFormed},
		{"z zero", []nostr.Tag{g, {"z", "0z00"}, rl}, RuleWellFormed},
		{"z above 255", []nostr.Tag{g, {"z", "256z00"}, rl}, RuleWellFormed},
		{"z one-digit cc", []nostr.Tag{g, {"z", "8z0"}, rl}, RuleWellFormed},
		{"z empty", []nostr.Tag{g, {"z"}, rl}, RuleWellFormed},
		{"reward leading zero", []nostr.Tag{g, z, {"reward", "01", "sat"}, rl}, RuleWellFormed},
		{"reward no unit", []nostr.Tag{g, z, {"reward", "1"}, rl}, RuleWellFormed},
		{"closes leading zero", []nostr.Tag{g, z, {"closes", "01"}, rl}, RuleWellFormed},
		{"closes empty", []nostr.Tag{g, z, {"closes"}, rl}, RuleWellFormed},
		{"target uppercase", []nostr.Tag{g, z, {"target", fmt.Sprintf("%064X", 0xab)}, rl}, RuleWellFormed},
		{"target empty", []nostr.Tag{g, z, {"target"}, rl}, RuleWellFormed},
		{"via above 65535", []nostr.Tag{g, z, target, {"via", "65536"}, rl}, RuleWellFormed},
		{"via not decimal", []nostr.Tag{g, z, target, {"via", "x"}, rl}, RuleWellFormed},
		{"via empty", []nostr.Tag{g, z, target, {"via"}, rl}, RuleWellFormed},
		{"relay ws", []nostr.Tag{g, z, {"relay", "ws://relay.example"}}, RuleWellFormed},
		{"relay empty", []nostr.Tag{g, z, {"relay"}}, RuleWellFormed},
		{"method empty", []nostr.Tag{g, z, rw, {"method"}, rl}, RuleWellFormed},
		{"method twice", []nostr.Tag{g, z, rw, {"method", "onchain"}, {"method", "onchain"}, rl}, RuleOnePerMethod},
		{"via twice", []nostr.Tag{g, z, target, {"via", "7"}, {"via", "7"}, rl}, RuleOnePerVia},
		{"via without target", []nostr.Tag{g, z, {"via", "7"}, rl}, RuleViaTarget},
	}
	for _, c := range cases {
		ev := offerWith(t, c.tags...)
		if _, err := ParseOffer(&ev); RuleOf(err) != c.want {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	// Valid: every optional tag, an -aux algorithm, unknown tags ignored, empty template.
	ok := offerWith(t, nostr.Tag{"g", "scrypt-aux"}, z, rw, nostr.Tag{"method", "lightning"}, nostr.Tag{"method", "onchain"},
		nostr.Tag{"closes", "1731003600"}, target, nostr.Tag{"via", "7"}, nostr.Tag{"via", "65535"}, rl, nostr.Tag{"t", "x"}, nostr.Tag{})
	o, err := ParseOffer(&ok)
	if err != nil || *o.Closes != 1731003600 || len(o.Via) != 2 || len(o.Methods) != 2 {
		t.Fatal(err)
	}
	// Event rebuilds every tag the offer has.
	o.CreatedAt = ok.CreatedAt
	if _, back, err := o.Build(sk(issuerSK)); err != nil || len(back.Via) != 2 {
		t.Fatal(err)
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
	ev := nostr.Event{Kind: 7, CreatedAt: 1, Tags: nostr.Tags{{"e", via.Target}}}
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
	noReward := mustOffer(t, offerWith(t, nostr.Tag{"g", "sha256d"}, nostr.Tag{"z", "8z00"}, nostr.Tag{"relay", "wss://r.example"}))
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
		ev := nostr.Event{Kind: KindOffer, Tags: nostr.Tags{{a, b}, {c, d}, {e, g}, {h, i}, {"target", i}, {"reward", b, d}}}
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
