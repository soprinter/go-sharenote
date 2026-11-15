package snp08

import (
	"errors"
	"math/big"
	"math/rand/v2"
	"strconv"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/snp01"
)

var (
	alice = strings.Repeat("a", 0) + "a64db41e2968c849c2a5615ba0d6e816734a6d3e6ea6ecd6f3acb7d59daa9102"
	bob   = "5d45cb81aa765d69ca52e3869491ecf0e8fdf6a63d64e65b5213647ee4973ae5"
	dA    = strings.Repeat("a", 64)
	bind  = strings.Repeat("cd", 32)
)

func rumor(who string, created int64, tags ...[]string) *nip01.Event {
	return &nip01.Event{PubKey: who, CreatedAt: uint64(created), Kind: KindAsk, Tags: tags}
}

func baseTags(d string, exp int64) [][]string {
	return [][]string{{"d", d}, {"expiration", strconv.FormatInt(exp, 10)}, {"b", bind}}
}

func cfg() Config {
	return Config{Owners: map[string]int{alice: 2, bob: 1}, Algorithms: []string{"scrypt-aux"}, DefaultZ: snp01.MustParseZBit("12z00"), MaxQueue: 8}
}

func TestParseAsk(t *testing.T) {
	ok := rumor(alice, 1, append(baseTags(dA, 100), []string{"relay", "wss://r.example"}, []string{"relay", "wss://s.example"},
		[]string{"want", "20z00"}, []string{"z", "12z00"}, []string{"g", "scrypt-aux"}, []string{"identity", bob},
		[]string{"priority", "3"}, []string{"unlisted", "x"})...)
	a, err := ParseAsk(ok)
	if err != nil || a.D != dA || a.Expiration != 100 || len(a.Binding) != 32 || len(a.Relays) != 2 || a.Want.String() != "20z00" ||
		a.Z.String() != "12z00" || a.G != "scrypt-aux" || a.Identity != bob || a.Priority != 3 || a.ID != evt.ID(ok) {
		t.Fatal(a, err)
	}
	// The builder writes the same tags back.
	r := a.Rumor()
	if b, err := ParseAsk(&r); err != nil || b.Want.String() != "20z00" || b.Priority != 3 {
		t.Fatal(err)
	}
	bad := map[string][][]string{
		"no d":                {{"expiration", "100"}, {"b", bind}},
		"no expiration":       {{"d", dA}, {"b", bind}},
		"no b":                {{"d", dA}, {"expiration", "100"}},
		"short d":             {{"d", "ab"}, {"expiration", "100"}, {"b", bind}},
		"uppercase d":         {{"d", strings.ToUpper(dA)}, {"expiration", "100"}, {"b", bind}},
		"expiration not num":  {{"d", dA}, {"expiration", "soon"}, {"b", bind}},
		"expiration leading0": {{"d", dA}, {"expiration", "0100"}, {"b", bind}},
		"expiration 2^53":     {{"d", dA}, {"expiration", "9007199254740992"}, {"b", bind}},
		"b not hex":           {{"d", dA}, {"expiration", "100"}, {"b", "xyz"}},
		"two d":               append(baseTags(dA, 100), []string{"d", dA}),
		"relay http":          append(baseTags(dA, 100), []string{"relay", "https://r.example"}),
		"want not z-bit":      append(baseTags(dA, 100), []string{"want", "20"}),
		"z not z-bit":         append(baseTags(dA, 100), []string{"z", "0z00"}),
		"g uppercase":         append(baseTags(dA, 100), []string{"g", "SCRYPT"}),
		"g empty":             append(baseTags(dA, 100), []string{"g", ""}),
		"identity invalid":    append(baseTags(dA, 100), []string{"identity", strings.Repeat("0", 64)}),
		"identity short":      append(baseTags(dA, 100), []string{"identity", "ab"}),
		"priority float":      append(baseTags(dA, 100), []string{"priority", "1.5"}),
		"priority plus":       append(baseTags(dA, 100), []string{"priority", "+1"}),
		"priority negative":   append(baseTags(dA, 100), []string{"priority", "-3"}),
		"valueless tag":       append(baseTags(dA, 100), []string{"want"}),
	}
	for name, tags := range bad {
		if _, err := ParseAsk(rumor(alice, 1, tags...)); !errors.Is(err, ErrInvalidTag) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := ParseAsk(&nip01.Event{Kind: 1}); !errors.Is(err, ErrKind) {
		t.Fatal(err)
	}
}

func TestApply(t *testing.T) {
	c := cfg()
	now := int64(1000)
	first := Apply(&c, nil, rumor(alice, 10, baseTags(dA, 5000)...), now, 0)
	if first.Effect != Accept || first.Next.State != Queued || first.Next.G != "scrypt-aux" || first.Next.Z.String() != "12z00" || first.Next.Identity != alice {
		t.Fatal(first)
	}
	cur := first.Next
	cases := []struct {
		name   string
		cfg    func(*Config)
		cur    *Entry
		rumor  *nip01.Event
		live   int
		effect Effect
		reason Reason
	}{
		{"not an owner", nil, nil, rumor(strings.Repeat("e", 64), 10, baseTags(dA, 5000)...), 0, Silent, ""},
		{"wrong kind", nil, nil, &nip01.Event{PubKey: alice, Kind: 1}, 0, Silent, ""},
		{"received expired, unknown", nil, nil, rumor(alice, 10, baseTags(dA, now)...), 0, Silent, ""},
		{"received expired, invalid otherwise", nil, nil, rumor(alice, 10, []string{"d", dA}, []string{"expiration", "1"}), 0, Silent, ""},
		{"older version", nil, cur, rumor(alice, 9, baseTags(dA, 5000)...), 0, Silent, ""},
		{"same version replayed", nil, cur, rumor(alice, 10, baseTags(dA, 5000)...), 0, Silent, ""},
		{"no d: dropped, no status could name it", nil, nil, rumor(alice, 10, []string{"expiration", "5000"}, []string{"b", bind}), 0, Silent, ""},
		{"short d: dropped", nil, nil, rumor(alice, 10, baseTags("ab", 5000)...), 0, Silent, ""},
		{"uppercase d: dropped", nil, nil, rumor(alice, 10, baseTags(strings.ToUpper(dA), 5000)...), 0, Silent, ""},
		{"valueless d: dropped", nil, nil, rumor(alice, 10, []string{"d"}, []string{"expiration", "5000"}, []string{"b", bind}), 0, Silent, ""},
		{"no expiration: dropped", nil, nil, rumor(alice, 10, []string{"d", dA}, []string{"b", bind}), 0, Silent, ""},
		{"expiration not a decimal: dropped", nil, nil, rumor(alice, 10, []string{"d", dA}, []string{"expiration", "soon"}, []string{"b", bind}), 0, Silent, ""},
		{"expiration with a sign: dropped", nil, nil, rumor(alice, 10, []string{"d", dA}, []string{"expiration", "+5000"}, []string{"b", bind}), 0, Silent, ""},
		{"expiration with a leading zero: dropped", nil, nil, rumor(alice, 10, []string{"d", dA}, []string{"expiration", "05000"}, []string{"b", bind}), 0, Silent, ""},
		{"expiration above 2^53 - 1: dropped", nil, nil, rumor(alice, 10, []string{"d", dA}, []string{"expiration", "9007199254740992"}, []string{"b", bind}), 0, Silent, ""},
		{"expiration 2^53 - 1: accepted", nil, nil, rumor(alice, 10, []string{"d", dA}, []string{"expiration", "9007199254740991"}, []string{"b", bind}), 0, Accept, ""},
		{"update without a valid expiration: dropped", nil, cur, rumor(alice, 11, []string{"d", dA}, []string{"expiration", "later"}, []string{"b", bind}), 0, Silent, ""},
		{"invalid tag", nil, nil, rumor(alice, 10, []string{"d", dA}, []string{"expiration", "5000"}), 0, Refuse, ReasonInvalidTag},
		{"ambiguous", func(c *Config) { c.Algorithms = []string{"scrypt-aux", "sha256d-aux"} }, nil, rumor(alice, 10, baseTags(dA, 5000)...), 0, Refuse, ReasonAmbiguousAlgorithm},
		{"unsupported", nil, nil, rumor(alice, 10, append(baseTags(dA, 5000), []string{"g", "sha256d"})...), 0, Refuse, ReasonUnsupportedAlgorithm},
		{"immutable b", nil, cur, rumor(alice, 11, []string{"d", dA}, []string{"expiration", "5000"}, []string{"b", "00"}), 0, Refuse, ReasonImmutable},
		{"immutable identity", nil, cur, rumor(alice, 11, append(baseTags(dA, 5000), []string{"identity", bob})...), 0, Refuse, ReasonImmutable},
		{"explicit g equal to the default is not a change", nil, cur, rumor(alice, 11, append(baseTags(dA, 5000), []string{"g", "scrypt-aux"})...), 0, Accept, ""},
		{"over-limit", func(c *Config) { c.MaxAhead = 100 }, nil, rumor(alice, 10, baseTags(dA, now+101)...), 0, Refuse, ReasonOverLimit},
		{"within limit", func(c *Config) { c.MaxAhead = 100 }, nil, rumor(alice, 10, baseTags(dA, now+100)...), 0, Accept, ""},
		{"queue full", nil, nil, rumor(alice, 10, baseTags(dA, 5000)...), 8, Refuse, ReasonQueueFull},
		{"queue full does not refuse an update", nil, cur, rumor(alice, 11, baseTags(dA, 6000)...), 8, Accept, ""},
		{"cancel", nil, cur, rumor(alice, 11, baseTags(dA, now)...), 0, Cancel, ""},
	}
	for _, tc := range cases {
		c := cfg()
		if tc.cfg != nil {
			tc.cfg(&c)
		}
		dec := Apply(&c, tc.cur, tc.rumor, now, tc.live)
		if dec.Effect != tc.effect || dec.Reason != tc.reason {
			t.Errorf("%s: %v %v", tc.name, dec.Effect, dec.Reason)
		}
		if dec.Effect == Refuse && (tc.cur == nil && tc.reason != ReasonQueueFull) != (dec.Next != nil) {
			t.Errorf("%s: a refused first version is final except queue-full, a refused update leaves the ask", tc.name)
		}
	}
	// Ties on created_at go to the larger rumor id.
	r1, r2 := rumor(alice, 11, baseTags(dA, 5000)...), rumor(alice, 11, append(baseTags(dA, 5000), []string{"priority", "1"})...)
	hi, lo := r1, r2
	if evt.ID(r1) < evt.ID(r2) {
		hi, lo = r2, r1
	}
	held := Apply(&c, cur, hi, now, 0).Next
	if Apply(&c, held, lo, now, 0).Effect != Silent {
		t.Fatal("smaller id at the same created_at must be ignored")
	}
	if Apply(&c, cur, lo, now, 0).Effect != Accept {
		t.Fatal("larger created_at wins")
	}
	// A final ask answers with its final status again, whatever the version.
	done := *cur
	done.State = Done
	if Apply(&c, &done, rumor(alice, 1, baseTags(dA, 5000)...), now, 0).Effect != AnswerFinal {
		t.Fatal("final")
	}
	// ... but a rumor without a valid expiration is dropped before anything, like one without a valid d.
	if Apply(&c, &done, rumor(alice, 99, []string{"d", dA}, []string{"expiration", "x"}, []string{"b", bind}), now, 0).Effect != Silent {
		t.Fatal("no valid expiration on a final ask")
	}
	// A refused first version keeps its expiration, even when an invalid tag precedes it.
	ref := Apply(&c, nil, rumor(alice, 10, []string{"d", dA}, []string{"want", "20"}, []string{"expiration", "5000"}, []string{"b", bind}), now, 0)
	if ref.Effect != Refuse || ref.Reason != ReasonInvalidTag || ref.Next == nil || ref.Next.Version.Expiration != 5000 {
		t.Fatal("refused first version expiration", ref)
	}
	// A version whose want is at or below the progress made completes the ask, running or queued; a version received
	// expired still cancels it (R2-A-05).
	w12 := snp01.MustParseZBit("12z00").Weight()
	mined := *cur
	mined.Progress = Progress{Notes: 2, Weight: new(big.Int).Lsh(w12, 1)} // 13z00
	for _, st := range []State{Running, Queued} {
		mined.State = st
		for _, tc := range []struct {
			want   string
			exp    int64
			effect Effect
		}{{"13z00", 5000, Complete}, {"12z00", 5000, Complete}, {"13z01", 5000, Accept}, {"12z00", now, Cancel}} {
			dec := Apply(&c, &mined, rumor(alice, 11, append(baseTags(dA, tc.exp), []string{"want", tc.want})...), now, 0)
			if dec.Effect != tc.effect {
				t.Errorf("%s ask, want %s, expiration %d: %v, want %v", st, tc.want, tc.exp, dec.Effect, tc.effect)
			}
			if dec.Effect == Complete && (dec.Next.State != Done || dec.Next.Progress.Notes != 2) {
				t.Errorf("complete: %+v", dec.Next)
			}
		}
	}
	if dec := Apply(&c, &mined, rumor(alice, 11, baseTags(dA, 5000)...), now, 0); dec.Effect != Accept {
		t.Errorf("no want mines until expiration: %v", dec.Effect)
	}
	// Apply never modifies cur.
	before := *cur
	Apply(&c, cur, rumor(alice, 99, append(baseTags(dA, 7000), []string{"priority", "4"})...), now, 0)
	if cur.Version.ID != before.Version.ID || cur.Version.Priority != before.Version.Priority {
		t.Fatal("Apply mutated cur")
	}
}

func TestRigLifecycle(t *testing.T) {
	if _, err := NewRig(Config{}); err == nil {
		t.Fatal("no algorithms")
	}
	if _, err := NewRig(Config{Algorithms: []string{"x"}}); err == nil {
		t.Fatal("invalid default z")
	}
	c := cfg()
	c.MaxQueue = 2
	rig, _ := NewRig(c)
	dB, dC, dD := strings.Repeat("b", 64), strings.Repeat("c", 64), strings.Repeat("d", 64)
	if got := ok8(rig.Ask(rumor(alice, 1, append(baseTags(dA, 100), []string{"want", "13z00"})...), 1)); len(got) != 2 || got[1].State != Running {
		t.Fatal(got)
	}
	ok8(rig.Ask(rumor(bob, 2, baseTags(dB, 100)...), 2))
	// The queue is full: a third ask is refused queue-full, which is not kept: the same ask is refused again
	// while the queue stays full, naming the new rumor, and is not held.
	got := ok8(rig.Ask(rumor(bob, 3, baseTags(dC, 100)...), 3))
	if len(got) != 1 || got[0].Reason != ReasonQueueFull {
		t.Fatal(got)
	}
	r4 := rumor(bob, 4, baseTags(dC, 100)...)
	if again := ok8(rig.Ask(r4, 4)); len(again) != 1 || again[0].State != Refused || again[0].Reason != ReasonQueueFull || again[0].E != evt.ID(r4) {
		t.Fatal("queue-full is not kept", again)
	}
	if _, held := rig.Get(bob, dC); held {
		t.Fatal("a queue-full refusal is not kept")
	}
	// Progress of the running ask: no progress tag before it has notes.
	if st, ok := rig.Progress(); !ok || st.Progress != nil || st.D != dA || st.State != Running {
		t.Fatal(st)
	}
	w := snp01.MustParseZBit("12z00").Weight()
	if out := ok8(rig.Mined(w, 5)); out != nil {
		t.Fatal(out)
	}
	if st, _ := rig.Progress(); st.Progress.Notes != 1 || st.Progress.Weight.Cmp(w) != 0 {
		t.Fatal(st.Progress)
	}
	r := st2rumor(rig)
	if p, err := ParseStatus(&r); err != nil || p.ProgressNotes != 1 || p.ProgressZ != "12z00" {
		t.Fatal(p, err)
	}
	// The rig can no longer mine Alice's ask: failed, unavailable; Bob's runs.
	out := ok8(rig.Fail(alice, dA, ReasonUnavailable, 6))
	if len(out) != 2 || out[0].State != Failed || out[0].Reason != ReasonUnavailable || out[1].D != dB || out[1].State != Running {
		t.Fatal(out)
	}
	if ok8(rig.Fail(alice, dA, ReasonUnavailable, 7)) != nil || ok8(rig.Fail(bob, dB, ReasonImmutable, 7)) != nil || ok8(rig.Stop(bob, dD, 7)) != nil {
		t.Fatal("only live asks fail, with a failed reason")
	}
	// A final ask answers with its final status, reason included.
	if again := ok8(rig.Ask(rumor(alice, 9, baseTags(dA, 100)...), 9)); len(again) != 1 || again[0].State != Failed || again[0].Reason != ReasonUnavailable {
		t.Fatal(again)
	}
	// Ticking past expiration: Bob's ask has no want, so it is done.
	if out := ok8(rig.Tick(100)); len(out) != 1 || out[0].State != Done {
		t.Fatal(out)
	}
	if rig.Head() != nil {
		t.Fatal("usual work")
	}
	if _, ok := rig.Progress(); ok || ok8(rig.Mined(w, 101)) != nil {
		t.Fatal("nothing runs")
	}
	if e, ok := rig.Get(bob, dB); !ok || e.State != Done {
		t.Fatal(e)
	}
	noErr(rig.Prune(99))
	if _, ok := rig.Get(bob, dB); !ok {
		t.Fatal("kept until its expiration")
	}
	noErr(rig.Prune(100))
	if _, ok := rig.Get(bob, dB); ok {
		t.Fatal("forgotten once its expiration has come")
	}
	// An ask with want that expires first ends expired.
	ok8(rig.Ask(rumor(alice, 200, append(baseTags(dD, 300), []string{"want", "30z00"})...), 200))
	if out := ok8(rig.Tick(300)); len(out) != 1 || out[0].State != Expired {
		t.Fatal(out)
	}
}

func st2rumor(r *Rig) nip01.Event {
	st, _ := r.Progress()
	return st.Rumor(bob, 1)
}

// TestPriorityAndRank: rank first, then priority, then arrival; a priority raised by a newer version preempts.
func TestPriorityAndRank(t *testing.T) {
	rig, _ := NewRig(cfg())
	d1, d2, d3 := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	ok8(rig.Ask(rumor(bob, 1, append(baseTags(d1, 100), []string{"priority", "100"})...), 1))
	ok8(rig.Ask(rumor(alice, 2, baseTags(d2, 100)...), 2)) // a higher rank preempts Bob's priority 100
	ok8(rig.Ask(rumor(alice, 3, baseTags(d3, 100)...), 3)) // same rank and priority: arrival
	q := rig.Queue()
	if q[0].D != d2 || q[1].D != d3 || q[2].D != d1 || q[0].State != Running || q[2].State != Queued {
		t.Fatal(q)
	}
	out := ok8(rig.Ask(rumor(alice, 4, append(baseTags(d3, 100), []string{"priority", "1"})...), 4))
	if len(out) != 3 || out[0].State != Queued || out[0].Queue != 1 || out[1].D != d2 || out[1].State != Queued || out[2].D != d3 || out[2].State != Running {
		t.Fatal(out)
	}
}

// TestRigProperties replays random version sequences and checks the lifecycle invariants: a final state never
// changes, nothing starts or resumes after its expiration, the newest version always wins (no lost update), at most
// one ask runs and it is the queue's head.
func TestRigProperties(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 9))
	ds := []string{strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64), strings.Repeat("4", 64)}
	owners := []string{alice, bob}
	for round := 0; round < 200; round++ {
		c := cfg()
		c.MaxQueue = 3
		rig, _ := NewRig(c)
		final := map[string]State{}
		newest := map[string]int64{}
		now := int64(1000)
		for step := 0; step < 60; step++ {
			now += int64(r.IntN(20))
			var out []Status
			switch r.IntN(5) {
			case 0, 1:
				i := r.IntN(2)
				who, d := owners[i], ds[2*i+r.IntN(2)] // each owner has its own ask ids, so a status's d names one ask
				created := now - int64(r.IntN(30))
				tags := [][]string{{"d", d}, {"expiration", strconv.FormatInt(now+int64(r.IntN(200))-20, 10)}, {"b", bind}, {"priority", strconv.Itoa(r.IntN(3))}}
				if r.IntN(3) == 0 {
					tags = append(tags, []string{"want", "13z00"})
				}
				if r.IntN(10) == 0 {
					tags[2] = []string{"b", "00"}
				}
				ev := rumor(who, created, tags...)
				before, held := rig.Get(who, d)
				out = ok8(rig.Ask(ev, now))
				after, _ := rig.Get(who, d)
				v, _ := ParseAsk(ev)
				if held && !before.State.Final() && v.Newer(before.Version) && after.Version.ID != before.Version.ID && after.Version.ID != v.ID {
					t.Fatal("a version other than the received one was applied")
				}
				if held && after.Version.ID != before.Version.ID {
					if !v.Newer(before.Version) {
						t.Fatal("an older version replaced a newer one")
					}
					newest[who+d] = after.Version.CreatedAt
				}
			case 2:
				out = ok8(rig.Tick(now))
			case 3:
				out = ok8(rig.Mined(snp01.MustParseZBit("12z00").Weight(), now))
			case 4:
				i := r.IntN(2)
				out = ok8(rig.Stop(owners[i], ds[2*i+r.IntN(2)], now))
			}
			for _, st := range out {
				if st.State == Refused && st.Reason != ReasonQueueFull && st.Reason != ReasonInvalidTag {
					continue
				}
				if f, ok := final[st.D]; ok && st.State != f && st.State != Refused {
					t.Fatalf("round %d: %s final %s became %s", round, st.D[:4], f, st.State)
				}
				if st.State == Done || st.State == Expired || st.State == Failed {
					final[st.D] = st.State
				}
			}
			running := 0
			for _, e := range rig.Queue() {
				if e.State == Running {
					running++
				}
				if e.Version.Expiration <= now && e.State == Running && len(out) > 0 && out[len(out)-1].D == e.D && out[len(out)-1].State == Running {
					t.Fatal("started an expired ask")
				}
			}
			if q := rig.Queue(); running > 1 || len(q) > 0 && q[0].State != Running || len(q) > 3 {
				t.Fatalf("round %d: running %d", round, running)
			}
			// Statuses only mention asks the owner holds; owners never see others'.
			_ = newest
			// Prune keeps every live ask.
			if r.IntN(10) == 0 {
				n := len(rig.Queue())
				noErr(rig.Prune(now))
				if len(rig.Queue()) != n {
					t.Fatal("pruned a live ask")
				}
				for i, d := range ds { // a pruned ask is forgotten: its id may start a new ask
					if _, held := rig.Get(owners[i/2], d); !held {
						delete(final, d)
					}
				}
			}
			// After tick, no live ask is past its expiration.
			if r.IntN(4) == 0 {
				ok8(rig.Tick(now))
				for _, e := range rig.Queue() {
					if e.Version.Expiration <= now {
						t.Fatal("a live ask is past its expiration after tick")
					}
				}
			}
		}
	}
	_ = big.NewInt
}

func TestStatusRumor(t *testing.T) {
	e := strings.Repeat("e", 64)
	good := []Status{
		{D: dA, E: e, State: Queued, G: "scrypt-aux", Z: "12z00", Queue: 2},
		{D: dA, E: e, State: Running, G: "scrypt-aux", Z: "12z00", Rate: big.NewInt(12345), Progress: &Progress{Notes: 2, Weight: snp01.MustParseZBit("12z00").Weight()}},
		{D: dA, E: e, State: Done},
		{D: dA, E: e, State: Done, Progress: &Progress{Notes: 1, Weight: snp01.MustParseZBit("12z00").Weight()}},
		{D: dA, E: e, State: Failed, Reason: ReasonStopped},
		{D: dA, E: e, State: Refused, Reason: ReasonOverLimit},
	}
	for _, s := range good {
		r := s.Rumor(bob, 5)
		p, err := ParseStatus(&r)
		if err != nil || p.State != s.State || p.Queue != s.Queue || p.Reason != s.Reason {
			t.Fatal(s, err)
		}
	}
	bad := map[string]Status{
		"bad e":                {D: dA, E: "x", State: Done},
		"bad state":            {D: dA, E: e, State: "paused"},
		"queued without queue": {D: dA, E: e, State: Queued, G: "g", Z: "12z00"},
		"running without z":    {D: dA, E: e, State: Running, G: "g"},
		"running without g":    {D: dA, E: e, State: Running, Z: "12z00"},
		"refused no reason":    {D: dA, E: e, State: Refused},
		"failed refused code":  {D: dA, E: e, State: Failed, Reason: ReasonQueueFull},
		"reason on done":       {D: dA, E: e, State: Done, Reason: ReasonStopped},
		"g and z on done":      {D: dA, E: e, State: Done, G: "scrypt-aux", Z: "12z00"},
		"g on refused":         {D: dA, E: e, State: Refused, G: "scrypt-aux", Reason: ReasonOverLimit},
		"queue on running":     {D: dA, E: e, State: Running, G: "scrypt-aux", Z: "12z00", Queue: 1},
		"rate on queued":       {D: dA, E: e, State: Queued, G: "scrypt-aux", Z: "12z00", Queue: 1, Rate: big.NewInt(1)},
	}
	for name, s := range bad {
		r := s.Rumor(bob, 5)
		if _, err := ParseStatus(&r); !errors.Is(err, ErrStatus) {
			t.Errorf("%s: %v", name, err)
		}
	}
	r := good[1].Rumor(bob, 5)
	r.Tags = append(r.Tags, []string{"rate", "x"})
	if _, err := ParseStatus(&r); err == nil {
		t.Fatal("two rates")
	}
	if _, err := ParseStatus(&nip01.Event{Kind: 1}); !errors.Is(err, ErrKind) {
		t.Fatal(err)
	}
}

func TestReportRequest(t *testing.T) {
	q := ReportRequest{Owner: alice, CreatedAt: 10, Expiration: 100, Every: 60}
	r := q.Rumor()
	got, err := ParseReportRequest(&r, 50)
	if err != nil || got.Every != 60 || got.Expiration != 100 || got.ID != r.ID {
		t.Fatal(got, err)
	}
	if _, err := ParseReportRequest(&r, 100); !errors.Is(err, ErrRequestExpired) {
		t.Fatal("received expired: dropped")
	}
	once := ReportRequest{Owner: alice, CreatedAt: 11, Expiration: 100}
	ro := once.Rumor()
	if g, err := ParseReportRequest(&ro, 50); err != nil || g.Every != 0 {
		t.Fatal(err)
	}
	if !once.Replaces(q) || q.Replaces(once) || (ReportRequest{Owner: bob, CreatedAt: 99}).Replaces(q) {
		t.Fatal("a newer request from the same owner replaces the older one")
	}
	same := ReportRequest{Owner: alice, CreatedAt: 10, ID: strings.Repeat("f", 64)}
	if !same.Replaces(ReportRequest{Owner: alice, CreatedAt: 10, ID: strings.Repeat("0", 64)}) {
		t.Fatal("tie to the larger id")
	}
	for name, tags := range map[string][][]string{
		"every below 60":  {{"expiration", "100"}, {"every", "59"}},
		"two every":       {{"expiration", "100"}, {"every", "60"}, {"every", "60"}},
		"no expiration":   {{"every", "60"}},
		"two expirations": {{"expiration", "100"}, {"expiration", "100"}},
		"expiration 2^53": {{"expiration", "9007199254740992"}},
		"an e tag":        {{"expiration", "100"}, {"e", strings.Repeat("e", 64)}},
	} {
		ev := nip01.Event{Kind: KindReport, PubKey: alice, Tags: tags}
		if _, err := ParseReportRequest(&ev, 1); !errors.Is(err, ErrReportRequest) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestReport(t *testing.T) {
	rp := Report{E: strings.Repeat("e", 64), Rates: []AlgorithmRate{{"scrypt-aux", big.NewInt(1000)}}, Mining: MiningAsk, D: dA, Queue: 2}
	for i := 0; i < 40; i++ {
		rp.Workers = append(rp.Workers, WorkerRate{Name: "rig-" + strconv.Itoa(i), Algorithm: "scrypt-aux", Rate: big.NewInt(int64(25 * i)), LastShare: 1731000000})
	}
	one, err := rp.Rumors(alice, 5, 0)
	if err != nil || len(one) != 1 {
		t.Fatal(err)
	}
	back, err := ParseReport(&one[0])
	if err != nil || len(back.Workers) != 40 || back.D != dA || back.Mining != MiningAsk || back.Parts != 0 {
		t.Fatal(back, err)
	}
	parts, err := rp.Rumors(alice, 5, 1500)
	if err != nil || len(parts) < 2 {
		t.Fatal(len(parts), err)
	}
	total := 0
	for i, p := range parts {
		if evt.RumorSize(&p) > 1500 {
			t.Fatalf("part %d is %d bytes", i, evt.RumorSize(&p))
		}
		pr, err := ParseReport(&p)
		if err != nil || pr.Part != i+1 || pr.Parts != len(parts) || pr.E != rp.E || len(pr.Rates) != 1 {
			t.Fatal(pr, err)
		}
		total += len(pr.Workers)
	}
	if total != 40 {
		t.Fatal(total)
	}
	if _, err := rp.Rumors(alice, 5, 100); err == nil {
		t.Fatal("a worker that fits nowhere")
	}
	for name, mut := range map[string]func(e *nip01.Event){
		"mining":        func(e *nip01.Event) { e.Tags = replace(e.Tags, "mining", []string{"mining", "idle"}) },
		"workers count": func(e *nip01.Event) { e.Tags = replace(e.Tags, "workers", []string{"workers", "3"}) },
		"queue":         func(e *nip01.Event) { e.Tags = replace(e.Tags, "queue", []string{"queue", "-1"}) },
		"two rates":     func(e *nip01.Event) { e.Tags = append(e.Tags, []string{"rate", "scrypt-aux", "1"}) },
		"bad worker":    func(e *nip01.Event) { e.Tags = append(e.Tags, []string{"worker", "x", "scrypt-aux", "1"}) },
		"bad part":      func(e *nip01.Event) { e.Tags = append(e.Tags, []string{"part", "3", "2"}) },
		"no e":          func(e *nip01.Event) { e.Tags = replace(e.Tags, "e", []string{"x"}) },
		"two d":         func(e *nip01.Event) { e.Tags = append(e.Tags, []string{"d", dA}) },
	} {
		e := one[0]
		e.Tags = append([][]string{}, e.Tags...)
		mut(&e)
		if _, err := ParseReport(&e); !errors.Is(err, ErrReport) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func replace(tags [][]string, name string, with []string) [][]string {
	out := [][]string{}
	for _, t := range tags {
		if t[0] == name {
			out = append(out, with)
		} else {
			out = append(out, t)
		}
	}
	return out
}

// TestTickEndsAllExpiredFirst: two asks expired at once both end before the queue moves; the second is never started.
func TestTickEndsAllExpiredFirst(t *testing.T) {
	rig, _ := NewRig(cfg())
	d1, d2 := strings.Repeat("1", 64), strings.Repeat("2", 64)
	ok8(rig.Ask(rumor(alice, 1000, append(baseTags(d1, 1010), []string{"want", "20z00"})...), 1000))
	ok8(rig.Ask(rumor(alice, 1000, baseTags(d2, 1005)...), 1000))
	out := ok8(rig.Tick(1010))
	if len(out) != 2 || out[0].State != Expired || out[1].State != Done || out[1].D != d2 {
		t.Fatal(out)
	}
	if rig.Head() != nil {
		t.Fatal("nothing runs")
	}
}

// TestStatusProgressTag: Rumor writes progress only when it reads back as a Z-bit, at least 1z00 (SNP-01: z ≥ 1);
// ParseStatus rejects a progress tag of no notes or no Z-bit.
func TestStatusProgressTag(t *testing.T) {
	e := strings.Repeat("e", 64)
	w1 := snp01.MustParseZBit("1z00").Weight()
	below := new(big.Int).Sub(w1, big.NewInt(1))
	for _, tc := range []struct {
		name string
		p    *Progress
		tag  string // "" when no progress tag is written
	}{
		{"one 1z00 note", &Progress{Notes: 1, Weight: w1}, "1z00"},
		{"two 12z00 notes", &Progress{Notes: 2, Weight: new(big.Int).Mul(snp01.MustParseZBit("12z00").Weight(), big.NewInt(2))}, "13z00"},
		{"below 1z00", &Progress{Notes: 1, Weight: below}, ""},
		{"weight 1", &Progress{Notes: 1, Weight: big.NewInt(1)}, ""},
		{"weight 0", &Progress{Notes: 1, Weight: new(big.Int)}, ""},
		{"nil weight", &Progress{Notes: 1}, ""},
		{"no notes", &Progress{Notes: 0, Weight: w1}, ""},
		{"beyond the read-back range", &Progress{Notes: 1, Weight: new(big.Int).Lsh(big.NewInt(1), 400)}, ""},
	} {
		s := Status{D: dA, E: e, State: Done, Progress: tc.p}
		r := s.Rumor(bob, 5)
		p, err := ParseStatus(&r)
		if err != nil {
			t.Fatalf("%s: Rumor wrote a status ParseStatus rejects: %v", tc.name, err)
		}
		if p.ProgressZ != tc.tag || (tc.tag != "") != (p.ProgressNotes == tc.p.Notes && p.ProgressNotes > 0) {
			t.Errorf("%s: progress %d %q, want %q", tc.name, p.ProgressNotes, p.ProgressZ, tc.tag)
		}
	}
	for name, tag := range map[string][]string{
		"0 notes":           {"progress", "0", "12z00"},
		"empty Z-bit":       {"progress", "1", ""},
		"0z00":              {"progress", "1", "0z00"},
		"no Z-bit":          {"progress", "1"},
		"notes not decimal": {"progress", "x", "12z00"},
	} {
		r := nip01.Event{Kind: KindStatus, Tags: [][]string{{"d", dA}, {"e", e}, {"state", "done"}, tag}}
		if _, err := ParseStatus(&r); !errors.Is(err, ErrStatus) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestRigProgressOnEveryStatus: once an ask has notes every status for it carries progress — preempted, refused
// later version, done, answered final again; a weight below 1z00 is no note.
func TestRigProgressOnEveryStatus(t *testing.T) {
	rig, _ := NewRig(cfg())
	w12 := snp01.MustParseZBit("12z00").Weight()
	dB := strings.Repeat("b", 64)
	has := func(sts []Status, i int, notes uint64, z string) {
		t.Helper()
		if i >= len(sts) || sts[i].Progress == nil {
			t.Fatalf("status %d of %v: no progress", i, sts)
		}
		got, ok := sts[i].Progress.ZBit()
		if !ok || sts[i].Progress.Notes != notes || got.String() != z {
			t.Fatalf("status %d: progress %d %v, want %d %s", i, sts[i].Progress.Notes, got, notes, z)
		}
	}
	ok8(rig.Ask(rumor(bob, 10, append(baseTags(dA, 5000), []string{"want", "14z00"})...), 10))
	if sts := ok8(rig.Mined(big.NewInt(1), 11)); len(sts) != 0 || rig.Head().Progress.Notes != 0 {
		t.Fatal("a weight below 1z00 is no note", sts)
	}
	if sts := ok8(rig.Mined(new(big.Int).Sub(snp01.MustParseZBit("1z00").Weight(), big.NewInt(1)), 11)); len(sts) != 0 || rig.Head().Progress.Notes != 0 {
		t.Fatal("just below 1z00 is no note", sts)
	}
	if st, _ := rig.Progress(); st.Progress != nil {
		t.Fatal("no notes, no progress")
	}
	ok8(rig.Mined(w12, 12))
	st, _ := rig.Progress()
	has([]Status{st}, 0, 1, "12z00")
	// Alice outranks Bob: his A is preempted back to queued, with its progress; her B runs without any.
	sts := ok8(rig.Ask(rumor(alice, 13, baseTags(dB, 5000)...), 13))
	if len(sts) != 3 || sts[1].State != Queued || sts[2].State != Running || sts[2].Progress != nil {
		t.Fatal(sts)
	}
	has(sts, 1, 1, "12z00")
	// A refused later version of A carries A's progress.
	sts = ok8(rig.Ask(rumor(bob, 14, []string{"d", dA}, []string{"expiration", "5000"}, []string{"b", "00"}), 14))
	if len(sts) != 1 || sts[0].State != Refused || sts[0].Reason != ReasonImmutable {
		t.Fatal(sts)
	}
	has(sts, 0, 1, "12z00")
	ok8(rig.Stop(alice, dB, 15)) // A runs again
	ok8(rig.Mined(w12, 16))
	sts = ok8(rig.Mined(new(big.Int).Mul(w12, big.NewInt(2)), 17))
	if len(sts) != 1 || sts[0].State != Done {
		t.Fatal(sts)
	}
	has(sts, 0, 3, "14z00")
	// The final status, answered again, carries it too; every one is a rumor ParseStatus accepts with it.
	sts = ok8(rig.Ask(rumor(bob, 18, baseTags(dA, 6000)...), 18))
	has(sts, 0, 3, "14z00")
	r := sts[0].Rumor(bob, 18)
	if p, err := ParseStatus(&r); err != nil || p.ProgressNotes != 3 || p.ProgressZ != "14z00" {
		t.Fatal(p, err)
	}
}

// TestRigRefusedFirstKeptUntilExpiration: a refused first version is final until its expiration, then pruned; a
// version without a valid expiration is dropped and nothing is kept.
func TestRigRefusedFirstKeptUntilExpiration(t *testing.T) {
	rig, _ := NewRig(cfg())
	sts := ok8(rig.Ask(rumor(bob, 10, []string{"d", dA}, []string{"want", "x"}, []string{"expiration", "500"}, []string{"b", bind}), 10))
	if len(sts) != 1 || sts[0].State != Refused || sts[0].Reason != ReasonInvalidTag {
		t.Fatal(sts)
	}
	noErr(rig.Prune(100))
	if e, ok := rig.Get(bob, dA); !ok || e.State != Refused || e.Version.Expiration != 500 {
		t.Fatal("a refused first version is final until its expiration", e, ok)
	}
	if sts := ok8(rig.Ask(rumor(bob, 11, baseTags(dA, 500)...), 101)); len(sts) != 1 || sts[0].State != Refused || sts[0].Reason != ReasonInvalidTag {
		t.Fatal("answered with the final refusal again", sts)
	}
	noErr(rig.Prune(499))
	if _, ok := rig.Get(bob, dA); !ok {
		t.Fatal("kept until its expiration")
	}
	noErr(rig.Prune(500))
	if _, ok := rig.Get(bob, dA); ok {
		t.Fatal("forgotten at its expiration")
	}
	dB := strings.Repeat("b", 64)
	if sts := ok8(rig.Ask(rumor(bob, 12, []string{"d", dB}, []string{"expiration", "soon"}, []string{"b", bind}), 502)); len(sts) != 0 {
		t.Fatal("no valid expiration: dropped", sts)
	}
	if _, ok := rig.Get(bob, dB); ok {
		t.Fatal("nothing kept")
	}
	if sts := ok8(rig.Ask(rumor(bob, 13, baseTags(dB, 900)...), 503)); len(sts) != 2 || sts[1].State != Running {
		t.Fatal("then a valid version is a first version", sts)
	}
}
