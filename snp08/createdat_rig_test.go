package snp08

import (
	"strconv"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v2/internal/evt"
	"github.com/soprinter/go-sharenote/v2/snp01"
)

// P3 R1 PAR-03, P3 R2 PAR-02: an ask created after 2^53 − 1 is refused created-at-range by the rig, naming its owner
// and d but no rumor (no id is computed over such a created_at) — a
// first version as a final entry kept (and persisted) under the real owner until its expiration, a later version
// leaving the ask as it was — and a status with that reason parses. Attack: an owner sending such asks with fresh d
// values grows nothing the rig does not forget at their expirations.
func TestRigCreatedAtRange(t *testing.T) {
	const owner = "a64db41e2968c849c2a5615ba0d6e816734a6d3e6ea6ecd6f3acb7d59daa9102"
	const now = int64(1731000000)
	z, _ := snp01.ParseZBit("12z00")
	store := &MemoryRigStore{}
	rig, err := NewRig(Config{Owners: map[string]int{owner: 1}, Algorithms: []string{"scrypt-aux"}, DefaultZ: z, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	ask := func(at uint64, d string, extra ...[]string) *nip01.Event {
		r := &nip01.Event{PubKey: owner, CreatedAt: at, Kind: KindAsk,
			Tags: append([][]string{{"d", d}, {"expiration", strconv.FormatInt(now+3600, 10)}, {"b", strings.Repeat("cd", 32)}}, extra...)}
		r.ID = evt.ID(r)
		return r
	}
	one := func(sts []Status, err error) Status {
		t.Helper()
		if err != nil || len(sts) == 0 {
			t.Fatal(sts, err)
		}
		return sts[len(sts)-1]
	}
	p := ask(1<<53, strings.Repeat("4d", 32))
	st := one(rig.Ask(p, now))
	if st.State != Refused || st.Reason != ReasonCreatedAtRange || st.E != "" || st.D != strings.Repeat("4d", 32) {
		t.Fatal(st)
	}
	if e, ok := rig.Get(owner, st.D); !ok || e.Owner != owner || e.State != Refused {
		t.Fatal("the refused first version is kept under its owner", e, ok)
	}
	if held, _ := store.Load(); len(held) != 1 || held[0].Owner != owner || held[0].Reason != ReasonCreatedAtRange {
		t.Fatal("persisted", held)
	}
	if again := one(rig.Ask(p, now+1)); again != st {
		t.Fatal("replay answers it again", again)
	}
	// The status a conforming rig sends parses.
	sr, _ := st.Rumor(owner, 1)
	if ps, err := ParseStatus(&sr); err != nil || ps.Reason != ReasonCreatedAtRange || ps.E != "" || evt.Count(&sr, "e") != 0 {
		t.Fatal(ps, err)
	}
	// Attack: a created-at-range refusal naming a rumor, and any other status naming none, are malformed.
	withE := Status{D: st.D, E: strings.Repeat("ab", 32), State: Refused, Reason: ReasonCreatedAtRange}.rumor(owner, 1)
	noE := Status{D: st.D, State: Refused, Reason: ReasonInvalidTag}.rumor(owner, 1)
	twoE := Status{D: st.D, E: strings.Repeat("ab", 32), State: Refused, Reason: ReasonInvalidTag}.rumor(owner, 1)
	twoE.Tags = append(twoE.Tags, []string{"e", strings.Repeat("cd", 32)})
	for _, bad := range []*nip01.Event{&withE, &noE, &twoE} {
		if _, err := ParseStatus(bad); err == nil {
			t.Fatal("status e rule", bad.Tags)
		}
	}
	// A later version of a running ask: refused, the ask runs as it was.
	q := ask(uint64(now+2), strings.Repeat("5e", 32))
	if st := one(rig.Ask(q, now+2)); st.State != Running {
		t.Fatal(st)
	}
	q2 := ask(1<<53, strings.Repeat("5e", 32), []string{"want", "13z00"})
	st = one(rig.Ask(q2, now+3))
	if st.State != Refused || st.Reason != ReasonCreatedAtRange || st.E != "" {
		t.Fatal(st)
	}
	if h := rig.Head(); h == nil || h.Version.ID != q.ID || h.Want != nil {
		t.Fatal("running ask untouched", h)
	}
	// 2^53 − 1, the largest: applied.
	q3 := ask(1<<53-1, strings.Repeat("5e", 32), []string{"want", "13z00"})
	if st := one(rig.Ask(q3, now+4)); st.State != Running || st.E != q3.ID {
		t.Fatal(st)
	}
	// Attack: many refused asks with fresh d values are all forgotten at their expiration.
	for i := range 50 {
		one(rig.Ask(ask(1<<53+uint64(i), strings.Repeat("0", 62)+strconv.FormatInt(int64(16+i), 16)), now+5))
	}
	if err := rig.Prune(now + 3600); err != nil {
		t.Fatal(err)
	}
	// (Q is live: Prune forgets only final asks.)
	if held, _ := store.Load(); len(held) != 1 || len(rig.asks) != 1 || held[0].D != strings.Repeat("5e", 32) {
		t.Fatal("refused asks kept past their expiration", len(held), len(rig.asks))
	}
}
