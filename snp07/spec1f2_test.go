package snp07_test

// SPEC1F2: the SPEC-1 R2 reviewer tests (.ai/loop-tools/reports/spec1-r1/r2-cor-dod, spec1-r2/att-perf-ux), each
// scenario and assertion kept. COR-01, COR-03 and UX-01 are verbatim (they fail on f90b5bc); COR-02, ATT-01 and the
// tip flood are ported to the quorum view (Tips: two distinct NSPs, the served bits, cached work) that replaces
// Freshness.Tip.

import (
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07test"
	"github.com/soprinter/go-sharenote/v3/types"
)

var r2t0 = time.UnixMilli(1_800_000_000_000)

func r2at(s float64) time.Time { return r2t0.Add(time.Duration(s * float64(time.Second))) }

const r2bits = uint32(0x2000ffff) // the served bits: a real (cheap, regtest-like) target, ~256 scrypt hashes a block

var r2P = [32]byte{0xa0} // the served template's prev_block (height 100)

func r2chain() types.Chain {
	c, _ := types.Default().Lookup(snp07test.Parent)
	c.TargetInterval = time.Minute
	return c
}

// r2mine returns a header on prev with bits that meets them (real work), and its block hash.
func r2mine(t testing.TB, prev [32]byte, bits uint32, salt byte) ([]byte, [32]byte) {
	var h snp02.Header
	h.SetVersion(0x20000000)
	copy(h[4:36], prev[:])
	h[36] = salt
	binary.LittleEndian.PutUint32(h[68:], 1_800_000_000)
	binary.LittleEndian.PutUint32(h[72:], bits)
	for n := uint32(0); ; n++ {
		h.SetNonce(n)
		pw, err := snp02.ParentHash(snp07test.Algorithm, &h)
		if err != nil {
			t.Fatal(err)
		}
		if snp02.IsBlock(pw, bits) {
			c := r2chain()
			b, err := c.BlockHash(h[:])
			if err != nil {
				t.Fatal(err)
			}
			return h[:], b
		}
	}
}

// COR-01 (HIGH): a builder pinned on a reorged-out block ABOVE its node's new tip (a reorg to a shorter, heavier
// branch) is never owed: the own-heartbeat rule only fires for a tip at or above the template's height or a sibling
// at its parent height. The NSP's own heartbeat says (99, Q) for a minute while it serves 101 on P(100): miners
// mine a dead branch until the new branch passes height 101 (≈ 2 block intervals).
func TestSPEC1R2COR01PinnedAboveShorterTip(t *testing.T) {
	f := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2at(0))
	f.Template(101, r2P, r2bits, r2at(0))
	f.Heartbeat(&snp07.Heartbeat{Height: 100, Tip: r2P, TipAge: 5}, r2at(10))
	q := [32]byte{0x99}
	for s := 20.0; s <= 80; s += 10 { // node reorged to Q at 99; the builder never sends a template on Q
		f.Heartbeat(&snp07.Heartbeat{Height: 99, Tip: q, TipAge: uint32(s - 15)}, r2at(s))
	}
	if err := f.Stale(r2at(80)); !errors.Is(err, snp07.ErrStreamOwed) {
		t.Errorf("template on P(100), own heartbeat names Q(99) for 60 s, no new template: %v (want stream-owed)", err)
	}
}

// COR-02 (MEDIUM): a stuck source whose node stopped, another chain tip 2 blocks ahead reported by two NSPs (no link
// needed), and a tip reported before the source's first Full: both owed.
func TestSPEC1R2COR02UnlinkedAfterRestart(t *testing.T) {
	view := snp07.NewTips(r2chain(), snp07test.Algorithm)
	f := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2at(0))
	f5own(t, view, f, "src")
	f.Watch(view, r2at(0))
	f.Template(101, r2P, r2bits, r2at(0))
	// the network's tip at 102 on T(101): at their streams' open the NSPs backfill their last blocks (SPEC1-18), so
	// T on P reaches the client too and the height of 102 is derived through it
	hdrT, tHash := r2mine(t, r2P, r2bits, 3)
	hdr, _ := r2mine(t, tHash, r2bits, 1)
	for _, nsp := range []string{"b", "c"} {
		for _, h := range [][]byte{hdrT, hdr} {
			if err := view.Report(nsp, h); err != nil {
				t.Fatal(err)
			}
		}
	}
	f.Refresh(r2at(1))
	for s := 10.0; s <= 120; s += 10 {
		f.Heartbeat(&snp07.Heartbeat{Height: 100, Tip: r2P, TipAge: uint32(300 + s)}, r2at(s))
	}
	if f.Stale(r2at(120)) == nil {
		t.Errorf("stuck source, two NSPs 2 blocks ahead with real work: fresh at 120 s (want stale)")
	}
	view2 := snp07.NewTips(r2chain(), snp07test.Algorithm)
	g := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2at(0))
	f5own(t, view2, g, "src")
	g.Watch(view2, r2at(0))
	h101, _ := r2mine(t, r2P, r2bits, 2) // the tip at 101 on P, before the source's first Full
	_ = view2.Report("b", h101)
	_ = view2.Report("c", h101)
	g.Refresh(r2at(0.1))
	g.Template(101, r2P, r2bits, r2at(0.2))
	for s := 10.0; s <= 60; s += 10 {
		g.Heartbeat(&snp07.Heartbeat{Height: 100, Tip: r2P, TipAge: uint32(s)}, r2at(s))
	}
	if g.Stale(r2at(60)) == nil {
		t.Errorf("a counted tip at 101 on the served parent, seen before the first Full: never owed")
	}
}

// COR-03 (MEDIUM): stream-unproven is a stale verdict, so a failover target opened at the moment of failover is not
// "fresh" for 10 s: the client stays on the owed source (or jumps to a less preferred proven one and back).
func TestSPEC1R2COR03UnprovenBlocksFailover(t *testing.T) {
	a := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2at(0))
	a.Template(101, r2P, r2bits, r2at(0))
	a.Heartbeat(&snp07.Heartbeat{Height: 101, Tip: [32]byte{0x55}, TipAge: 1}, r2at(1)) // own tip ahead, no template
	for s := 11.0; s <= 31; s += 10 {
		a.Heartbeat(&snp07.Heartbeat{Height: 101, Tip: [32]byte{0x55}, TipAge: uint32(s)}, r2at(s))
	}
	if !errors.Is(a.Stale(r2at(31)), snp07.ErrStreamOwed) {
		t.Fatal("setup")
	}
	b := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2at(31))
	b.Template(102, [32]byte{0x55}, r2bits, r2at(31.2)) // B is on the new tip: strictly better than A
	if err := b.Stale(r2at(32)); err != nil {
		t.Errorf("failover target B on the new tip, A owed: B is %v at once (the group stays on A ~10 s more)", err)
	}
}

// PERF (COR-05): one NSP flooding tips costs no proof of work; a block is hashed once, after its quorum.
func TestSPEC1R2TipFloodNoWork(t *testing.T) {
	view := snp07.NewTips(r2chain(), snp07test.Algorithm)
	f := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2t0)
	f5own(t, view, f, "src")
	f.Watch(view, r2t0)
	f.Template(101, r2P, 0x1d00ffff, r2t0)
	var h snp02.Header
	h.SetVersion(0x20000000)
	copy(h[4:36], r2P[:])
	binary.LittleEndian.PutUint32(h[72:], 0x1d00ffff)
	for i := 0; i < 5000; i++ {
		h.SetNonce(uint32(i))
		if err := view.Report("liar", h[:]); err != nil {
			t.Fatal(err)
		}
		f.Refresh(r2t0)
	}
	if n := view.PowChecks(); n != 0 {
		t.Fatalf("one NSP's flood of 5000 tips cost %d proofs of work", n)
	}
	_ = view.Report("other", h[:])
	f.Refresh(r2t0)
	f.Refresh(r2t0)
	if n := view.PowChecks(); n != 1 {
		t.Fatalf("a block with its quorum hashed %d times (want once, cached)", n)
	}
	if errors.Is(f.Stale(r2t0.Add(40*time.Second)), snp07.ErrStreamOwed) {
		t.Fatal("a quorum tip whose work is not met counted")
	}
}

// BenchmarkSPEC1R2TipFlood: Report + Refresh of one NSP's flood — no hash per tip.
func BenchmarkSPEC1R2TipFlood(b *testing.B) {
	view := snp07.NewTips(r2chain(), snp07test.Algorithm)
	f := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2t0)
	f.Watch(view, r2t0)
	f.Template(101, r2P, 0x1d00ffff, r2t0)
	var h snp02.Header
	h.SetVersion(0x20000000)
	copy(h[4:36], r2P[:])
	binary.LittleEndian.PutUint32(h[72:], 0x1d00ffff)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		h.SetNonce(uint32(i))
		_ = view.Report("liar", h[:])
		f.Refresh(r2t0)
	}
}

// ATT-01: a source two blocks behind at the client's start; the network's tip (prev unknown to the client) reported by
// two NSPs counts without a link: the lagging source is owed well inside 10 minutes.
func TestSPEC1R2_ATT01_SourceBehindAtJoinNeverOwed(t *testing.T) {
	view := snp07.NewTips(f1chain(), snp07test.Algorithm)
	f := snp07.NewFreshness(f1chain(), snp07test.Algorithm, f1at(0))
	f5own(t, view, f, "src")
	f.Watch(view, f1at(0))
	f.Template(101, f1prev, r2abits, f1at(0)) // hostile/lagging A: template on 100, network is at 102
	// the network's real tip 102 (served bits met), prev = 101; the NSPs' open backfill (SPEC1-18) also brings 101
	// on the served parent, through which 102's height is derived
	h101 := f1fabricated(t, f1prev)
	c, _ := types.Default().Lookup(snp07test.Parent)
	b101, _ := c.BlockHash(h101)
	tip := f1fabricated(t, b101)
	for _, nsp := range []string{"b", "c"} {
		_ = view.Report(nsp, h101)
		_ = view.Report(nsp, tip)
	}
	f.Refresh(f1at(1))
	for s := 10; s <= 600; s += 10 {
		f.Heartbeat(&snp07.Heartbeat{Height: 100, Tip: f1prev, TipAge: 3}, f1at(float64(s)))
	}
	if err := f.Stale(f1at(600)); err == nil {
		t.Fatal("a source two blocks behind the network at the client's start reads fresh after 10 min")
	}
}

const r2abits = uint32(0x207fffff) // the served (regtest) bits: f1fabricated's headers meet them as real blocks

// UX-01: failover to an endpoint opened on demand. A is stream-silent (dead); B's stream opened at the fault and
// sent its first Full. Rule 4 makes B stale (stream-unproven) until its first heartbeat 10 s after that Full, so the
// client has "no fresh source" and keeps mining A's dead work for >= 10 s per failover. Expected: an unproven
// source ranks above a silent/owed/tip-age one for failover (rule 4 gates failback only).
func TestSPEC1R2_UX01_UnprovenDelaysFailover(t *testing.T) {
	a := snp07.NewFreshness(f1chain(), snp07test.Algorithm, f1at(0))
	a.Template(101, f1prev, r2abits, f1at(0))
	a.Heartbeat(&snp07.Heartbeat{Height: 100, Tip: f1prev, TipAge: 1}, f1at(10))
	if !errors.Is(a.Stale(f1at(40)), snp07.ErrStreamSilent) {
		t.Fatal("setup")
	}
	b := snp07.NewFreshness(f1chain(), snp07test.Algorithm, f1at(40))
	b.Template(101, f1prev, r2abits, f1at(40.2))
	if err := b.Stale(f1at(45)); err != nil {
		t.Fatalf("honest standby B opened at A's fault, 5 s later: %v — no fresh source, the group keeps A's dead work", err)
	}
}

// f5own gives a source its own NSP's ChainEvents entry (SPEC1-20: a source with no own entry is unproven and never
// owed by the cross-source rule): f.Self(name) and one header of that NSP, linking nothing.
func f5own(t testing.TB, view *snp07.Tips, f *snp07.Freshness, name string) {
	var h snp02.Header
	h[0] = 0xee
	if err := view.Report(name, h[:]); err != nil {
		t.Fatal(err)
	}
	f.Self(name)
}
