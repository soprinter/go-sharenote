package snp07_test

// SPEC1F5: the SPEC-1 R5 reviewer tests (.ai/loop-tools/reports/spec1-r5/spec1r5_test.go), scenario and assertion
// kept. 01a, 02 and 05 verbatim; 01b, 01c, 03 and 04 give the source its own NSP's entry (f5own: SPEC1-20 makes a
// source without one unproven, never owed), and 03 sets the chain's AuxPoW version flag on the merged-mined block
// (what such a block carries). Helpers r2mine/r2chain/r2at/r2bits from spec1f2_test.go.

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07test"
)

// r5nowork returns a header on prev carrying bits whose work does NOT meet them (a free header), and its hash.
func r5nowork(t testing.TB, prev [32]byte, bits uint32, salt byte) ([]byte, [32]byte) {
	var h snp02.Header
	h.SetVersion(0x20000000)
	copy(h[4:36], prev[:])
	h[36] = salt
	binary.LittleEndian.PutUint32(h[68:], 1_800_000_000)
	binary.LittleEndian.PutUint32(h[72:], bits)
	for n := uint32(0); ; n++ {
		h.SetNonce(n)
		pw, _ := snp02.ParentHash(snp07test.Algorithm, &h)
		if !snp02.IsBlock(pw, bits) {
			c := r2chain()
			b, _ := c.BlockHash(h[:])
			return h[:], b
		}
	}
}

func r5backfill(t *testing.T, view *snp07.Tips, nsps []string, hs ...[]byte) {
	for _, n := range nsps {
		for _, h := range hs {
			if err := view.Report(n, h); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// R5-01a (HIGH): R4-01a again, at no cost, through Self. The liar's OWN ChainEvents entry adds a no-work header X on
// the network's tip B; it serves 102 on X. X's header is never hashed (own entry), its prev is B, so B is "in the
// known ancestry" ("ahead of the network") and the liar is fresh for 600 s: dead work for the group.
func TestSPEC1F5_R5_01a_LiarLinksFakeParentInOwnEntry(t *testing.T) {
	view := snp07.NewTips(r2chain(), snp07test.Algorithm)
	liar := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2at(0))
	liar.Self("liar")
	liar.Watch(view, r2at(0))
	h99, b99 := r2mine(t, [32]byte{0x91}, r2bits, 1)
	h100, b100 := r2mine(t, b99, r2bits, 2)
	h101, b101 := r2mine(t, b100, r2bits, 3)
	r5backfill(t, view, []string{"b", "c", "liar"}, h99, h100, h101)
	hx, x := r5nowork(t, b101, r2bits, 9) // free
	_ = view.Report("liar", hx)
	liar.Template(102, x, r2bits, r2at(0))
	for s := 10.0; s <= 600; s += 10 {
		liar.Refresh(r2at(s))
		liar.Heartbeat(&snp07.Heartbeat{Height: 101, Tip: x, TipAge: 3}, r2at(s))
	}
	if err := liar.Stale(r2at(600)); !errors.Is(err, snp07.ErrStreamOwed) {
		t.Errorf("liar on a no-work parent linked by its own entry: %v at 600 s (want stream-owed)", err)
	}
}

// R5-01b (HIGH): R4-01a bypassed by the served bits. The liar on the made-up parent X serves bits one unit off the
// network's (0x2000fffe vs 0x2000ffff): the quorum tip B "does not carry the served bits", so it never counts.
func TestSPEC1F5_R5_01b_LiarServesOtherBits(t *testing.T) {
	view := snp07.NewTips(r2chain(), snp07test.Algorithm)
	liar := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2at(0))
	f5own(t, view, liar, "liar")
	liar.Watch(view, r2at(0))
	x := [32]byte{0xfa, 0xce}
	liar.Template(101, x, r2bits-1, r2at(0))
	h99, b99 := r2mine(t, [32]byte{0x92}, r2bits, 1)
	h100, b100 := r2mine(t, b99, r2bits, 2)
	h101, _ := r2mine(t, b100, r2bits, 3)
	r5backfill(t, view, []string{"b", "c"}, h99, h100, h101)
	for s := 10.0; s <= 600; s += 10 {
		liar.Refresh(r2at(s))
		liar.Heartbeat(&snp07.Heartbeat{Height: 100, Tip: x, TipAge: 3}, r2at(s))
	}
	if err := liar.Stale(r2at(600)); err == nil {
		t.Error("liar on a made-up parent with bits one off the network's: fresh after 600 s (want stream-owed)")
	}
}

// R5-01c (HIGH, same root): an honest source stuck 2 blocks behind on a chain that retargets every block (bits change
// each block). Its template's bits are the next block's at its height; the network's tip, two blocks on, has other
// bits, so it never counts: the "behind by any number of blocks" claim holds only for 1 block there (tip-age only).
func TestSPEC1F5_R5_01c_LaggingAcrossPerBlockRetarget(t *testing.T) {
	view := snp07.NewTips(r2chain(), snp07test.Algorithm)
	f := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2at(0))
	f5own(t, view, f, "src")
	f.Watch(view, r2at(0))
	h99, b99 := r2mine(t, [32]byte{0x93}, 0x2000fff0, 1)
	h100, b100 := r2mine(t, b99, 0x2000ffff, 2) // the source's tip; its child's bits are 0x2000ff00
	h101, b101 := r2mine(t, b100, 0x2000ff00, 3)
	h102, _ := r2mine(t, b101, 0x2000fe00, 4)
	r5backfill(t, view, []string{"b", "c"}, h99, h100, h101, h102)
	f.Template(101, b100, 0x2000ff00, r2at(0))
	for s := 10.0; s <= 300; s += 10 {
		f.Refresh(r2at(s))
		f.Heartbeat(&snp07.Heartbeat{Height: 100, Tip: b100, TipAge: uint32(s)}, r2at(s))
	}
	if err := f.Stale(r2at(300)); !errors.Is(err, snp07.ErrStreamOwed) {
		t.Errorf("source 2 blocks behind across per-block retargets: %v at 300 s (want stream-owed)", err)
	}
}

// R5-02 (MEDIUM): an honest source AHEAD of two lagging NSPs, with no own entry (its ChainEvents not open yet, or
// forgotten on a reconnect): known ancestry = {P}, the laggers' tip B (P's parent) is "outside" it, real work, served
// bits → owed at 30 s, stale; the laggers themselves stay fresh. The text says "(the source is neither on B nor
// ahead of it)" — false without an own entry.
func TestSPEC1F5_R5_02_LeaderWithoutOwnEntryOwed(t *testing.T) {
	view := snp07.NewTips(r2chain(), snp07test.Algorithm)
	lead := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2at(0))
	lead.Watch(view, r2at(0))
	lag := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2at(0))
	lag.Self("b")
	lag.Watch(view, r2at(0))
	h99, b99 := r2mine(t, [32]byte{0x94}, r2bits, 1)
	h100, b100 := r2mine(t, b99, r2bits, 2)
	_, b101 := r2mine(t, b100, r2bits, 3) // the leader's node has it, the others not yet
	r5backfill(t, view, []string{"b", "c"}, h99, h100)
	lead.Template(102, b101, r2bits, r2at(0))
	lag.Template(101, b100, r2bits, r2at(0))
	for s := 10.0; s <= 60; s += 10 {
		lead.Refresh(r2at(s))
		lead.Heartbeat(&snp07.Heartbeat{Height: 101, Tip: b101, TipAge: uint32(s)}, r2at(s))
		lag.Refresh(r2at(s))
		lag.Heartbeat(&snp07.Heartbeat{Height: 100, Tip: b100, TipAge: uint32(s + 60)}, r2at(s))
	}
	if err := lead.Stale(r2at(60)); err != nil {
		t.Errorf("honest leader one block ahead of two lagging NSPs (no own entry): %v at 60 s (lagger: %v)", err, lag.Stale(r2at(60)))
	}
}

// R5-03 (MEDIUM): a merged-mined parent (dogecoin family: the header's own hash does not meet its bits, the work is
// in the AuxPoW). Two honest NSPs' tip carries the served bits without header work → both marked liars for the
// stream's life; their next directly-mined real-work block then never counts: a stuck source is never owed.
func TestSPEC1F5_R5_03_MergeMinedParentMarksHonestLiars(t *testing.T) {
	view := snp07.NewTips(r2chain(), snp07test.Algorithm)
	f := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2at(0))
	f5own(t, view, f, "src")
	f.Watch(view, r2at(0))
	h99, b99 := r2mine(t, [32]byte{0x95}, r2bits, 1)
	h100, b100 := r2mine(t, b99, r2bits, 2) // the stuck source's tip
	f.Template(101, b100, r2bits, r2at(0))
	hA, _ := r5nowork(t, b100, r2bits, 3) // an AuxPoW block: header work unmet (honest)
	c := r2chain()
	binary.LittleEndian.PutUint32(hA[0:], 0x20000000|c.AuxPoWFlag) // the AuxPoW version flag it carries
	a, _ := c.BlockHash(hA)
	r5backfill(t, view, []string{"b", "c"}, h99, h100, hA)
	f.Refresh(r2at(1))
	hB, _ := r2mine(t, a, r2bits, 4) // the next block, mined directly (header work)
	r5backfill(t, view, []string{"b", "c"}, hB)
	for s := 10.0; s <= 300; s += 10 {
		f.Refresh(r2at(s))
		f.Heartbeat(&snp07.Heartbeat{Height: 100, Tip: b100, TipAge: uint32(s)}, r2at(s))
	}
	if err := f.Stale(r2at(300)); !errors.Is(err, snp07.ErrStreamOwed) {
		t.Errorf("stuck source, two honest NSPs 2 blocks on (first merged-mined): %v at 300 s (want stream-owed)", err)
	}
}

// Sanity (must pass): an honest leader with its own entry linking B is never owed; Forget restores a liar's vote.
func TestSPEC1F5_R5_04_SanityOwnEntryAndForget(t *testing.T) {
	view := snp07.NewTips(r2chain(), snp07test.Algorithm)
	lead := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2at(0))
	lead.Self("a")
	lead.Watch(view, r2at(0))
	h99, b99 := r2mine(t, [32]byte{0x96}, r2bits, 1)
	h100, b100 := r2mine(t, b99, r2bits, 2)
	h101, b101 := r2mine(t, b100, r2bits, 3)
	r5backfill(t, view, []string{"b", "c"}, h99, h100)
	r5backfill(t, view, []string{"a"}, h99, h100, h101)
	lead.Template(102, b101, r2bits, r2at(0))
	for s := 10.0; s <= 120; s += 10 {
		lead.Refresh(r2at(s))
		lead.Heartbeat(&snp07.Heartbeat{Height: 101, Tip: b101, TipAge: uint32(s)}, r2at(s))
	}
	if err := lead.Stale(r2at(120)); err != nil {
		t.Errorf("leader with own entry: %v", err)
	}
	// liars: two colluders' no-work tip on P' marked; after Forget + an honest real block they count again.
	stuck := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2at(200))
	f5own(t, view, stuck, "s")
	stuck.Watch(view, r2at(200))
	stuck.Template(102, b101, r2bits, r2at(200))
	hn, _ := r5nowork(t, b101, r2bits, 7)
	r5backfill(t, view, []string{"x", "y"}, hn)
	stuck.Refresh(r2at(201))
	view.Forget("x")
	view.Forget("y")
	h102, _ := r2mine(t, b101, r2bits, 8)
	r5backfill(t, view, []string{"x", "y"}, h102)
	stuck.Refresh(r2at(202))
	for s := 210.0; s <= 260; s += 10 {
		stuck.Heartbeat(&snp07.Heartbeat{Height: 101, Tip: b101, TipAge: uint32(s - 200)}, r2at(s))
		stuck.Refresh(r2at(s))
	}
	if err := stuck.Stale(r2at(260)); !errors.Is(err, snp07.ErrStreamOwed) {
		t.Errorf("after Forget the reconnected NSPs' real block: %v (want stream-owed)", err)
	}
}

// Memory bound: 8 NSPs × 200 reports each, the pool stays ≤ #NSPs × TipWindow.
func TestSPEC1F5_R5_05_PoolBound(t *testing.T) {
	view := snp07.NewTips(r2chain(), snp07test.Algorithm)
	f := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2t0)
	f.Watch(view, r2t0)
	f.Template(101, r2P, r2bits, r2t0)
	var h snp02.Header
	copy(h[4:36], r2P[:])
	binary.LittleEndian.PutUint32(h[72:], 0x1d00ffff)
	names := []string{"n0", "n1", "n2", "n3", "n4", "n5", "n6", "n7"}
	for i := 0; i < 200; i++ {
		for j, n := range names {
			h.SetNonce(uint32(i*8 + j%2))
			_ = view.Report(n, h[:])
		}
		f.Refresh(r2t0)
	}
	if view.Pooled() > len(names)*snp07.TipWindow {
		t.Errorf("pool %d > %d", view.Pooled(), len(names)*snp07.TipWindow)
	}
	for _, n := range names {
		view.Forget(n)
	}
	if view.Pooled() != 0 {
		t.Errorf("pool %d after forgetting all", view.Pooled())
	}
}

func BenchmarkSPEC1F5_R5_SelfAncestry8(b *testing.B) { // own entry of 16 + 2 others, Refresh of 8 sources with Self
	view := snp07.NewTips(r2chain(), snp07test.Algorithm)
	prev := [32]byte{0x11}
	var hs [][]byte
	for i := 0; i < 16; i++ {
		var h snp02.Header
		copy(h[4:36], prev[:])
		binary.LittleEndian.PutUint32(h[72:], r2bits)
		hs = append(hs, append([]byte(nil), h[:]...))
		c := r2chain()
		prev, _ = c.BlockHash(hs[i])
	}
	for _, h := range hs {
		_ = view.Report("self", h)
	}
	_ = view.Report("o1", hs[0])
	_ = view.Report("o2", hs[0])
	fs := make([]*snp07.Freshness, 8)
	for i := range fs {
		fs[i] = snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2t0)
		fs[i].Self("self")
		fs[i].Watch(view, r2t0)
		fs[i].Template(117, prev, r2bits, r2t0)
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		for _, f := range fs {
			f.Refresh(r2t0)
		}
	}
}

// SPEC1F5 L1 (m06): an NSP that is the source's own for one source is never marked a liar by that source's check; a
// liar mark of others leaves it voting for another source.
func TestSPEC1F5_SelfNeverMarked(t *testing.T) {
	view := snp07.NewTips(r2chain(), snp07test.Algorithm)
	s1 := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2at(0))
	s1.Self("b")
	s1.Watch(view, r2at(0))
	s2 := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2at(0))
	f5own(t, view, s2, "e")
	s2.Watch(view, r2at(0))
	hu, _ := r5nowork(t, r2P, r2bits, 1)
	r5backfill(t, view, []string{"b", "c", "d"}, hu)
	s1.Template(101, r2P, r2bits, r2at(0))
	s1.Refresh(r2at(1)) // c and d lie; b is s1's own
	hk, _ := r2mine(t, r2P, r2bits, 2)
	r5backfill(t, view, []string{"b", "f"}, hk)
	s2.Template(101, r2P, r2bits, r2at(2))
	for s := 10.0; s <= 40; s += 10 {
		s2.Heartbeat(&snp07.Heartbeat{Height: 100, Tip: r2P, TipAge: 1}, r2at(s))
	}
	if err := s2.Stale(r2at(40)); !errors.Is(err, snp07.ErrStreamOwed) {
		t.Fatalf("b (s1's own, never a liar) and f agree on a real child: %v for s2 (want stream-owed)", err)
	}
}

// Hashes per backfill: two NSPs and the source's own NSP backfill 6 real headers each; the check hashes each own
// header the ancestry walk passes and the agreed tip once — at most 6 + 1.
func TestSPEC1F5_HashesPerBackfill(t *testing.T) {
	view := snp07.NewTips(r2chain(), snp07test.Algorithm)
	f := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2at(0))
	f.Self("own")
	f.Watch(view, r2at(0))
	prev := [32]byte{0x31}
	var hs [][]byte
	var last [32]byte
	for i := 0; i < 6; i++ {
		h, b := r2mine(t, prev, r2bits, byte(40+i))
		hs = append(hs, h)
		prev, last = b, b
	}
	r5backfill(t, view, []string{"own"}, hs...)
	hn, _ := r2mine(t, last, r2bits, 60) // the others are one ahead
	r5backfill(t, view, []string{"x", "y"}, append(hs[1:], hn)...)
	f.Template(107, last, r2bits, r2at(0))
	f.Refresh(r2at(1))
	t.Logf("hashes after a backfill of 6 from three NSPs: %d", view.PowChecks())
	if view.PowChecks() > 7 {
		t.Fatalf("%d hashes (want ≤ 7)", view.PowChecks())
	}
}
