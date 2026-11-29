package snp07_test

// SPEC1F4: the SPEC-1 R4 reviewer tests (.ai/loop-tools/reports/spec1-r4/spec1r4_test.go), verbatim but for the
// names (helpers r2mine/r2chain/r2at/r2P/r2bits from spec1f2_test.go); R4-01a/01b/02 fail on 4528bea. SPEC1F5:
// 01a and 01b name the source's own NSP entry (a source without one is unproven and never owed, SPEC1-20).

import (
	"encoding/binary"
	"errors"
	"runtime"
	"testing"

	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07test"
)

// R4-01a (HIGH): a lying NSP serves 101 on a parent X that no other NSP links to (a fabricated hash), heartbeat
// consistent (100, X, tip_age 3). Two honest NSPs backfill the real chain and then the real block B at 101: their
// tips never link to X, so they are "ignored at no cost" — the liar is fresh forever (dead work for the group).
// Under the R3 height quorum it was owed at 30 s.
func TestSPEC1F4_R4_01a_LiarOnUnlinkedParent(t *testing.T) {
	view := snp07.NewTips(r2chain(), snp07test.Algorithm)
	liar := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2at(0))
	f5own(t, view, liar, "liar") // SPEC1F5: its own NSP's entry (without one it is unproven, never owed)
	liar.Watch(view, r2at(0))
	x := [32]byte{0xfa, 0xce}
	liar.Template(101, x, r2bits, r2at(0))
	h99, b99 := r2mine(t, [32]byte{0x98}, r2bits, 1)
	h100, b100 := r2mine(t, b99, r2bits, 2)
	h101, _ := r2mine(t, b100, r2bits, 3)
	for _, nsp := range []string{"b", "c"} {
		for _, h := range [][]byte{h99, h100, h101} {
			_ = view.Report(nsp, h)
		}
	}
	for s := 10.0; s <= 600; s += 10 {
		liar.Refresh(r2at(s))
		liar.Heartbeat(&snp07.Heartbeat{Height: 100, Tip: x, TipAge: 3}, r2at(s))
	}
	if err := liar.Stale(r2at(600)); err == nil {
		t.Error("liar on an unlinked parent, two NSPs on the real chain at 101: fresh after 600 s (want stream-owed)")
	}
}

// R4-01b (HIGH): an honest source whose node stopped on the losing sibling S of a 1-block fork (S and the network's
// P both at 100 on P99). Two NSPs show P then B on P (real work). B is no child of S: never owed; caught only by
// tip-age (600 s here, 2 h on Bitcoin) — R3 owed it at 30 s.
func TestSPEC1F4_R4_01b_StuckOnForkSibling(t *testing.T) {
	view := snp07.NewTips(r2chain(), snp07test.Algorithm)
	f := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2at(0))
	f.Watch(view, r2at(0))
	h99, b99 := r2mine(t, [32]byte{0x97}, r2bits, 1)
	hS, s := r2mine(t, b99, r2bits, 4)
	hP, p := r2mine(t, b99, r2bits, 5)
	hB, _ := r2mine(t, p, r2bits, 6)
	_ = view.Report("src", h99)
	_ = view.Report("src", hS) // the stuck source's own NSP
	f.Self("src")              // SPEC1F5: named as its own entry
	f.Template(101, s, r2bits, r2at(0))
	for _, nsp := range []string{"b", "c"} {
		for _, h := range [][]byte{h99, hP, hB} {
			_ = view.Report(nsp, h)
		}
	}
	for sec := 10.0; sec <= 300; sec += 10 {
		f.Refresh(r2at(sec))
		f.Heartbeat(&snp07.Heartbeat{Height: 100, Tip: s, TipAge: uint32(sec)}, r2at(sec))
	}
	if err := f.Stale(r2at(300)); !errors.Is(err, snp07.ErrStreamOwed) {
		t.Errorf("source stuck on sibling S, two NSPs at B(101) on P: %v at 300 s (want stream-owed)", err)
	}
}

// R4-02 (MEDIUM): the work cache is never evicted. Two colluding NSPs report 20 000 distinct no-work children of the
// served parent with the served bits: each costs the client one scrypt and a permanent cache entry (also one entry
// per real block for the hub's lifetime).
func TestSPEC1F4_R4_02_WorkCacheGrows(t *testing.T) {
	view := snp07.NewTips(r2chain(), snp07test.Algorithm)
	f := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2t0)
	f.Watch(view, r2t0)
	f.Template(101, r2P, r2bits, r2t0)
	var h snp02.Header
	copy(h[4:36], r2P[:])
	binary.LittleEndian.PutUint32(h[72:], 0x1d00ffff) // served bits below; hard so no nonce meets them
	f.Template(101, r2P, 0x1d00ffff, r2t0)
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	const n = 20000
	for i := 0; i < n; i++ {
		h.SetNonce(uint32(i))
		_ = view.Report("c1", h[:])
		_ = view.Report("c2", h[:])
		f.Refresh(r2t0)
	}
	runtime.GC()
	runtime.ReadMemStats(&m1)
	t.Logf("pow checks %d, live heap +%d B", view.PowChecks(), int64(m1.HeapAlloc)-int64(m0.HeapAlloc))
	if view.PowChecks() > 2*snp07.TipWindow || int64(m1.HeapAlloc)-int64(m0.HeapAlloc) > 256<<10 {
		t.Errorf("two colluders' %d fake children: %d hashes, heap +%d B (want bounded by the window)", n, view.PowChecks(), int64(m1.HeapAlloc)-int64(m0.HeapAlloc))
	}
}

// Sanity (must pass): an honest builder with a real fee change on the same parent is never owed; a reorg to a
// sibling the template follows is never owed; across a reorg the per-NSP window falls back correctly.
func TestSPEC1F4_R4_03_HonestFeeRefreshAndReorg(t *testing.T) {
	view := snp07.NewTips(r2chain(), snp07test.Algorithm)
	f := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2at(0))
	f.Watch(view, r2at(0))
	h99, b99 := r2mine(t, [32]byte{0x96}, r2bits, 1)
	hP, p := r2mine(t, b99, r2bits, 7)
	for _, nsp := range []string{"b", "c"} {
		_ = view.Report(nsp, h99)
		_ = view.Report(nsp, hP)
	}
	f.Template(101, p, r2bits, r2at(0))
	for s := 10.0; s <= 120; s += 10 {
		if int(s)%30 == 0 {
			f.Template(101, p, r2bits, r2at(s)) // fee refresh
		} else {
			f.Heartbeat(&snp07.Heartbeat{Height: 100, Tip: p, TipAge: uint32(s)}, r2at(s))
		}
		if err := f.Stale(r2at(s)); err != nil {
			t.Fatalf("honest fee refresh: %v at %v", err, s)
		}
	}
	// reorg: both NSPs disconnect P, connect sibling P2 and B2 on it; the source follows to 102 on B2
	hP2, p2 := r2mine(t, b99, r2bits, 8)
	hB2, b2 := r2mine(t, p2, r2bits, 9)
	for _, nsp := range []string{"b", "c"} {
		view.Disconnect(nsp, p)
		_ = view.Report(nsp, hP2)
		_ = view.Report(nsp, hB2)
	}
	f.Refresh(r2at(121))
	f.Template(102, b2, r2bits, r2at(125))
	for s := 130.0; s <= 200; s += 10 {
		f.Heartbeat(&snp07.Heartbeat{Height: 101, Tip: b2, TipAge: uint32(s - 120)}, r2at(s))
	}
	if err := f.Stale(r2at(200)); err != nil {
		t.Errorf("source followed the reorg: %v", err)
	}
}

func BenchmarkSPEC1F4_R4_Backfill8(b *testing.B) { // one resync backfill of 6 from one NSP + Refresh of 8 sources
	view := snp07.NewTips(r2chain(), snp07test.Algorithm)
	fs := make([]*snp07.Freshness, 8)
	for i := range fs {
		fs[i] = snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2t0)
		fs[i].Watch(view, r2t0)
		fs[i].Template(101, r2P, r2bits, r2t0)
	}
	hs := make([][]byte, 6)
	prev := [32]byte{0x11}
	for i := range hs {
		var h snp02.Header
		copy(h[4:36], prev[:])
		binary.LittleEndian.PutUint32(h[72:], r2bits)
		hs[i] = append([]byte(nil), h[:]...)
		c := r2chain()
		prev, _ = c.BlockHash(hs[i])
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		for _, h := range hs {
			_ = view.Report("n", h)
			for _, f := range fs {
				f.Refresh(r2t0)
			}
		}
	}
}
