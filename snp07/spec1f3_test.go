package snp07_test

// SPEC1F3: the SPEC-1 R3 reviewer tests (.ai/loop-tools/reports/spec1-r3/spec1r3_test.go), each scenario and
// assertion kept. R3-03 and the heartbeat benchmark are verbatim (R3-03 fails on 50d1364); R3-01, R3-02, R3-04 and the
// report benchmark are ported to the SPEC1-18 view: NewTips takes the algorithm, Report no height (heights are
// derived by linking, a claim is never read). Helpers r2mine/r2chain/r2at/r2P/r2bits come from spec1f2_test.go.

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07test"
)

// R3-01 (HIGH): ONE lying NSP makes every honest stream owed. The view keeps the FIRST reporter's claimed height:
// the liar reports the real current tip X (height 100, real work, served bits) at height 1e6 a moment before an
// honest NSP reports X at 100; the quorum (liar + honest) now says X is at 1e6, at or above every honest template
// (101 on X). Honest streams owed and stale at 30 s, forever, at no cost; the liar serving 1e6+1 on X is fresh.
func TestSPEC1F3_R3_01_OneLiarHeightRace(t *testing.T) {
	view := snp07.NewTips(r2chain(), snp07test.Algorithm)
	hdrX, x := r2mine(t, [32]byte{0x63}, r2bits, 7) // the real tip X at 100
	honest := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2at(0))
	liar := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2at(0))
	honest.Watch(view, r2at(0))
	liar.Watch(view, r2at(0))
	honest.Template(101, x, r2bits, r2at(0))
	liar.Template(1_000_001, x, r2bits, r2at(0)) // dead work: a wrong height
	_ = view.Report("liar", hdrX)                // (it claimed 1e6: no height is read)
	_ = view.Report("honest-b", hdrX)            // the truth
	for s := 10.0; s <= 60; s += 10 {
		honest.Refresh(r2at(s))
		liar.Refresh(r2at(s))
		honest.Heartbeat(&snp07.Heartbeat{Height: 100, Tip: x, TipAge: uint32(s)}, r2at(s))
		liar.Heartbeat(&snp07.Heartbeat{Height: 1_000_000, Tip: x, TipAge: uint32(s)}, r2at(s))
	}
	if err := honest.Stale(r2at(60)); err != nil {
		t.Errorf("honest stream on the real tip X is %v (one liar's claimed height)", err)
	}
	if err := liar.Stale(r2at(60)); err != nil {
		t.Logf("liar: %v", err)
	}
}

// R3-02 (HIGH): one NSP's flood of 64 junk headers (one sha256d each, no work) evicts an honest report before its
// second reporter arrives: the quorum never forms, so a lagging / consistently lying source is never owed.
func TestSPEC1F3_R3_02_FloodEvictsQuorum(t *testing.T) {
	view := snp07.NewTips(r2chain(), snp07test.Algorithm)
	f := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2at(0))
	f5own(t, view, f, "src") // SPEC1F5: its own NSP's entry
	f.Watch(view, r2at(0))
	f.Template(101, r2P, r2bits, r2at(0)) // lagging/lying source on P(100)
	hdrY, _ := r2mine(t, r2P, r2bits, 9)  // the network's real block Y at 101
	_ = view.Report("b", hdrY)
	var h snp02.Header
	binary.LittleEndian.PutUint32(h[72:], r2bits)
	for i := 0; i < 64; i++ { // the liar's junk (R3: 64 = the old view's size), between b's and c's reports
		h.SetNonce(uint32(i))
		_ = view.Report("liar", h[:])
	}
	_ = view.Report("c", hdrY)
	f.Refresh(r2at(1))
	for s := 10.0; s <= 60; s += 10 {
		f.Heartbeat(&snp07.Heartbeat{Height: 100, Tip: r2P, TipAge: uint32(s)}, r2at(s))
	}
	if err := f.Stale(r2at(60)); !errors.Is(err, snp07.ErrStreamOwed) {
		t.Errorf("two honest NSPs report Y at 101, the source serves 101 on P: %v (want stream-owed)", err)
	}
}

// R3-03 (HIGH): a builder pinned on P whose node is at Q (heartbeat names Q) but which refreshes fees on P every
// 30 s (allowed: twice a minute) is never owed: each Full clears the own-heartbeat rule ("sent after the served
// template"), so the debt runs 20 s and restarts. Single-NSP hub: dead work until tip-age (600 s+; never, as Q is
// fresh on the node).
func TestSPEC1F3_R3_03_FeeRefreshResetsDebt(t *testing.T) {
	f := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2at(0))
	q := [32]byte{0x51}
	for s := 0.0; s <= 300; s += 10 {
		if int(s)%30 == 0 {
			f.Template(101, r2P, r2bits, r2at(s)) // fee refresh on the stuck P
		} else {
			f.Heartbeat(&snp07.Heartbeat{Height: 101, Tip: q, TipAge: uint32(s)}, r2at(s))
		}
		if err := f.Stale(r2at(s + 9)); errors.Is(err, snp07.ErrStreamOwed) {
			return
		}
	}
	t.Error("node at Q(101), builder serves 101 on P with a fee refresh every 30 s: never owed in 300 s")
}

// R3-04 (HIGH, the SPEC1-17 residual misstated): two colluding NSPs need no withheld block: the real current tip X
// (free) claimed at a false height owes every honest stream for as long as they wish, not "≤ one block interval".
func TestSPEC1F3_R3_04_ColludersFreeUnbounded(t *testing.T) {
	view := snp07.NewTips(r2chain(), snp07test.Algorithm)
	hdrX, x := r2mine(t, [32]byte{0x64}, r2bits, 3)
	f := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2at(0))
	f.Watch(view, r2at(0))
	f.Template(101, x, r2bits, r2at(0))
	_ = view.Report("c1", hdrX) // X is at 100 (claimed 101: no height is read)
	_ = view.Report("c2", hdrX)
	for s := 10.0; s <= 600; s += 10 { // 10 block intervals, no new block
		f.Refresh(r2at(s))
		f.Heartbeat(&snp07.Heartbeat{Height: 100, Tip: x, TipAge: uint32(s)}, r2at(s))
	}
	if err := f.Stale(r2at(600)); err != nil {
		t.Errorf("honest stream on X, colluders claim X at 101: %v after 10 min (free, unbounded)", err)
	}
}

// PERF: one report + a Refresh of 8 sources, the view full (64 blocks, all unquorumed).
func BenchmarkSPEC1F3_R3ReportRefresh8(b *testing.B) {
	view := snp07.NewTips(r2chain(), snp07test.Algorithm)
	fs := make([]*snp07.Freshness, 8)
	for i := range fs {
		fs[i] = snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2t0)
		fs[i].Watch(view, r2t0)
		fs[i].Template(101, r2P, r2bits, r2t0)
	}
	var h snp02.Header
	binary.LittleEndian.PutUint32(h[72:], r2bits)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		h.SetNonce(uint32(i))
		_ = view.Report("liar", h[:])
		for _, f := range fs {
			f.Refresh(r2t0)
		}
	}
}

func BenchmarkSPEC1F3_R3Heartbeat(b *testing.B) {
	f := snp07.NewFreshness(r2chain(), snp07test.Algorithm, r2t0)
	f.Template(101, r2P, r2bits, r2t0)
	hb := &snp07.Heartbeat{Height: 100, Tip: r2P, TipAge: 3}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		f.Heartbeat(hb, r2t0)
	}
}
