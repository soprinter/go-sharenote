package snp07_test

// SPEC1F2, SPEC1F6: the kept SPEC-1 reviewer tests (cross-source tests removed with the rule, SPEC1-21). The R2 (.ai/loop-tools/reports/spec1-r1/r2-cor-dod, spec1-r2/att-perf-ux), each
// scenario and assertion kept. COR-01, COR-03 and UX-01 are verbatim (they fail on f90b5bc); COR-02, ATT-01 and the
// tip flood are ported to the quorum view (Tips: two distinct NSPs, the served bits, cached work) that replaces
// Freshness.Tip.

import (
	"errors"
	"testing"
	"time"

	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07test"
	"github.com/soprinter/go-sharenote/v3/types"
)

var r2t0 = time.UnixMilli(1_800_000_000_000)

func r2at(s float64) time.Time { return r2t0.Add(time.Duration(s * float64(time.Second))) }

var r2P = [32]byte{0xa0} // the served template's prev_block (height 100)

func r2chain() types.Chain {
	c, _ := types.Default().Lookup(snp07test.Parent)
	c.TargetInterval = time.Minute
	return c
}

// COR-01 (HIGH): a builder pinned on a reorged-out block ABOVE its node's new tip (a reorg to a shorter, heavier
// branch) is never owed: the own-heartbeat rule only fires for a tip at or above the template's height or a sibling
// at its parent height. The NSP's own heartbeat says (99, Q) for a minute while it serves 101 on P(100): miners
// mine a dead branch until the new branch passes height 101 (≈ 2 block intervals).
func TestSPEC1R2COR01PinnedAboveShorterTip(t *testing.T) {
	f := snp07.NewFreshness(r2chain(), r2at(0))
	f.Template(101, r2P, r2at(0))
	f.Heartbeat(&snp07.Heartbeat{Height: 100, Tip: r2P, TipAge: 5}, r2at(10))
	q := [32]byte{0x99}
	for s := 20.0; s <= 80; s += 10 { // node reorged to Q at 99; the builder never sends a template on Q
		f.Heartbeat(&snp07.Heartbeat{Height: 99, Tip: q, TipAge: uint32(s - 15)}, r2at(s))
	}
	if err := f.Stale(r2at(80)); !errors.Is(err, snp07.ErrStreamOwed) {
		t.Errorf("template on P(100), own heartbeat names Q(99) for 60 s, no new template: %v (want stream-owed)", err)
	}
}

// COR-03 (MEDIUM): stream-unproven is a stale verdict, so a failover target opened at the moment of failover is not
// "fresh" for 10 s: the client stays on the owed source (or jumps to a less preferred proven one and back).
func TestSPEC1R2COR03UnprovenBlocksFailover(t *testing.T) {
	a := snp07.NewFreshness(r2chain(), r2at(0))
	a.Template(101, r2P, r2at(0))
	a.Heartbeat(&snp07.Heartbeat{Height: 101, Tip: [32]byte{0x55}, TipAge: 1}, r2at(1)) // own tip ahead, no template
	for s := 11.0; s <= 31; s += 10 {
		a.Heartbeat(&snp07.Heartbeat{Height: 101, Tip: [32]byte{0x55}, TipAge: uint32(s)}, r2at(s))
	}
	if !errors.Is(a.Stale(r2at(31)), snp07.ErrStreamOwed) {
		t.Fatal("setup")
	}
	b := snp07.NewFreshness(r2chain(), r2at(31))
	b.Template(102, [32]byte{0x55}, r2at(31.2)) // B is on the new tip: strictly better than A
	if err := b.Stale(r2at(32)); err != nil {
		t.Errorf("failover target B on the new tip, A owed: B is %v at once (the group stays on A ~10 s more)", err)
	}
}

// UX-01: failover to an endpoint opened on demand. A is stream-silent (dead); B's stream opened at the fault and
// sent its first Full. Rule 4 makes B stale (stream-unproven) until its first heartbeat 10 s after that Full, so the
// client has "no fresh source" and keeps mining A's dead work for >= 10 s per failover. Expected: an unproven
// source ranks above a silent/owed/tip-age one for failover (rule 4 gates failback only).
func TestSPEC1R2_UX01_UnprovenDelaysFailover(t *testing.T) {
	a := snp07.NewFreshness(f1chain(), f1at(0))
	a.Template(101, f1prev, f1at(0))
	a.Heartbeat(&snp07.Heartbeat{Height: 100, Tip: f1prev, TipAge: 1}, f1at(10))
	if !errors.Is(a.Stale(f1at(40)), snp07.ErrStreamSilent) {
		t.Fatal("setup")
	}
	b := snp07.NewFreshness(f1chain(), f1at(40))
	b.Template(101, f1prev, f1at(40.2))
	if err := b.Stale(f1at(45)); err != nil {
		t.Fatalf("honest standby B opened at A's fault, 5 s later: %v — no fresh source, the group keeps A's dead work", err)
	}
}

// R3-03 (HIGH, kept): a builder pinned on P whose node is at Q (heartbeat names Q) but which refreshes fees on P every
// 30 s is owed: a Full on the same (height, prev_block) keeps the heartbeat and its debt.
func TestSPEC1R3_03_FeeRefreshResetsDebt(t *testing.T) {
	f := snp07.NewFreshness(r2chain(), r2at(0))
	q := [32]byte{0x51}
	for s := 0.0; s <= 300; s += 10 {
		if int(s)%30 == 0 {
			f.Template(101, r2P, r2at(s)) // fee refresh on the stuck P
		} else {
			f.Heartbeat(&snp07.Heartbeat{Height: 101, Tip: q, TipAge: uint32(s)}, r2at(s))
		}
		if err := f.Stale(r2at(s + 9)); errors.Is(err, snp07.ErrStreamOwed) {
			return
		}
	}
	t.Error("node at Q(101), builder serves 101 on P with a fee refresh every 30 s: never owed in 300 s")
}

// R6-01 (HIGH), reworked to SPEC1-21's move-off rule: unproven is never a steady state that keeps getting work — a
// source that never proves itself (no heartbeat within the bound, no template on a new tip) is stale 30 s after its
// stream opened, so the group moves to a fresh source.
func TestSPEC1R6_01_UnprovenNeverSteady(t *testing.T) {
	f := snp07.NewFreshness(r2chain(), r2at(0))
	f.Template(101, [32]byte{0xfa, 0xce}, r2at(0))
	for s := 5.0; s <= 25; s += 5 {
		f.Template(101, [32]byte{0xfa, 0xce}, r2at(s)) // fee refreshes, no proof
	}
	if err := f.Stale(r2at(29.9)); err != nil {
		t.Fatalf("unproven for 29.9 s: %v (want not yet stale: ranked unproven)", err)
	}
	// SPEC1-22: fee refreshes are no sign of life, so the stream is stream-silent first (both verdicts move it off).
	if err := f.Stale(r2at(30)); !errors.Is(err, snp07.ErrStreamSilent) && !errors.Is(err, snp07.ErrStreamUnproven) {
		t.Fatalf("unproven for 30 s while it keeps getting work: %v (want stale, moved off)", err)
	}
}
