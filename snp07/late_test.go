package snp07_test

import (
	"math/rand/v2"
	"testing"
	"time"

	"github.com/soprinter/go-sharenote/v2/snp07"
	"github.com/soprinter/go-sharenote/v2/snp07/snp07test"
	"github.com/soprinter/go-sharenote/v2/snp07/snp07v1"
)

// lateEv is one input of the model: kind 0 connected, 1 disconnected, 2 full, 3 resync, 4 reopen.
type lateEv struct {
	kind        int
	block, prev byte
	height      uint64
	flaps       int
	at          time.Time
}

// lateModel is SNP-07 §Late read from the whole history, written apart from Lateness: at each step the set of blocks
// the present ChainEvents stream named and its tip, the newest template of the session, and the debt.
func lateModel(ev []lateEv) (since time.Time, grace time.Duration, tip byte, ok bool) {
	var debt *lateEv // the step the debt began
	for i := range ev {
		// the present view: events after the last resync or reopen; the session's templates: after the last reopen
		viewFrom, tplFrom := 0, 0
		for j := 0; j <= i; j++ {
			if ev[j].kind >= 3 {
				viewFrom = j
			}
			if ev[j].kind == 4 {
				tplFrom = j
			}
		}
		named, cur, seen := map[byte]bool{}, byte(0), false
		for j := viewFrom; j <= i; j++ {
			switch ev[j].kind {
			case 0:
				named[ev[j].block], named[ev[j].prev], cur, seen = true, true, ev[j].block, true
			case 1:
				named[ev[j].block], named[ev[j].prev], cur, seen = true, true, ev[j].prev, true
			}
		}
		tpl := -1
		for j := tplFrom; j <= i; j++ {
			if ev[j].kind == 2 {
				tpl = j
			}
		}
		if !seen || tpl < 0 || ev[i].kind >= 3 {
			continue
		}
		dead := func(named map[byte]bool, cur byte) bool { return named[ev[tpl].prev] && ev[tpl].prev != cur }
		if dead(named, cur) {
			if debt == nil {
				debt = &ev[i]
			}
			tip = cur
			continue
		}
		if debt == nil {
			continue
		}
		// alive now: the debt ends when that template was never dead since it came in (at each step from it on)
		clean := true
		for k := tpl; k <= i; k++ {
			vf := 0
			for j := 0; j <= k; j++ {
				if ev[j].kind >= 3 {
					vf = j
				}
			}
			n, c, s := map[byte]bool{}, byte(0), false
			for j := vf; j <= k; j++ {
				if ev[j].kind <= 1 {
					n[ev[j].block], n[ev[j].prev], s = true, true, true
					if c = ev[j].block; ev[j].kind == 1 {
						c = ev[j].prev
					}
				}
			}
			if s && ev[k].kind < 3 && dead(n, c) {
				clean = false
			}
		}
		if clean && !tplBefore(ev, tpl, debt) {
			debt = nil
			continue
		}
		tip = cur
	}
	if debt == nil {
		return time.Time{}, 0, 0, false
	}
	g := time.Second
	for f := 0; f < debt.flaps && g < 30*time.Second; f++ {
		g += g
	}
	return debt.at, min(g, 30*time.Second), tip, true
}

// tplBefore: the template came before the debt's step (it cannot pay it).
func tplBefore(ev []lateEv, tpl int, debt *lateEv) bool {
	return &ev[tpl] != debt && tpl < indexOf(ev, debt)
}

func indexOf(ev []lateEv, e *lateEv) int {
	for i := range ev {
		if &ev[i] == e {
			return i
		}
	}
	return -1
}

func feedLate(l *snp07.Lateness, e lateEv) {
	b := func(x byte) []byte { v := [32]byte{x}; return v[:] }
	switch e.kind {
	case 0, 1:
		k := snp07v1.ChainEvent_KIND_CONNECTED
		if e.kind == 1 {
			k = snp07v1.ChainEvent_KIND_DISCONNECTED
		}
		_ = l.Event(&snp07v1.ChainEvent{Chain: string(snp07test.Parent), Kind: k, Height: e.height, Block: b(e.block), PrevBlock: b(e.prev)}, e.flaps, e.at)
	case 2:
		l.Template([32]byte{e.prev}, e.flaps, e.at)
	case 3:
		l.Resync()
	case 4:
		l.Reopen()
	}
}

// TestLatenessModel: Lateness agrees with the model on random histories over a few blocks (reorgs, resyncs, reopens,
// templates ahead, behind and on siblings), and its grace and stale edges hold to the millisecond.
func TestLatenessModel(t *testing.T) {
	r := rand.New(rand.NewPCG(19, 7))
	t0 := time.UnixMilli(1_800_000_000_000)
	lates := 0
	for round := 0; round < 20_000; round++ {
		l := snp07.NewLateness(nil, snp07test.Parent)
		var ev []lateEv
		at := t0
		for i := 0; i < 1+r.IntN(14); i++ {
			at = at.Add(time.Duration(1+r.IntN(9000)) * time.Millisecond)
			e := lateEv{kind: []int{0, 0, 0, 1, 2, 2, 2, 2, 3, 4}[r.IntN(10)], block: byte(1 + r.IntN(4)), prev: byte(1 + r.IntN(4)), height: 100, flaps: r.IntN(7), at: at}
			ev = append(ev, e)
			feedLate(l, e)
			since, grace, tip, ok := lateModel(ev)
			gs, gt, gok := l.Late()
			if gok != ok || !gs.Equal(since) || (ok && (gt != [32]byte{tip} || l.Grace() != grace)) {
				t.Fatalf("round %d after %+v: late %v %v %x grace %v, model %v %v %x %v", round, ev, gok, gs.Sub(t0), gt[:1], l.Grace(), ok, since.Sub(t0), tip, grace)
			}
			if !ok {
				if l.Overdue(at.Add(time.Hour)) || l.Stale(at.Add(time.Hour)) != nil {
					t.Fatal("overdue or stale while not late")
				}
				continue
			}
			lates++
			if l.Overdue(since.Add(grace-time.Millisecond)) || !l.Overdue(since.Add(grace)) ||
				l.Stale(since.Add(30*time.Second-time.Millisecond)) != nil || l.Stale(since.Add(30*time.Second)) != snp07.ErrTemplateLate {
				t.Fatal("the grace or stale edge")
			}
			if _, _, _, w := l.Work(); w {
				t.Fatal("a late source has work")
			}
		}
	}
	if lates < 10_000 {
		t.Fatalf("only %d late states", lates)
	}
}

// TestLatenessNoAllocs: a template, and a tip after the memory filled, allocate nothing (the client's template path).
func TestLatenessTemplateNoAllocs(t *testing.T) {
	l := snp07.NewLateness(nil, snp07test.Parent)
	at := time.UnixMilli(1)
	feedLate(l, lateEv{kind: 0, block: 1, prev: 2, height: 9, at: at})
	if n := testing.AllocsPerRun(100, func() { l.Template([32]byte{1}, 0, at) }); n != 0 {
		t.Fatalf("%v allocs per template", n)
	}
}
