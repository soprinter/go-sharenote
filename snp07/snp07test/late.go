package snp07test

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v3/types"
)

// LateEvent is one timed event of a "late" input (at: unix ms), exactly one of: a parent ChainEvent (its own at is not
// read), a Full's prev_block, a resync of ChainEvents, a reopen of the source, or a question (ask). Flaps is the source's
// flaps in the client's memory at that moment.
type LateEvent struct {
	At     int64      `json:"at"`
	Event  *EventJSON `json:"event,omitempty"`
	Full   string     `json:"full,omitempty"`
	Resync bool       `json:"resync,omitempty"`
	Reopen bool       `json:"reopen,omitempty"`
	Ask    bool       `json:"ask,omitempty"`
	Flaps  int        `json:"flaps,omitempty"`
}

// LateInput is a "late" input: the parent chain and the source's events in arrival order. The outcome lists at each ask
// since when the source is late (unix ms, or null) and on which tip (or null), whether it is overdue, the stale verdict
// (template-late or null), and its work: the viewed tip's and the newest template's hash, or null while it has none.
type LateInput struct {
	Parent string      `json:"parent"`
	Events []LateEvent `json:"events"`
}

func evalLate(raw json.RawMessage) (any, error) {
	in, err := decode[LateInput](raw)
	if err != nil {
		return nil, err
	}
	l := snp07.NewLateness(nil, types.ChainID(in.Parent))
	since, tips, overdue, stale, work := []any{}, []any{}, []any{}, []any{}, []any{}
	for _, e := range in.Events {
		at := time.UnixMilli(e.At)
		switch {
		case e.Event != nil:
			ev := &snp07v1.ChainEvent{Chain: e.Event.Chain, Kind: snp07v1.ChainEvent_Kind(e.Event.Kind), Height: e.Event.Height,
				Block: MustHex(e.Event.Block), PrevBlock: MustHex(e.Event.Prev), Header: MustHex(e.Event.Header)}
			if err := l.Event(ev, e.Flaps, at); err != nil {
				return nil, err
			}
		case e.Full != "":
			l.Template([32]byte(MustHex(e.Full)), e.Flaps, at)
		case e.Resync:
			l.Resync()
		case e.Reopen:
			l.Reopen()
		case e.Ask:
			if s, tip, ok := l.Late(); ok {
				since, tips = append(since, s.UnixMilli()), append(tips, hx(tip[:]))
			} else {
				since, tips = append(since, nil), append(tips, nil)
			}
			overdue = append(overdue, l.Overdue(at))
			stale = append(stale, nullable(ErrName(l.Stale(at))))
			if tip, prev, w, ok := l.Work(); ok {
				work = append(work, obj{"tip": hx(tip[:]), "tip_prev": hx(prev[:]), "prev_block": hx(w[:])})
			} else {
				work = append(work, nil)
			}
		}
	}
	return obj{"since": since, "tip": tips, "overdue": overdue, "stale": stale, "work": work}, nil
}

func genLate(b *builder) {
	const T = int64(1_800_000_000_000)
	P, Q, X, C := [32]byte{0xaa}, [32]byte{0xbb}, [32]byte{0xbc}, [32]byte{0xcc} // P@100, its children Q and X, C on Q
	zero := [32]byte{0x99}
	ev := func(at int64, kind int32, h uint64, block, prev [32]byte, flaps int) LateEvent {
		return LateEvent{At: T + at, Flaps: flaps, Event: &EventJSON{Chain: string(Parent), Kind: kind, Height: h, Block: hx(block[:]), Prev: hx(prev[:])}}
	}
	con := func(at int64, h uint64, block, prev [32]byte) LateEvent { return ev(at, 1, h, block, prev, 0) }
	dis := func(at int64, h uint64, block, prev [32]byte) LateEvent { return ev(at, 2, h, block, prev, 0) }
	full := func(at int64, prev [32]byte) LateEvent { return LateEvent{At: T + at, Full: hx(prev[:])} }
	ask := func(at int64) LateEvent { return LateEvent{At: T + at, Ask: true} }
	add := func(name string, w map[string]any, e ...LateEvent) {
		b.add("late", name, LateInput{Parent: string(Parent), Events: e}, w)
	}
	since := func(v ...any) map[string]any { return map[string]any{"since": v} }
	open := []LateEvent{con(0, 100, P, zero), full(1, P)}
	with := func(e ...LateEvent) []LateEvent { return append(append([]LateEvent{}, open...), e...) }

	add("a template on the viewed tip: not late, its work known", since(nil), with(ask(60_000))...)
	add("the tip moves with no template on it: late from its event, overdue at 1 s, template-late at 30 s",
		map[string]any{"since": []any{T + 5000, T + 5000, T + 5000, T + 5000}, "overdue": []any{false, true, true, true},
			"stale": []any{nil, nil, nil, "template-late"}},
		with(con(5000, 101, Q, P), ask(5999), ask(6000), ask(34_999), ask(35_000))...)
	add("the template on the new tip ends it", since(T+5000, nil), with(con(5000, 101, Q, P), ask(5500), full(5600, Q), ask(5600))...)
	add("a template ahead of its event is not late, before and after the event", since(nil, nil),
		with(full(5000, Q), ask(5001), con(5002, 101, Q, P), ask(5003))...)
	add("a fee refresh on the old tip keeps the debt", since(T+5000), with(con(5000, 101, Q, P), full(5500, P), ask(6000))...)
	add("a further tip never restarts the debt; the tip is the newest named",
		map[string]any{"since": []any{T + 5000}, "tip": []any{hx(C[:])}, "overdue": []any{true}},
		with(con(5000, 101, Q, P), con(5900, 102, C, Q), ask(6000))...)
	add("a template on an unknown block (ahead) ends it: the tip rule mines it", since(nil), with(con(5000, 101, Q, P), full(5500, C), ask(6000))...)
	add("a tip disconnected: late from the disconnect; a template on the sibling ends it", since(T+5000, nil),
		append(with(con(100, 101, Q, P), full(101, Q)), dis(5000, 101, Q, P), ask(5000), con(5001, 101, X, P), full(5100, X), ask(5100))...)
	add("the view returning to the old tip without a new template keeps the debt: the client dropped that work", since(T+5000),
		with(con(5000, 101, Q, P), dis(5500, 101, Q, P), ask(6000))...)
	add("the view returned to the old tip and a template on it: ended", since(nil),
		with(con(5000, 101, Q, P), dis(5500, 101, Q, P), full(5600, P), ask(6000))...)
	add("a reopen keeps the debt; the new session's template counts once its view names the tip", since(T+5000, T+5000, nil),
		with(con(5000, 101, Q, P), LateEvent{At: T + 6000, Reopen: true}, ask(6000), full(6500, Q), ask(6500), con(6600, 101, Q, P), ask(6600))...)
	add("a reopened session serving the old template on the new tip is still late", since(T+5000),
		with(con(5000, 101, Q, P), LateEvent{At: T + 6000, Reopen: true}, full(6500, P), con(6600, 101, Q, P), ask(6600))...)
	add("a resync refuting the tip keeps the debt until a template", since(T+5000, nil),
		with(con(5000, 101, Q, P), LateEvent{At: T + 15_000, Resync: true}, con(15_001, 100, P, zero), ask(15_002), full(15_100, P), ask(15_100))...)
	add("a resync alone, with no debt, makes none", since(nil),
		with(LateEvent{At: T + 15_000, Resync: true}, con(15_001, 100, P, zero), ask(15_002))...)
	add("no template yet: never late", since(nil), con(0, 100, P, zero), con(5000, 101, Q, P), ask(60_000))
	add("the first Full on a known older block is late at once", since(T+10), con(0, 101, Q, P), full(10, P), ask(11))
	add("another chain's event says nothing", since(nil), with(LateEvent{At: T + 5000, Event: &EventJSON{Chain: string(Aux), Kind: 1, Height: 7, Block: hx(Q[:]), Prev: hx(P[:])}}, ask(60_000))...)
	for _, g := range []struct {
		flaps int
		ms    int64
	}{{1, 2000}, {4, 16_000}, {5, 30_000}, {40, 30_000}} {
		add(fmt.Sprintf("the grace doubles per flap, at most 30 s: %d flaps", g.flaps), map[string]any{"overdue": []any{false, true}},
			with(ev(5000, 1, 101, Q, P, g.flaps), ask(5000+g.ms-1), ask(5000+g.ms))...)
	}
	add("the grace is fixed when the debt begins", map[string]any{"overdue": []any{true}},
		with(ev(5000, 1, 101, Q, P, 0), ev(5500, 1, 102, C, Q, 5), ask(6000))...)
}
