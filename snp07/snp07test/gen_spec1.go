package snp07test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v3/types"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// genSpec1 generates the cases of the SPEC-1 amendments (SNP-07 §Heartbeat, §Status receipts, §Payment receipts,
// orders, the auth start bound).
func genSpec1(b *builder) {
	genHeartbeat(b)
	genFreshness(b)
	genStatusReceipts(b)
	genPaymentReceipts(b)
	genOrders(b)
	genStartBound(b)
}

func genHeartbeat(b *builder) {
	fx := New(Default)
	var enc snp07.Encoder
	t1 := clone(fx.Template)
	m1 := enc.Full(t1)
	t2 := clone(t1)
	t2.ID, t2.Token, t2.Clean = []byte("tpl-0002"), []byte("token-0002"), false
	m2 := enc.Full(t2)
	t3 := clone(t2)
	t3.ID, t3.Token = []byte("tpl-0003"), []byte("token-0003")
	t3.Aux[0].Height++
	Rebranch(fx.Registry, t3)
	m3, err := enc.Delta(t3)
	if err != nil {
		panic(err)
	}
	tip := [32]byte{0x7a, 0x01}
	hb := func(id []byte, f func(*snp07v1.Template)) string {
		m := (&snp07.Heartbeat{TemplateID: id, Height: t1.Height - 1, Tip: tip, TipAge: 7}).Proto()
		if f != nil {
			f(m)
		}
		return wire(m)
	}
	okT := map[string]any{"kind": "template", "error": nil}
	okH := map[string]any{"kind": "heartbeat", "error": nil}
	fail := func(e string) map[string]any { return map[string]any{"kind": nil, "error": e, "reopen": true} }
	seq := func(name string, msgs []string, w ...map[string]any) {
		b.addSeq("heartbeat", name, HeartbeatInput{Messages: msgs}, w)
	}
	seq("a Full, then a heartbeat naming it: read, nothing changed", []string{wire(m1), hb(t1.ID, nil)}, okT,
		map[string]any{"kind": "heartbeat", "error": nil, "heartbeat": HeartbeatJSON{TemplateID: hx(t1.ID), Height: t1.Height - 1,
			Tip: hx(tip[:]), TipAge: 7}})
	seq("after an AuxDelta, a heartbeat names the delta's template", []string{wire(m1), wire(m2), wire(m3), hb(t3.ID, nil)}, okT, okT, okT, okH)
	seq("a heartbeat changes no base: an AuxDelta on the template before it applies", []string{wire(m1), wire(m2), hb(t2.ID, nil), wire(m3)},
		okT, okT, okH, okT)
	seq("a heartbeat before any Full: first-not-full", []string{hb(t1.ID, nil)}, fail("first-not-full"))
	seq("a heartbeat with an id on its Template: heartbeat", []string{wire(m1), hb(t1.ID, func(m *snp07v1.Template) { m.Id = t1.ID })},
		okT, fail("heartbeat"))
	seq("a heartbeat with a token on its Template: heartbeat", []string{wire(m1), hb(t1.ID, func(m *snp07v1.Template) { m.Token = []byte("t") })},
		okT, fail("heartbeat"))
	seq("a heartbeat with a tip of 31 bytes: heartbeat", []string{wire(m1), hb(t1.ID, func(m *snp07v1.Template) {
		m.GetHeartbeat().Tip = m.GetHeartbeat().Tip[:31]
	})}, okT, fail("heartbeat"))
	seq("a heartbeat naming an older template: heartbeat", []string{wire(m1), wire(m2), hb(t1.ID, nil)}, okT, okT, fail("heartbeat"))
	seq("a heartbeat with no template_id: heartbeat", []string{wire(m1), hb(nil, nil)}, okT, fail("heartbeat"))
	zero := (&snp07.Heartbeat{TemplateID: t1.ID}).Proto()
	seq("a heartbeat at height 0, tip age 0 (defaults not written): read", []string{wire(m1), wire(zero)}, okT,
		map[string]any{"kind": "heartbeat", "error": nil, "canonical": wire(zero)})
	again := proto.Clone(m2).(*snp07v1.Template)
	again.Id = bytes.Clone(t1.ID)
	seq("a template repeating the id of the one last written (a re-send): repeat", []string{wire(m1), wire(again)}, okT, fail("repeat"))
	seq("a template reusing an older id, not the last: read", []string{wire(m1), wire(m2), func() string {
		m := proto.Clone(m1).(*snp07v1.Template)
		m.GetFull().Clean = false
		return wire(m)
	}()}, okT, okT, okT)
	big := (&snp07.Heartbeat{TemplateID: bytes.Repeat([]byte{0xee}, 128), Height: 1 << 40, Tip: tip, TipAge: 1<<32 - 1}).Proto()
	long := proto.Clone(m1).(*snp07v1.Template)
	long.Id = bytes.Repeat([]byte{0xee}, 128)
	seq("a heartbeat with every field at its largest: read, canonical bytes", []string{wire(long), wire(big)}, okT,
		map[string]any{"kind": "heartbeat", "error": nil, "canonical": wire(big)})
	seq("an unknown field in a heartbeat (99): ignored", []string{wire(m1), withField(hb(t1.ID, nil), 99, nil)}, okT, okH)
}

// mineAux is a merged-mined parent header on prev with bits: the chain's AuxPoW version flag, no header work.
func mineAux(prev [32]byte, bits uint32, salt uint32) (string, [32]byte) {
	c, _ := types.Default().Lookup(Parent)
	var h snp02.Header
	h.SetVersion(int32(0x20000000 | c.AuxPoWFlag))
	copy(h[4:36], prev[:])
	binary.LittleEndian.PutUint32(h[36:], salt)
	binary.LittleEndian.PutUint32(h[68:], 1_800_000_000)
	binary.LittleEndian.PutUint32(h[72:], bits)
	for n := uint32(0); ; n++ {
		h.SetNonce(n)
		pw, _ := snp02.ParentHash(Algorithm, &h)
		if !snp02.IsBlock(pw, bits) {
			break
		}
	}
	b, _ := c.BlockHash(h[:])
	return hx(h[:]), b
}

// mineTip is a parent header on prev with bits, meeting them under the fixture's algorithm (met) or not, and its
// block hash.
func mineTip(prev [32]byte, bits uint32, salt uint32, met bool) (string, [32]byte) {
	c, _ := types.Default().Lookup(Parent)
	var h snp02.Header
	h.SetVersion(0x20000000)
	copy(h[4:36], prev[:])
	binary.LittleEndian.PutUint32(h[36:], salt)
	binary.LittleEndian.PutUint32(h[68:], 1_800_000_000)
	binary.LittleEndian.PutUint32(h[72:], bits)
	for n := uint32(0); ; n++ {
		h.SetNonce(n)
		pw, err := snp02.ParentHash(Algorithm, &h)
		if err != nil {
			panic(err)
		}
		if snp02.IsBlock(pw, bits) == met {
			break
		}
	}
	b, err := c.BlockHash(h[:])
	if err != nil {
		panic(err)
	}
	return hx(h[:]), b
}

func genFreshness(b *builder) {
	const T = int64(1_800_000_000_000)
	const easy, hard = uint32(0x207fffff), uint32(0x1f00ffff)
	s := func(sec float64) int64 { return T + int64(sec*1000) }
	A := [32]byte{0xaa} // the served template's prev_block (height 100)
	B := [32]byte{0xbb} // a sibling of A at height 100
	Q := [32]byte{0x99} // a block at height 99 (a shorter branch)
	full := func(at int64, h uint64, prev [32]byte, bits uint32) FreshEvent {
		return FreshEvent{At: at, Full: &FreshFull{Height: h, Prev: hx(prev[:]), Bits: bits}}
	}
	beat := func(at int64, h uint64, tip [32]byte, age uint32) FreshEvent {
		return FreshEvent{At: at, Heartbeat: &FreshHeartbeat{Height: h, Tip: hx(tip[:]), TipAge: age}}
	}
	tip := func(at int64, nsp string, hdr string) FreshEvent {
		return FreshEvent{At: at, Tip: &FreshTip{NSP: nsp, Header: hdr}}
	}
	junk := func(at int64, nsp string, n int) []FreshEvent { // n headers of no work, one sha256d each
		var ev []FreshEvent
		for i := range n {
			var h snp02.Header
			binary.LittleEndian.PutUint32(h[0:], uint32(i))
			binary.LittleEndian.PutUint32(h[72:], easy)
			ev = append(ev, tip(at, nsp, hx(h[:])))
		}
		return ev
	}
	disc := func(at int64, nsp string, blk [32]byte) FreshEvent {
		return FreshEvent{At: at, Disconnect: &FreshDisconnect{NSP: nsp, Block: hx(blk[:])}}
	}
	reopen := func(at int64) FreshEvent { return FreshEvent{At: at, Reopen: true} }
	ask := func(at int64) FreshEvent { return FreshEvent{At: at, Ask: true} }
	delta := func(at int64) FreshEvent { return FreshEvent{At: at, Delta: true} }
	beats := func(from, to int, h uint64, t [32]byte) []FreshEvent { // every 10 s, the tip 5 s old
		var ev []FreshEvent
		for x := from; x <= to; x += 10 {
			ev = append(ev, beat(s(float64(x)), h, t, 5))
		}
		return ev
	}
	cat := func(parts ...[]FreshEvent) []FreshEvent {
		var ev []FreshEvent
		for _, p := range parts {
			ev = append(ev, p...)
		}
		return ev
	}
	one := func(e ...FreshEvent) []FreshEvent { return e }
	add := func(name string, interval uint64, ev []FreshEvent, w map[string]any) {
		b.add("freshness", name, FreshnessInput{Chain: string(Parent), Algorithm: Algorithm, Interval: interval, Opened: T, Events: ev}, w)
	}
	st := func(v ...any) map[string]any { return map[string]any{"stale": v} }
	na, nb, nc, nd := hx([]byte("nsp-a")), hx([]byte("nsp-b")), hx([]byte("nsp-c")), hx([]byte("nsp-d"))
	child, childHash := mineTip(A, easy, 1, true)         // a real block on A at the served bits: height 101
	far, _ := mineTip([32]byte{0x65}, easy, 2, true)      // a real block on a block the client never saw
	grand, grandHash := mineTip(childHash, easy, 7, true) // a real block on the child
	aHdr, _ := mineTip(B, easy, 8, true)                  // a real block on another branch (an earlier tip)
	_, sibHash := mineTip(B, easy, 10, true)              // a losing sibling of the child's branch
	unmet2, _ := mineTip(A, easy, 11, false)              // another no-work header with the served bits
	great, greatHash := mineTip(grandHash, easy, 12, true)
	fakeOnChild, fakeOnChildHash := mineTip(childHash, easy, 13, false) // a no-work header on the child
	farParent, _ := mineTip([32]byte{0x66}, easy, 14, true)             // an earlier tip of another branch
	const rt1, rt2 = uint32(0x207ff000), uint32(0x207fe000)             // per-block retargets: the served, then the tip's
	_, rtChildHash := mineTip(A, rt1, 15, true)
	rtTip, _ := mineTip(rtChildHash, rt2, 16, true)
	auxTip, auxHash := mineAux(A, easy, 17)      // a merged-mined block: the AuxPoW flag, no header work
	onAux, _ := mineTip(auxHash, easy, 18, true) // the next block on it, mined directly
	easyLie, _ := mineTip(A, easy, 4, true)      // meets its own easy bits, not the served (hard) ones
	unmet, _ := mineTip(A, easy, 5, false)       // the served bits, the work not met

	// own-stream rules
	add("a Full, then heartbeats on its parent every 10 s: fresh, proven, clean", 60,
		cat(one(full(s(0), 101, A, easy)), beats(10, 30, 100, A), one(ask(s(39.999)))),
		map[string]any{"stale": []any{nil}, "unproven": []any{false}, "clean": []any{true}})
	add("a new stream is unproven until its first heartbeat within the bound — not stale, not clean", 60,
		one(full(s(0), 101, A, easy), ask(s(5)), beat(s(10), 100, A, 5), ask(s(11))),
		map[string]any{"stale": []any{nil, nil}, "unproven": []any{true, false}, "clean": []any{false, true}})
	add("an aged heartbeat never proves the stream; a young one does", 60,
		one(full(s(0), 101, A, easy), beat(s(10), 100, A, 800), ask(s(11)), beat(s(20), 100, A, 5), ask(s(21))),
		map[string]any{"stale": []any{"tip-age", nil}, "unproven": []any{true, false}, "clean": []any{false, true}})
	add("no Full from the open: stream-silent at 30 s", 60, one(ask(s(29.999)), ask(s(30))), st(nil, "stream-silent"))
	add("AuxDeltas do not count: stream-silent 30 s after the last Full or heartbeat", 60,
		one(full(s(0), 101, A, easy), beat(s(5), 100, A, 1), delta(s(15)), delta(s(25)), ask(s(34.999)), ask(s(35))), st(nil, "stream-silent"))
	add("the own heartbeat names a tip at the template's height: stream-owed 30 s after it, never clean meanwhile", 60,
		cat(one(full(s(0), 101, A, easy)), beats(10, 40, 101, B), one(ask(s(20)), ask(s(39.999)), ask(s(40)))),
		map[string]any{"stale": []any{nil, nil, "stream-owed"}, "clean": []any{false, false, false}})
	add("the own heartbeat names a sibling of the served prev_block at the same height: stream-owed (a pinned builder)", 60,
		cat(one(full(s(0), 101, A, easy)), beats(10, 40, 100, B), one(ask(s(39.999)), ask(s(40)))), st(nil, "stream-owed"))
	add("the own heartbeat names a lower tip on another branch while the template stays on the old one: stream-owed (pinned above a shorter tip)", 60,
		cat(one(full(s(0), 101, A, easy), beat(s(10), 100, A, 5)), beats(20, 50, 99, Q), one(ask(s(49.999)), ask(s(50)))), st(nil, "stream-owed"))
	add("a reorg to a shorter branch the template follows: nothing owed", 60,
		cat(one(full(s(0), 101, A, easy), beat(s(10), 100, A, 10), full(s(12), 100, Q, easy)), beats(22, 52, 99, Q), one(ask(s(53)))),
		map[string]any{"stale": []any{nil}, "clean": []any{true}})
	add("owed, then a template on the named tip: settled; a heartbeat older than the template is not held against it", 60,
		cat(one(full(s(0), 101, A, easy), beat(s(10), 101, B, 1), full(s(15), 102, B, easy), ask(s(16))), beats(25, 45, 101, B), one(ask(s(46)))),
		map[string]any{"stale": []any{nil, nil}, "clean": []any{true, true}})
	add("tip age on a 1-minute chain: 720 s fresh, 721 s tip-age, a template on a newer tip clears it", 60,
		one(full(s(0), 101, A, easy), beat(s(10), 100, A, 720), ask(s(11)), beat(s(20), 100, A, 721), ask(s(21)), full(s(25), 102, B, easy), ask(s(26))),
		st(nil, "tip-age", nil))
	add("tip age: a template on the same tip does not clear it, a younger heartbeat does", 60,
		one(full(s(0), 101, A, easy), beat(s(10), 100, A, 900), full(s(12), 101, A, easy), ask(s(13)), beat(s(22), 100, A, 5), ask(s(23))),
		st("tip-age", nil))
	add("tip age on a 1-second chain: the 600 s floor", 1,
		one(full(s(0), 101, A, easy), beat(s(10), 100, A, 600), ask(s(11)), beat(s(20), 100, A, 601), ask(s(21))), st(nil, "tip-age"))
	add("a reopen after tip-age: still tip-age (a reopen cures nothing), fresh and clean once a heartbeat is within the bound", 60,
		one(full(s(0), 101, A, easy), beat(s(10), 100, A, 2000), reopen(s(11)), full(s(11.1), 101, A, easy), ask(s(12)), ask(s(20)), beat(s(21.1), 100, A, 5), ask(s(22))),
		map[string]any{"stale": []any{"tip-age", "tip-age", nil}, "clean": []any{false, false, true}})
	add("A→B→A: a reopened source ranks unproven (above stale) and is clean only after its heartbeat — the failback waits one heartbeat interval", 60,
		one(full(s(0), 101, A, easy), beat(s(10), 100, A, 5), ask(s(40.5)), reopen(s(41)), full(s(41.2), 101, A, easy), ask(s(42)), ask(s(51)),
			beat(s(51.2), 100, A, 1), ask(s(51.3))),
		map[string]any{"stale": []any{"stream-silent", nil, nil, nil}, "unproven": []any{false, true, true, false}, "clean": []any{false, false, false, true}})
	add("silent and owed both hold: stream-silent first", 60,
		one(full(s(0), 101, A, easy), beat(s(0.5), 101, B, 1), ask(s(30.5))), st("stream-silent"))
	add("owed and tip-age both hold: stream-owed first", 60,
		one(full(s(0), 101, A, easy), beat(s(10), 101, B, 800), beat(s(20), 101, B, 810), beat(s(30), 101, B, 820), beat(s(40), 101, B, 830), ask(s(40))),
		st("stream-owed"))

	// cross-source rule (SPEC1-20): the source has its own NSP's entry (na); two other NSPs' latest tips are one block
	// outside its known ancestry (its prev_block and the ancestors its own entry links through headers with their own
	// work) that meets its own bits, no easier than the served target × the step, and is no AuxPoW header
	addX := func(name string, ev []FreshEvent, w map[string]any) { // with the source's own entry
		b.add("freshness", name, FreshnessInput{Chain: string(Parent), Algorithm: Algorithm, Self: na, Interval: 60, Opened: T,
			Events: append([]FreshEvent{tip(s(0), na, aHdr)}, ev...)}, w)
	}
	addS := func(name, self string, ev []FreshEvent, w map[string]any) {
		b.add("freshness", name, FreshnessInput{Chain: string(Parent), Algorithm: Algorithm, Self: self, Interval: 60, Opened: T, Events: ev}, w)
	}
	addX("one other NSP's real block on the served parent: not counted, no work hashed",
		cat(one(full(s(0), 101, A, easy), tip(s(5), nb, child)), beats(10, 60, 100, A), one(ask(s(60)))),
		map[string]any{"stale": []any{nil}, "pow_checks": 0})
	addX("the same NSP reporting it twice is one NSP: not counted",
		cat(one(full(s(0), 101, A, easy), tip(s(5), nb, child), tip(s(6), nb, child)), beats(10, 60, 100, A), one(ask(s(60)))),
		map[string]any{"stale": []any{nil}, "pow_checks": 0})
	addX("two other NSPs' latest tips are one real child of the served parent: stream-owed 30 s after the second, one hash",
		cat(one(full(s(0), 101, A, easy), tip(s(5), nb, child), tip(s(6), nc, child)), beats(10, 40, 100, A), one(ask(s(35.999)), ask(s(36)))),
		map[string]any{"stale": []any{nil, "stream-owed"}, "pow_checks": 1})
	addX("three NSPs: the work is hashed once",
		cat(one(full(s(0), 101, A, easy), tip(s(5), nb, child), tip(s(6), nc, child), tip(s(7), nd, child)), beats(10, 40, 100, A), one(ask(s(36)))),
		map[string]any{"stale": []any{"stream-owed"}, "pow_checks": 1})
	addX("two NSPs on different tips (one a block ahead of the other): no agreement yet, nothing owed",
		cat(one(full(s(0), 101, A, easy), tip(s(5), nb, child), tip(s(6), nc, child), tip(s(7), nc, grand)), beats(10, 40, 100, A), one(ask(s(40)))),
		map[string]any{"stale": []any{nil}})
	addX("two NSPs' latest tips are the served parent itself: nothing owed",
		cat(one(full(s(0), 102, childHash, easy), tip(s(5), nb, child), tip(s(6), nc, child)), beats(10, 600, 101, childHash), one(ask(s(600)))),
		map[string]any{"stale": []any{nil}, "pow_checks": 0})
	addX("a source on a made-up parent (its heartbeat agreeing): two NSPs on the real chain owe it",
		cat(one(full(s(0), 101, B, easy), tip(s(1), nb, far), tip(s(1), nc, far)), beats(10, 40, 100, B), one(ask(s(30.999)), ask(s(31)))),
		map[string]any{"stale": []any{nil, "stream-owed"}, "pow_checks": 1})
	addX("a source on a made-up parent serving bits one unit off the network's: still owed (no bits equality)",
		cat(one(full(s(0), 101, B, easy-1), tip(s(1), nb, far), tip(s(1), nc, far)), beats(10, 40, 100, B), one(ask(s(31)))),
		map[string]any{"stale": []any{"stream-owed"}})
	addX("a source stuck on the losing sibling of a fork: two NSPs on the winning branch owe it",
		cat(one(full(s(0), 101, sibHash, easy), tip(s(1), nb, child), tip(s(1), nb, grand), tip(s(1), nc, child), tip(s(1), nc, grand)), beats(10, 40, 100, sibHash), one(ask(s(31)))),
		map[string]any{"stale": []any{"stream-owed"}})
	addX("a source two blocks behind when the NSPs' streams open: their common tip owes it",
		cat(one(full(s(0), 101, A, easy), tip(s(1), nb, child), tip(s(1), nb, grand), tip(s(1), nc, child), tip(s(1), nc, grand)), beats(10, 40, 100, A), one(ask(s(30.999)), ask(s(31)))),
		map[string]any{"stale": []any{nil, "stream-owed"}})
	addX("a source behind across a per-block retarget (the tip's bits differ, within the step): owed",
		cat(one(full(s(0), 101, A, rt1), tip(s(1), nb, rtTip), tip(s(1), nc, rtTip)), beats(10, 40, 100, A), one(ask(s(31)))),
		map[string]any{"stale": []any{"stream-owed"}})
	addX("a tip easier than the served target × the step: implausible, never counted, no hash, no mark",
		cat(one(full(s(0), 101, A, hard), tip(s(5), nb, easyLie), tip(s(6), nc, easyLie)), beats(10, 60, 100, A), one(ask(s(60)))),
		map[string]any{"stale": []any{nil}, "pow_checks": 0})
	addS("a source ahead of the network (its own entry links the others' tip below its parent): never owed", na,
		cat(one(tip(s(0), na, child), tip(s(0), na, grand), full(s(0.5), 103, grandHash, easy), tip(s(1), nb, child), tip(s(1), nc, child)), beats(10, 60, 102, grandHash), one(ask(s(60)))),
		map[string]any{"stale": []any{nil}, "pow_checks": 1})
	addS("a source two blocks ahead (its own entry links the others' tip two below its parent): never owed", na,
		cat(one(tip(s(0), na, child), tip(s(0), na, grand), tip(s(0), na, great), full(s(0.5), 104, greatHash, easy), tip(s(1), nb, child), tip(s(1), nc, child)), beats(10, 60, 103, greatHash), one(ask(s(60)))),
		map[string]any{"stale": []any{nil}})
	addS("a source's own entry linking the others' tip through a header without its work: the ancestry ends there, owed", na,
		cat(one(tip(s(0), na, child), tip(s(0), na, fakeOnChild), full(s(0.5), 103, fakeOnChildHash, easy), tip(s(1), nb, child), tip(s(1), nc, child)), beats(10, 40, 102, fakeOnChildHash), one(ask(s(31)))),
		map[string]any{"stale": []any{"stream-owed"}})
	add("a source with no own entry while others report: unproven, never owed by the cross-source rule", 60,
		cat(one(full(s(0.5), 103, grandHash, easy), tip(s(1), nb, child), tip(s(1), nc, child)), beats(10, 40, 102, grandHash), one(ask(s(40)))),
		map[string]any{"stale": []any{nil}, "unproven": []any{true}, "clean": []any{false}})
	addS("the source's own NSP's tip never counts against it", nb,
		cat(one(full(s(0), 101, A, easy), tip(s(5), nb, child), tip(s(6), nc, child)), beats(10, 60, 100, A), one(ask(s(60)))),
		map[string]any{"stale": []any{nil}})
	addX("two NSPs' tips without the work of their own bits: one hash, both NSPs lie and never count again",
		cat(one(full(s(0), 101, A, easy), tip(s(5), nb, unmet), tip(s(6), nc, unmet), tip(s(7), nb, unmet2), tip(s(8), nc, unmet2), tip(s(9), nb, child), tip(s(9), nc, child)), beats(10, 60, 100, A), one(ask(s(60)))),
		map[string]any{"stale": []any{nil}, "pow_checks": 1})
	addX("liars forgotten (their streams closed) count again on reconnect",
		cat(one(full(s(0), 101, A, easy), tip(s(5), nb, unmet), tip(s(6), nc, unmet), FreshEvent{At: s(7), Forget: nb}, FreshEvent{At: s(7), Forget: nc},
			tip(s(8), nb, child), tip(s(8), nc, child)), beats(10, 40, 100, A), one(ask(s(37.999)), ask(s(38)))),
		map[string]any{"stale": []any{nil, "stream-owed"}})
	addX("an AuxPoW tip (version flag) neither counts nor marks: the next real block on it counts",
		cat(one(full(s(0), 101, A, easy), tip(s(5), nb, auxTip), tip(s(6), nc, auxTip), tip(s(7), nb, onAux), tip(s(8), nc, onAux)), beats(10, 40, 100, A), one(ask(s(37.999)), ask(s(38)))),
		map[string]any{"stale": []any{nil, "stream-owed"}, "pow_checks": 1})
	addX("an NSP forgotten (its stream closed) no longer counts",
		cat(one(full(s(0), 101, A, easy), tip(s(5), nb, child), tip(s(6), nc, child), FreshEvent{At: s(10), Forget: nc}), beats(10, 60, 100, A), one(ask(s(60)))),
		map[string]any{"stale": []any{nil}, "pooled": 2})
	addX("an NSP's entry holds its last 16 headers: older ones leave the view",
		cat(one(full(s(0), 101, A, easy)), junk(s(1), nd, 40), beats(10, 20, 100, A), one(ask(s(20)))),
		map[string]any{"stale": []any{nil}, "pooled": 17})
	addX("a block reported again moves to the top (one copy), a disconnect then removes it",
		cat(one(full(s(0), 101, A, easy), tip(s(1), nb, child), tip(s(2), nb, grand), tip(s(3), nb, child), tip(s(3), nc, child), disc(s(4), nb, childHash)), beats(10, 60, 100, A), one(ask(s(60)))),
		map[string]any{"stale": []any{nil}, "pooled": 3})
	addX("one NSP's flood of junk headers overwrites only its own entry: the agreement of two others stands",
		cat(one(full(s(0), 101, A, easy), tip(s(5), nb, child)), junk(s(5.5), nd, 70), one(tip(s(6), nc, child)), beats(10, 40, 100, A), one(ask(s(36)))),
		map[string]any{"stale": []any{"stream-owed"}, "pow_checks": 1, "pooled": 18})
	addX("tips reported before the source's first Full count from that Full",
		cat(one(tip(s(0.1), nb, child), tip(s(0.1), nc, child), full(s(0.2), 101, A, easy)), beats(10, 30, 100, A), one(ask(s(30.199)), ask(s(30.2)))),
		map[string]any{"stale": []any{nil, "stream-owed"}})
	addX("one of the two NSPs disconnects the child before 30 s: its latest tip falls back, the agreement is gone",
		cat(one(full(s(0), 101, A, easy), tip(s(4), nc, farParent), tip(s(5), nb, child), tip(s(6), nc, child), disc(s(20), nc, childHash)), beats(10, 60, 100, A), one(ask(s(60)))),
		map[string]any{"stale": []any{nil}, "clean": []any{true}})
	addX("a disconnect of a block no NSP reported changes nothing",
		cat(one(full(s(0), 101, A, easy), disc(s(5), nb, B)), beats(10, 40, 100, A), one(ask(s(40)))),
		map[string]any{"stale": []any{nil}, "clean": []any{true}})
	addX("a reported header not of 80 bytes: tip-work",
		cat(one(full(s(0), 101, A, easy), tip(s(5), nb, child[:158])), beats(10, 20, 100, A), one(ask(s(21)))),
		map[string]any{"tips": []any{nil, "tip-work"}})
	addX("a template on the same tip (a fee refresh) settles nothing",
		cat(one(full(s(0), 101, A, easy), tip(s(5), nb, child), tip(s(5), nc, child), full(s(10), 101, A, easy)), beats(15, 35, 100, A), one(ask(s(34.999)), ask(s(35)))),
		st(nil, "stream-owed"))
	add("a fee refresh every 30 s keeps the own heartbeat's debt: a builder pinned on the old tip is stale", 60,
		one(full(s(0), 101, A, easy), beat(s(10), 101, B, 1), beat(s(20), 101, B, 11), full(s(30), 101, A, easy), ask(s(39.999)), ask(s(40))),
		st(nil, "stream-owed"))
	addX("a reopen keeps the debt: owed counts from the agreement, not from the reopen",
		cat(one(full(s(0), 101, A, easy), tip(s(5), nb, child), tip(s(5), nc, child), reopen(s(20)), full(s(20.1), 101, A, easy)), beats(30, 40, 100, A), one(ask(s(34.999)), ask(s(35)))),
		st(nil, "stream-owed"))
}

// statusBody is the fixture's honest verdict on its parent block: accepted, recorded a minute after the block arrived.
func statusBody() (*snp07v1.StatusBody, StatusAskedJSON, BlockStateJSON) {
	fx := New(Default)
	blk := fx.Mine()
	bc, _ := snp07.CheckBlock(fx.Template, fx.Registry, Algorithm, blk.Submission)
	c := bc.Chains[0]
	rk, an, cl := XOnly(ReceiptKey), XOnly(Announcer), XOnly(Client)
	body := &snp07v1.StatusBody{ReceiptPubkey: rk[:], Announcer: an[:], Group: Group, Submitter: cl[:], Chain: string(c.Chain),
		Block: bytes.Clone(c.Block[:]), Height: c.Height, State: snp07v1.State_STATE_ACCEPTED, RecordedAt: ReceivedAt + 60_000}
	_ = rk
	asked := StatusAskedJSON{Submitter: hx(cl[:]), Announcer: hx(an[:]), Group: Group, SentAt: SentAt,
		AnsweredAt: ReceivedAt + 600_000}
	st := BlockStateJSON{Chain: body.Chain, Block: hx(body.Block), Height: body.Height, State: int32(body.State)}
	return body, asked, st
}

func genStatusReceipts(b *builder) {
	body, asked, st := statusBody()
	keys := AnnouncedVersions()
	sign := func(f func(*snp07v1.StatusBody), k interface{}) *snp07v1.StatusReceipt {
		bb := proto.Clone(body).(*snp07v1.StatusBody)
		if f != nil {
			f(bb)
		}
		key := ReceiptKey
		if k != nil {
			key = OtherKey
		}
		if bytes.Equal(bb.ReceiptPubkey, func() []byte { x := XOnly(key); return x[:] }()) {
			r, err := snp07.SignStatus(bb, key)
			if err == nil {
				return r
			}
		}
		// A body without an encoding, or not the signing key's: carried with a dummy signature.
		return &snp07v1.StatusReceipt{Body: bb, Sig: bytes.Repeat([]byte{0x11}, 64)}
	}
	add := func(name string, r *snp07v1.StatusReceipt, k []AnnouncedJSON, s BlockStateJSON, a StatusAskedJSON, valid, names string) {
		w := map[string]any{"valid": nullable(valid), "names": nullable(names)}
		b.add("status_receipts", name, StatusInput{Receipt: StatusReceiptToJSON(r), Versions: k, State: s, Asked: a}, w)
	}
	honest := sign(nil, nil)
	add("valid, counting for the state", honest, keys, st, asked, "", "")
	alter := func(name string, f func(*snp07v1.StatusBody), names string) {
		r := proto.Clone(honest).(*snp07v1.StatusReceipt)
		f(r.Body)
		add(name+": the signature no longer verifies", r, keys, st, asked, "receipt-sig", names)
	}
	alter("state altered (accepted → stale)", func(x *snp07v1.StatusBody) { x.State = snp07v1.State_STATE_STALE }, "status-other")
	alter("reason altered", func(x *snp07v1.StatusBody) { x.Reason = snp07.ReasonUntracked }, "status-other")
	alter("height altered", func(x *snp07v1.StatusBody) { x.Height++ }, "status-other")
	alter("block altered", func(x *snp07v1.StatusBody) { x.Block[0] ^= 1 }, "status-other")
	alter("submitter altered", func(x *snp07v1.StatusBody) { x.Submitter[0] ^= 1 }, "status-other")
	alter("recorded_at altered by 1 ms", func(x *snp07v1.StatusBody) { x.RecordedAt++ }, "")
	{
		r := proto.Clone(honest).(*snp07v1.StatusReceipt)
		r.Body.Group = "other"
		add("group altered: no version holds it (the key unlisted for it), and names another block", r, keys, st, asked, "receipt-key", "status-other")
	}
	forged := proto.Clone(honest).(*snp07v1.StatusReceipt)
	forged.Sig = bytes.Repeat([]byte{0x42}, 64)
	add("a forged signature", forged, keys, st, asked, "receipt-sig", "")
	unk := proto.Clone(honest).(*snp07v1.StatusReceipt)
	unk.Body.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1))
	add("an unknown field (99): no encoding", unk, keys, st, asked, "receipt-shape", "")
	for _, c := range []struct {
		name  string
		state snp07v1.State
	}{{"state unspecified (0): no encoding", 0}, {"state 7: no encoding", 7}, {"state −1: no encoding", -1}} {
		r := sign(func(x *snp07v1.StatusBody) { x.State = c.state }, nil)
		s2 := st
		s2.State = int32(c.state)
		add(c.name, r, keys, s2, asked, "receipt-shape", "")
	}
	{
		r := sign(func(x *snp07v1.StatusBody) { x.Reason = "node-said-no" }, nil)
		s2 := st
		s2.Reason = "node-said-no"
		add("a reason outside the v1 receipt reasons: no encoding", r, keys, s2, asked, "receipt-shape", "")
	}
	{
		r := sign(func(x *snp07v1.StatusBody) { x.Block = x.Block[:31] }, nil)
		add("a block of 31 bytes: no encoding", r, keys, st, asked, "receipt-shape", "status-other")
	}
	{
		r := sign(func(x *snp07v1.StatusBody) {
			x.State, x.Reason = snp07v1.State_STATE_REJECTED, snp07.ReasonNodeRejected
		}, nil)
		s2 := st
		s2.State, s2.Reason = int32(snp07v1.State_STATE_REJECTED), snp07.ReasonNodeRejected
		add("rejected, node-rejected: valid, counting", r, keys, s2, asked, "", "")
	}
	ok := XOnly(OtherKey)
	add("signed by a key no version lists: receipt-key", sign(func(x *snp07v1.StatusBody) { x.ReceiptPubkey = ok[:] }, OtherKey),
		keys, st, asked, "receipt-key", "")
	late := keys[0]
	late.CreatedAt = body.RecordedAt/1000 + 1
	add("the only version listing the key created after recorded_at: receipt-key", honest, []AnnouncedJSON{late}, st, asked, "receipt-key", "")
	tagged := proto.Clone(honest).(*snp07v1.StatusReceipt)
	tagged.Tag = "snp07-status-v2"
	add("under an unknown tag: receipt-version", tagged, keys, st, asked, "receipt-version", "")
	v1tag := proto.Clone(honest).(*snp07v1.StatusReceipt)
	v1tag.Tag = snp07.StatusTag
	add("under the tag written out (snp07-status-v1): valid", v1tag, keys, st, asked, "", "")
	other := st
	other.State = int32(snp07v1.State_STATE_STALE)
	add("the state answered differs from the signed one: status-other (shown unsigned)", honest, keys, other, asked, "", "status-other")
	// Any key the version valid at recorded_at lists for an endpoint of the group counts (SPEC1-14): endpoint B's
	// key after a failover, and a rotated key.
	two := []AnnouncedJSON{version(func() *[32]byte { a := XOnly(Announcer); return &a }(), Service, Version1, 1_799_999_000, XOnly(ReceiptKey), ok)}
	add("signed by endpoint B's key of the same version, followed after a failover: valid, counts", sign(func(x *snp07v1.StatusBody) { x.ReceiptPubkey = ok[:] }, OtherKey),
		two, st, asked, "", "")
	rot := []AnnouncedJSON{keys[0], version(func() *[32]byte { a := XOnly(Announcer); return &a }(), Service, Version2, body.RecordedAt/1000-10, ok)}
	add("signed by the rotated key the newest version at recorded_at lists: valid, counts", sign(func(x *snp07v1.StatusBody) { x.ReceiptPubkey = ok[:] }, OtherKey),
		rot, st, asked, "", "")
	add("the old key after the rotation: receipt-key", honest, rot, st, asked, "receipt-key", "")
	a3 := asked
	a3.Group = "other"
	add("another group than the block's submission: status-other", honest, keys, st, a3, "", "status-other")
	at := func(name string, t uint64, names string) {
		r := sign(func(x *snp07v1.StatusBody) { x.RecordedAt = t }, nil)
		add(name, r, keys, st, asked, "", names)
	}
	at("recorded_at at sent − 2 s: counts", SentAt-2000, "")
	at("recorded_at at sent − 2 s − 1 ms: status-time", SentAt-2001, "status-time")
	at("recorded_at at answered + 2 s: counts", asked.AnsweredAt+2000, "")
	at("recorded_at at answered + 2 s + 1 ms: status-time", asked.AnsweredAt+2001, "status-time")
}

// paymentBody is the fixture's honest booking: 24 h credited for an order.
func paymentBody() (*snp07v1.PaymentBody, PaidOrderJSON) {
	rk, an, cl := XOnly(ReceiptKey), XOnly(Announcer), XOnly(Client)
	order := bytes.Repeat([]byte{0x0d}, snp07.OrderIDSize)
	hash := bytes.Repeat([]byte{0x9a}, 32)
	body := &snp07v1.PaymentBody{ReceiptPubkey: rk[:], Announcer: an[:], Group: Group, Key: cl[:], OrderId: order, PaymentHash: hash,
		Announcement: Version1, Msat: 24 * p1, ReceivedMsat: 24 * p1, SettledAt: t0, Seconds: day, PaidUntil: t0 + day,
		BookedAt: t0*1000 + 500}
	o := PaidOrderJSON{Key: hx(cl[:]), Announcer: hx(an[:]), Group: Group, OrderID: hx(order),
		Invoices: []InvoiceJSON{{PaymentHash: hx(hash), Announcement: Version1, Msat: 24 * p1}}}
	return body, o
}

func genPaymentReceipts(b *builder) {
	body, order := paymentBody()
	keys := AnnouncedVersions()
	sign := func(f func(*snp07v1.PaymentBody)) *snp07v1.PaymentReceipt {
		bb := proto.Clone(body).(*snp07v1.PaymentBody)
		if f != nil {
			f(bb)
		}
		key := ReceiptKey
		if ok := XOnly(OtherKey); bytes.Equal(bb.ReceiptPubkey, ok[:]) {
			key = OtherKey
		}
		if r, err := snp07.SignPayment(bb, key); err == nil {
			return r
		}
		return &snp07v1.PaymentReceipt{Body: bb, Sig: bytes.Repeat([]byte{0x11}, 64)}
	}
	add := func(name string, r *snp07v1.PaymentReceipt, k []AnnouncedJSON, o PaidOrderJSON, valid, names string) {
		b.add("payment_receipts", name, PaymentReceiptInput{Receipt: PaymentReceiptToJSON(r), Versions: k, Order: o},
			map[string]any{"valid": nullable(valid), "names": nullable(names)})
	}
	honest := sign(nil)
	add("valid, counting for the order: 24 h credited", honest, keys, order, "", "")
	alter := func(name string, f func(*snp07v1.PaymentBody), names string) {
		r := proto.Clone(honest).(*snp07v1.PaymentReceipt)
		f(r.Body)
		add(name+": the signature no longer verifies", r, keys, order, "receipt-sig", names)
	}
	alter("seconds altered", func(x *snp07v1.PaymentBody) { x.Seconds++ }, "")
	alter("paid_until altered", func(x *snp07v1.PaymentBody) { x.PaidUntil++ }, "")
	alter("surplus altered", func(x *snp07v1.PaymentBody) { x.Surplus = true }, "")
	alter("received_msat altered", func(x *snp07v1.PaymentBody) { x.ReceivedMsat++ }, "")
	alter("overpaid_msat altered", func(x *snp07v1.PaymentBody) { x.OverpaidMsat = 1 }, "")
	alter("settled_at altered", func(x *snp07v1.PaymentBody) { x.SettledAt++ }, "")
	alter("booked_at altered by 1 ms", func(x *snp07v1.PaymentBody) { x.BookedAt++ }, "")
	alter("msat altered", func(x *snp07v1.PaymentBody) { x.Msat++ }, "payment-other")
	alter("order id altered", func(x *snp07v1.PaymentBody) { x.OrderId[0] ^= 1 }, "payment-other")
	alter("payment hash altered", func(x *snp07v1.PaymentBody) { x.PaymentHash[0] ^= 1 }, "payment-other")
	alter("key altered", func(x *snp07v1.PaymentBody) { x.Key[0] ^= 1 }, "payment-other")
	alter("announcement altered", func(x *snp07v1.PaymentBody) { x.Announcement = Version2 }, "payment-other")
	forged := proto.Clone(honest).(*snp07v1.PaymentReceipt)
	forged.Sig = bytes.Repeat([]byte{0x42}, 64)
	add("a forged signature", forged, keys, order, "receipt-sig", "")
	unk := proto.Clone(honest).(*snp07v1.PaymentReceipt)
	unk.Body.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1))
	add("an unknown field (99): no encoding", unk, keys, order, "receipt-shape", "")
	shape := func(name string, f func(*snp07v1.PaymentBody), names string) {
		add(name+": no encoding", sign(f), keys, order, "receipt-shape", names)
	}
	shape("held_reason set with nothing held", func(x *snp07v1.PaymentBody) { x.HeldReason = snp07v1.HeldReason_HELD_REASON_OVER_CAP }, "")
	shape("held_msat with no held_reason", func(x *snp07v1.PaymentBody) { x.HeldMsat = 5 }, "")
	shape("held_reason overpaid (the excess has its own field)", func(x *snp07v1.PaymentBody) {
		x.HeldMsat, x.HeldReason = 5, snp07v1.HeldReason_HELD_REASON_OVERPAID
	}, "")
	shape("held_reason unmappable (an unmappable payment has no receipt)", func(x *snp07v1.PaymentBody) {
		x.HeldMsat, x.HeldReason = 5, snp07v1.HeldReason_HELD_REASON_UNMAPPABLE
	}, "")
	shape("held_reason 6", func(x *snp07v1.PaymentBody) { x.HeldMsat, x.HeldReason = 5, 6 }, "")
	shape("an order id of 15 bytes", func(x *snp07v1.PaymentBody) { x.OrderId = x.OrderId[:15] }, "payment-other")
	shape("a payment hash of 31 bytes", func(x *snp07v1.PaymentBody) { x.PaymentHash = x.PaymentHash[:31] }, "payment-other")
	for _, c := range []struct {
		name   string
		reason snp07v1.HeldReason
	}{{"over-cap", snp07v1.HeldReason_HELD_REASON_OVER_CAP}, {"version-superseded", snp07v1.HeldReason_HELD_REASON_VERSION_SUPERSEDED},
		{"next-pending", snp07v1.HeldReason_HELD_REASON_NEXT_PENDING}} {
		add(fmt.Sprintf("part held %s, the excess overpaid: valid", c.name), sign(func(x *snp07v1.PaymentBody) {
			x.Seconds, x.HeldMsat, x.HeldReason, x.OverpaidMsat, x.ReceivedMsat = day/2, 12*p1, c.reason, 7, 24*p1+7
		}), keys, order, "", "")
	}
	surplus := sign(func(x *snp07v1.PaymentBody) {
		x.PaymentHash, x.Surplus, x.PaidUntil = bytes.Repeat([]byte{0x9b}, 32), true, t0+2*day
	})
	retried := order
	retried.Invoices = append(append([]InvoiceJSON{}, order.Invoices...), InvoiceJSON{PaymentHash: hx(surplus.Body.PaymentHash),
		Announcement: Version1, Msat: 24 * p1})
	add("a surplus: the order's second invoice also paid, booked as time: valid, counting", surplus, keys, retried, "", "")
	add("the second invoice not among the order's: payment-other", surplus, keys, order, "", "payment-other")
	ok := XOnly(OtherKey)
	add("signed by a key no version lists: receipt-key", sign(func(x *snp07v1.PaymentBody) { x.ReceiptPubkey = ok[:] }), keys, order, "receipt-key", "")
	late := keys[0]
	late.CreatedAt = body.BookedAt/1000 + 1
	add("the only version listing the key created after booked_at: receipt-key", honest, []AnnouncedJSON{late}, order, "receipt-key", "")
	tagged := proto.Clone(honest).(*snp07v1.PaymentReceipt)
	tagged.Tag = "snp07-payment-v2"
	add("under an unknown tag: receipt-version", tagged, keys, order, "receipt-version", "")
	o2 := order
	o2.Group = "other"
	add("an order in another group: payment-other", honest, keys, o2, "", "payment-other")
}

// payO is pay with an order.
func payO(msat, settled U64, v string, now U64, hash byte, order string) CreditStep {
	c := pay(msat, settled, v, now)
	c.Payment.Hash = fmt.Sprintf("%064x", int(hash)) // distinct per call site
	c.Payment.Order = order
	return c
}

func genOrders(b *builder) {
	add := func(name string, in CreditsInput, w ...map[string]any) {
		for i := range w {
			w[i] = strs(w[i]).(map[string]any)
		}
		b.addSeq("credits", name, in, w)
	}
	const oa, ob = "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a", "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"
	v := []VersionJSON{ver(Version1, t0-1000, t0-1000, p1)}
	add("an order paid twice: the second payment is a surplus, credited as time where it fits", CreditsInput{Versions: v, Steps: []CreditStep{
		payO(24*p1, t0, Version1, t0, 1, oa), payO(24*p1, t0+60, Version1, t0+60, 2, oa)}},
		map[string]any{"credited": true, "seconds": day, "surplus": false},
		map[string]any{"credited": true, "seconds": day, "surplus": true})
	add("two orders: no surplus", CreditsInput{Versions: v, Steps: []CreditStep{
		payO(24*p1, t0, Version1, t0, 1, oa), payO(24*p1, t0+60, Version1, t0+60, 2, ob)}},
		map[string]any{"surplus": false}, map[string]any{"surplus": false})
	add("a surplus past the cap: held over-cap for refund", CreditsInput{Versions: v,
		Account: AccountJSON{Ent: ent(Version1, t0+cap1-day, nil), CreditSeq: 1},
		Steps:   []CreditStep{payO(24*p1, t0, Version1, t0, 1, oa), payO(24*p1, t0, Version1, t0, 2, oa)}},
		map[string]any{"credited": true, "surplus": false},
		map[string]any{"credited": false, "surplus": true, "held": held("over-cap", map[string]any{"whole": true})})
	add("the same payment re-delivered: duplicate, not a surplus", CreditsInput{Versions: v, Steps: []CreditStep{
		payO(24*p1, t0, Version1, t0, 1, oa), payO(24*p1, t0, Version1, t0+60, 1, oa)}},
		map[string]any{"surplus": false}, map[string]any{"error": "duplicate", "surplus": false, "credited": false})
	add("a payment without an order (all zero): refused access-zap, the account unchanged", CreditsInput{Versions: v, Steps: []CreditStep{
		payO(24*p1, t0, Version1, t0, 1, "00000000000000000000000000000000")}},
		map[string]any{"error": "access-zap", "credited": false, "surplus": false, "account": map[string]any{"payments": []any{}}})
	add("an order booked exactly 400 days before: forgotten, no surplus", CreditsInput{Versions: v,
		Account: AccountJSON{Orders: []OrderRecordJSON{{Order: oa, SettledAt: t0 - 400*day}}},
		Steps:   []CreditStep{payO(24*p1, t0, Version1, t0, 1, oa)}},
		map[string]any{"surplus": false})
	add("an order booked 400 days − 1 s before: still kept, a surplus", CreditsInput{Versions: v,
		Account: AccountJSON{Orders: []OrderRecordJSON{{Order: oa, SettledAt: t0 - 400*day + 1}}},
		Steps:   []CreditStep{payO(24*p1, t0, Version1, t0, 1, oa)}},
		map[string]any{"surplus": true})
	add("an unmappable payment of a booked order: held whole for the operator, no surplus, the order unchanged", CreditsInput{Versions: v, Steps: []CreditStep{
		payO(24*p1, t0, Version1, t0, 1, oa), payO(24*p1, t0+60, "no-such-version", t0+60, 2, oa)}},
		map[string]any{"surplus": false}, map[string]any{"error": "unmappable", "surplus": false,
			"account": map[string]any{"orders": []any{map[string]any{"order": oa, "settled_at": U64(t0)}}}})
	add("an unmappable first payment books no order: the retry on a valid version is no surplus", CreditsInput{Versions: v, Steps: []CreditStep{
		payO(24*p1, t0, "no-such-version", t0, 1, oa), payO(24*p1, t0+60, Version1, t0+60, 2, oa)}},
		map[string]any{"error": "unmappable", "surplus": false}, map[string]any{"error": nil, "surplus": false, "credited": true})
	add("an order booked past the 400-day horizon is forgotten: no surplus", CreditsInput{Versions: v,
		Account: AccountJSON{Orders: []OrderRecordJSON{{Order: oa, SettledAt: t0 - 401*day}}},
		Steps:   []CreditStep{payO(24*p1, t0, Version1, t0, 1, oa)}},
		map[string]any{"surplus": false, "account": map[string]any{"orders": []any{map[string]any{"order": oa, "settled_at": U64(t0)}}}})
}

func genStartBound(b *builder) {
	req := &snp07v1.WorkRequest{Group: Group, Announcement: Version1}
	body, _ := proto.MarshalOptions{Deterministic: true}.Marshal(req)
	now := time.Unix(1_800_000_000, 0)
	m := snp07v1.Templates_WorkStream_FullMethodName
	key := hx(func() []byte { k := XOnly(Client); return k[:] }())
	at := func(name string, created time.Time, started, startedMs, highest int64, w map[string]any) {
		b.add("auth", name, AuthInput{Endpoint: endpoint, Method: m, Request: hx(body), Event: signedAuth(m, body, created, nil),
			Now: now.Unix(), Started: started, StartedMs: startedMs, Highest: highest}, w)
	}
	replayed := map[string]any{"code": "auth-replayed", "key": nil}
	accepted := map[string]any{"code": nil, "key": key}
	t := now.Unix() - 10
	at("a start at T.4: an event of second T is auth-replayed", time.Unix(t, 0), 0, t*1000+400, 0, replayed)
	at("a start at T.4: an event of second T + 1 is accepted", time.Unix(t+1, 0), 0, t*1000+400, 0, accepted)
	at("a start at T.0 exactly: an event of second T is accepted", time.Unix(t, 0), 0, t*1000, 0, accepted)
	r := now.Unix() - 1 // a restart one second ago
	at("this key's highest accepted created_at before the start, R + 2 (dated 2 s ahead): its bound is R + 3, created_at R + 2 auth-replayed",
		time.Unix(r+2, 0), r, 0, r+2, replayed)
	at("its bound R + 3: created_at R + 3 accepted", time.Unix(r+3, 0), r, 0, r+2, accepted)
	at("the highest accepted below the start: the start is the bound", time.Unix(t+1, 0), t, 0, t-100, accepted)
	other := func(name string, created time.Time, w map[string]any) {
		b.add("auth", name, AuthInput{Endpoint: endpoint, Method: m, Request: hx(body), Event: signedAuth(m, body, created, nil),
			Now: now.Unix(), Started: t, Highest: t + 2, HighestOther: true}, w)
	}
	other("another key's highest accepted (dated ahead) holds back only that key: this key at the start + 1 is accepted", time.Unix(t+1, 0), accepted)
}
