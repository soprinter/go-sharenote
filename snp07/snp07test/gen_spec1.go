package snp07test

import (
	"bytes"
	"fmt"
	"time"

	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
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

func genFreshness(b *builder) {
	const T = int64(1_800_000_000_000)
	s := func(sec float64) int64 { return T + int64(sec*1000) }
	full := func(at int64, h uint64) FreshEvent { return FreshEvent{At: at, Full: &h} }
	beat := func(at int64, h uint64, age uint32) FreshEvent {
		return FreshEvent{At: at, Heartbeat: &FreshHeartbeat{Height: h, TipAge: age}}
	}
	tip := func(at int64, h uint64) FreshEvent { return FreshEvent{At: at, Tip: &h} }
	ask := func(at int64) FreshEvent { return FreshEvent{At: at, Ask: true} }
	delta := func(at int64) FreshEvent { return FreshEvent{At: at, Delta: true} }
	add := func(name string, interval uint64, ev []FreshEvent, stale ...any) {
		b.add("freshness", name, FreshnessInput{Interval: interval, Opened: T, Events: ev}, map[string]any{"stale": stale})
	}
	add("a Full, then heartbeats every 10 s: fresh", 60,
		[]FreshEvent{full(s(0), 101), beat(s(10), 100, 10), beat(s(20), 100, 20), beat(s(30), 100, 30), ask(s(39.999))}, nil)
	add("no Full from the open: fresh at 30 s − 1 ms, stream-silent at 30 s", 60,
		[]FreshEvent{ask(s(29.999)), ask(s(30))}, nil, "stream-silent")
	add("a Full, then nothing: stream-silent 30 s after it", 60,
		[]FreshEvent{full(s(5), 101), ask(s(34.999)), ask(s(35))}, nil, "stream-silent")
	add("AuxDeltas do not count: stream-silent 30 s after the last Full", 60,
		[]FreshEvent{full(s(0), 101), delta(s(10)), delta(s(20)), delta(s(29)), ask(s(30))}, "stream-silent")
	add("a heartbeat tip ahead of the served template: stream-owed 30 s after it", 60,
		[]FreshEvent{full(s(0), 101), beat(s(10), 101, 1), beat(s(20), 101, 11), beat(s(30), 101, 21), ask(s(39.999)), ask(s(40))},
		nil, "stream-owed")
	add("owed, then a template on that tip: settled", 60,
		[]FreshEvent{full(s(0), 101), beat(s(10), 101, 1), full(s(15), 102), beat(s(25), 101, 16), beat(s(35), 101, 26), ask(s(45))}, nil)
	add("owed, then a template on an older tip (a fee refresh): settles nothing", 60,
		[]FreshEvent{full(s(0), 101), tip(s(5), 102), full(s(10), 101), beat(s(20), 100, 20), beat(s(30), 100, 30),
			ask(s(34.999)), ask(s(35))}, nil, "stream-owed")
	add("a confirmed tip from another source above the served template's parent: stream-owed 30 s after it, heartbeats on the served tip settle nothing", 60,
		[]FreshEvent{full(s(0), 101), tip(s(5), 101), beat(s(10), 100, 10), beat(s(20), 100, 20), beat(s(30), 100, 30),
			ask(s(34.999)), ask(s(35))}, nil, "stream-owed")
	add("a tip from another source at the served template's parent: nothing owed", 60,
		[]FreshEvent{full(s(0), 101), tip(s(1), 100), beat(s(10), 100, 10), beat(s(20), 100, 20), beat(s(30), 100, 30), ask(s(39))}, nil)
	add("a tip known before the first Full, the Full on an older tip: owed from the Full", 60,
		[]FreshEvent{tip(s(1), 105), full(s(2), 101), beat(s(12), 100, 12), beat(s(22), 100, 22), ask(s(31.999)), ask(s(32))},
		nil, "stream-owed")
	add("tip age on a 1-minute chain: 720 s fresh, 721 s tip-age, a template on a newer tip clears it", 60,
		[]FreshEvent{full(s(0), 101), beat(s(10), 100, 720), ask(s(11)), beat(s(20), 100, 721), ask(s(21)), full(s(25), 102), ask(s(26))},
		nil, "tip-age", nil)
	add("tip age: a template on the same tip does not clear it, a younger heartbeat does", 60,
		[]FreshEvent{full(s(0), 101), beat(s(10), 100, 900), full(s(12), 101), ask(s(13)), beat(s(22), 100, 5), ask(s(23))},
		"tip-age", nil)
	add("tip age on a 1-second chain: the 600 s floor", 1,
		[]FreshEvent{full(s(0), 101), beat(s(10), 100, 600), ask(s(11)), beat(s(20), 100, 601), ask(s(21))}, nil, "tip-age")
	add("silent and owed both hold: stream-silent first", 60,
		[]FreshEvent{full(s(0), 101), tip(s(0), 101), ask(s(30))}, "stream-silent")
	add("owed and tip-age both hold: stream-owed first", 60,
		[]FreshEvent{full(s(0), 101), beat(s(10), 101, 800), beat(s(20), 101, 810), beat(s(30), 101, 820), beat(s(40), 101, 830), ask(s(40))},
		"stream-owed")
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
	asked := StatusAskedJSON{ReceiptPubkey: hx(rk[:]), Submitter: hx(cl[:]), Announcer: hx(an[:]), Group: Group, SentAt: SentAt,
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
		keys, st, asked, "receipt-key", "status-other")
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
	a2 := asked
	a2.ReceiptPubkey = hx(ok[:])
	add("not the called endpoint's key: status-other", honest, keys, st, a2, "", "status-other")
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
	add("a payment without an order: never a surplus", CreditsInput{Versions: v, Steps: []CreditStep{
		payO(24*p1, t0, Version1, t0, 1, ""), payO(24*p1, t0+60, Version1, t0+60, 2, "")}},
		map[string]any{"surplus": false}, map[string]any{"surplus": false})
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
	at("the highest accepted created_at before the start, T + 40 (dated ahead): the bound is T + 41, created_at T + 40 auth-replayed",
		time.Unix(t+40, 0), t, 0, t+40, replayed)
	at("the bound T + 41: created_at T + 41 accepted", time.Unix(t+41, 0), t, 0, t+40, accepted)
	at("the highest accepted below the start: the start is the bound", time.Unix(t+1, 0), t, 0, t-100, accepted)
}
