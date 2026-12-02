package snp07_test

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/soprinter/go-sharenote/v2/snp07"
	"github.com/soprinter/go-sharenote/v2/snp07/snp07test"
	"github.com/soprinter/go-sharenote/v2/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v2/types"
	"google.golang.org/protobuf/proto"
)

// TestAppendHeartbeat: AppendHeartbeat writes what proto.Marshal writes for the message, for random heartbeats, and
// allocates nothing into a buffer with room (the NSP sends one per quiet stream every 10 s).
func TestAppendHeartbeat(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for i := 0; i < 2000; i++ {
		h := &snp07.Heartbeat{TemplateID: make([]byte, r.IntN(129)), TipAge: uint32(r.Uint64())}
		if r.IntN(4) > 0 {
			h.Height = r.Uint64() >> r.IntN(64)
		}
		if r.IntN(4) == 0 {
			h.TipAge = 0
		}
		for j := range h.TemplateID {
			h.TemplateID[j] = byte(r.Uint32())
		}
		for j := range h.Tip {
			h.Tip[j] = byte(r.Uint32())
		}
		want, err := proto.MarshalOptions{Deterministic: true}.Marshal(h.Proto())
		if err != nil {
			t.Fatal(err)
		}
		if got := snp07.AppendHeartbeat(nil, h); !bytes.Equal(got, want) {
			t.Fatalf("heartbeat %d: %x, want %x", i, got, want)
		}
	}
	h := &snp07.Heartbeat{TemplateID: []byte("tpl-0001"), Height: 900_000, Tip: [32]byte{1}, TipAge: 12}
	buf := make([]byte, 0, 128)
	if n := testing.AllocsPerRun(100, func() { _ = snp07.AppendHeartbeat(buf[:0], h) }); n != 0 {
		t.Fatalf("AppendHeartbeat allocates %v times", n)
	}
	if n := len(snp07.AppendHeartbeat(nil, h)); n > 64 {
		t.Fatalf("a typical heartbeat is %d bytes", n)
	}
}

// TestHeartbeatNeverChangesWork: a heartbeat leaves the stream's template, its aux memory and its delivery base as
// they were; Apply refuses it without a delivery error.
func TestHeartbeatNeverChangesWork(t *testing.T) {
	fx := snp07test.New(snp07test.Default)
	var enc snp07.Encoder
	var s snp07.Stream
	first, err := s.Apply(enc.Full(fx.Template))
	if err != nil {
		t.Fatal(err)
	}
	hb := (&snp07.Heartbeat{TemplateID: fx.Template.ID, Height: fx.Template.Height - 1}).Proto()
	if _, err := s.Apply(hb); !errors.Is(err, snp07.ErrNotTemplate) || snp07.Reopens(err) || s.Last() != first {
		t.Fatalf("Apply(heartbeat) = %v; last changed %v", err, s.Last() != first)
	}
	for i := 0; i < 5; i++ {
		tpl, h, err := s.Read(hb)
		if err != nil || tpl != nil || h == nil || s.Last() != first {
			t.Fatalf("Read(heartbeat) = %v, %v, %v; last changed %v", tpl, h, err, s.Last() != first)
		}
	}
	// The next delta still builds on the template before the heartbeats.
	t2 := snp07test.TemplateFromJSON(snp07test.TemplateToJSON(fx.Template))
	t2.ID, t2.Token = []byte("tpl-0002"), []byte("token-0002")
	t2.Aux[0].Height++
	snp07test.Rebranch(fx.Registry, t2)
	d, err := enc.Delta(t2)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Read(d); err != nil {
		t.Fatalf("delta after heartbeats: %v", err)
	}
}

// freshEvent is one event of the stale-rule model: a Full (height, prev), a heartbeat (height, tip, tip age), a
// reopen, or an AuxDelta.
type freshEvent struct {
	at     time.Time
	kind   int // 0 full, 1 heartbeat, 2 reopen, 3 delta
	height uint64
	hash   byte
	age    uint32
}

// modelStale is SNP-07 §Heartbeat's stale rules re-derived from the whole history at now, independently of
// Freshness's incremental state: the last proof of life since the last (re)open; the owed run as the latest stretch
// of events after which the own heartbeat named a tip at or above the served height, or the served parent's height
// with another hash; the last heartbeat's age unless a Full on a newer tip came after it; a proof since the (re)open.
func modelStale(c types.Chain, opened time.Time, ev []freshEvent, now time.Time) error {
	live := opened // a heartbeat, a reopen, a stream's first Full, or a Full on another tip (a fee refresh is no sign of life)
	var lsServed uint64
	var lsPrev byte
	first := true
	for _, e := range ev {
		switch {
		case e.kind == 0 && (first || e.height != lsServed || e.hash != lsPrev):
			live = e.at
		case e.kind == 1 || e.kind == 2:
			live = e.at
		}
		if e.kind == 0 {
			lsServed, lsPrev, first = e.height, e.hash, false
		}
		if e.kind == 2 {
			first = true
		}
	}
	if now.Sub(live) >= snp07.StaleAfter {
		return snp07.ErrStreamSilent
	}
	owedAfter := func(k int) bool { // the own latest heartbeat, sent after the served template, names another tip
		var served uint64
		var prev byte
		var hb *freshEvent
		for i := range ev[:k+1] {
			switch ev[i].kind {
			case 0:
				if ev[i].height != served || ev[i].hash != prev { // a fee refresh on the same tip keeps the heartbeat
					hb = nil
				}
				served, prev = ev[i].height, ev[i].hash
			case 1:
				hb = &ev[i]
			}
		}
		return served > 0 && hb != nil && (hb.height+1 != served || hb.hash != prev)
	}
	var since time.Time
	for k := len(ev) - 1; k >= 0 && owedAfter(k); k-- {
		since = ev[k].at
	}
	if !since.IsZero() && now.Sub(since) >= snp07.StaleAfter {
		return snp07.ErrStreamOwed
	}
	bound := snp07.TipAgeBound(c.TargetInterval)
	last, open := -1, -1
	for k, e := range ev {
		switch e.kind {
		case 1:
			last = k
		case 2:
			open = k
		}
	}
	if last >= 0 && time.Duration(ev[last].age)*time.Second > bound {
		cleared := false
		for _, e := range ev[last+1:] {
			cleared = cleared || (e.kind == 0 && e.height > ev[last].height+1)
		}
		if !cleared {
			return snp07.ErrTipAge
		}
	}
	_ = open
	if modelUnproven(c, ev) {
		if at, ok := unprovenClock(c, ev); ok && now.Sub(at) >= snp07.StaleAfter {
			return snp07.ErrStreamUnproven
		}
	}
	return nil
}

// unprovenClock is the start of the unproven clock: the first Full after the last reopen of a proven stream (or after
// the open), so a reopen of a stream still unproven keeps the clock; false before that Full.
func unprovenClock(c types.Chain, ev []freshEvent) (time.Time, bool) {
	base, from := -1, -1
	for k, e := range ev {
		if e.kind == 2 {
			if provenIn(c, ev, from, k) {
				base = k
			}
			from = k
		}
	}
	for _, e := range ev[base+1:] {
		if e.kind == 0 {
			return e.at, true
		}
	}
	return time.Time{}, false
}

// provenIn: between events lo and hi (exclusive), a heartbeat within the bound or a template on another tip than the
// one served before it.
func provenIn(c types.Chain, ev []freshEvent, lo, hi int) bool {
	var served uint64
	var prev byte
	for k, e := range ev[:hi] {
		if e.kind == 0 {
			if k > lo && served != 0 && (e.height != served || e.hash != prev) {
				return true
			}
			served, prev = e.height, e.hash
		}
		if k > lo && e.kind == 1 && time.Duration(e.age)*time.Second <= snp07.TipAgeBound(c.TargetInterval) {
			return true
		}
	}
	return false
}

// modelUnproven: since the last (re)open, no heartbeat within the bound and no template on another tip than the one
// served before it.
func modelUnproven(c types.Chain, ev []freshEvent) bool {
	open := -1
	for k, e := range ev {
		if e.kind == 2 {
			open = k
		}
	}
	return !provenIn(c, ev, open, len(ev))
}

// modelOwed reports whether the own latest heartbeat after event k (inclusive) names another tip than the served
// template's parent.
func modelOwed(ev []freshEvent, k int) bool {
	var served uint64
	var prev byte
	var hb *freshEvent
	for i := range ev[:k+1] {
		switch ev[i].kind {
		case 0:
			if ev[i].height != served || ev[i].hash != prev {
				hb = nil
			}
			served, prev = ev[i].height, ev[i].hash
		case 1:
			hb = &ev[i]
		}
	}
	return served > 0 && hb != nil && (hb.height+1 != served || hb.hash != prev)
}

// modelClean is the failback rule from the whole history: not stale, proven, owing nothing, and FailbackHold past the
// end of the last debt that lasted StaleAfter.
func modelClean(c types.Chain, opened time.Time, ev []freshEvent, now time.Time) bool {
	if modelStale(c, opened, ev, now) != nil || modelUnproven(c, ev) || (len(ev) > 0 && modelOwed(ev, len(ev)-1)) {
		return false
	}
	var held time.Time
	for k := 1; k < len(ev); k++ {
		if !modelOwed(ev, k-1) || modelOwed(ev, k) {
			continue
		}
		start := k - 1
		for start > 0 && modelOwed(ev, start-1) {
			start--
		}
		if ev[k].at.Sub(ev[start].at) >= snp07.StaleAfter {
			held = ev[k].at
		}
	}
	return held.IsZero() || now.Sub(held) >= max(c.TargetInterval, time.Minute) // SNP-07: max(one target interval, 60 s)
}

// modelBackoff: reopens since the last proof (a heartbeat within the bound, or a Full on another tip than a served
// one); none for the first 3, then 30 s doubling per reopen, at most 10 min.
func modelBackoff(c types.Chain, ev []freshEvent) time.Duration {
	n := 0
	var served uint64
	var prev byte
	for _, e := range ev {
		switch {
		case e.kind == 2:
			n++
		case e.kind == 1 && time.Duration(e.age)*time.Second <= snp07.TipAgeBound(c.TargetInterval):
			n = 0
		case e.kind == 0 && served != 0 && (e.height != served || e.hash != prev):
			n = 0
		}
		if e.kind == 0 {
			served, prev = e.height, e.hash
		}
	}
	if n < 3 {
		return 0
	}
	d := 30 * time.Second
	for range n - 3 {
		if d *= 2; d > 10*time.Minute {
			return 10 * time.Minute
		}
	}
	return d
}

func parentChain(interval time.Duration) types.Chain {
	c, _ := types.Default().Lookup(snp07test.Parent)
	c.TargetInterval = interval
	return c
}

// TestFreshnessModel: Freshness agrees with modelStale on random event sequences around every boundary.
func TestFreshnessModel(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 9))
	opened := time.UnixMilli(1_800_000_000_000)
	for round := 0; round < 6000; round++ {
		c := parentChain([]time.Duration{time.Second, time.Minute, 150 * time.Second}[r.IntN(3)])
		f := snp07.NewFreshness(c, opened)
		var ev []freshEvent
		at := opened
		base := uint64(100 + r.IntN(5))
		narrow := round%2 == 1
		for i := 0; i < 1+r.IntN(30); i++ {
			at = at.Add(time.Duration(r.IntN(16_000)) * time.Millisecond)
			e := freshEvent{at: at, kind: r.IntN(4), height: base + uint64(r.IntN(4)), hash: byte(r.IntN(2))}
			if narrow { // long debts that end: two heights, one hash, mostly Fulls and heartbeats, young tips
				e.kind, e.height, e.hash = []int{0, 1, 1, 1, 2}[r.IntN(5)], base+uint64(r.IntN(2)), 0
			}
			if !narrow && r.IntN(3) == 0 {
				e.age = uint32(590 + r.IntN(1900))
			} else {
				e.age = uint32(r.IntN(60))
			}
			ev = append(ev, e)
			switch e.kind {
			case 0:
				f.Template(e.height, [32]byte{e.hash}, at)
			case 1:
				f.Heartbeat(&snp07.Heartbeat{Height: e.height, Tip: [32]byte{e.hash}, TipAge: e.age}, at)
			case 2:
				f.Reopen(at)
			}
			for _, d := range []time.Duration{0, 29_999 * time.Millisecond, 30 * time.Second, time.Duration(r.IntN(40_000)) * time.Millisecond, time.Duration(r.IntN(200_000)) * time.Millisecond} {
				now := at.Add(d)
				if got, want := f.Stale(now), modelStale(c, opened, ev, now); got != want {
					t.Fatalf("round %d, after %d events, now +%v: Stale = %v, model %v", round, len(ev), d, got, want)
				}
				if got, want := f.Unproven() != nil, modelUnproven(c, ev); got != want {
					t.Fatalf("round %d, after %d events: Unproven = %v, model %v", round, len(ev), got, want)
				}
				if got, want := f.ReopenBackoff(), modelBackoff(c, ev); got != want {
					t.Fatalf("round %d, after %d events: ReopenBackoff = %v, model %v", round, len(ev), got, want)
				}
				if got, want := f.Clean(now), modelClean(c, opened, ev, now); got != want {
					t.Fatalf("round %d, after %d events, now +%v: Clean = %v, model %v", round, len(ev), d, got, want)
				}
			}
		}
	}
}

// TestHeartbeatHonestQuietNeverStale: an honest quiet stream — a Full, then a heartbeat on the served tip every 10 s
// with a young tip — is clean from its first heartbeat on, over an hour.
func TestHeartbeatHonestQuietNeverStale(t *testing.T) {
	at := time.UnixMilli(1_800_000_000_000)
	f := snp07.NewFreshness(parentChain(time.Minute), at)
	f.Template(101, [32]byte{1}, at)
	for i := 1; i <= 360; i++ {
		at = at.Add(snp07.HeartbeatEvery)
		f.Heartbeat(&snp07.Heartbeat{Height: 100, Tip: [32]byte{1}, TipAge: uint32(i % 60)}, at)
		if err := f.Stale(at.Add(snp07.HeartbeatEvery - time.Millisecond)); err != nil || !f.Clean(at) {
			t.Fatalf("beat %d: %v", i, err)
		}
	}
}

// TestStatusReceiptRoundTrip: a signed status body verifies; any change to a signed field breaks it; a body outside
// the v1 states never signs.
func TestStatusReceiptRoundTrip(t *testing.T) {
	signer := snp07.NewReceiptSigner(snp07test.ReceiptKey)
	rk, an := signer.PubKey(), snp07test.XOnly(snp07test.Announcer)
	versions := snp07test.AnnouncedFromJSON(snp07test.AnnouncedVersions())
	r := rand.New(rand.NewPCG(3, 4))
	for i := 0; i < 300; i++ {
		blk := make([]byte, 32)
		for j := range blk {
			blk[j] = byte(r.Uint32())
		}
		reason := []string{"", snp07.ReasonUntracked, snp07.ReasonNodeRejected, snp07.ReasonNotDelivered}[r.IntN(4)]
		b := &snp07v1.StatusBody{ReceiptPubkey: rk[:], Announcer: an[:], Group: snp07test.Group, Submitter: blk, Chain: "flokicoin-regtest",
			Block: blk, Height: r.Uint64() >> 20, State: snp07v1.State(1 + r.IntN(6)), Reason: reason,
			RecordedAt: 1_800_000_000_000 + uint64(r.IntN(1e9))}
		sr, err := signer.SignStatus(b)
		if err != nil {
			t.Fatal(err)
		}
		if err := snp07.VerifyStatus(sr, versions); err != nil {
			t.Fatalf("honest status receipt: %v", err)
		}
		m := proto.Clone(sr).(*snp07v1.StatusReceipt)
		switch r.IntN(4) {
		case 0:
			m.Body.Height ^= 1
		case 1:
			m.Body.State = snp07v1.State(1 + (int(m.Body.State) % 6))
		case 2:
			m.Body.RecordedAt++
		case 3:
			m.Body.Block[r.IntN(32)] ^= 1
		}
		if err := snp07.VerifyStatus(m, versions); !errors.Is(err, snp07.ErrReceiptSig) {
			t.Fatalf("altered status receipt: %v", err)
		}
	}
	bad := &snp07v1.StatusBody{ReceiptPubkey: rk[:], Announcer: an[:], Submitter: rk[:], Block: rk[:], State: 0}
	if _, err := signer.SignStatus(bad); !errors.Is(err, snp07.ErrReceiptShape) {
		t.Fatalf("STATE_UNSPECIFIED signed: %v", err)
	}
	if n := testing.AllocsPerRun(50, func() {
		b := &snp07v1.StatusBody{ReceiptPubkey: rk[:], Announcer: an[:], Group: "g", Submitter: rk[:], Chain: "c", Block: rk[:], State: 2}
		_, _ = snp07.StatusDigest(b)
	}); n > 1 {
		t.Fatalf("StatusDigest allocates %v times", n)
	}
}

// TestPaymentReceiptOfCredit: an order paid twice — the receipts the NSP signs from Credit's outcomes verify, count
// for the order, and the second says surplus.
func TestPaymentReceiptOfCredit(t *testing.T) {
	signer := snp07.NewReceiptSigner(snp07test.ReceiptKey)
	rk, an, cl := signer.PubKey(), snp07test.XOnly(snp07test.Announcer), snp07test.XOnly(snp07test.Client)
	versions := snp07test.AnnouncedFromJSON(snp07test.AnnouncedVersions())
	book := snp07.Book{Versions: []snp07.Version{{ID: snp07test.Version1, CreatedAt: 1, EffectiveAt: 1, Hourly: true, PriceMsat: 50_000, MinHours: 1}}}
	order, err := snp07.NewOrderID()
	if err != nil {
		t.Fatal(err)
	}
	if o, ok := snp07.ParseOrderID(snp07.OrderIDHex(order)); !ok || o != order {
		t.Fatal("order id does not round-trip through its tag")
	}
	po := snp07.PaidOrder{Key: cl, Announcer: an, Group: snp07test.Group, OrderID: order}
	var acc snp07.Account
	now := uint64(1_800_000_000)
	for i, want := range []bool{false, true} {
		p := snp07.Payment{Hash: [32]byte{byte(i + 1)}, Order: order, Msat: 24 * 50_000, SettledAt: now, Version: snp07test.Version1}
		out, err := snp07.Credit(acc, p, book, now, 31*86400)
		if err != nil || out.Surplus != want {
			t.Fatalf("payment %d: %v, surplus %v", i, err, out.Surplus)
		}
		acc = out.Account
		po.Invoices = append(po.Invoices, snp07.OrderInvoice{PaymentHash: p.Hash, Announcement: p.Version, Msat: p.Msat})
		pr, err := signer.SignPayment(snp07.PaymentBodyOf(rk, an, cl, snp07test.Group, p, out, now*1000+1))
		if err != nil {
			t.Fatal(err)
		}
		if err := snp07.PaymentCounts(pr, versions, &po); err != nil || pr.Body.Surplus != want || pr.Body.Seconds != 86400 {
			t.Fatalf("payment %d receipt: %v (surplus %v, seconds %d)", i, err, pr.Body.Surplus, pr.Body.Seconds)
		}
	}
}

// BenchmarkAppendHeartbeat measures the per-stream heartbeat encode.
func BenchmarkAppendHeartbeat(b *testing.B) {
	h := &snp07.Heartbeat{TemplateID: []byte("tpl-00000001"), Height: 900_000, Tip: [32]byte{1}, TipAge: 12}
	buf := make([]byte, 0, 128)
	b.ReportAllocs()
	for b.Loop() {
		buf = snp07.AppendHeartbeat(buf[:0], h)
	}
}

// BenchmarkFreshness measures the per-source rules: one heartbeat and one stale check (every 10 s per stream).
func BenchmarkFreshness(b *testing.B) {
	at := time.UnixMilli(1_800_000_000_000)
	f := snp07.NewFreshness(parentChain(time.Minute), at)
	f.Template(101, [32]byte{1}, at)
	hb := &snp07.Heartbeat{Height: 100, Tip: [32]byte{1}, TipAge: 3}
	b.ReportAllocs()
	for b.Loop() {
		f.Heartbeat(hb, at)
		_ = f.Stale(at)
	}
}
