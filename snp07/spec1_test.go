package snp07_test

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07test"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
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

// freshEvent is one event of the stale-rule model: a Full (height), a heartbeat (height, tip age), a tip from
// elsewhere (height), or nothing (an AuxDelta).
type freshEvent struct {
	at     time.Time
	kind   int // 0 full, 1 heartbeat, 2 tip, 3 delta
	height uint64
	age    uint32
}

// modelStale is SNP-07 §Heartbeat's stale rules re-derived from the whole history at now, independently of
// Freshness's incremental state: the last proof of life; the owed run as the latest stretch of events over which a
// tip at or above the served height was known; the last heartbeat's age unless a Full on a newer tip came after it.
func modelStale(interval time.Duration, opened time.Time, ev []freshEvent, now time.Time) error {
	live := opened
	for _, e := range ev {
		if e.kind == 0 || e.kind == 1 {
			live = e.at
		}
	}
	if now.Sub(live) >= snp07.StaleAfter {
		return snp07.ErrStreamSilent
	}
	owedAt := func(k int) bool { // owed after applying events[0..k]
		var served, known uint64
		for _, e := range ev[:k+1] {
			switch e.kind {
			case 0:
				served = e.height
			case 1, 2:
				known = max(known, e.height)
			}
		}
		return served > 0 && known >= served
	}
	var since time.Time
	for k := len(ev) - 1; k >= 0 && owedAt(k); k-- {
		since = ev[k].at
	}
	// A Full while owed that leaves it owed does not restart the run; the earliest event of the run is its start.
	if !since.IsZero() && now.Sub(since) >= snp07.StaleAfter {
		return snp07.ErrStreamOwed
	}
	last := -1
	for k, e := range ev {
		if e.kind == 1 {
			last = k
		}
	}
	if last >= 0 && time.Duration(ev[last].age)*time.Second > snp07.TipAgeBound(interval) {
		for _, e := range ev[last+1:] {
			if e.kind == 0 && e.height > ev[last].height+1 {
				return nil
			}
		}
		return snp07.ErrTipAge
	}
	return nil
}

// TestFreshnessModel: Freshness agrees with modelStale on random event sequences around every boundary.
func TestFreshnessModel(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 9))
	opened := time.UnixMilli(1_800_000_000_000)
	for round := 0; round < 3000; round++ {
		interval := []time.Duration{time.Second, time.Minute, 150 * time.Second}[r.IntN(3)]
		f := snp07.NewFreshness(interval, opened)
		var ev []freshEvent
		at := opened
		base := uint64(100 + r.IntN(5))
		for i := 0; i < 1+r.IntN(30); i++ {
			at = at.Add(time.Duration(r.IntN(16_000)) * time.Millisecond)
			e := freshEvent{at: at, kind: r.IntN(4), height: base + uint64(r.IntN(4))}
			if r.IntN(3) == 0 {
				e.age = uint32(590 + r.IntN(1900))
			} else {
				e.age = uint32(r.IntN(60))
			}
			ev = append(ev, e)
			switch e.kind {
			case 0:
				f.Template(e.height, at)
			case 1:
				f.Heartbeat(&snp07.Heartbeat{Height: e.height, TipAge: e.age}, at)
			case 2:
				f.Tip(e.height, at)
			}
			for _, d := range []time.Duration{0, 29_999 * time.Millisecond, 30 * time.Second, time.Duration(r.IntN(40_000)) * time.Millisecond} {
				now := at.Add(d)
				if got, want := f.Stale(now), modelStale(interval, opened, ev, now); !errors.Is(got, want) && got != want {
					t.Fatalf("round %d, after %d events, now +%v: Stale = %v, model %v", round, len(ev), d, got, want)
				}
			}
		}
	}
}

// TestHeartbeatHonestQuietNeverStale: an honest quiet stream — a Full, then a heartbeat on the served tip every 10 s
// with a young tip — is never stale, over an hour.
func TestHeartbeatHonestQuietNeverStale(t *testing.T) {
	at := time.UnixMilli(1_800_000_000_000)
	f := snp07.NewFreshness(time.Minute, at)
	f.Template(101, at)
	for i := 1; i <= 360; i++ {
		at = at.Add(snp07.HeartbeatEvery)
		f.Heartbeat(&snp07.Heartbeat{Height: 100, TipAge: uint32(i % 60)}, at)
		if err := f.Stale(at.Add(snp07.HeartbeatEvery - time.Millisecond)); err != nil {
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
