package snp07_test

// SPEC1F1: the SPEC-1 R1 reviewer tests (.ai/loop-tools/reports/spec1-r1: cor_dod_spec1r1_test.go,
// att-perf-ux/spec1r1_attperfux_test.go), their scenarios and assertions kept, ported to the API the fix pass gives
// (Freshness on a chain record; Template with prev_block and bits; Tip by header; Reopen; StatusAsked without a key;
// the start bound per key). Each failed on sdk/spec1 9941278.

import (
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"github.com/flokiorg/go-flokicoin/crypto"
	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07test"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v3/types"
)

var f1t0 = time.UnixMilli(1_800_000_000_000)

func f1at(s float64) time.Time { return f1t0.Add(time.Duration(s * float64(time.Second))) }

// f1prev is the served template's prev_block in these tests (height 100 for a template at 101).
var f1prev = [32]byte{0xa0}

const f1bits = uint32(0x1e0fffff) // the chain's real (served) bits: harder than any self-declared easy bits

// f1fabricated is COR-01's header: self-declared easy bits it meets with a few scrypt hashes, on a prev of its own.
func f1fabricated(t *testing.T, prev [32]byte) []byte {
	var h snp02.Header
	h.SetVersion(0x20000000)
	copy(h[4:36], prev[:])
	binary.LittleEndian.PutUint32(h[68:], 1_800_000_000)
	binary.LittleEndian.PutUint32(h[72:], 0x207fffff)
	for n := uint32(0); ; n++ {
		h.SetNonce(n)
		pw, err := snp02.ParentHash(snp07test.Algorithm, &h)
		if err != nil {
			t.Fatal(err)
		}
		if snp02.IsBlock(pw, h.Bits()) {
			return h[:]
		}
	}
}

func f1chain() types.Chain { return parentChain(time.Minute) }

// COR-01 / ATT-01 (HIGH): one fabricated tip of another source — easy bits on an unknown prev, or easy bits on the
// served parent — never makes an honest stream owed.
func TestSPEC1F1COR01FabricatedTipNeverOwes(t *testing.T) {
	f := snp07.NewFreshness(f1chain(), snp07test.Algorithm, f1at(0))
	view := snp07.NewTips(f1chain(), snp07test.Algorithm)
	f.Watch(view, f1at(0))
	f.Template(101, f1prev, f1bits, f1at(0))
	for _, nsp := range []string{"b", "c"} { // even two NSPs agreeing: easy self-declared bits never count
		if err := view.Report(nsp, f1fabricated(t, [32]byte{0xde, 0xad})); err != nil {
			t.Fatal(err)
		}
		if err := view.Report(nsp, f1fabricated(t, f1prev)); err != nil {
			t.Fatal(err)
		}
	}
	f.Refresh(f1at(1))
	if view.PowChecks() != 0 {
		t.Fatalf("bits not the served ones, yet %d proofs of work hashed", view.PowChecks())
	}
	for i, h := 1, uint64(101); i <= 60; i++ { // the honest stream follows the real chain: a new tip every 10 s
		h++
		next := [32]byte{byte(i), 0x11}
		f.Template(h, next, f1bits, f1at(float64(i*10)))
		f.Heartbeat(&snp07.Heartbeat{Height: h - 1, Tip: next, TipAge: 1}, f1at(float64(i*10)+5))
	}
	if err := f.Stale(f1at(605)); err != nil {
		t.Errorf("an honest stream on the real tip after 10 min, fabricated tips of another source: %v (want fresh)", err)
	}
}

// ATT-01: a tip only "a single other source" shows, with no link to the served chain, never owes.
func TestSPEC1F1ATT01OneSourceTipDropsNothing(t *testing.T) {
	f := snp07.NewFreshness(f1chain(), snp07test.Algorithm, f1t0)
	view := snp07.NewTips(f1chain(), snp07test.Algorithm)
	f.Watch(view, f1t0)
	f.Template(101, f1prev, 0x207fffff, f1t0)
	_ = view.Report("b", f1fabricated(t, [32]byte{0x99})) // one NSP alone, real work at the served bits
	f.Refresh(f1t0.Add(time.Second))
	for s := 10; s <= 60; s += 10 {
		f.Heartbeat(&snp07.Heartbeat{Height: 100, Tip: f1prev, TipAge: uint32(s)}, f1t0.Add(time.Duration(s)*time.Second))
	}
	if err := f.Stale(f1t0.Add(40 * time.Second)); err != nil {
		t.Fatalf("honest live stream stale on one other source's tip: %v", err)
	}
}

// COR-02 (MEDIUM): a reorg to a shorter, heavier branch — the heartbeat's lower tip replaces the higher one.
func TestSPEC1F1COR02ReorgDownNotOwed(t *testing.T) {
	f := snp07.NewFreshness(f1chain(), snp07test.Algorithm, f1at(0))
	f.Template(101, f1prev, f1bits, f1at(0))
	f.Heartbeat(&snp07.Heartbeat{Height: 100, Tip: f1prev, TipAge: 10}, f1at(10))
	b := [32]byte{0xb9}
	f.Template(100, b, f1bits, f1at(12))
	for _, s := range []float64{22, 32, 42} {
		f.Heartbeat(&snp07.Heartbeat{Height: 99, Tip: b, TipAge: 1}, f1at(s))
	}
	if err := f.Stale(f1at(43)); err != nil {
		t.Errorf("honest stream after a reorg to a shorter branch: %v (want fresh)", err)
	}
}

// COR-03 / ATT-03: the heartbeat's tip names a sibling of the served prev_block at the same height: owed.
func TestSPEC1F1COR03PinnedOnSiblingOwed(t *testing.T) {
	f := snp07.NewFreshness(f1chain(), snp07test.Algorithm, f1at(0))
	f.Template(101, f1prev, f1bits, f1at(0))
	for i := 1; i <= 9; i++ {
		f.Heartbeat(&snp07.Heartbeat{Height: 100, Tip: [32]byte{0xb}, TipAge: uint32(i * 10)}, f1at(float64(i*10)))
	}
	if err := f.Stale(f1at(90)); !errors.Is(err, snp07.ErrStreamOwed) {
		t.Errorf("template on A, the NSP's own heartbeat names sibling B for 90 s: %v (want stream-owed)", err)
	}
	g := snp07.NewFreshness(f1chain(), snp07test.Algorithm, f1t0)
	g.Template(101, f1prev, f1bits, f1t0)
	for s := 10; s <= 60; s += 10 {
		g.Heartbeat(&snp07.Heartbeat{Height: 100, Tip: [32]byte{0xee}, TipAge: uint32(s)}, f1t0.Add(time.Duration(s)*time.Second))
	}
	if g.Stale(f1t0.Add(60*time.Second)) == nil {
		t.Fatal("heartbeat on sibling Y at the template's parent height: stream never owed")
	}
}

// COR-04 / UX-01: a reopen cures nothing — tip-age survives it, and a reopened source is not fresh before it proves
// itself with a heartbeat; it is clean (failback) only then.
func TestSPEC1F1COR04ReopenKeepsStale(t *testing.T) {
	f := snp07.NewFreshness(f1chain(), snp07test.Algorithm, f1at(0))
	f.Template(101, f1prev, f1bits, f1at(0))
	f.Heartbeat(&snp07.Heartbeat{Height: 100, Tip: f1prev, TipAge: 2000}, f1at(10))
	if !errors.Is(f.Stale(f1at(10)), snp07.ErrTipAge) {
		t.Fatal("setup")
	}
	f.Reopen(f1at(11))
	f.Template(101, f1prev, f1bits, f1at(11))
	if err := f.Stale(f1at(12)); !errors.Is(err, snp07.ErrTipAge) {
		t.Errorf("a stream reopened on the same aged tip: %v (want still tip-age)", err)
	}
	g := snp07.NewFreshness(f1chain(), snp07test.Algorithm, f1at(0))
	g.Template(101, f1prev, f1bits, f1at(0))
	g.Heartbeat(&snp07.Heartbeat{Height: 100, Tip: f1prev, TipAge: 5}, f1at(10))
	g.Reopen(f1at(41))
	g.Template(101, f1prev, f1bits, f1at(41.1))
	if g.Unproven() == nil || g.Clean(f1at(50)) {
		t.Fatal("reopened source proven (or clean) before its first heartbeat")
	}
	g.Heartbeat(&snp07.Heartbeat{Height: 100, Tip: f1prev, TipAge: 1}, f1at(51.1))
	if !g.Clean(f1at(51.2)) {
		t.Fatal("reopened source not clean after a heartbeat passing every rule")
	}
}

// COR-05 / ATT-02: a verdict counts under any key the version valid at recorded_at lists for an endpoint of the
// group — endpoint B after a failover, the rotated key after a rotation.
func TestSPEC1F1StatusReceiptAnyEndpointKey(t *testing.T) {
	k1 := [32]byte{1}
	st := &snp07v1.BlockState{Chain: "c", Block: make([]byte, 32), Height: 7, State: snp07v1.State_STATE_MATURED}
	r := &snp07v1.StatusReceipt{Body: &snp07v1.StatusBody{ReceiptPubkey: []byte{2: 2, 31: 0}, Announcer: k1[:], Group: "g",
		Submitter: k1[:], Chain: "c", Block: make([]byte, 32), Height: 7, State: snp07v1.State_STATE_MATURED,
		RecordedAt: 1_800_100_000_000}}
	a := &snp07.StatusAsked{Submitter: k1, Announcer: k1, Group: "g", SentAt: 1_800_000_000_000, AnsweredAt: 1_800_100_000_500}
	if err := snp07.StatusNames(r, st, a); err != nil {
		t.Errorf("verdict signed by the endpoint's rotated key: %v (want counts)", err)
	}
	skB, _ := crypto.NewPrivateKey()
	sA, sB := snp07.NewReceiptSigner(snp07test.ReceiptKey), snp07.NewReceiptSigner(skB)
	ka, kb, an := sA.PubKey(), sB.PubKey(), snp07test.XOnly(snp07test.Announcer)
	versions := []snp07.AnnouncedVersion{{Announcer: an, Service: "svc", ID: "v1", CreatedAt: 1_700_000_000,
		Groups: []string{snp07test.Group}, ReceiptKeys: [][32]byte{ka, kb}}}
	sub := [32]byte{7}
	blk := make([]byte, 32)
	blk[0] = 9
	body := &snp07v1.StatusBody{ReceiptPubkey: ka[:], Announcer: an[:], Group: snp07test.Group, Submitter: sub[:],
		Chain: "flokicoin-regtest", Block: blk, Height: 100, State: snp07v1.State(2), RecordedAt: 1_800_000_001_000}
	sr, err := sA.SignStatus(body)
	if err != nil {
		t.Fatal(err)
	}
	bs := &snp07v1.BlockState{Chain: body.Chain, Block: blk, Height: 100, State: body.State, Receipt: sr}
	asked := &snp07.StatusAsked{Submitter: sub, Announcer: an, Group: snp07test.Group, SentAt: 1_800_000_000_000, AnsweredAt: 1_800_000_100_000}
	if err := snp07.StateSigned(bs, versions, asked); err != nil {
		t.Fatalf("honest verdict signed once by endpoint A, read at endpoint B: %v", err)
	}
}

// COR-06 (MEDIUM): an event of one key dated ahead (inside the ±60 s window) holds back only that key after a
// restart: every other client is served at once.
func TestSPEC1F1COR06StartBoundPerKey(t *testing.T) {
	body := []byte{0x0a, 0x01, 'g'}
	m := snp07v1.Templates_ChainInfo_FullMethodName
	start := time.Unix(1_800_000_000, 0)
	now := start.Add(time.Second)
	other, _ := crypto.NewPrivateKey()
	ahead := snp07.AuthEvent(endpoint, m, body, start.Add(time.Second))
	if err := ahead.Sign(snp07test.Hex(other)); err != nil {
		t.Fatal(err)
	}
	liar := ahead.PubKey
	a := snp07.AuthCheck{EndpointURL: endpoint, Started: start, Now: func() time.Time { return now },
		Replay: snp07.NewReplayGuard(0, nil), HighestBefore: func(k string) int64 {
			if k == liar {
				return start.Unix() + 59 // it sent an event dated 59 s ahead just before the restart
			}
			return 0
		}}
	if _, r := a.Verify(ahead, m, body); r == nil || r.Code != snp07.CodeAuthReplayed {
		t.Fatalf("the key that sent the event dated ahead: %v (want auth-replayed)", r)
	}
	honest := snp07.AuthEvent(endpoint, m, body, start.Add(time.Second))
	if err := honest.Sign(snp07test.Hex(snp07test.Client)); err != nil {
		t.Fatal(err)
	}
	if _, r := a.Verify(honest, m, body); r != nil {
		t.Fatalf("every other key signing at the NSP's clock after the restart: %v (want accepted)", r)
	}
}
