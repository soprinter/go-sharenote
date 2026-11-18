package snp07_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/ohstr/nmilat/nip98"
	"github.com/soprinter/go-sharenote/v3/internal/race"
	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07test"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v3/types"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TestTemplateFlood: a malicious NSP's oversized Full or AuxDelta is refused by its counts before any entry is
// decoded, and the largest legal delta decodes in linear time (P3R1-LAT-01).
func TestTemplateFlood(t *testing.T) {
	f := honest(t)
	var enc snp07.Encoder
	first := enc.Full(f.Template)
	var s snp07.Stream
	if _, err := s.Apply(first); err != nil {
		t.Fatal(err)
	}
	// 40 000 references: the count refuses it at once.
	flood := &snp07v1.Template{Id: []byte("tpl-f"), Token: []byte("t"), Body: &snp07v1.Template_Full{Full: first.GetFull()}}
	full := *first.GetFull()
	full.Aux = nil
	for i := range 40_000 {
		full.Aux = append(full.Aux, &snp07v1.AuxEntry{Entry: &snp07v1.AuxEntry_Ref{Ref: &snp07v1.AuxRef{Chain: fmt.Sprintf("c%d", i)}}})
	}
	flood.Body = &snp07v1.Template_Full{Full: &full}
	t0 := time.Now()
	if _, err := s.Apply(flood); !errors.Is(err, snp07.ErrTooMany) {
		t.Fatal(err)
	}
	removed := &snp07v1.AuxDelta{BaseId: []byte("tpl-0001")}
	for i := range 40_000 {
		removed.Removed = append(removed.Removed, fmt.Sprintf("c%d", i))
	}
	if _, err := (&snp07.Stream{}).Apply(&snp07v1.Template{Id: []byte("d"), Token: []byte("t"), Body: &snp07v1.Template_AuxDelta{AuxDelta: removed}}); !errors.Is(err, snp07.ErrTooMany) {
		t.Fatal(err)
	}
	if d := time.Since(t0); d > 50*time.Millisecond && !race.Enabled {
		t.Errorf("flood refusals took %v", d)
	}
	// The largest legal stream: 255 chains, then a delta upserting all of them — linear, well under a millisecond.
	tpl := *f.Template
	tpl.Aux = nil
	for i := range snp07.MaxAuxEntries {
		a := f.Template.Aux[0]
		a.Chain = types.ChainID(fmt.Sprintf("x%d", i))
		tpl.Aux = append(tpl.Aux, a)
	}
	var e2 snp07.Encoder
	var s2 snp07.Stream
	if _, err := s2.Apply(e2.Full(&tpl)); err != nil {
		t.Fatal(err)
	}
	next := tpl
	next.ID = []byte("tpl-next")
	next.Aux = append([]snp07.AuxCommit{}, tpl.Aux...)
	for i := range next.Aux {
		next.Aux[i].Height++
	}
	d, err := e2.Delta(&next)
	if err != nil {
		t.Fatal(err)
	}
	t1 := time.Now()
	got, err := s2.Apply(d)
	if err != nil || len(got.Aux) != snp07.MaxAuxEntries || got.Aux[254].Height != next.Aux[254].Height {
		t.Fatal(err)
	}
	if el := time.Since(t1); el > 20*time.Millisecond && !race.Enabled {
		t.Errorf("a 255-chain delta took %v", el)
	}
}

// TestTipFlood: an NSP sending a stream of fabricated events grows the tracker's memory only up to KnownBlocks per
// chain, and pays no proof-of-work hash per event (P3R1-LAT-03).
func TestTipFlood(t *testing.T) {
	k := snp07.NewTipTracker(types.Default(), snp07test.Parent, snp07test.Algorithm)
	now := time.Unix(1_800_000_000, 0)
	hdr := make([]byte, 80)
	t0 := time.Now()
	var first [32]byte
	for i := range 20_000 {
		var b, p [32]byte
		b[0], b[1], b[2] = byte(i), byte(i>>8), byte(i>>16)
		p[31] = 1
		if i == 0 {
			first = b
		}
		if err := k.Apply(&snp07v1.ChainEvent{Chain: string(snp07test.Parent), Kind: snp07v1.ChainEvent_KIND_CONNECTED,
			Height: uint64(i + 1), Block: b[:], PrevBlock: p[:], Header: hdr}, now); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(t0); d > time.Second && !race.Enabled {
		t.Errorf("20 000 events took %v: a hash per event?", d)
	}
	// The first block fell out of the ring: unknown again, so mineable (other checks still apply).
	if !k.Mineable(snp07test.Parent, first) {
		t.Fatal("a block past KnownBlocks still known")
	}
	if !k.NeedsReopen(now.Add(snp07.UnconfirmedReopen)) {
		t.Fatal("a tip whose header does not hash to its block confirmed")
	}
}

// TestTipHeightRule: the tracker answers the height a template on its viewed tip must carry, and Check refuses a
// template claiming another height — the lever an NSP would use to lower the subsidy floor (P3R1-ATT-05).
func TestTipHeightRule(t *testing.T) {
	f := honest(t)
	k := snp07.NewTipTracker(f.Registry, snp07test.Parent, snp07test.Algorithm)
	now := time.Unix(1_800_000_000, 0)
	prev := f.Template.PrevBlock
	if err := k.Apply(&snp07v1.ChainEvent{Chain: string(snp07test.Parent), Kind: snp07v1.ChainEvent_KIND_CONNECTED,
		Height: 119, Block: prev[:], PrevBlock: make([]byte, 32)}, now); err != nil {
		t.Fatal(err)
	}
	if h, ok := k.NextHeight(snp07test.Parent, prev); !ok || h != 120 {
		t.Fatal(h, ok)
	}
	terms := *f.Terms
	terms.Tips = k
	if _, err := snp07.Check(f.Template, &terms); err != nil {
		t.Fatal(err)
	}
	lie := *f.Template
	lie.Height = 120 + 150 // a later halving era of flokicoin-regtest; the coinbase still pushes 120 (P3F2-3)
	if _, err := snp07.Check(&lie, &terms); !errors.Is(err, snp07.ErrHeightPush) {
		t.Fatal(err)
	}
	lie.CoinbaseHead, _, _ = snp07test.ParentParts(120+150, nil) // the push lied too: only the tip view catches it
	if _, err := snp07.Check(&lie, &terms); !errors.Is(err, snp07.ErrHeight) {
		t.Fatal(err)
	}
}

// TestOutputAttacks: an NSP piggy-backing another chain's merged mining on the client's work, or burning part of
// its reward, is dropped by client checks 1 and 4 (P3R1-ATT-04, -05).
func TestOutputAttacks(t *testing.T) {
	pay := snp07test.PayoutParent
	fee := snp07.ChainFee{PPM: 10_000, Script: snp07test.FeeParent}
	wc := append(append([]byte{}, snp07.WitnessCommitmentPrefix...), make([]byte, 32)...)
	honestOuts := []snp02.TxOut{{Value: 990, Script: pay}, {Value: 10, Script: snp07test.FeeParent}}
	for _, c := range []struct {
		name  string
		outs  []snp02.TxOut
		rule  snp07.OutputRule
		error error
	}{
		{"witness commitment, segwit", append(honestOuts, snp02.TxOut{Script: wc}), snp07.OutputRule{Payout: pay, Fee: fee, Segwit: true}, nil},
		{"witness commitment, no segwit", append(honestOuts, snp02.TxOut{Script: wc}), snp07.OutputRule{Payout: pay, Fee: fee}, snp07.ErrZeroOutput},
		{"a foreign OP_RETURN tag", append(honestOuts, snp02.TxOut{Script: []byte{0x6a, 0x04, 'R', 'S', 'K', ':'}}), snp07.OutputRule{Payout: pay, Fee: fee, Segwit: true}, snp07.ErrZeroOutput},
		{"two commitments", append(honestOuts, snp02.TxOut{Script: wc}, snp02.TxOut{Script: wc}), snp07.OutputRule{Payout: pay, Fee: fee, Segwit: true}, snp07.ErrZeroOutput},
		{"V = floor", honestOuts, snp07.OutputRule{Payout: pay, Fee: fee, Floor: 1000}, nil},
		{"V = floor − 1", honestOuts, snp07.OutputRule{Payout: pay, Fee: fee, Floor: 1001}, snp07.ErrUnderClaimed},
	} {
		if err := snp07.CheckOutputs(c.outs, c.rule); !errors.Is(err, c.error) && (err != nil || c.error != nil) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// TestReplayFlood: throwaway keys filling the replay memory never lock out a priority key, a key is held to its own
// quota, and a captured event replayed never counts against its key (P3R1-ATT-07, P3F-3).
func TestReplayFlood(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	g := snp07.NewReplayGuard(1000, func(k string) bool { return k == "honest" })
	g.Reserve = 100
	forget := now.Add(snp07.ReplayMemory)
	refused := 0
	for i := range 2000 {
		if err := g.Use(fmt.Sprintf("junk-%d", i), fmt.Sprintf("id-%d", i), forget, now); err != nil {
			if !errors.Is(err, snp07.ErrMemoryNearlyFull) {
				t.Fatal(err)
			}
			refused++
		}
	}
	if refused != 2000-900 {
		t.Fatalf("%d junk refused, want 1100", refused)
	}
	for i := range 64 {
		if err := g.Use("honest", fmt.Sprintf("h-%d", i), forget, now); err != nil {
			t.Fatalf("the priority key refused at %d: %v", i, err)
		}
	}
	if err := g.Use("honest", "h-64", forget, now); !errors.Is(err, snp07.ErrKeyQuota) {
		t.Fatal("the 65th live id of one key:", err)
	}
	if err := g.Use("honest", "h-3", forget, now); !errors.Is(err, nip98.ErrReplayed) {
		t.Fatal("a replay:", err)
	}
	// After the memory, the ids expire and the key is served again.
	later := forget.Add(time.Second)
	if err := g.Use("honest", "h-65", later.Add(snp07.ReplayMemory), later); err != nil {
		t.Fatal(err)
	}
}

// TestSubmitSizeLimit: a SubmitBlock request past 64 KiB is refused by the transport before the handler runs, its
// bytes never parsed (P3R1-LAT-04).
func TestSubmitSizeLimit(t *testing.T) {
	now := nowT()
	conn, srv := serve(t, now)
	signer, _ := clientKey(t)
	c := &snp07.Client{Conn: conn, Signer: signer, EndpointURL: endpoint, Now: func() time.Time { return now }}
	m := honest(t).Mine().Submission
	m.Aux[0].Coinbase = make([]byte, snp07.MaxSubmission)
	_, err := c.SubmitBlock(context.Background(), m)
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatal(err)
	}
	select {
	case <-srv.auth:
		t.Fatal("the handler ran")
	default:
	}
}

// TestReportCheapFirst: a junk report — wrong p, unlisted key — is refused before any signature is checked: a forged
// event signature does not change the verdict's reason (P3R1-LAT-09).
func TestReportCheapFirst(t *testing.T) {
	r, keys, _, f, b := receiptSetup(t)
	aux := []*snp07v1.ChainHeader{reportFor(t, f, b)}
	ev, err := snp07.NewBlockReport(r, &snp07v1.ChainHeader{Chain: string(snp07test.Parent), Header: b.Header[:]}, aux,
		map[types.ChainID]string{snp07test.Parent: snp07.ClaimWithheld}, time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	ev.ID, ev.Sig, ev.PubKey = "00", "00", "00" // no valid signature at all
	if _, err := snp07.VerifyBlockReport(ev, nil, f.Registry); !errors.Is(err, snp07.ErrReceiptKey) {
		t.Fatal("an unlisted key not refused first:", err)
	}
	_ = keys
}
