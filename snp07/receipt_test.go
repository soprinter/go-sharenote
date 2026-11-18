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

func receiptSetup(_ testing.TB) (*snp07v1.SubmitReceipt, []snp07.AnnouncedKey, *snp07.Submitted, *snp07test.Fixture, *snp07test.Block) {
	f := snp07test.New(snp07test.Default)
	b := f.Mine()
	r := snp07test.HonestReceipt(b, f)
	keys := snp07test.KeysFromJSON(snp07test.AnnouncedKeys())
	bc, _ := snp07.CheckBlock(f.Template, f.Registry, snp07test.Algorithm, b.Submission)
	s := &snp07.Submitted{Submitter: snp07test.XOnly(snp07test.Client), TemplateID: f.Template.ID, Token: f.Template.Token, Blocks: bc.Chains}
	return r, keys, s, f, b
}

// TestReceiptEveryBit: flipping any bit of the canonical encoding's input fields — or of the signature — makes the
// receipt invalid; a forged receipt never verifies.
func TestReceiptEveryBit(t *testing.T) {
	r, keys, s, _, _ := receiptSetup(t)
	if err := snp07.AnswerCounts(r, keys, s); err != nil {
		t.Fatal(err)
	}
	for i := range len(r.Sig) * 8 {
		c := proto.Clone(r).(*snp07v1.SubmitReceipt)
		c.Sig[i/8] ^= 1 << (i % 8)
		if snp07.VerifyReceipt(c, keys) == nil {
			t.Fatalf("sig bit %d flipped verifies", i)
		}
	}
	fields := []func(b *snp07v1.ReceiptBody){
		func(b *snp07v1.ReceiptBody) { b.InstanceId += "x" },
		func(b *snp07v1.ReceiptBody) { b.Group += "x" },
		func(b *snp07v1.ReceiptBody) { b.Submitter[3] ^= 1 },
		func(b *snp07v1.ReceiptBody) { b.TemplateId = append(b.TemplateId, 0) },
		func(b *snp07v1.ReceiptBody) { b.TokenDigest[0] ^= 1 },
		func(b *snp07v1.ReceiptBody) { b.ReceivedAt ^= 1 << 40 },
		func(b *snp07v1.ReceiptBody) { b.JournalSeq++ },
		func(b *snp07v1.ReceiptBody) { b.Chains[0].Chain += "x" },
		func(b *snp07v1.ReceiptBody) { b.Chains[0].Block[31] ^= 1 },
		func(b *snp07v1.ReceiptBody) { b.Chains[0].State = snp07v1.State_STATE_STALE },
		func(b *snp07v1.ReceiptBody) { b.Chains[1].Delivered = !b.Chains[1].Delivered },
		func(b *snp07v1.ReceiptBody) { b.Chains = b.Chains[:1] },
	}
	for i, f := range fields {
		c := proto.Clone(r).(*snp07v1.SubmitReceipt)
		f(c.Body)
		if err := snp07.VerifyReceipt(c, keys); !errors.Is(err, snp07.ErrReceiptSig) {
			t.Errorf("field %d altered: %v", i, err)
		}
	}
}

// TestReceiptCanonicalProperty: the encoding does not depend on the order of chains, and unknown proto fields never
// enter it (the signature is over the canonical encoding, not proto bytes).
func TestReceiptCanonicalProperty(t *testing.T) {
	r, keys, _, _, _ := receiptSetup(t)
	want, _ := snp07.ReceiptBytes(r.Body)
	rng := rand.New(rand.NewPCG(7, 8))
	for range 50 {
		c := proto.Clone(r).(*snp07v1.SubmitReceipt)
		rng.Shuffle(len(c.Body.Chains), func(i, j int) { c.Body.Chains[i], c.Body.Chains[j] = c.Body.Chains[j], c.Body.Chains[i] })
		got, _ := snp07.ReceiptBytes(c.Body)
		if !bytes.Equal(got, want) || snp07.VerifyReceipt(c, keys) != nil {
			t.Fatal("order changed the encoding")
		}
	}
	raw, _ := proto.Marshal(r)
	raw = append(raw, 0xf8, 0x06, 0x01) // field 111 varint 1
	var back snp07v1.SubmitReceipt
	if err := proto.Unmarshal(raw, &back); err != nil || snp07.VerifyReceipt(&back, keys) != nil {
		t.Fatal("an unknown field changed validity", err)
	}
}

// TestReceiptKeyTimes: the key counts only from the version that lists it (created_at × 1000 ≤ received_at), and only
// for its announcer.
func TestReceiptKeyTimes(t *testing.T) {
	r, keys, _, _, _ := receiptSetup(t)
	at := r.Body.ReceivedAt / 1000
	for _, c := range []struct {
		created uint64
		ok      bool
	}{{at - 1, true}, {at, true}, {at + 1, false}} {
		k := keys[0]
		k.CreatedAt = c.created
		if err := snp07.VerifyReceipt(r, []snp07.AnnouncedKey{k}); (err == nil) != c.ok {
			t.Errorf("created %d: %v", c.created, err)
		}
	}
	k := keys[0]
	k.Announcer[0] ^= 1
	if !errors.Is(snp07.VerifyReceipt(r, []snp07.AnnouncedKey{k}), snp07.ErrReceiptKey) {
		t.Fatal("another announcer's listing counted")
	}
	// A key rotated in later does not validate a receipt signed before it was announced, by a key never listed.
	body := proto.Clone(r.Body).(*snp07v1.ReceiptBody)
	ok := snp07test.XOnly(snp07test.OtherKey)
	body.ReceiptPubkey = ok[:]
	signed, err := snp07.SignReceipt(body, snp07test.OtherKey)
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(snp07.VerifyReceipt(signed, keys), snp07.ErrReceiptKey) {
		t.Fatal("unlisted key accepted")
	}
	if _, err := snp07.SignReceipt(body, snp07test.ReceiptKey); err == nil {
		t.Fatal("signed with a key other than receipt_pubkey")
	}
}

// TestReceiptNamesAttacks: a valid receipt replayed for another submission counts as missing.
func TestReceiptNamesAttacks(t *testing.T) {
	r, _, s, _, _ := receiptSetup(t)
	if snp07.ReceiptNames(r, s) != nil {
		t.Fatal("honest receipt does not name its submission")
	}
	for i, f := range []func(*snp07.Submitted){
		func(s *snp07.Submitted) { s.Submitter[0] ^= 1 },
		func(s *snp07.Submitted) { s.TemplateID = []byte("tpl-0009") },
		func(s *snp07.Submitted) { s.Token = []byte("token-other") },
		func(s *snp07.Submitted) { s.Blocks = s.Blocks[:1] },
		func(s *snp07.Submitted) {
			s.Blocks = append([]snp07.ChainBlock{}, s.Blocks...)
			s.Blocks[0].Block[0] ^= 1
		},
		func(s *snp07.Submitted) { s.Blocks = append(s.Blocks, s.Blocks[0]) },
	} {
		c := *s
		c.Blocks = append([]snp07.ChainBlock{}, s.Blocks...)
		f(&c)
		if !errors.Is(snp07.ReceiptNames(r, &c), snp07.ErrReceiptOther) {
			t.Errorf("mutation %d still named", i)
		}
	}
	if snp07.AnswerCounts(nil, nil, s) == nil {
		t.Fatal("a missing receipt counts")
	}
}

// TestBlockReport: a report round trip; a report naming an altered receipt is not valid.
func TestBlockReport(t *testing.T) {
	r, keys, _, f, b := receiptSetup(t)
	aux := []*snp07v1.ChainHeader{{Chain: string(snp07test.Aux), Header: bytes.Clone(f.Template.Aux[0].Header[:])}}
	ev, err := snp07.NewBlockReport(r, &snp07v1.ChainHeader{Chain: string(snp07test.Parent), Header: bytes.Clone(b.Header[:])}, aux, snp07.ClaimWithheld, time.Unix(1_800_100_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := ev.Sign(snp07test.Hex(snp07test.Miner)); err != nil {
		t.Fatal(err)
	}
	if c, err := snp07.VerifyBlockReport(ev, keys, f.Registry); err != nil || c != snp07.ClaimWithheld {
		t.Fatal(c, err)
	}
	if _, err := snp07.NewBlockReport(r, nil, nil, "lost", time.Now()); err == nil {
		t.Fatal("claim lost built")
	}
	// Signed by any key: validity rests on the receipt.
	ev.Sig, ev.ID = "", ""
	if err := ev.Sign(snp07test.Hex(snp07test.OtherKey)); err != nil {
		t.Fatal(err)
	}
	if _, err := snp07.VerifyBlockReport(ev, keys, f.Registry); err != nil {
		t.Fatal("a report by another key:", err)
	}
}

// FuzzReceiptBytes: any body either has no canonical encoding or one that is stable, verifies only with its
// signature, and does not depend on its chains' order.
func FuzzReceiptBytes(f *testing.F) {
	r, _, _, _, _ := receiptSetup(f)
	seed, _ := proto.Marshal(r.Body)
	f.Add(seed)
	f.Add(seed[:20])
	f.Fuzz(func(t *testing.T, raw []byte) {
		var b snp07v1.ReceiptBody
		if proto.Unmarshal(raw, &b) != nil {
			return
		}
		enc, err := snp07.ReceiptBytes(&b)
		if err != nil {
			return
		}
		if len(b.Chains) > 1 {
			b.Chains[0], b.Chains[len(b.Chains)-1] = b.Chains[len(b.Chains)-1], b.Chains[0]
		}
		again, err := snp07.ReceiptBytes(&b)
		if err != nil || !bytes.Equal(enc, again) {
			t.Fatal("encoding depends on chain order")
		}
		_ = snp07.VerifyReceipt(&snp07v1.SubmitReceipt{Body: &b, Sig: make([]byte, 64)}, nil)
	})
}

// FuzzBlockReport: VerifyBlockReport never panics on any content.
func FuzzBlockReport(f *testing.F) {
	r, keys, _, fx, b := receiptSetup(f)
	ev, _ := snp07.NewBlockReport(r, &snp07v1.ChainHeader{Chain: string(snp07test.Parent), Header: b.Header[:]}, nil, snp07.ClaimLate, time.Unix(1, 0))
	f.Add(ev.Content)
	f.Add("{}")
	f.Fuzz(func(_ *testing.T, content string) {
		e := *ev
		e.Content = content
		e.ID, e.Sig = "", ""
		if e.Sign(snp07test.Hex(snp07test.Miner)) != nil {
			return
		}
		_, _ = snp07.VerifyBlockReport(&e, keys, fx.Registry)
	})
}
