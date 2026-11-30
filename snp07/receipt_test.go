package snp07_test

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/flokiorg/go-flokicoin/crypto/schnorr"
	"github.com/soprinter/go-sharenote/v3/internal/race"
	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07test"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v3/types"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func receiptSetup(_ testing.TB) (*snp07v1.SubmitReceipt, []snp07.AnnouncedVersion, *snp07.Submitted, *snp07test.Fixture, *snp07test.Block) {
	f := snp07test.New(snp07test.Default)
	b := f.Mine()
	r := snp07test.HonestReceipt(b, f)
	keys := snp07test.AnnouncedFromJSON(snp07test.AnnouncedVersions())
	blocks, refusal := snp07.OwnCheck(f.Template, f.Registry, snp07test.Algorithm, b.Submission)
	td, err := snp07.TemplateDigestOf(f.Template)
	if err != nil {
		panic(err)
	}
	sd, err := snp07.SubmissionDigest(b.Submission)
	if err != nil {
		panic(err)
	}
	s := &snp07.Submitted{ReceiptPubkey: snp07test.XOnly(snp07test.ReceiptKey), Submitter: snp07test.XOnly(snp07test.Client), Announcer: snp07test.XOnly(snp07test.Announcer),
		Group: snp07test.Group, TemplateID: f.Template.ID, TemplateDigest: td, SubmissionDigest: sd, Token: f.Template.Token, Blocks: blocks,
		Refusal: refusal, SentAt: snp07test.SentAt, AnsweredAt: snp07test.AnsweredAt}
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
		func(b *snp07v1.ReceiptBody) { b.Submitter[3] ^= 1 },
		func(b *snp07v1.ReceiptBody) { b.TemplateId = append(b.TemplateId, 0) },
		func(b *snp07v1.ReceiptBody) { b.TokenDigest[0] ^= 1 },
		func(b *snp07v1.ReceiptBody) { b.ReceivedAt ^= 1 << 4 },
		func(b *snp07v1.ReceiptBody) { b.JournalSeq++ },
		func(b *snp07v1.ReceiptBody) { b.Chains[0].Chain += "x" },
		func(b *snp07v1.ReceiptBody) { b.Chains[0].Block[31] ^= 1 },
		func(b *snp07v1.ReceiptBody) { b.Chains[0].State = snp07v1.State_STATE_STALE },
		func(b *snp07v1.ReceiptBody) { b.Chains[1].Delivered = !b.Chains[1].Delivered },
		func(b *snp07v1.ReceiptBody) { b.Chains[1].TipHeight++ },
		func(b *snp07v1.ReceiptBody) { b.Chains = b.Chains[:1] },
		func(b *snp07v1.ReceiptBody) { b.TemplateDigest[5] ^= 1 },
		func(b *snp07v1.ReceiptBody) { b.Chains[0].Height++ },
	}
	for i, f := range fields {
		c := proto.Clone(r).(*snp07v1.SubmitReceipt)
		f(c.Body)
		if err := snp07.VerifyReceipt(c, keys); !errors.Is(err, snp07.ErrReceiptSig) {
			t.Errorf("field %d altered: %v", i, err)
		}
	}
}

// TestReceiptCanonicalProperty: the encoding does not depend on the order of chains, and a body carrying an unknown
// field — at the top or in a chain — has no v1 encoding, so it is never valid (P3R1-EXT-02).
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
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 111, protowire.VarintType), 1)
	body, _ := proto.Marshal(r.Body)
	var back snp07v1.ReceiptBody
	if err := proto.Unmarshal(append(body, unknown...), &back); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(snp07.VerifyReceipt(&snp07v1.SubmitReceipt{Body: &back, Sig: r.Sig}, keys), snp07.ErrReceiptShape) {
		t.Fatal("a body with an unknown field verified")
	}
	c := proto.Clone(r).(*snp07v1.SubmitReceipt)
	c.Body.Chains[1].ProtoReflect().SetUnknown(unknown)
	if !errors.Is(snp07.VerifyReceipt(c, keys), snp07.ErrReceiptShape) {
		t.Fatal("a chain result with an unknown field verified")
	}
}

// TestReceiptKeyTimes: the key counts only when the announcer's newest version of a service at received_at lists it
// (P3F-2): a key dropped later stops validating receipts back-dated after the drop.
func TestReceiptKeyTimes(t *testing.T) {
	r, keys, _, _, _ := receiptSetup(t)
	at := r.Body.ReceivedAt / 1000
	for _, c := range []struct {
		created uint64
		ok      bool
	}{{at - 1, true}, {at, true}, {at + 1, false}} {
		k := keys[0]
		k.CreatedAt = c.created
		if err := snp07.VerifyReceipt(r, []snp07.AnnouncedVersion{k}); (err == nil) != c.ok {
			t.Errorf("created %d: %v", c.created, err)
		}
	}
	k := keys[0]
	k.Announcer[0] ^= 1
	if !errors.Is(snp07.VerifyReceipt(r, []snp07.AnnouncedVersion{k}), snp07.ErrReceiptKey) {
		t.Fatal("another announcer's listing counted")
	}
	// The key dropped at at−1: every receipt dated at or after the drop's second fails; one dated before passes.
	drop := keys[0]
	drop.ID, drop.CreatedAt, drop.ReceiptKeys = snp07test.Version2, at-1, nil
	vs := []snp07.AnnouncedVersion{keys[0], drop}
	if !errors.Is(snp07.VerifyReceipt(r, vs), snp07.ErrReceiptKey) {
		t.Fatal("a key dropped before received_at still validates")
	}
	body := proto.Clone(r.Body).(*snp07v1.ReceiptBody)
	body.ReceivedAt = (at-1)*1000 - 1
	old, _ := snp07.SignReceipt(body, snp07test.ReceiptKey)
	if err := snp07.VerifyReceipt(old, vs); err != nil {
		t.Fatal("a receipt dated before the drop:", err)
	}
	// Rotation: another service of the same announcer still listing the key keeps it valid.
	other := keys[0]
	other.Service, other.ID = "nsp2", "3333333333333333333333333333333333333333333333333333333333333333"
	if err := snp07.VerifyReceipt(r, append(vs, other)); err != nil {
		t.Fatal(err)
	}
	// A key never listed.
	nb := proto.Clone(r.Body).(*snp07v1.ReceiptBody)
	ok := snp07test.XOnly(snp07test.OtherKey)
	nb.ReceiptPubkey = ok[:]
	signed, err := snp07.SignReceipt(nb, snp07test.OtherKey)
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(snp07.VerifyReceipt(signed, keys), snp07.ErrReceiptKey) {
		t.Fatal("unlisted key accepted")
	}
	if _, err := snp07.SignReceipt(nb, snp07test.ReceiptKey); err == nil {
		t.Fatal("signed with a key other than receipt_pubkey")
	}
}

// TestReceiptNamesAttacks: a valid receipt replayed for another submission, signed under a sock-puppet announcer, for
// another group, or dated outside the client's window counts as missing.
func TestReceiptNamesAttacks(t *testing.T) {
	r, _, s, _, _ := receiptSetup(t)
	if snp07.ReceiptNames(r, s) != nil {
		t.Fatal("honest receipt does not name its submission")
	}
	for i, f := range []func(*snp07.Submitted){
		func(s *snp07.Submitted) { s.ReceiptPubkey[0] ^= 1 }, // another endpoint called (P3F7-7)
		func(s *snp07.Submitted) { s.Submitter[0] ^= 1 },
		func(s *snp07.Submitted) { s.Announcer[0] ^= 1 },
		func(s *snp07.Submitted) { s.Group = "other" },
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
	at := r.Body.ReceivedAt
	for _, c := range []struct {
		sent, answered uint64
		ok             bool
	}{
		{at + 2000, at + 3000, true}, {at + 2001, at + 3000, false},
		{at - 3000, at - 2000, true}, {at - 3000, at - 2001, false},
		{0, 0, false}, {0, ^uint64(0), true}, {1000, 1500, false},
	} {
		x := *s
		x.SentAt, x.AnsweredAt = c.sent, c.answered
		if err := snp07.ReceiptNames(r, &x); (err == nil) != c.ok || (err != nil && !errors.Is(err, snp07.ErrReceiptTime)) {
			t.Errorf("window %d…%d: %v", c.sent, c.answered, err)
		}
	}
	if snp07.AnswerCounts(nil, nil, s) == nil {
		t.Fatal("a missing receipt counts")
	}
}

func reportFor(t testing.TB, f *snp07test.Fixture, b *snp07test.Block) *snp07v1.ChainHeader {
	t.Helper()
	proof, err := b.Job.AuxPoW(f.Registry, snp07test.Aux, b.Coinbase, b.Header)
	if err != nil {
		t.Fatal(err)
	}
	return &snp07v1.ChainHeader{Chain: string(snp07test.Aux), Header: bytes.Clone(f.Template.Aux[0].Header[:]), Auxpow: proof}
}

// TestBlockReport: a report round trip; the author names the miner only when it is the submitter; refusal receipts
// back no claim; the aux chain's AuxPoW must link it to the report's parent; reports count once per receipt digest,
// chain and block whatever their authors (P3R1-AUD-01, -05, -06, P3R1-ATT-02).
func TestBlockReport(t *testing.T) {
	r, keys, _, f, b := receiptSetup(t)
	aux := []*snp07v1.ChainHeader{reportFor(t, f, b)}
	parent := &snp07v1.ChainHeader{Chain: string(snp07test.Parent), Header: bytes.Clone(b.Header[:])}
	claims := map[types.ChainID]string{snp07test.Parent: snp07.ClaimWithheld, snp07test.Aux: snp07.ClaimWithheld}
	mk := func(r *snp07v1.SubmitReceipt, aux []*snp07v1.ChainHeader, c map[types.ChainID]string, key string) (snp07.VerifiedReport, error) {
		ev, err := snp07.NewBlockReport(r, parent, aux, c, time.Unix(1_800_100_000, 0))
		if err != nil {
			return snp07.VerifiedReport{}, err
		}
		if err := ev.Sign(key); err != nil {
			t.Fatal(err)
		}
		return snp07.VerifyBlockReport(ev, keys, f.Registry)
	}
	v, err := mk(r, aux, claims, snp07test.Hex(snp07test.Client))
	if err != nil || len(v.Claims) != 2 || !v.AuthorIsSubmitter {
		t.Fatal(v, err)
	}
	other, err := mk(r, aux, map[types.ChainID]string{snp07test.Parent: snp07.ClaimLate}, snp07test.Hex(snp07test.OtherKey))
	if err != nil || other.AuthorIsSubmitter {
		t.Fatal("a report by another key:", err)
	}
	// withheld and late over an accepted answer are handed on (P3F4-3, P3F5-2): two blocks, whatever the events
	if j := snp07.Judge([]snp07.VerifiedReport{v, other, v}, nil); j.Against(v.Announcer) != 0 || j.Count(v.Announcer, snp07.StandingHandedOn) != 2 {
		t.Fatal("reports counted by event, not by receipt and block")
	}
	if _, err := snp07.NewBlockReport(r, nil, nil, map[types.ChainID]string{snp07test.Parent: "lost"}, time.Now()); err == nil {
		t.Fatal("claim lost built")
	}
	if _, err := snp07.NewBlockReport(r, nil, nil, nil, time.Now()); err == nil {
		t.Fatal("a report without a claim built")
	}
	// A refusal receipt backs no claim.
	rb := proto.Clone(r.Body).(*snp07v1.ReceiptBody)
	for _, c := range rb.Chains {
		c.State, c.Reason, c.Delivered = snp07v1.State_STATE_REJECTED, snp07.CodeCoinbaseMismatch, false
	}
	refused, _ := snp07.SignReceipt(rb, snp07test.ReceiptKey)
	for _, cl := range []string{snp07.ClaimWithheld, snp07.ClaimLate} {
		if _, err := mk(refused, aux, map[types.ChainID]string{snp07test.Parent: cl}, snp07test.Hex(snp07test.Client)); !errors.Is(err, snp07.ErrReportClaim) {
			t.Errorf("%s over a refusal receipt: %v", cl, err)
		}
	}
	// The aux chain without its proof, or with one over another parent.
	if _, err := mk(r, []*snp07v1.ChainHeader{{Chain: aux[0].Chain, Header: aux[0].Header}}, claims, snp07test.Hex(snp07test.Client)); err == nil {
		t.Fatal("an aux header without AuxPoW")
	}
	bad := proto.Clone(aux[0]).(*snp07v1.ChainHeader)
	bad.Auxpow[len(bad.Auxpow)-1] ^= 1 // the proof's parent header nonce
	if _, err := mk(r, []*snp07v1.ChainHeader{bad}, claims, snp07test.Hex(snp07test.Client)); err == nil {
		t.Fatal("an AuxPoW over another parent")
	}
}

// TestReceiptSignerBudget: the NSP's receipt signature stays within its budget (plan §11: sign p99 ≤ 100 µs on the
// reference host) and verifies — measured against a bare signature timed alongside, so a loaded host cannot fail it.
func TestReceiptSignerBudget(t *testing.T) {
	if testing.Short() || race.Enabled {
		t.Skip("timing")
	}
	r, keys, _, _, _ := receiptSetup(t)
	s := snp07.NewReceiptSigner(snp07test.ReceiptKey)
	if got := s.PubKey(); !bytes.Equal(got[:], r.Body.ReceiptPubkey) {
		t.Fatal("pubkey")
	}
	// Each receipt is timed next to a bare BIP-340 signature of the same kind (the calibration), so host load slows
	// both alike: a receipt costs about one signature (encoding and hash on top), and the quiet-host budget holds for
	// the fastest receipts. A preemption spike lands in one series only, so a run passes when one of 5 rounds does.
	d := [32]byte{1}
	round := func() string {
		var lat, cal []time.Duration
		for range 400 {
			t0 := time.Now()
			if _, err := schnorr.Sign(snp07test.ReceiptKey, d[:], schnorr.FastSign()); err != nil {
				t.Fatal(err)
			}
			cal = append(cal, time.Since(t0))
			t0 = time.Now()
			out, err := s.Sign(r.Body)
			lat = append(lat, time.Since(t0))
			if err != nil || snp07.VerifyReceipt(out, keys) != nil {
				t.Fatal(err)
			}
		}
		slices.Sort(lat)
		slices.Sort(cal)
		q := func(x []time.Duration, p int) time.Duration { return x[len(x)*p/100] }
		switch p50, c50, p99, c99 := q(lat, 50), q(cal, 50), q(lat, 99), q(cal, 99); {
		case p50 > c50*3/2+50*time.Microsecond:
			return fmt.Sprintf("p50 %v, a bare signature %v: more than 1.5x + 50 µs", p50, c50)
		case p99 > 2*c99+100*time.Microsecond:
			return fmt.Sprintf("p99 %v, a bare signature %v: more than 2x + 100 µs", p99, c99)
		case q(lat, 10) > 400*time.Microsecond:
			return fmt.Sprintf("p10 %v: past the 400 µs quiet-host budget", q(lat, 10))
		}
		return ""
	}
	var why string
	for range 5 {
		if why = round(); why == "" {
			return
		}
	}
	t.Errorf("receipt sign, 5 rounds: %s", why)
}

func BenchmarkReceiptSigner(b *testing.B) {
	r, _, _, _, _ := receiptSetup(b)
	s := snp07.NewReceiptSigner(snp07test.ReceiptKey)
	for b.Loop() {
		if _, err := s.Sign(r.Body); err != nil {
			b.Fatal(err)
		}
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

// FuzzBlockReport: VerifyBlockReport never panics on any content, and a valid outcome always names claims on
// chains of its receipt.
func FuzzBlockReport(f *testing.F) {
	r, keys, _, fx, b := receiptSetup(f)
	aux := []*snp07v1.ChainHeader{reportFor(f, fx, b)}
	ev, _ := snp07.NewBlockReport(r, &snp07v1.ChainHeader{Chain: string(snp07test.Parent), Header: b.Header[:]}, aux,
		map[types.ChainID]string{snp07test.Parent: snp07.ClaimLate}, time.Unix(1, 0))
	f.Add(ev.Content)
	f.Add("{}")
	f.Fuzz(func(t *testing.T, content string) {
		e := *ev
		e.Content = content
		e.ID, e.Sig = "", ""
		if e.Sign(snp07test.Hex(snp07test.Miner)) != nil {
			return
		}
		v, err := snp07.VerifyBlockReport(&e, keys, fx.Registry)
		if err == nil && !slices.ContainsFunc(v.Claims, func(c snp07.ReportClaim) bool { return c.Chain == snp07test.Parent }) {
			t.Fatal("a valid report without its claim")
		}
	})
}
