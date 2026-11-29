package snp07_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip98"
	"github.com/soprinter/go-sharenote/v3/internal/race"
	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07test"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v3/types"
	"google.golang.org/protobuf/proto"
)

// TestCoinbaseShape: a parent or aux coinbase with a second input (a foreign merged-mining tag past the 16-byte
// bound), a non-null prevout or a lock time not below its height is dropped by client check 1 (P3R2-ATT-01, P3F2-2,
// P3F8-6): every single-byte change of the prevout and every lock time from the height up is refused; every lock time
// below the height (BIP54's height − 1 with a non-final sequence included) is admitted.
func TestCoinbaseShape(t *testing.T) {
	f := honest(t)
	for i := 5; i < 5+36; i++ {
		for _, x := range []byte{0x01, 0x80, 0xff} {
			c := *f.Template
			c.CoinbaseHead = bytes.Clone(c.CoinbaseHead)
			c.CoinbaseHead[i] ^= x
			if _, err := snp07.Check(&c, f.Terms); !errors.Is(err, snp07.ErrCoinbaseShape) {
				t.Fatalf("prevout byte %d ^ %x: %v", i-5, x, err)
			}
		}
	}
	withLock := func(lock uint32, seq byte) *snp07.Template {
		c := *f.Template
		c.CoinbaseTail = bytes.Clone(c.CoinbaseTail)
		c.CoinbaseTail[0] = seq // the first input's sequence opens the tail
		binary.LittleEndian.PutUint32(c.CoinbaseTail[len(c.CoinbaseTail)-4:], lock)
		return &c
	}
	h := uint32(f.Template.Height)
	for _, lock := range []uint32{0, 1, h - 2, h - 1} {
		for _, seq := range []byte{0xff, 0xfe, 0x00} {
			if _, err := snp07.Check(withLock(lock, seq), f.Terms); err != nil {
				t.Fatalf("lock time %d, sequence %02x: %v", lock, seq, err)
			}
		}
	}
	r := rand.New(rand.NewPCG(21, 22))
	locks := []uint32{h, h + 1, snp07.MaxHeightLock - 1, snp07.MaxHeightLock, snp07.MaxHeightLock + 1, 1<<32 - 1}
	for range 200 {
		locks = append(locks, h+r.Uint32N(1<<32-1-h))
	}
	for _, lock := range locks {
		if _, err := snp07.Check(withLock(lock, 0xfe), f.Terms); !errors.Is(err, snp07.ErrCoinbaseShape) {
			t.Fatalf("lock time %d: %v", lock, err)
		}
	}
	// A height at or above MaxHeightLock: a lock time below it but at MaxHeightLock is a time lock, refused. The height
	// push then fails too, but the shape is check 1's first word.
	tall := withLock(snp07.MaxHeightLock, 0xfe)
	tall.Height = snp07.MaxHeightLock + 10
	if _, err := snp07.Check(tall, f.Terms); !errors.Is(err, snp07.ErrCoinbaseShape) {
		t.Fatal("a time lock below a tall height:", err)
	}
	// Two inputs, the second carrying RSKBLOCK: and 32 bytes.
	two := *f.Template
	two.CoinbaseHead = bytes.Clone(two.CoinbaseHead)
	two.CoinbaseHead[4] = 2
	in := append(make([]byte, 36), 41)
	in = append(in, append([]byte("RSKBLOCK:"), bytes.Repeat([]byte{0x7e}, 32)...)...)
	in = append(in, 0xff, 0xff, 0xff, 0xff)
	two.CoinbaseTail = append(append(bytes.Clone(two.CoinbaseTail[:4]), in...), two.CoinbaseTail[4:]...)
	if _, err := snp07.Check(&two, f.Terms); !errors.Is(err, snp07.ErrCoinbaseShape) {
		t.Fatal("a second input:", err)
	}
	// The aux coinbase alike.
	aux := *f.Template
	aux.Aux = []snp07.AuxCommit{f.Template.Aux[0]}
	cb := bytes.Clone(aux.Aux[0].Coinbase)
	ah := uint32(aux.Aux[0].Height)
	for lock, ok := range map[uint32]bool{0: true, ah - 1: true, ah: false, h - 1: ah > h, snp07.MaxHeightLock: false} {
		binary.LittleEndian.PutUint32(cb[len(cb)-4:], lock)
		aux.Aux[0].Coinbase = bytes.Clone(cb)
		// The aux header's root is not refreshed here, so an admitted shape fails later (check 5), never check 1.
		_, err := snp07.Check(&aux, f.Terms)
		var ce *snp07.CheckError
		passed1 := err == nil || (errors.As(err, &ce) && ce.Check > 1)
		if passed1 != ok || (!ok && !errors.Is(err, snp07.ErrCoinbaseShape)) {
			t.Fatalf("an aux lock time %d (height %d): %v", lock, ah, err)
		}
	}
}

// scriptNum is a reference encoding of a non-negative script number (Bitcoin Core's CScriptNum::serialize), written
// apart from HeightPush.
func scriptNum(n uint64) []byte {
	var out []byte
	for n > 0 {
		out = append(out, byte(n&0xff))
		n >>= 8
	}
	if len(out) > 0 && out[len(out)-1]&0x80 != 0 {
		out = append(out, 0)
	}
	return out
}

// TestHeightPush: the BIP34 push is what a node writes (CScript() << height) at every byte-length edge, and none
// exists from 2^63 on (P3F2-3).
func TestHeightPush(t *testing.T) {
	for _, c := range []struct {
		h    uint64
		want []byte
	}{{0, []byte{0x00}}, {1, []byte{0x51}}, {16, []byte{0x60}}, {17, []byte{1, 17}}, {127, []byte{1, 0x7f}},
		{128, []byte{2, 0x80, 0}}, {255, []byte{2, 0xff, 0}}, {256, []byte{2, 0, 1}}, {32767, []byte{2, 0xff, 0x7f}},
		{32768, []byte{3, 0, 0x80, 0}}, {1 << 23, []byte{4, 0, 0, 0x80, 0}}, {1<<63 - 1, append([]byte{8}, scriptNum(1<<63-1)...)}} {
		got, ok := snp07.HeightPush(c.h)
		if !ok || !bytes.Equal(got, c.want) {
			t.Errorf("height %d: %x, want %x", c.h, got, c.want)
		}
	}
	if _, ok := snp07.HeightPush(1 << 63); ok {
		t.Fatal("a push for 2^63")
	}
}

// FuzzHeightPush: every height below 2^63 has one push, the reference script number behind its length byte (or an
// OP_N), at most 9 bytes.
func FuzzHeightPush(f *testing.F) {
	for _, h := range []uint64{0, 16, 17, 128, 1 << 31, 1<<63 - 1, 1 << 63} {
		f.Add(h)
	}
	f.Fuzz(func(t *testing.T, h uint64) {
		p, ok := snp07.HeightPush(h)
		if h >= 1<<63 {
			if ok {
				t.Fatal("a push past 2^63")
			}
			return
		}
		if !ok || len(p) > 9 {
			t.Fatal(h, p)
		}
		switch {
		case h == 0:
			ok = bytes.Equal(p, []byte{0})
		case h <= 16:
			ok = bytes.Equal(p, []byte{0x50 + byte(h)})
		default:
			n := scriptNum(h)
			ok = bytes.Equal(p, append([]byte{byte(len(n))}, n...))
		}
		if !ok {
			t.Fatalf("height %d: %x", h, p)
		}
	})
}

// TestHeightLieFloor: a template that claims a later era's height (a lower subsidy floor) is dropped unless its
// coinbase pushes the same height — which a BIP34 chain refuses — on an unknown prev_block too (P3R2-ATT-02).
func TestHeightLieFloor(t *testing.T) {
	f := honest(t)
	for _, h := range []uint64{121, 270, 1 << 23, 1 << 40} {
		c := *f.Template
		c.Height = h
		c.PrevBlock[0] ^= 0xff
		terms := *f.Terms
		terms.Tips = snp07.NewTipTracker(f.Registry, snp07test.Parent, snp07test.Algorithm)
		if _, err := snp07.Check(&c, &terms); !errors.Is(err, snp07.ErrHeightPush) || snp07.CheckOf(err) != 1 {
			t.Errorf("height %d claimed, 120 pushed: %v", h, err)
		}
	}
	c := *f.Template
	c.Aux = []snp07.AuxCommit{f.Template.Aux[0]}
	c.Aux[0].Height++
	if _, err := snp07.Check(&c, f.Terms); !errors.Is(err, snp07.ErrHeightPush) {
		t.Fatal("an aux height not its push:", err)
	}
}

// submittedFor is the client's Submitted for block b of fixture f: its own check and the template digest.
func submittedFor(t testing.TB, f *snp07test.Fixture, m *snp07v1.BlockSubmission) *snp07.Submitted {
	t.Helper()
	blocks, refusal := snp07.OwnCheck(f.Template, f.Registry, snp07test.Algorithm, m)
	td, err := snp07.TemplateDigestOf(f.Template)
	if err != nil {
		t.Fatal(err)
	}
	sd, err := snp07.SubmissionDigest(m)
	if err != nil {
		t.Fatal(err)
	}
	return &snp07.Submitted{ReceiptPubkey: snp07test.XOnly(snp07test.ReceiptKey), Submitter: snp07test.XOnly(snp07test.Client), Announcer: snp07test.XOnly(snp07test.Announcer),
		Group: snp07test.Group, TemplateID: f.Template.ID, TemplateDigest: td, SubmissionDigest: sd, Token: f.Template.Token, Blocks: blocks,
		Refusal: refusal, SentAt: snp07test.SentAt, AnsweredAt: snp07test.AnsweredAt}
}

func resign(t testing.TB, r *snp07v1.SubmitReceipt, f func(*snp07v1.ReceiptBody)) *snp07v1.SubmitReceipt {
	t.Helper()
	b := proto.Clone(r.Body).(*snp07v1.ReceiptBody)
	f(b)
	out, err := snp07.SignReceipt(b, snp07test.ReceiptKey)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestFalseRefusalClient: a signed refusal the client's own check does not reproduce names the submission but is a
// false refusal — the resubmit rule, not "final" — and an unsigned target-not-met or block-malformed it disproves is a
// fault too; a genuine refusal stays request-class (P3R2-AUD-01, P3F2-4).
func TestFalseRefusalClient(t *testing.T) {
	r, _, _, f, b := receiptSetup(t)
	s := submittedFor(t, f, b.Submission)
	if s.Refusal != "" || len(s.Blocks) != 2 {
		t.Fatal("the honest submission's own check:", s.Refusal, s.Blocks)
	}
	if err := snp07.ReceiptNames(r, s); err != nil {
		t.Fatal(err)
	}
	for _, code := range []string{snp07.CodeCoinbaseMismatch, snp07.CodeBlockMalformed} {
		ref := resign(t, r, func(body *snp07v1.ReceiptBody) {
			for _, c := range body.Chains {
				c.State, c.Reason, c.Delivered = snp07v1.State_STATE_REJECTED, code, false
			}
		})
		if !errors.Is(snp07.ReceiptNames(ref, s), snp07.ErrFalseRefusal) {
			t.Fatal(code, "taken as genuine")
		}
		if re := snp07.SubmitReactionOf(code, nil, s.Refusal); re.Class != snp07.ClassFault || !re.Resubmit {
			t.Fatal(code, re)
		}
		genuine := *s
		genuine.Refusal = code
		if snp07.ReceiptNames(ref, &genuine) != nil {
			t.Fatal(code, "a genuine refusal not named")
		}
		if re := snp07.SubmitReactionOf(code, nil, code); re.Class != snp07.ClassRequest || re.Resubmit {
			t.Fatal(code, re)
		}
	}
	if re := snp07.SubmitReactionOf(snp07.CodeTargetNotMet, nil, ""); re.Class != snp07.ClassFault || !re.Resubmit {
		t.Fatal("a false target-not-met:", re)
	}
	// The client's own check of a submission that really is malformed gives the refusal.
	bad := proto.Clone(b.Submission).(*snp07v1.BlockSubmission)
	bad.Coinbase = append(bytes.Clone(bad.Coinbase[:len(bad.Coinbase)-1]), 1)
	if _, own := snp07.OwnCheck(f.Template, f.Registry, snp07test.Algorithm, bad); own != snp07.CodeBlockMalformed {
		t.Fatal("own check:", own)
	}
	// Signed heights against the template (P3R2-AUD-05).
	for i, mut := range []func(*snp07v1.ChainResult){
		func(c *snp07v1.ChainResult) { c.Height++ },
		func(c *snp07v1.ChainResult) { c.Height-- },
		func(c *snp07v1.ChainResult) { c.TipHeight = c.Height - 2 },
	} {
		x := resign(t, r, func(body *snp07v1.ReceiptBody) { mut(body.Chains[i%2]) })
		if !errors.Is(snp07.ReceiptNames(x, s), snp07.ErrReceiptOther) {
			t.Errorf("height mutation %d named", i)
		}
	}
	moved := resign(t, r, func(body *snp07v1.ReceiptBody) { body.Chains[0].TipHeight = body.Chains[0].Height + 5 })
	if snp07.ReceiptNames(moved, s) != nil {
		t.Fatal("a tip that moved past the block refused")
	}
	other := resign(t, r, func(body *snp07v1.ReceiptBody) { body.TemplateDigest = make([]byte, 32) })
	if !errors.Is(snp07.ReceiptNames(other, s), snp07.ErrReceiptOther) {
		t.Fatal("another template's digest named")
	}
}

func signedReport(t testing.TB, rep *snp07v1.BlockReport, claims map[types.ChainID]string, edit func(*nip01.Event)) *nip01.Event {
	t.Helper()
	ev, err := snp07.NewBlockReportOf(rep, claims, time.Unix(1_800_100_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(ev)
	}
	if err := ev.Sign(snp07test.Hex(snp07test.Client)); err != nil {
		t.Fatal(err)
	}
	return ev
}

// TestFalseRefusalReport: a false-refusal claim is valid only over a refused chain the report disproves on the bytes
// the receipt binds — the template hashing to template_digest, the submission to submission_digest, and the NSP's
// check re-run on them passing — never with a forged template or submission, a missing one, or a refusal the
// evidence reproduces (P3F2-4, P3F3-1).
func TestFalseRefusalReport(t *testing.T) {
	r, keys, _, f, b := receiptSetup(t)
	aux := []*snp07v1.ChainHeader{reportFor(t, f, b)}
	parent := &snp07v1.ChainHeader{Chain: string(snp07test.Parent), Header: bytes.Clone(b.Header[:])}
	refused := resign(t, r, func(body *snp07v1.ReceiptBody) {
		for _, c := range body.Chains {
			c.State, c.Reason, c.Delivered = snp07v1.State_STATE_REJECTED, snp07.CodeCoinbaseMismatch, false
		}
	})
	ct := snp07.CheckedTemplateOf(f.Template)
	sub := subBytes(t, b.Submission)
	claim := map[types.ChainID]string{snp07test.Parent: snp07.ClaimFalseRefusal}
	ok := &snp07v1.BlockReport{Receipt: refused, Parent: parent, Aux: aux, Template: ct, Submission: sub}
	if _, err := snp07.VerifyBlockReport(signedReport(t, ok, claim, nil), keys, f.Registry); err != nil {
		t.Fatal(err)
	}
	// Every single-byte change of the checked template — its aux part included — breaks the digest.
	raw, _ := proto.Marshal(ct)
	for i := range raw {
		var x snp07v1.CheckedTemplate
		mut := bytes.Clone(raw)
		mut[i] ^= 0x01
		if proto.Unmarshal(mut, &x) != nil || proto.Equal(&x, ct) {
			continue
		}
		rep := proto.Clone(ok).(*snp07v1.BlockReport)
		rep.Template = &x
		_, err := snp07.VerifyBlockReport(signedReport(t, rep, claim, nil), keys, f.Registry)
		// a changed chain name no longer names the parent chain: invalid as a cheap check (P3R4-ATT-05)
		if !errors.Is(err, snp07.ErrReportClaim) && (x.GetChain() == ct.GetChain() || !errors.Is(err, snp07.ErrReport)) {
			t.Fatalf("template byte %d changed: %v", i, err)
		}
	}
	// Every single-byte change of the submission breaks its digest.
	for i := range sub {
		rep := proto.Clone(ok).(*snp07v1.BlockReport)
		rep.Submission = bytes.Clone(sub)
		rep.Submission[i] ^= 0x01
		if _, err := snp07.VerifyBlockReport(signedReport(t, rep, claim, nil), keys, f.Registry); !errors.Is(err, snp07.ErrReportClaim) {
			t.Fatalf("submission byte %d changed: %v", i, err)
		}
	}
	for name, rep := range map[string]*snp07v1.BlockReport{
		"no submission": {Receipt: refused, Parent: parent, Aux: aux, Template: ct},
		"no template":   {Receipt: refused, Parent: parent, Aux: aux, Submission: sub},
		"not refused":   {Receipt: r, Parent: parent, Aux: aux, Template: ct, Submission: sub},
	} {
		if _, err := snp07.VerifyBlockReport(signedReport(t, rep, claim, nil), keys, f.Registry); !errors.Is(err, snp07.ErrReportClaim) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// withheld and late never on the refused chain; withheld on a pending, undelivered chain (P3R2-AUD-02).
	for _, cl := range []string{snp07.ClaimWithheld, snp07.ClaimLate} {
		if _, err := snp07.VerifyBlockReport(signedReport(t, ok, map[types.ChainID]string{snp07test.Parent: cl}, nil), keys, f.Registry); !errors.Is(err, snp07.ErrReportClaim) {
			t.Error(cl, "over a refusal:", err)
		}
	}
	pending := resign(t, r, func(body *snp07v1.ReceiptBody) {
		for _, c := range body.Chains {
			c.State, c.Delivered = snp07v1.State_STATE_PENDING, false
		}
	})
	if _, err := snp07.VerifyBlockReport(signedReport(t, &snp07v1.BlockReport{Receipt: pending, Parent: parent, Aux: aux},
		map[types.ChainID]string{snp07test.Parent: snp07.ClaimWithheld}, nil), keys, f.Registry); err != nil {
		t.Fatal("withheld on a pending, undelivered block:", err)
	}
}

func subBytes(t testing.TB, m *snp07v1.BlockSubmission) []byte {
	t.Helper()
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestReportCountedByBlock: one block counts once against its NSP whatever the receipts it earned by resubmission
// (P3R2-ATT-06, P3R2-AUD-03).
func TestReportCountedByBlock(t *testing.T) {
	r, keys, _, f, b := receiptSetup(t)
	aux := []*snp07v1.ChainHeader{reportFor(t, f, b)}
	parent := &snp07v1.ChainHeader{Chain: string(snp07test.Parent), Header: bytes.Clone(b.Header[:])}
	claim := map[types.ChainID]string{snp07test.Parent: snp07.ClaimWithheld}
	var reps []snp07.VerifiedReport
	out := func(types.ChainID, [32]byte) snp07.Landed { return snp07.LandedNo }
	for i := range 20 {
		held := func(at uint64) *snp07v1.SubmitReceipt {
			return resign(t, r, func(body *snp07v1.ReceiptBody) {
				body.ReceivedAt += at
				body.JournalSeq += uint64(i)
				body.Chains[0].State, body.Chains[0].Delivered = snp07v1.State_STATE_PENDING, false // the withholding answer (P3F4-3)
			})
		}
		rep := &snp07v1.BlockReport{Receipt: held(uint64(i)), LaterReceipt: held(uint64(i) + snp07.LaterReceiptGap), Parent: parent, Aux: aux}
		v, err := snp07.VerifyBlockReport(signedReport(t, rep, claim, nil), keys, f.Registry)
		if err != nil {
			t.Fatal(err)
		}
		reps = append(reps, v)
	}
	if n := snp07.Judge(reps, out).Against(snp07test.XOnly(snp07test.Announcer)); n != 1 {
		t.Fatalf("one block, 20 receipts: counted %d", n)
	}
}

// TestReceiptKeyPerService: a key dropped from the group's service no longer validates receipts dated after the
// drop, though another service of the announcer — without that group — still lists it (P3R2-ATT-10).
func TestReceiptKeyPerService(t *testing.T) {
	r, keys, _, _, _ := receiptSetup(t)
	drop := keys[0]
	drop.ID, drop.CreatedAt, drop.ReceiptKeys = snp07test.Version2, r.Body.ReceivedAt/1000-1, nil
	other := keys[0]
	other.Service, other.ID, other.Groups = "nsp2", strings.Repeat("3", 64), []string{"scrypt-other"}
	if !errors.Is(snp07.VerifyReceipt(r, []snp07.AnnouncedVersion{keys[0], drop, other}), snp07.ErrReceiptKey) {
		t.Fatal("a key kept alive by another service")
	}
	other.Groups = append(other.Groups, snp07test.Group)
	if err := snp07.VerifyReceipt(r, []snp07.AnnouncedVersion{keys[0], drop, other}); err != nil {
		t.Fatal("the group's other service listing the key:", err)
	}
}

// TestReplayAfterFlood: a burst that fills the memory past capacity − reserve locks new keys out only while its ids
// live; once they expire a fresh key authenticates, with no priority call needed to sweep, and the refusal says the
// memory is nearly full, not that the key is over its quota (P3R2-ATT-09).
func TestReplayAfterFlood(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	g := snp07.NewReplayGuard(100, nil)
	g.Reserve = 50
	for i := range 50 {
		if err := g.Use(fmt.Sprintf("k%d", i), "id", now.Add(snp07.ReplayMemory), now); err != nil {
			t.Fatal(err)
		}
	}
	if err := g.Use("fresh", "id", now.Add(snp07.ReplayMemory), now); !errors.Is(err, snp07.ErrMemoryNearlyFull) {
		t.Fatal("during the flood:", err)
	}
	later := now.Add(snp07.ReplayMemory)
	if err := g.Use("fresh", "id", later.Add(snp07.ReplayMemory), later); err != nil {
		t.Fatal("after the flood:", err)
	}
	if g.Live() != 1 {
		t.Fatal("live ids:", g.Live())
	}
}

// TestReplayChurn: two long-lived keys plus a fresh one-shot key every 50 ms for 1 000 s: the keys held stay within
// the live ones (ids live 150 s), whatever the order keys arrived in (P3R2-ATT-04, P3R2-LAT-01, Go's design).
func TestReplayChurn(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	g := snp07.NewReplayGuard(1<<20, nil)
	for i := range 20_000 {
		at := now.Add(time.Duration(i) * 50 * time.Millisecond)
		for _, k := range []string{"steady-a", "steady-b"} {
			if i%1000 == 0 {
				if err := g.Use(k, fmt.Sprint(i), at.Add(snp07.ReplayMemory), at); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := g.Use(fmt.Sprintf("once-%d", i), "id", at.Add(snp07.ReplayMemory), at); err != nil {
			t.Fatal(err)
		}
	}
	live := int(snp07.ReplayMemory / (50 * time.Millisecond))
	if k := g.Keys(); k > live+live/10+2 {
		t.Fatalf("%d keys held for about %d live", k, live)
	}
}

// TestReplayMassExpiry: a million ids expiring in one second cost no call more than a bounded sweep.
func TestReplayMassExpiry(t *testing.T) {
	if testing.Short() || race.Enabled {
		t.Skip("load test")
	}
	now := time.Unix(1_800_000_000, 0)
	g := snp07.NewReplayGuard(1<<21, nil)
	for i := range 1 << 20 {
		_ = g.Use(fmt.Sprintf("k%d", i), "id", now.Add(snp07.ReplayMemory), now)
	}
	later := now.Add(snp07.ReplayMemory + time.Second)
	var worst time.Duration
	for i := range 100 {
		t0 := time.Now()
		if err := g.Use(fmt.Sprint("after", i), "id", later.Add(snp07.ReplayMemory), later); err != nil {
			t.Fatal(err)
		}
		worst = max(worst, time.Since(t0))
	}
	t.Logf("worst call after a mass expiry of 2^20 ids: %v", worst)
	if worst > 20*time.Millisecond {
		t.Fatalf("a call took %v after a mass expiry", worst)
	}
	if g.Live() != 100 {
		t.Fatal("live:", g.Live())
	}
}

// TestReplayConcurrent: concurrent Use calls of many keys never accept one id twice (run with -race).
func TestReplayConcurrent(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	g := snp07.NewReplayGuard(10_000, nil)
	var wg sync.WaitGroup
	var mu sync.Mutex
	accepted := 0
	for w := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 500 {
				if g.Use(fmt.Sprintf("k%d", i%50), fmt.Sprint(i), now.Add(snp07.ReplayMemory), now) == nil {
					mu.Lock()
					accepted++
					mu.Unlock()
				}
				_ = w
			}
		}()
	}
	wg.Wait()
	if accepted != 500 {
		t.Fatalf("%d accepted, want each of the 500 ids once", accepted)
	}
	if err := g.Use("k0", "0", now.Add(snp07.ReplayMemory), now); !errors.Is(err, nip98.ErrReplayed) {
		t.Fatal(err)
	}
}

// TestCreditOnceByHash: a random stream of payments with re-deliveries credits or holds each hash once — paid time
// is never given twice and a held payment is never held twice (P3R2-MON-04, P3F2-5).
func TestCreditOnceByHash(t *testing.T) {
	r := rand.New(rand.NewPCG(31, 32))
	b := book(50_000, 50_000, 0, false)
	acc := snp07.Account{}
	now := uint64(1_800_000_000)
	taken := map[[32]byte]int{}
	var hashes [][32]byte
	for i := range 2000 {
		var p snp07.Payment
		if len(hashes) > 0 && r.IntN(3) == 0 {
			p.Hash = hashes[r.IntN(len(hashes))]
		} else {
			p.Hash[0], p.Hash[1] = byte(i), byte(i>>8)
			hashes = append(hashes, p.Hash)
		}
		p.Msat, p.SettledAt, p.Version = 1+r.Uint64N(200_000), now, v1
		out, err := snp07.Credit(acc, p, b, now, 31*86400)
		if errors.Is(err, snp07.ErrDuplicate) {
			if out.Credited || out.Held != nil || out.Account.CreditSeq != acc.CreditSeq {
				t.Fatal("a duplicate changed the account")
			}
		} else if err == nil {
			taken[p.Hash]++
			acc = out.Account
		}
		now += uint64(r.IntN(60))
	}
	for h, n := range taken {
		if n != 1 {
			t.Fatalf("hash %x taken %d times", h[:2], n)
		}
	}
}

// TestCreditZeroLimitWhole: under a 0-s limit every payment is held whole at its own msat with the carry unchanged,
// a payment below price / 3600 msat included (P3F2-6, P3R2-MON-02).
func TestCreditZeroLimitWhole(t *testing.T) {
	now := uint64(1_800_000_000)
	capS := uint64(31 * 86400)
	for _, msat := range []uint64{1, 13, 14, 49_999, 50_000, 1 << 40} {
		acc := snp07.Account{Ent: &snp07.Entitlement{Announcement: v1, PaidUntil: now + capS}, Carry: 777, CreditSeq: 4}
		out, err := snp07.Credit(acc, snp07.Payment{Order: anOrder, Hash: [32]byte{byte(msat)}, Msat: msat, SettledAt: now, Version: v1}, book(50_000, 50_000, 0, false), now, capS)
		if err != nil || out.Credited || out.Held == nil || !out.Held.WholePayment || out.Held.Msat != msat ||
			out.Account.Carry != 777 || out.Account.CreditSeq != 4 {
			t.Fatalf("%d msat at a 0-s limit: %+v %v", msat, out, err)
		}
	}
}

// TestTipChurn: fabricated tips every second keep no tip unchecked for ever: 10 s after the first one the client
// checks the current tip and reopens — at most one proof-of-work hash per chain per 10 s (P3R2-LAT-06).
func TestTipChurn(t *testing.T) {
	k := snp07.NewTipTracker(types.Default(), snp07test.Parent, snp07test.Algorithm)
	t0 := time.Unix(1_800_000_000, 0)
	hdr := make([]byte, 80)
	for i := range 30 {
		var b, p [32]byte
		b[0], p[0] = byte(i), 0xee
		now := t0.Add(time.Duration(i) * time.Second)
		if err := k.Apply(&snp07v1.ChainEvent{Chain: string(snp07test.Parent), Kind: snp07v1.ChainEvent_KIND_CONNECTED,
			Height: uint64(i + 1), Block: b[:], PrevBlock: p[:], Header: hdr}, now); err != nil {
			t.Fatal(err)
		}
		// Checked at 10 s (reopen); the next fabricated tip starts a new run, checked 10 s after it (at 21).
		if got := k.NeedsReopen(now); got != (i == 10 || i == 21) {
			t.Fatalf("second %d: reopen %v", i, got)
		}
	}
	_ = snp02.HeaderSize
}
