package snp07_test

import (
	"bytes"
	"context"
	"errors"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07test"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v3/types"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// P3R5-EXT-02 (P3F5-9): under snp07-receipt-v1 a state is 0–6 and a reason a v1 code or empty; anything else has no
// encoding, so an NSP cannot sign it and a reader refuses it receipt-shape before the signature.
func TestReceiptV1Values(t *testing.T) {
	r, keys, _, _, _ := receiptSetup(t)
	for name, f := range map[string]func(*snp07v1.ChainResult){
		"state -1":           func(c *snp07v1.ChainResult) { c.State = -1 },
		"state 7":            func(c *snp07v1.ChainResult) { c.State = 7 },
		"state 1<<30":        func(c *snp07v1.ChainResult) { c.State = 1 << 30 },
		"reason future":      func(c *snp07v1.ChainResult) { c.Reason = "future-reason" },
		"reason target":      func(c *snp07v1.ChainResult) { c.Reason = snp07.CodeTargetNotMet },
		"reason upper":       func(c *snp07v1.ChainResult) { c.Reason = "NODE-REJECTED" },
		"reason padded":      func(c *snp07v1.ChainResult) { c.Reason = "untracked " },
		"aux chain state 99": nil,
	} {
		body := proto.Clone(r.Body).(*snp07v1.ReceiptBody)
		if f == nil {
			body.Chains[1].State = 99
		} else {
			f(body.Chains[0])
		}
		if _, err := snp07.SignReceipt(body, snp07test.ReceiptKey); !errors.Is(err, snp07.ErrReceiptShape) {
			t.Errorf("%s: signed (%v)", name, err)
		}
		forged := &snp07v1.SubmitReceipt{Body: body, Sig: r.Sig}
		if err := snp07.VerifyReceipt(forged, keys); !errors.Is(err, snp07.ErrReceiptShape) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for st := snp07v1.State_STATE_UNSPECIFIED; st <= snp07v1.State_STATE_ORPHANED; st++ {
		for _, reason := range snp07.ReasonCodes {
			body := proto.Clone(r.Body).(*snp07v1.ReceiptBody)
			body.Chains[0].State, body.Chains[0].Reason = st, reason
			if _, err := snp07.ReceiptBytes(body); err != nil {
				t.Fatalf("v1 state %v reason %s refused: %v", st, reason, err)
			}
		}
	}
}

// claimReport builds a valid report over receipt (and later, if set) with one claim on the parent.
func claimReport(t *testing.T, receipt, later *snp07v1.SubmitReceipt, claim string) (snp07.VerifiedReport, error) {
	t.Helper()
	_, keys, _, f, b := receiptSetup(t)
	rep := &snp07v1.BlockReport{Receipt: receipt, LaterReceipt: later, Aux: []*snp07v1.ChainHeader{reportFor(t, f, b)},
		Parent: &snp07v1.ChainHeader{Chain: string(snp07test.Parent), Header: bytes.Clone(b.Header[:])}}
	return snp07.VerifyBlockReport(signedReport(t, rep, map[types.ChainID]string{snp07test.Parent: claim}, nil), keys, f.Registry)
}

func answered(t *testing.T, r *snp07v1.SubmitReceipt, dt uint64, st snp07v1.State, delivered bool, reason string) *snp07v1.SubmitReceipt {
	return resign(t, r, func(b *snp07v1.ReceiptBody) {
		b.ReceivedAt += dt
		b.Chains[0].State, b.Chains[0].Delivered, b.Chains[0].Reason = st, delivered, reason
	})
}

var (
	viewNo      snp07.ChainView = func(types.ChainID, [32]byte) snp07.Landed { return snp07.LandedNo }
	viewYes     snp07.ChainView = func(types.ChainID, [32]byte) snp07.Landed { return snp07.LandedYes }
	viewUnknown snp07.ChainView = func(types.ChainID, [32]byte) snp07.Landed { return snp07.LandedUnknown }
)

// P3R5-ATT-01 (P3F5-2): late is judged like withheld — over an accepted or said-delivered answer it is "did not
// land", never an accusation, so the engineered orphan cannot change one word to accuse an honest NSP.
func TestLateFollowsWithheld(t *testing.T) {
	r, _, _, _, _ := receiptSetup(t)
	pending := snp07v1.State_STATE_PENDING
	for _, claim := range []string{snp07.ClaimWithheld, snp07.ClaimLate} {
		for _, c := range []struct {
			name      string
			first     *snp07v1.SubmitReceipt
			later     *snp07v1.SubmitReceipt
			view      snp07.ChainView
			want      snp07.Standing
			willCount bool
		}{
			{"accepted, delivered", r, nil, viewNo, snp07.StandingNotLanded, false},
			{"accepted, delivered, a later pending one", r, answered(t, r, 5000, pending, false, ""), viewNo, snp07.StandingNotLanded, false},
			{"pending, said delivered", answered(t, r, 0, pending, true, ""), nil, viewNo, snp07.StandingNotLanded, false},
			{"pending, undelivered, alone", answered(t, r, 0, pending, false, ""), nil, viewNo, snp07.StandingUnconfirmed, false},
			{"pending twice 5 s apart, lost", answered(t, r, 0, pending, false, ""), answered(t, r, 5000, pending, false, ""), viewNo, snp07.StandingAccusation, true},
			{"pending twice, view unknown", answered(t, r, 0, pending, false, ""), answered(t, r, 5000, pending, false, ""), viewUnknown, snp07.StandingUnverified, true},
			{"pending twice, nil view", answered(t, r, 0, pending, false, ""), answered(t, r, 5000, pending, false, ""), nil, snp07.StandingUnverified, true},
			{"pending twice, landed", answered(t, r, 0, pending, false, ""), answered(t, r, 5000, pending, false, ""), viewYes, snp07.StandingLanded, true},
			{"later says delivered", answered(t, r, 0, pending, false, ""), answered(t, r, 5000, pending, true, ""), viewNo, snp07.StandingUnconfirmed, false},
			{"later says accepted", answered(t, r, 0, pending, false, ""), answered(t, r, 9000, snp07v1.State_STATE_ACCEPTED, true, ""), viewNo, snp07.StandingUnconfirmed, false},
			{"later untracked", answered(t, r, 0, pending, false, ""), answered(t, r, 5000, pending, false, snp07.ReasonUntracked), viewNo, snp07.StandingUnconfirmed, false},
		} {
			v, err := claimReport(t, c.first, c.later, claim)
			if err != nil {
				t.Fatalf("%s %s: %v", claim, c.name, err)
			}
			if got := v.Claims[0].Standing(c.view); got != c.want {
				t.Errorf("%s %s: %s, want %s", claim, c.name, got, c.want)
			}
			if got := snp07.WillCount(c.first, c.later, snp07test.Parent, claim); got != c.willCount {
				t.Errorf("%s %s: WillCount %v", claim, c.name, got)
			}
			var cnt snp07.ReportCounter
			n := cnt.Add(v, c.view)
			if (n == 1) != (c.want == snp07.StandingAccusation) || cnt.Count(v.Announcer, c.want) != 1 {
				t.Errorf("%s %s: counted %d", claim, c.name, n)
			}
		}
	}
	if !snp07.WillCount(r, nil, snp07test.Parent, snp07.ClaimFalseRefusal) {
		t.Fatal("a false-refusal can always count")
	}
}

// P3F5-3 (P3R5-AUD-01): the later receipt must be a valid receipt of the same submission, at least 5 s later; any
// other later receipt makes the report not valid — the evidence is wrong, not merely weak.
func TestLaterReceiptChecks(t *testing.T) {
	r, _, _, _, _ := receiptSetup(t)
	first := answered(t, r, 0, snp07v1.State_STATE_PENDING, false, "")
	ok := answered(t, r, snp07.LaterReceiptGap, snp07v1.State_STATE_PENDING, false, "")
	if _, err := claimReport(t, first, ok, snp07.ClaimWithheld); err != nil {
		t.Fatal(err)
	}
	other := snp07test.XOnly(snp07test.OtherKey)
	for name, later := range map[string]*snp07v1.SubmitReceipt{
		"4999 ms":        answered(t, r, snp07.LaterReceiptGap-1, snp07v1.State_STATE_PENDING, false, ""),
		"same time":      first,
		"another digest": resign(t, ok, func(b *snp07v1.ReceiptBody) { b.SubmissionDigest = bytes.Repeat([]byte{1}, 32) }),
		"template":       resign(t, ok, func(b *snp07v1.ReceiptBody) { b.TemplateDigest = bytes.Repeat([]byte{1}, 32) }),
		"announcer":      resign(t, ok, func(b *snp07v1.ReceiptBody) { b.Announcer = other[:] }),
		"group":          resign(t, ok, func(b *snp07v1.ReceiptBody) { b.Group = "g2" }),
		"submitter":      resign(t, ok, func(b *snp07v1.ReceiptBody) { b.Submitter = other[:] }),
		"forged sig":     {Body: ok.Body, Sig: first.Sig},
		"wrapped time":   resign(t, ok, func(b *snp07v1.ReceiptBody) { b.ReceivedAt = 1 }),
	} {
		if _, err := claimReport(t, first, later, snp07.ClaimWithheld); !errors.Is(err, snp07.ErrReport) || errors.Is(err, snp07.ErrReportClaim) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The counter keeps each block's strongest standing, so the order reports arrive in never changes a count.
func TestReportCounterStandingOrder(t *testing.T) {
	an := [32]byte{9}
	mk := func(blk byte, claim string, st snp07v1.State, delivered, held bool) snp07.VerifiedReport {
		return snp07.VerifiedReport{Announcer: an, Claims: []snp07.ReportClaim{{Chain: "c", Block: [32]byte{blk}, Claim: claim,
			State: st, Delivered: delivered, StillHeld: held}}}
	}
	P, A := snp07v1.State_STATE_PENDING, snp07v1.State_STATE_ACCEPTED
	reps := []snp07.VerifiedReport{
		mk(1, snp07.ClaimWithheld, A, true, false), mk(1, snp07.ClaimLate, P, false, false), mk(1, snp07.ClaimWithheld, P, false, true),
		mk(2, snp07.ClaimLate, A, true, false), mk(2, snp07.ClaimWithheld, P, false, false),
		mk(3, snp07.ClaimLate, P, true, false),
		mk(4, snp07.ClaimFalseRefusal, snp07v1.State_STATE_REJECTED, false, false), mk(4, snp07.ClaimWithheld, A, true, false),
	}
	view := func(_ types.ChainID, b [32]byte) snp07.Landed {
		if b[0] == 3 {
			return snp07.LandedYes
		}
		return snp07.LandedNo
	}
	rng := rand.New(rand.NewPCG(5, 8))
	for range 200 {
		rng.Shuffle(len(reps), func(i, j int) { reps[i], reps[j] = reps[j], reps[i] })
		var c snp07.ReportCounter
		total := 0
		for _, r := range reps {
			total += c.Add(r, view)
		}
		// 1: accusation; 2: unconfirmed; 3: landed; 4: accusation (false-refusal).
		if total != 2 || c.Against(an) != 2 || c.Count(an, snp07.StandingUnconfirmed) != 1 || c.Count(an, snp07.StandingLanded) != 1 ||
			c.Count(an, snp07.StandingNotLanded) != 0 {
			t.Fatalf("total %d against %d unconfirmed %d landed %d not-landed %d", total, c.Against(an),
				c.Count(an, snp07.StandingUnconfirmed), c.Count(an, snp07.StandingLanded), c.Count(an, snp07.StandingNotLanded))
		}
	}
}

// P3R5-EXT-03 / PAR-04: x has exactly three elements, p exactly two.
func TestReportTagArity(t *testing.T) {
	r, keys, _, f, b := receiptSetup(t)
	rep := &snp07v1.BlockReport{Receipt: r, Aux: []*snp07v1.ChainHeader{reportFor(t, f, b)},
		Parent: &snp07v1.ChainHeader{Chain: string(snp07test.Parent), Header: bytes.Clone(b.Header[:])}}
	for _, tag := range []string{"x", "p"} {
		for _, grow := range []bool{true, false} {
			ev := signedReport(t, rep, map[types.ChainID]string{snp07test.Parent: snp07.ClaimWithheld}, func(e *nip01.Event) {
				for i, tg := range e.Tags {
					if tg[0] == tag {
						if grow {
							e.Tags[i] = append(tg, "extra")
						} else {
							e.Tags[i] = tg[:len(tg)-1]
						}
						return
					}
				}
			})
			if _, err := snp07.VerifyBlockReport(ev, keys, f.Registry); !errors.Is(err, snp07.ErrReport) || errors.Is(err, snp07.ErrReportClaim) {
				t.Errorf("%s grown %v: %v", tag, grow, err)
			}
		}
	}
}

// withinBounds reports whether a decoded submission keeps the step-1 list bounds.
func withinBounds(m *snp07v1.BlockSubmission) bool {
	if len(m.GetAux()) > snp07.MaxSubmissionAux || len(m.GetCoinbaseBranch()) > snp07.MaxSubmissionBranch {
		return false
	}
	for _, a := range m.GetAux() {
		if len(a.GetCoinbaseBranch()) > snp07.MaxSubmissionBranch {
			return false
		}
	}
	return true
}

// oracle is step 1 by re-encoding (P3F4-1) plus the bounds: what CanonicalSubmissionWire must equal.
func oracle(raw []byte) bool {
	var m snp07v1.BlockSubmission
	return proto.Unmarshal(raw, &m) == nil && snp07.IsCanonicalSubmission(&m, raw) && withinBounds(&m)
}

// P3R5-LAT-02 (P3F5-6): the wire pass accepts exactly what the re-encoding oracle accepts within the bounds.
func TestCanonicalSubmissionWireProperty(t *testing.T) {
	b := honest(t).Mine()
	good, _ := snp07.SubmissionBytes(b.Submission)
	cases := [][]byte{good, nil, {}}
	for _, nc := range snp07test.NonCanonicalOf(b.Submission) {
		cases = append(cases, nc.Raw)
	}
	rng := rand.New(rand.NewPCG(3, 4))
	for range 3000 {
		raw := bytes.Clone(good)
		switch rng.IntN(5) {
		case 0:
			raw[rng.IntN(len(raw))] ^= byte(1 << rng.IntN(8))
		case 1:
			raw = raw[:rng.IntN(len(raw))]
		case 2:
			i := rng.IntN(len(raw))
			raw = append(raw[:i:i], append([]byte{byte(rng.Uint32())}, raw[i:]...)...)
		case 3:
			raw = append(raw, protowire.AppendTag(nil, protowire.Number(1+rng.IntN(12)), protowire.Type(rng.IntN(6)))...)
			raw = append(raw, byte(rng.IntN(3)))
		case 4:
			e := proto.Clone(b.Submission).(*snp07v1.BlockSubmission)
			e.Aux[0].Slot, e.Aux[0].Scheme = uint32(rng.IntN(3)), 0
			e.Aux = append(e.Aux, &snp07v1.AuxCommit{Chain: "x", Height: rng.Uint64() >> rng.IntN(64), Slot: uint32(rng.IntN(2))})
			raw, _ = snp07.SubmissionBytes(e)
		}
		cases = append(cases, raw)
	}
	for i, raw := range cases {
		if got, want := snp07.CanonicalSubmissionWire(raw), oracle(raw); got != want {
			t.Fatalf("case %d (%x): wire %v, oracle %v", i, raw, got, want)
		}
	}
	// Values the re-encoding reads differently: a truncating uint32, a 5-byte negative enum, a bool 2, invalid UTF-8.
	tag := func(n protowire.Number, typ protowire.Type) []byte { return protowire.AppendTag(nil, n, typ) }
	aux := func(inner []byte) []byte { return protowire.AppendBytes(tag(10, protowire.BytesType), inner) }
	for name, raw := range map[string][]byte{
		"slot 2^32":       aux(protowire.AppendVarint(tag(3, protowire.VarintType), 1<<32)),
		"scheme -1 short": aux(append(tag(2, protowire.VarintType), 0xff, 0xff, 0xff, 0xff, 0x0f)),
		"scheme -1 long":  aux(protowire.AppendVarint(tag(2, protowire.VarintType), ^uint64(0))),
		"chain FF":        aux(protowire.AppendBytes(tag(1, protowire.BytesType), []byte{0xff})),
		"group ED A0 80":  protowire.AppendBytes(tag(2, protowire.BytesType), []byte{0xed, 0xa0, 0x80}),
		"height 0":        aux(protowire.AppendVarint(tag(4, protowire.VarintType), 0)),
		"empty branch":    protowire.AppendBytes(tag(7, protowire.BytesType), nil),
		"tag overlong":    append([]byte{0x8a, 0x00}, 0x01, 0x01),
	} {
		if got, want := snp07.CanonicalSubmissionWire(raw), oracle(raw); got != want {
			t.Errorf("%s: wire %v, oracle %v", name, got, want)
		}
	}
}

func FuzzCanonicalSubmissionWire(f *testing.F) {
	b := honest(f).Mine()
	good, _ := snp07.SubmissionBytes(b.Submission)
	f.Add(good)
	for _, nc := range snp07test.NonCanonicalOf(b.Submission) {
		if len(nc.Raw) < 4096 {
			f.Add(nc.Raw)
		}
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if got, want := snp07.CanonicalSubmissionWire(raw), oracle(raw); got != want {
			t.Fatalf("wire %v, oracle %v", got, want)
		}
	})
}

// P3R5-LAT-02: step 1 on the wire allocates nothing, honest or junk, and the 64 KiB empty-AuxCommit flood stops at
// the bound.
func TestCanonicalSubmissionWireCost(t *testing.T) {
	b := honest(t).Mine()
	good, _ := snp07.SubmissionBytes(b.Submission)
	flood := append(bytes.Clone(good), bytes.Repeat([]byte{0x52, 0x00}, (snp07.MaxSubmission-len(good))/2)...)
	for name, raw := range map[string][]byte{"honest": good, "flood": flood} {
		if a := testing.AllocsPerRun(100, func() { snp07.CanonicalSubmissionWire(raw) }); a != 0 {
			t.Errorf("%s: %v allocations", name, a)
		}
	}
	if snp07.CanonicalSubmissionWire(flood) {
		t.Fatal("the flood accepted")
	}
	if _, r := snp07.ReadSubmission(flood); r == nil || r.Code != snp07.CodeBlockMalformed || r.Signable() {
		t.Fatal("the flood:", r)
	}
}

func BenchmarkCanonicalSubmissionWire(b *testing.B) {
	f := snp07test.New(snp07test.Default)
	good, _ := snp07.SubmissionBytes(f.Mine().Submission)
	flood := append(bytes.Clone(good), bytes.Repeat([]byte{0x52, 0x00}, (snp07.MaxSubmission-len(good))/2)...)
	for _, c := range []struct {
		name string
		raw  []byte
	}{{"honest", good}, {"flood", flood}} {
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				_, _ = snp07.ReadSubmission(c.raw)
			}
		})
	}
}

// P3R5-UX-01 (P3F5-7): one refusal order — cap-range, overflow, duplicate, payment-horizon, unmappable, received —
// and an unmappable payment received short is held at what arrived, with no wrapped excess.
func TestCreditOrder(t *testing.T) {
	const day = 86400
	v := snp07.Version{ID: strings.Repeat("1", 64), CreatedAt: 1, EffectiveAt: 1, Hourly: true, PriceMsat: 3600, MinHours: 1}
	book := snp07.Book{Versions: []snp07.Version{v}}
	unm := snp07.Payment{Hash: [32]byte{6}, Msat: 3600, ReceivedMsat: 3000, SettledAt: 1_000_000, Version: strings.Repeat("9", 64)}
	out, err := snp07.Credit(snp07.Account{}, unm, book, 1_000_000, 31*day)
	if !errors.Is(err, snp07.ErrUnmappable) || out.Held == nil || out.Held.Msat != 3000 || out.Excess != nil {
		t.Fatalf("unmappable short: %v %+v %+v", err, out.Held, out.Excess)
	}
	if again, err := snp07.Credit(out.Account, unm, book, 1_000_060, 31*day); !errors.Is(err, snp07.ErrDuplicate) || again.Held != nil {
		t.Fatal("unmappable re-delivered:", err)
	}
	short := snp07.Payment{Hash: [32]byte{7}, Msat: 3600, ReceivedMsat: 1, SettledAt: 1_000_000, Version: v.ID}
	for name, c := range map[string]struct {
		acc  snp07.Account
		p    snp07.Payment
		now  uint64
		cap  uint64
		want error
	}{
		"cap before received":     {snp07.Account{}, short, 1_000_000, 0, snp07.ErrCapRange},
		"duplicate before short":  {out.Account, func() snp07.Payment { p := short; p.Hash = unm.Hash; return p }(), 1_000_000, 31 * day, snp07.ErrDuplicate},
		"horizon before received": {snp07.Account{}, short, 1_000_000 + 31*day, 31 * day, snp07.ErrPaymentHorizon},
		"received last":           {snp07.Account{}, short, 1_000_000, 31 * day, snp07.ErrReceived},
	} {
		got, err := snp07.Credit(c.acc, c.p, book, c.now, c.cap)
		if !errors.Is(err, c.want) || len(got.Account.Payments) != len(c.acc.Payments) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// P3R5-UX-02 (P3F5-8): a value the NSP cannot read — or none — is auth-invalid why header; a readable event whose
// signature fails stays bad-sig.
func TestAuthHeaderWhy(t *testing.T) {
	now := nowT()
	a := snp07.AuthCheck{EndpointURL: endpoint, Now: nowT}
	if _, r := a.Verify(nil, snp07v1.Templates_ChainInfo_FullMethodName, nil); r == nil || r.Metadata["why"] != snp07.WhyHeader {
		t.Fatal("no event:", r)
	}
	conn, _ := serve(t, now)
	req := &snp07v1.ChainInfoRequest{Chains: []string{"flokicoin-regtest"}}
	for name, v := range map[string]string{"none": "", "unpadded": "Nostr eyJpZCI6IiJ9", "bearer": "Bearer x"} {
		ctx := context.Background()
		if v != "" {
			ctx = metadata.AppendToOutgoingContext(ctx, snp07.MetadataAuth, v)
		}
		err := conn.Invoke(ctx, snp07v1.Templates_ChainInfo_FullMethodName, req, new(snp07v1.ChainInfoResponse))
		if r, _ := snp07.ParseRefusal(err); r == nil || r.Code != snp07.CodeAuthInvalid || r.Metadata["why"] != snp07.WhyHeader {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// P3R5-EXT-01 (P3F5-9): "in full" is the v1 fields — an unknown field a delivered AuxCommit carries is dropped, so
// the template's digest is the one without it.
func TestAuxCommitUnknownDropped(t *testing.T) {
	f := honest(t)
	var e snp07.Encoder
	plain := e.Full(f.Template)
	var e2 snp07.Encoder
	marked := e2.Full(f.Template)
	marked.GetFull().Aux[0].GetCommit().ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1))
	digest := func(m *snp07v1.Template) [32]byte {
		raw, _ := proto.Marshal(m)
		var back snp07v1.Template
		if err := proto.Unmarshal(raw, &back); err != nil {
			t.Fatal(err)
		}
		var s snp07.Stream
		tp, err := s.Apply(&back)
		if err != nil {
			t.Fatal(err)
		}
		d, err := snp07.TemplateDigestOf(tp)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if digest(plain) != digest(marked) {
		t.Fatal("an unknown AuxCommit field reached the template digest")
	}
}
