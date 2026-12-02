package snp07_test

import (
	"bytes"
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v2/snp07"
	"github.com/soprinter/go-sharenote/v2/snp07/snp07test"
	"github.com/soprinter/go-sharenote/v2/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v2/types"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
)

// randomReports are synthetic valid reports over a few announcers and blocks, every claim and answer a report can
// carry (P3F6-3: late backed like withheld, so pending or accepted, no reason).
func randomReports(rng *rand.Rand, n int) []snp07.VerifiedReport {
	claims := []string{snp07.ClaimWithheld, snp07.ClaimLate, snp07.ClaimFalseRefusal}
	var out []snp07.VerifiedReport
	for range n {
		r := snp07.VerifiedReport{Announcer: [32]byte{byte(rng.IntN(2))}}
		r.ReceiptDigest[0] = byte(rng.IntN(4))
		cl := snp07.ReportClaim{Chain: types.ChainID([]string{"a", "b"}[rng.IntN(2)]), Block: [32]byte{byte(rng.IntN(3))},
			Claim: claims[rng.IntN(3)], Delivered: rng.IntN(2) == 0, StillHeld: rng.IntN(2) == 0}
		cl.State = []snp07v1.State{snp07v1.State_STATE_PENDING, snp07v1.State_STATE_ACCEPTED}[rng.IntN(2)]
		if cl.Claim == snp07.ClaimFalseRefusal {
			cl.State, cl.Delivered, cl.StillHeld = snp07v1.State_STATE_REJECTED, false, false
		}
		r.Claims = []snp07.ReportClaim{cl}
		out = append(out, r)
	}
	return out
}

// P3R6-COR-04 / ATT-03 / AUD-04 (P3F6-3): Judge is pure — the same reports in any order give the same judgement,
// and under any view each block has the strongest standing any of its claims has under that view (an oracle that
// judges each block from scratch). So a view change is a call with the new view: nothing is kept from the old one.
func TestJudgePure(t *testing.T) {
	rng := rand.New(rand.NewPCG(6, 3))
	rank := map[snp07.Standing]int{snp07.StandingLanded: 1, snp07.StandingHandedOn: 2, snp07.StandingUnconfirmed: 3,
		snp07.StandingUnverified: 4, snp07.StandingAccusation: 5}
	views := []snp07.ChainView{nil, viewNo, viewYes, func(_ types.ChainID, b [32]byte) snp07.Landed { return snp07.Landed(b[0] % 3) }}
	for range 300 {
		reps := randomReports(rng, 1+rng.IntN(12))
		for _, view := range views {
			want := snp07.Judge(reps, view)
			shuffled := slices.Clone(reps)
			rng.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
			if got := snp07.Judge(shuffled, view); !reflect.DeepEqual(got, want) {
				t.Fatalf("order changed the judgement:\n%+v\n%+v", got, want)
			}
			strongest := map[[3]string]snp07.Standing{}
			for _, r := range reps {
				for _, c := range r.Claims {
					k := [3]string{string(r.Announcer[:]), string(c.Chain), string(c.Block[:])}
					if st := c.Standing(view); rank[st] > rank[strongest[k]] {
						strongest[k] = st
					}
				}
			}
			if len(want) != len(strongest) {
				t.Fatalf("%d blocks, want %d", len(want), len(strongest))
			}
			for _, b := range want {
				k := [3]string{string(b.Announcer[:]), string(b.Claim.Chain), string(b.Claim.Block[:])}
				if b.Standing != strongest[k] || b.Text != b.Claim.Text(view) || b.Claim.Standing(view) != b.Standing {
					t.Fatalf("block %v: %s %q, want %s", k, b.Standing, b.Text, strongest[k])
				}
			}
		}
	}
}

// An accusation is taken back when a reorg lands the block, and an unverified block becomes what the view says.
func TestJudgeAfterViewChange(t *testing.T) {
	r, _, _, _, _ := receiptSetup(t)
	pending := snp07v1.State_STATE_PENDING
	v, err := claimReport(t, answered(t, r, 0, pending, false, ""), answered(t, r, 5000, pending, false, ""), snp07.ClaimWithheld)
	if err != nil {
		t.Fatal(err)
	}
	reps := []snp07.VerifiedReport{v, v}
	for _, c := range []struct {
		view snp07.ChainView
		st   snp07.Standing
		text string
	}{
		{nil, snp07.StandingUnverified, snp07.TextUnverified},
		{viewNo, snp07.StandingAccusation, snp07.TextWithheld},
		{viewYes, snp07.StandingLanded, snp07.TextLanded},
		{viewNo, snp07.StandingAccusation, snp07.TextWithheld},
	} {
		j := snp07.Judge(reps, c.view)
		if len(j) != 1 || j[0].Standing != c.st || j[0].Text != c.text || j.Against(v.Announcer) != map[bool]int{true: 1}[c.st == snp07.StandingAccusation] {
			t.Fatalf("%+v, want %s", j, c.st)
		}
	}
}

// P3R6-UX-02 (P3F6-3): one text per standing — by the claim for an accusation, by the answer for handed-on.
func TestStandingTexts(t *testing.T) {
	P, A := snp07v1.State_STATE_PENDING, snp07v1.State_STATE_ACCEPTED
	for _, c := range []struct {
		claim     string
		st        snp07v1.State
		delivered bool
		held      bool
		view      snp07.ChainView
		want      string
	}{
		{snp07.ClaimFalseRefusal, snp07v1.State_STATE_REJECTED, false, false, viewYes, snp07.TextFalseRefusal},
		{snp07.ClaimWithheld, P, false, true, viewNo, snp07.TextWithheld},
		{snp07.ClaimLate, P, false, true, viewNo, snp07.TextLate},
		{snp07.ClaimLate, P, false, true, viewYes, snp07.TextLanded},
		{snp07.ClaimWithheld, A, true, false, viewNo, snp07.TextAccepted},
		{snp07.ClaimLate, A, true, false, viewNo, snp07.TextAccepted},
		{snp07.ClaimWithheld, A, false, false, viewNo, snp07.TextAccepted}, // accepted without delivered: the answer decides
		{snp07.ClaimWithheld, P, true, false, viewNo, snp07.TextSaidDelivered},
		{snp07.ClaimLate, P, true, true, viewNo, snp07.TextSaidDelivered},
		{snp07.ClaimWithheld, P, false, false, viewNo, snp07.TextUnconfirmed},
		{snp07.ClaimLate, P, false, true, nil, snp07.TextUnverified},
	} {
		cl := snp07.ReportClaim{Claim: c.claim, State: c.st, Delivered: c.delivered, StillHeld: c.held}
		if got := cl.Text(c.view); got != c.want {
			t.Errorf("%+v: %q, want %q", c, got, c.want)
		}
	}
}

// P3R6-COR-01 / ATT-05 (P3F6-3): late is backed exactly like withheld — for every answer, the two claims are both
// valid or both not backed.
func TestLateBackedLikeWithheld(t *testing.T) {
	r, _, _, _, _ := receiptSetup(t)
	reasons := append([]string{""}, snp07.ReasonCodes()...)
	for st := snp07v1.State_STATE_UNSPECIFIED; st <= snp07v1.State_STATE_ORPHANED; st++ {
		for _, reason := range reasons {
			for _, delivered := range []bool{false, true} {
				for _, tipGap := range []uint64{1, 0, 2} {
					rc := resign(t, r, func(b *snp07v1.ReceiptBody) {
						c := b.Chains[0]
						c.State, c.Reason, c.Delivered, c.TipHeight = st, reason, delivered, c.Height-tipGap
					})
					_, ew := claimReport(t, rc, nil, snp07.ClaimWithheld)
					_, el := claimReport(t, rc, nil, snp07.ClaimLate)
					if errors.Is(ew, snp07.ErrReportClaim) != errors.Is(el, snp07.ErrReportClaim) || (ew == nil) != (el == nil) {
						t.Fatalf("%v %q delivered %v gap %d: withheld %v, late %v", st, reason, delivered, tipGap, ew, el)
					}
					backed := (st == snp07v1.State_STATE_PENDING || st == snp07v1.State_STATE_ACCEPTED) && reason == "" && tipGap == 1
					if backed != (el == nil) {
						t.Fatalf("%v %q delivered %v gap %d: late %v", st, reason, delivered, tipGap, el)
					}
				}
			}
		}
	}
}

// P3R7-AUD-01 (P3F7-7): the later receipt is the same server's — the same receipt_pubkey, the called endpoint's key.
// instance_id is opaque and the server's to write, so it is not matched: a withholding server that writes a new one
// in each answer is still accused. A receipt under another endpoint's key makes the report invalid.
func TestLaterReceiptSameServer(t *testing.T) {
	r, _, _, _, _ := receiptSetup(t)
	pending := snp07v1.State_STATE_PENDING
	first := answered(t, r, 0, pending, false, "")
	ok := answered(t, r, snp07.LaterReceiptGap, pending, false, "")
	if _, err := claimReport(t, first, ok, snp07.ClaimWithheld); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"nsp1-b", "", strings.Repeat("z", 64)} {
		other := resign(t, ok, func(b *snp07v1.ReceiptBody) { b.InstanceId = id })
		v, err := claimReport(t, first, other, snp07.ClaimWithheld)
		if err != nil || len(v.Claims) != 1 || !v.Claims[0].StillHeld || v.Claims[0].Standing(viewNo) != snp07.StandingAccusation {
			t.Fatalf("another instance_id %q: %+v %v", id, v, err)
		}
	}
	ck := snp07test.XOnly(snp07test.OtherKey)
	b := proto.Clone(ok.Body).(*snp07v1.ReceiptBody)
	b.ReceiptPubkey = ck[:]
	byOther, err := snp07.SignReceipt(b, snp07test.OtherKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := claimReport(t, first, byOther, snp07.ClaimWithheld); !errors.Is(err, snp07.ErrReport) {
		t.Fatalf("another receipt key: %v", err)
	}
}

// P3R6-UX-03 / AUD-06 (P3F6-3): WillCount is Judge on the single report — a report every reader refuses is its error,
// never "will count", and a valid one gives each claim's standing and text under the client's view.
func TestWillCountIsJudge(t *testing.T) {
	r, keys, _, f, b := receiptSetup(t)
	pending := snp07v1.State_STATE_PENDING
	first := answered(t, r, 0, pending, false, "")
	ev := func(receipt, later *snp07v1.SubmitReceipt, claim string) *nip01.Event {
		rep := &snp07v1.BlockReport{Receipt: receipt, LaterReceipt: later, Aux: []*snp07v1.ChainHeader{reportFor(t, f, b)},
			Parent: &snp07v1.ChainHeader{Chain: string(snp07test.Parent), Header: bytes.Clone(b.Header[:])}}
		return signedReport(t, rep, map[types.ChainID]string{snp07test.Parent: claim}, nil)
	}
	for name, e := range map[string]*nip01.Event{
		"later receipt 2 s on":                  ev(first, answered(t, r, 2000, pending, false, ""), snp07.ClaimWithheld),
		"behind the NSP's tip":                  ev(resign(t, first, func(b *snp07v1.ReceiptBody) { b.Chains[0].TipHeight = b.Chains[0].Height }), nil, snp07.ClaimWithheld),
		"late over a stale, undelivered answer": ev(answered(t, r, 0, snp07v1.State_STATE_STALE, false, snp07.ReasonNotDelivered), nil, snp07.ClaimLate),
	} {
		if j, err := snp07.WillCount(e, keys, f.Registry, viewNo); err == nil || j != nil {
			t.Errorf("%s: %v %v", name, j, err)
		}
	}
	e := ev(first, answered(t, r, 5000, pending, false, ""), snp07.ClaimLate)
	for view, want := range map[*snp07.ChainView]snp07.Standing{new(snp07.ChainView): snp07.StandingUnverified, &viewNo: snp07.StandingAccusation} {
		j, err := snp07.WillCount(e, keys, f.Registry, *view)
		if err != nil || len(j) != 1 || j[0].Standing != want {
			t.Fatalf("%+v %v, want %s", j, err, want)
		}
	}
	j, err := snp07.WillCount(ev(first, nil, snp07.ClaimWithheld), keys, f.Registry, viewNo)
	if err != nil || len(j) != 1 || j[0].Standing != snp07.StandingUnconfirmed || j[0].Text != snp07.TextUnconfirmed {
		t.Fatalf("no later receipt: %+v %v", j, err)
	}
}

// P3R6-EXT-02 (P3F6-7): the display reason list is a copy (no importer changes it), and the v1 receipt reasons are a
// separate frozen list.
func TestReceiptReasonsFrozen(t *testing.T) {
	codes := snp07.ReasonCodes()
	codes[0] = "future-reason"
	if snp07.ReasonKnown("future-reason") || !snp07.ReasonKnown(snp07.ReasonAuxRootMismatch) {
		t.Fatal("ReasonCodes is not a copy")
	}
	r, _, _, _, _ := receiptSetup(t)
	for _, reason := range snp07.ReasonCodes() {
		body := proto.Clone(r.Body).(*snp07v1.ReceiptBody)
		body.Chains[0].Reason = reason
		if _, err := snp07.ReceiptBytes(body); err != nil {
			t.Fatalf("v1 reason %s: %v", reason, err)
		}
	}
}

// P3R6-UX-01 (P3F6-6): a readable event that is no NIP-98 event of a call is auth-invalid why shape, never bad-sig.
func TestAuthShape(t *testing.T) {
	now := nowT()
	body := []byte{1, 2, 3}
	m := snp07v1.Templates_ChainInfo_FullMethodName
	a := snp07.AuthCheck{EndpointURL: endpoint, Now: func() time.Time { return now }}
	sign := func(f func(*nip01.Event)) *nip01.Event {
		ev := snp07.AuthEvent(endpoint, m, body, now)
		f(ev)
		if err := ev.Sign(snp07test.Hex(snp07test.Client)); err != nil {
			t.Fatal(err)
		}
		return ev
	}
	tag := func(name string) []string {
		ev := snp07.AuthEvent(endpoint, m, body, now)
		for _, tg := range ev.Tags {
			if tg[0] == name {
				return tg
			}
		}
		t.Fatal(name)
		return nil
	}
	drop := func(name string) func(*nip01.Event) {
		return func(e *nip01.Event) {
			e.Tags = slices.DeleteFunc(e.Tags, func(tg []string) bool { return tg[0] == name })
		}
	}
	for name, f := range map[string]func(*nip01.Event){
		"kind 1":       func(e *nip01.Event) { e.Kind = 1 },
		"no u":         drop("u"),
		"no method":    drop("method"),
		"u twice":      func(e *nip01.Event) { e.Tags = append(e.Tags, tag("u")) },
		"method twice": func(e *nip01.Event) { e.Tags = append(e.Tags, tag("method")) },
		"u without value": func(e *nip01.Event) {
			e.Tags = append(slices.DeleteFunc(e.Tags, func(tg []string) bool { return tg[0] == "u" }), []string{"u"})
		},
	} {
		if _, r := a.Verify(sign(f), m, body); r == nil || r.Code != snp07.CodeAuthInvalid || r.Metadata["why"] != snp07.WhyShape {
			t.Errorf("%s: %v", name, r)
		}
	}
	ev := sign(func(*nip01.Event) {})
	ev.Sig = ev.Sig[:len(ev.Sig)-2] + "00"
	if _, r := a.Verify(ev, m, body); r == nil || r.Metadata["why"] != snp07.WhyBadSig {
		t.Fatalf("a bad signature: %v", r)
	}
}

// P3R6-LAT-01 (P3F6-5), over gRPC: with Admit set, an unknown template's submission is refused template-unknown,
// unsigned, before auth and its handler; an admitted one reaches the handler; more AuxCommits than the template's is
// block-malformed before the proof of work (Template.Admits).
func TestAdmitOverGRPC(t *testing.T) {
	now := nowT()
	f := honest(t)
	blk := f.Mine()
	l := bufconn.Listen(1 << 20)
	srv := &server{auth: make(chan *snp07.CallAuth, 8)}
	v := &snp07.Verifier{
		Check:    snp07.AuthCheck{EndpointURL: endpoint, Now: func() time.Time { return now }},
		Deferred: map[string]bool{snp07v1.Templates_SubmitBlock_FullMethodName: true},
		Admit: func(h snp07.SubmissionHead) *snp07.Refusal {
			if !bytes.Equal(h.TemplateID, f.Template.ID) {
				return snp07.NewRefusal(snp07.CodeTemplateUnknown, "no such template")
			}
			return f.Template.Admits(h)
		},
	}
	g := grpc.NewServer(v.ServerOptions()...)
	snp07v1.RegisterTemplatesServer(g, srv)
	go func() { _ = g.Serve(l) }()
	t.Cleanup(g.Stop)
	conn, err := grpc.NewClient("passthrough:///bufnet", grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		return l.DialContext(ctx)
	}), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	signer, _ := clientKey(t)
	c := &snp07.Client{Conn: conn, Signer: signer, EndpointURL: endpoint, Now: func() time.Time { return now }}
	ctx := context.Background()
	refused := func(m *snp07v1.BlockSubmission, code string) {
		t.Helper()
		_, err := c.SubmitBlock(ctx, m)
		r, perr := snp07.ParseRefusal(err)
		if perr != nil || r.Code != code || r.Signable() {
			t.Fatalf("%v %v, want %s", r, err, code)
		}
		select {
		case <-srv.auth:
			t.Fatal("the handler ran")
		default:
		}
	}
	unknown := proto.Clone(blk.Submission).(*snp07v1.BlockSubmission)
	unknown.TemplateId = []byte("no such template")
	refused(unknown, snp07.CodeTemplateUnknown)
	forged := proto.Clone(blk.Submission).(*snp07v1.BlockSubmission)
	forged.Token = []byte("another token")
	refused(forged, snp07.CodeTemplateUnknown)
	extra := proto.Clone(blk.Submission).(*snp07v1.BlockSubmission)
	extra.Aux = append(extra.Aux, proto.Clone(extra.Aux[0]).(*snp07v1.AuxCommit))
	refused(extra, snp07.CodeBlockMalformed)
	if _, err := c.SubmitBlock(ctx, blk.Submission); err != nil {
		t.Fatal(err)
	}
	<-srv.auth
}

// P3F6-5: the head the step-1 pass returns is exactly the parsed message's step-2 fields, for every input it admits,
// and it admits exactly what the re-encoding oracle admits.
func FuzzSubmissionHead(f *testing.F) {
	fx := honest(f)
	raw, err := snp07.SubmissionBytes(fx.Mine().Submission)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(raw)
	f.Add([]byte{0x0a, 0x01, 0x01, 0x52, 0x00, 0x52, 0x00})
	f.Fuzz(func(t *testing.T, raw []byte) {
		h, ok := snp07.ReadSubmissionHead(raw)
		if ok != oracle(raw) {
			t.Fatalf("head %v, oracle %v", ok, !ok)
		}
		if !ok {
			return
		}
		var m snp07v1.BlockSubmission
		if err := proto.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(h.TemplateID, m.GetTemplateId()) || string(h.Group) != m.GetGroup() || !bytes.Equal(h.Token, m.GetToken()) ||
			string(h.Announcement) != m.GetAnnouncement() || h.Aux != len(m.GetAux()) {
			t.Fatalf("head %+v, message %v", h, &m)
		}
	})
}
