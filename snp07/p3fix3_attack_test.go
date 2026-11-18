package snp07_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07test"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v3/types"
	"google.golang.org/protobuf/proto"
)

// honestRefusalOf is the receipt an honest NSP signs for submission m of the fixture's block: the honest receipt over
// m's bytes, each chain the check refuses answered with its refusal.
func honestRefusalOf(t *testing.T, r *snp07v1.SubmitReceipt, f *snp07test.Fixture, m *snp07v1.BlockSubmission) (*snp07v1.SubmitReceipt, []byte) {
	t.Helper()
	raw := subBytes(t, m)
	d := sha256.Sum256(raw)
	bc, ref := snp07.CheckBlock(f.Template, f.Registry, snp07test.Algorithm, m)
	if ref != nil && !ref.Signable() {
		t.Fatal("an unsigned refusal:", ref.Code)
	}
	out := resign(t, r, func(b *snp07v1.ReceiptBody) {
		b.SubmissionDigest = d[:]
		for _, c := range b.Chains {
			if ref != nil {
				c.State, c.Reason, c.Delivered = snp07v1.State_STATE_REJECTED, ref.Code, false
			}
			for _, x := range bc.Chains {
				if string(x.Chain) == c.Chain && x.Reason != "" {
					c.State, c.Reason, c.Delivered = snp07v1.State_STATE_REJECTED, x.Reason, false
				}
			}
		}
	})
	return out, raw
}

// TestManufacturedRefusal (P3R3-ATT-01, P3R3-AUD-01): a client sends a broken submission of a real header, earns an
// honest signed refusal, then resubmits the right bytes. No false-refusal report over that refusal is valid — not with
// the right bytes (another submission_digest), not with the broken ones (the re-run reproduces the refusal), whatever
// chain it accuses — while a refusal of the very bytes that pass stays provable.
func TestManufacturedRefusal(t *testing.T) {
	r, keys, _, f, b := receiptSetup(t)
	aux := []*snp07v1.ChainHeader{reportFor(t, f, b)}
	parent := &snp07v1.ChainHeader{Chain: string(snp07test.Parent), Header: bytes.Clone(b.Header[:])}
	ct := snp07.CheckedTemplateOf(f.Template)
	good := subBytes(t, b.Submission)
	breaks := map[string]func(*snp07v1.BlockSubmission){
		"wrong branch": func(m *snp07v1.BlockSubmission) {
			m.CoinbaseBranch = append(m.CoinbaseBranch, bytes.Repeat([]byte{1}, 32))
		},
		"coinbase byte": func(m *snp07v1.BlockSubmission) { m.Coinbase = append(bytes.Clone(m.Coinbase[:len(m.Coinbase)-1]), 9) },
		"extra-nonce byte": func(m *snp07v1.BlockSubmission) {
			m.Coinbase = bytes.Clone(m.Coinbase)
			m.Coinbase[len(m.Coinbase)-60] ^= 1
		},
		"zchain_leaf":         func(m *snp07v1.BlockSubmission) { m.ZchainLeaf = bytes.Repeat([]byte{7}, 32) },
		"aux commit altered":  func(m *snp07v1.BlockSubmission) { m.Aux[0].Handle = []byte("x") },
		"aux commit omitted":  func(m *snp07v1.BlockSubmission) { m.Aux = nil },
		"aux commit twice":    func(m *snp07v1.BlockSubmission) { m.Aux = append(m.Aux, m.Aux[0]) },
		"another token":       func(m *snp07v1.BlockSubmission) { m.Token = []byte("forged") },
		"another template id": func(m *snp07v1.BlockSubmission) { m.TemplateId = []byte("other") },
	}
	for name, brk := range breaks {
		m := proto.Clone(b.Submission).(*snp07v1.BlockSubmission)
		brk(m)
		if _, ref := snp07.CheckBlock(f.Template, f.Registry, snp07test.Algorithm, m); ref != nil && !ref.Signable() {
			continue // an unsigned refusal: no receipt to report on
		}
		refused, bad := honestRefusalOf(t, r, f, m)
		for _, chain := range []types.ChainID{snp07test.Parent, snp07test.Aux} {
			var reason string
			for _, c := range refused.Body.Chains {
				if c.Chain == string(chain) {
					reason = c.Reason
				}
			}
			if !snp07.RefusalReason(reason) {
				continue
			}
			claim := map[types.ChainID]string{chain: snp07.ClaimFalseRefusal}
			for which, sub := range map[string][]byte{"right bytes": good, "broken bytes": bad} {
				rep := &snp07v1.BlockReport{Receipt: refused, Parent: parent, Aux: aux, Template: ct, Submission: sub}
				if _, err := snp07.VerifyBlockReport(signedReport(t, rep, claim, nil), keys, f.Registry); !errors.Is(err, snp07.ErrReportClaim) {
					t.Errorf("%s on %s with the %s: %v", name, chain, which, err)
				}
			}
		}
	}
	// The NSP refusing the very bytes that pass: provable on either chain.
	for _, chain := range []types.ChainID{snp07test.Parent, snp07test.Aux} {
		reason := snp07.CodeCoinbaseMismatch
		if chain == snp07test.Aux {
			reason = snp07.ReasonAuxRootMismatch
		}
		falseRef := resign(t, r, func(body *snp07v1.ReceiptBody) {
			for _, c := range body.Chains {
				if c.Chain == string(chain) {
					c.State, c.Reason, c.Delivered = snp07v1.State_STATE_REJECTED, reason, false
				}
			}
		})
		rep := &snp07v1.BlockReport{Receipt: falseRef, Parent: parent, Aux: aux, Template: ct, Submission: good}
		if _, err := snp07.VerifyBlockReport(signedReport(t, rep, map[types.ChainID]string{chain: snp07.ClaimFalseRefusal}, nil), keys, f.Registry); err != nil {
			t.Errorf("a real false refusal on %s: %v", chain, err)
		}
		// Its AuxPoW alone no longer proves an aux refusal false.
		if chain == snp07test.Aux {
			only := &snp07v1.BlockReport{Receipt: falseRef, Parent: parent, Aux: aux}
			if _, err := snp07.VerifyBlockReport(signedReport(t, only, map[types.ChainID]string{chain: snp07.ClaimFalseRefusal}, nil), keys, f.Registry); !errors.Is(err, snp07.ErrReportClaim) {
				t.Error("an aux refusal disproved by its AuxPoW alone:", err)
			}
		}
	}
	// A submission past 64 KiB is refused before any hash.
	big := &snp07v1.BlockReport{Receipt: r, Parent: parent, Aux: aux, Submission: make([]byte, snp07.MaxSubmission+1)}
	if _, err := snp07.VerifyBlockReport(signedReport(t, big, map[types.ChainID]string{snp07test.Parent: snp07.ClaimWithheld}, nil), keys, f.Registry); err == nil || errors.Is(err, snp07.ErrReportClaim) {
		t.Error("a submission past 64 KiB:", err)
	}
}

// TestWithheldBacking (P3R3-ATT-02, P3F3-2): withheld only on a pending or accepted answer with no reason at the
// NSP's tip + 1; every other state, any reason, and every tip at or past the block back nothing.
func TestWithheldBacking(t *testing.T) {
	r, keys, _, f, b := receiptSetup(t)
	aux := []*snp07v1.ChainHeader{reportFor(t, f, b)}
	parent := &snp07v1.ChainHeader{Chain: string(snp07test.Parent), Header: bytes.Clone(b.Header[:])}
	claim := map[types.ChainID]string{snp07test.Parent: snp07.ClaimWithheld}
	reasons := []string{"", snp07.ReasonNotDelivered, snp07.ReasonUntracked, snp07.ReasonNodeRejected, snp07.CodeBlockMalformed,
		snp07.CodeCoinbaseMismatch, snp07.ReasonAuxRootMismatch} // a reason not of v1 has no receipt (TestReceiptV1Values)
	for st := snp07v1.State_STATE_UNSPECIFIED; st <= snp07v1.State_STATE_ORPHANED; st++ {
		for _, reason := range reasons {
			for _, dTip := range []int64{-2, -1, 0, 1, 5} { // tip_height − (height − 1)
				for _, delivered := range []bool{false, true} {
					x := resign(t, r, func(body *snp07v1.ReceiptBody) {
						c := body.Chains[0]
						c.State, c.Reason, c.Delivered = st, reason, delivered
						c.TipHeight = uint64(int64(c.Height-1) + dTip)
					})
					want := (st == snp07v1.State_STATE_PENDING || st == snp07v1.State_STATE_ACCEPTED) && reason == "" && dTip == 0
					rep := &snp07v1.BlockReport{Receipt: x, Parent: parent, Aux: aux}
					_, err := snp07.VerifyBlockReport(signedReport(t, rep, claim, nil), keys, f.Registry)
					if want && err != nil || !want && !errors.Is(err, snp07.ErrReportClaim) {
						t.Errorf("state %v reason %q tip %+d delivered %v: %v", st, reason, dTip, delivered, err)
					}
				}
			}
		}
	}
}

// TestUnknownClaims (P3R3-EXT-01, P3F3-9): a claim value this reader does not know is never counted and never decides
// validity alone; the one-claim-per-chain and shape rules hold for it.
func TestUnknownClaims(t *testing.T) {
	r, keys, _, f, b := receiptSetup(t)
	aux := []*snp07v1.ChainHeader{reportFor(t, f, b)}
	parent := &snp07v1.ChainHeader{Chain: string(snp07test.Parent), Header: bytes.Clone(b.Header[:])}
	rep := &snp07v1.BlockReport{Receipt: r, Parent: parent, Aux: aux}
	known := map[types.ChainID]string{snp07test.Parent: snp07.ClaimWithheld}
	withTags := func(extra ...[]string) error {
		ev := signedReport(t, rep, known, nil)
		ev.Tags = append(ev.Tags, extra...)
		ev.ID, ev.Sig = "", ""
		if err := ev.Sign(snp07test.Hex(snp07test.Client)); err != nil {
			t.Fatal(err)
		}
		_, err := snp07.VerifyBlockReport(ev, keys, f.Registry)
		return err
	}
	ev := signedReport(t, rep, known, nil)
	ev.Tags = append(ev.Tags, []string{"claim", string(snp07test.Aux), "lost"})
	ev.ID, ev.Sig = "", ""
	_ = ev.Sign(snp07test.Hex(snp07test.Client))
	v, err := snp07.VerifyBlockReport(ev, keys, f.Registry)
	if err != nil || len(v.Claims) != 1 || len(v.Unknown) != 1 || v.Unknown[0].Claim != "lost" || v.Unknown[0].Chain != snp07test.Aux {
		t.Fatal("a known and an unknown claim:", v, err)
	}
	an := snp07test.XOnly(snp07test.Announcer)
	if j := snp07.Judge([]snp07.VerifiedReport{v}, nil); len(j) != 1 || j.Against(an) != 0 || j.Count(an, snp07.StandingNotLanded) != 1 { // withheld over accepted: did not land (P3F4-3)
		t.Fatal("the unknown claim counted")
	}
	for name, tags := range map[string][][]string{
		"unknown twice on a chain":    {{"claim", string(snp07test.Aux), "lost"}, {"claim", string(snp07test.Aux), "gone"}},
		"unknown beside known":        {{"claim", string(snp07test.Parent), "lost"}},
		"unknown off the receipt":     {{"claim", "litecoin-regtest", "lost"}},
		"a claim of two elements":     {{"claim", string(snp07test.Aux)}},
		"an empty claim value is one": {{"claim", string(snp07test.Aux), ""}, {"claim", string(snp07test.Aux), "x"}},
	} {
		if err := withTags(tags...); err == nil || errors.Is(err, snp07.ErrClaimVersion) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Only unknown claims: unknown-version.
	only := signedReport(t, rep, known, nil)
	for _, tg := range only.Tags {
		if tg[0] == "claim" {
			tg[2] = "lost"
		}
	}
	only.ID, only.Sig = "", ""
	_ = only.Sign(snp07test.Hex(snp07test.Client))
	if _, err := snp07.VerifyBlockReport(only, keys, f.Registry); !errors.Is(err, snp07.ErrClaimVersion) || snp07.ErrorCode(err) != "claim-version" {
		t.Fatal("only unknown claims:", err)
	}
}

// TestErrorCode (P3R3-UX-02, P3F3-8): every error snp07 returns has one stable code, a refusal its wire code, and a
// wrapping error its own code before the one it wraps.
func TestErrorCode(t *testing.T) {
	if snp07.ErrorCode(nil) != "" || snp07.ErrorCode(errors.New("x")) != "" {
		t.Fatal("nil or foreign")
	}
	if c := snp07.ErrorCode(fmt.Errorf("wrapped: %w", snp07.NewRefusal(snp07.CodeCoinbaseMismatch, "m"))); c != snp07.CodeCoinbaseMismatch {
		t.Fatal("refusal:", c)
	}
	cases := map[string]error{
		"report-claim":    snp07.ErrReportClaim,
		"claim-version":   snp07.ErrClaimVersion,
		"report":          snp07.ErrReport,
		"receipt-version": fmt.Errorf("%w: %w", snp07.ErrReport, snp07.ErrReceiptVersion),
		"receipt-key":     fmt.Errorf("%w: %w", snp07.ErrReport, snp07.ErrReceiptKey),
		"payment-horizon": snp07.ErrPaymentHorizon,
		"commit-place":    &snp07.CheckError{Check: 1, Err: snp07.ErrCommitPlace},
		"group":           types.ErrGroupAlgorithm,
	}
	for want, err := range cases {
		if got := snp07.ErrorCode(err); got != want {
			t.Errorf("%v: %q, want %q", err, got, want)
		}
	}
}

// TestParseFeaturesRawIndex (P3R3-EXT-02): the header reads the first 32 comma-separated elements, skipped and
// repeated ones counted, as the signed list does; a huge header costs no more than 33 elements.
func TestParseFeaturesRawIndex(t *testing.T) {
	if got := snp07.ParseFeatures(strings.Repeat("x,", 32) + "snp07.a"); len(got) != 0 {
		t.Fatal(got)
	}
	if got := snp07.ParseFeatures(strings.Repeat("snp07.a,", 31) + "snp07.b,snp07.c"); len(got) != 2 {
		t.Fatal(got)
	}
	list := append(make([]string, 31), "snp07.a", "snp07.b")
	if h, l := snp07.ParseFeatures(strings.Join(list, ",")), snp07.ParseFeatureList(list); len(h) != 1 || len(l) != 1 || h[0] != l[0] {
		t.Fatal("header and list disagree:", h, l)
	}
	if got := snp07.ParseFeatures(strings.Repeat(",", 1<<20) + "snp07.a"); len(got) != 0 {
		t.Fatal(got)
	}
}

// FuzzParseFeatures: the header reader equals the signed-list reader over the header split at commas and trimmed of
// spaces and tabs.
func FuzzParseFeatures(f *testing.F) {
	f.Add("snp07.a, snp07.b,\tsnp07.a")
	f.Add(strings.Repeat("x,", 40) + "snp07.z")
	f.Fuzz(func(t *testing.T, h string) {
		parts := strings.Split(h, ",")
		for i := range parts {
			parts[i] = strings.Trim(parts[i], " \t")
		}
		got, want := snp07.ParseFeatures(h), snp07.ParseFeatureList(parts)
		if len(got) != len(want) || len(got) > snp07.MaxFeatures {
			t.Fatalf("%q: %v vs %v", h, got, want)
		}
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("%q: %v vs %v", h, got, want)
			}
		}
	})
}

// FuzzRefusalDisproved: any submission bytes beside the honest template never panic the re-run, and only the bytes
// the receipt binds can disprove its refusal.
func FuzzRefusalDisproved(f *testing.F) {
	r, _, _, fx, b := receiptSetup(f)
	good := subBytes(f, b.Submission)
	ct := snp07.CheckedTemplateOf(fx.Template)
	f.Add(good)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, sub []byte) {
		rep := &snp07v1.BlockReport{Receipt: r, Parent: &snp07v1.ChainHeader{Chain: string(snp07test.Parent), Header: b.Header[:]},
			Template: ct, Submission: sub}
		ok := snp07.RefusalDisproved(rep, r.Body.Chains[0], fx.Registry, snp07test.Algorithm)
		if ok && !bytes.Equal(sub, good) {
			t.Fatalf("disproved by other bytes: %x", sub)
		}
	})
}
