package snp07_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07test"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v3/types"
)

// upper returns ev's sig in upper case, failing when it has no letter (the copy would be the event itself).
func upper(t *testing.T, ev *nip01.Event) *nip01.Event {
	t.Helper()
	c := *ev
	c.Sig = strings.ToUpper(ev.Sig)
	if c.Sig == ev.Sig {
		t.Fatal("a sig without a letter")
	}
	if c.Verify(nip01.WithoutPowCheck()) != nil {
		t.Fatal("nmilat refuses an upper-case sig: the form check is no longer the only guard")
	}
	return &c
}

// P3F11-2 (P3F10-9): every SNP-07 entry point that verifies an event's signature reads its sig as SNP-01 writes it,
// 128 lowercase hex. Attack: anyone re-cases a real block report, adjustment or call auth (sig is outside the id),
// so a reader that took the copy would disagree with every other SDK on one event.
func TestSNP07SigCase(t *testing.T) {
	// A block report.
	r, keys, _, f, b := receiptSetup(t)
	rep := &snp07v1.BlockReport{Receipt: r, Aux: []*snp07v1.ChainHeader{reportFor(t, f, b)},
		Parent: &snp07v1.ChainHeader{Chain: string(snp07test.Parent), Header: bytes.Clone(b.Header[:])}}
	ev := signedReport(t, rep, map[types.ChainID]string{snp07test.Parent: snp07.ClaimWithheld}, nil)
	if _, err := snp07.VerifyBlockReport(ev, keys, f.Registry); err != nil {
		t.Fatal(err)
	}
	if _, err := snp07.VerifyBlockReport(upper(t, ev), keys, f.Registry); !errors.Is(err, snp07.ErrReport) {
		t.Fatalf("an upper-case report sig: %v", err)
	}

	// An adjustment (also pinned by the snp07.json "adjust" vector).
	an := snp07test.XOnly(snp07test.Announcer)
	ann := hex.EncodeToString(an[:])
	body := []byte{0x0a, 0x01, 0x61}
	adj := snp07.NewAdjustmentEvent(body, ann, nowT())
	if err := adj.Sign(snp07test.Hex(snp07test.Announcer)); err != nil {
		t.Fatal(err)
	}
	if _, err := snp07.VerifyAdjustment(upper(t, adj), body, ann, nil); !errors.Is(err, snp07.ErrAdjustEvent) {
		t.Fatalf("an upper-case adjustment sig: %v", err)
	}

	// A call's auth handed in as a struct (not read by ReadAuthHeader).
	m := snp07v1.Templates_ChainInfo_FullMethodName
	a := snp07.AuthCheck{EndpointURL: endpoint, Now: nowT}
	empty := sha256.Sum256(nil)
	call := &nip01.Event{Kind: 27235, CreatedAt: uint64(nowT().Unix()),
		Tags: [][]string{{"u", snp07.CallURL(endpoint, m)}, {"method", "POST"}, {"payload", hex.EncodeToString(empty[:])}}}
	if err := call.Sign(snp07test.Hex(snp07test.Client)); err != nil {
		t.Fatal(err)
	}
	if _, r := a.Verify(call, m, nil); r != nil {
		t.Fatal(r)
	}
	for name, e := range map[string]*nip01.Event{"sig": upper(t, call)} {
		if _, r := a.Verify(e, m, nil); r == nil || r.Code != snp07.CodeAuthInvalid || r.Metadata["why"] != snp07.WhyBadSig {
			t.Fatalf("an upper-case %s: %v", name, r)
		}
	}
	up := *call
	up.PubKey = strings.ToUpper(call.PubKey)
	if _, r := a.Verify(&up, m, nil); r == nil || r.Metadata["why"] != snp07.WhyBadSig {
		t.Fatalf("an upper-case pubkey: %v", r)
	}
}
