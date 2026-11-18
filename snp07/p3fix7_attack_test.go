package snp07_test

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07test"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"google.golang.org/protobuf/proto"
)

// P3R7-AUD-01 (P3F7-7): a receipt counts for a submission only under the called endpoint's receipt_pubkey. A
// withholding server that signs its answer with another endpoint's key of the same version gets a valid receipt that
// counts as missing (the call stays unanswered, the resubmit rule applies), so the client never pairs it as a later
// receipt either.
func TestReceiptOtherEndpointKey(t *testing.T) {
	r, keys, s, _, _ := receiptSetup(t)
	other := snp07test.XOnly(snp07test.OtherKey)
	two := []snp07.AnnouncedVersion{keys[0]}
	two[0].ReceiptKeys = append(append([][32]byte(nil), keys[0].ReceiptKeys...), other)
	b := proto.Clone(r.Body).(*snp07v1.ReceiptBody)
	b.ReceiptPubkey = other[:]
	byOther, err := snp07.SignReceipt(b, snp07test.OtherKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := snp07.VerifyReceipt(byOther, two); err != nil {
		t.Fatalf("another endpoint's key of the version: %v", err)
	}
	if err := snp07.AnswerCounts(byOther, two, s); !errors.Is(err, snp07.ErrReceiptOther) {
		t.Fatalf("another endpoint's key counted for the call: %v", err)
	}
	called := *s
	called.ReceiptPubkey = other
	if err := snp07.AnswerCounts(byOther, two, &called); err != nil {
		t.Fatalf("the called endpoint's own key: %v", err)
	}
	if err := snp07.AnswerCounts(r, two, &called); !errors.Is(err, snp07.ErrReceiptOther) {
		t.Fatalf("the first endpoint's key counted for a call to the other: %v", err)
	}
	zero := *s
	zero.ReceiptPubkey = [32]byte{}
	if err := snp07.ReceiptNames(r, &zero); !errors.Is(err, snp07.ErrReceiptOther) {
		t.Fatalf("a client that set no endpoint key accepted the receipt: %v", err)
	}
}

// P3R7-UX-01 (P3F7-9): a handed-on standing states only what the receipt proves — never whether the block landed —
// so it reads the same while the view is unknown, says not landed, or is nil; only "landed" changes it.
func TestHandedOnTexts(t *testing.T) {
	r, _, _, _, _ := receiptSetup(t)
	accepted := answered(t, r, 0, snp07v1.State_STATE_ACCEPTED, true, "")
	saidSent := answered(t, r, 0, snp07v1.State_STATE_PENDING, true, "")
	for _, c := range []struct {
		r    *snp07v1.SubmitReceipt
		text string
	}{{accepted, snp07.TextAccepted}, {saidSent, snp07.TextSaidDelivered}} {
		for _, claim := range []string{snp07.ClaimWithheld, snp07.ClaimLate} {
			v, err := claimReport(t, c.r, nil, claim)
			if err != nil {
				t.Fatal(err)
			}
			for _, view := range []snp07.ChainView{nil, viewUnknown, viewNo} {
				cl := v.Claims[0]
				if cl.Standing(view) != snp07.StandingHandedOn || cl.Text(view) != c.text {
					t.Fatalf("%s: %s %q", claim, cl.Standing(view), cl.Text(view))
				}
			}
			if v.Claims[0].Standing(viewYes) != snp07.StandingLanded {
				t.Fatal("landed view not landed")
			}
		}
	}
	for _, s := range []string{snp07.TextAccepted, snp07.TextSaidDelivered} {
		if strings.Contains(s, "land") {
			t.Fatalf("a handed-on text claims a fate the reader may not know: %q", s)
		}
	}
	if snp07.StandingHandedOn != "handed-on" {
		t.Fatal(snp07.StandingHandedOn)
	}
}

// P3R7-COR-06: CheckBlock runs step 2 (the template lookup) before step 3's sizes, as the wire path (Admit) does: a
// 79-byte header under another template's token is template-unknown on both paths.
func TestCheckBlockStepOrder(t *testing.T) {
	f := honest(t)
	b := f.Mine()
	m := proto.Clone(b.Submission).(*snp07v1.BlockSubmission)
	m.Header = m.Header[:79]
	m.Token = append(bytes.Clone(m.Token), 1)
	if _, r := snp07.CheckBlock(f.Template, f.Registry, snp07test.Algorithm, m); r == nil || r.Code != snp07.CodeTemplateUnknown {
		t.Fatalf("79-byte header under another token: %v", r)
	}
	m.Token = b.Submission.Token
	if _, r := snp07.CheckBlock(f.Template, f.Registry, snp07test.Algorithm, m); r == nil || r.Code != snp07.CodeBlockMalformed || r.Signable() {
		t.Fatalf("79-byte header under the template's token: %v", r)
	}
}

// P3R7-COR-05 / ATT-04: SNP-07 reads a NIP-98 event under the one tag rule — u, method and payload tags of exactly
// two elements, one u, one method, at most one payload, compared byte for byte with the lowercase hex hash.
func TestAuthTagRule(t *testing.T) {
	now := nowT()
	body := []byte{0x0a, 0x01, 'g'}
	m := snp07v1.Templates_ChainInfo_FullMethodName
	a := snp07.AuthCheck{EndpointURL: endpoint, Now: nowT}
	signed := func(f func(*nip01.Event)) *nip01.Event {
		ev := snp07.AuthEvent(endpoint, m, body, now)
		if f != nil {
			f(ev)
		}
		if err := ev.Sign(snp07test.Hex(snp07test.Client)); err != nil {
			t.Fatal(err)
		}
		return ev
	}
	tag := func(name string, f func([]string) []string) func(*nip01.Event) {
		return func(e *nip01.Event) {
			for i, x := range e.Tags {
				if x[0] == name {
					e.Tags[i] = f(x)
				}
			}
		}
	}
	if _, r := a.Verify(signed(nil), m, body); r != nil {
		t.Fatal(r)
	}
	for name, c := range map[string]struct {
		f   func(*nip01.Event)
		why string
	}{
		"u of three":         {tag("u", func(x []string) []string { return append(x, "x") }), snp07.WhyShape},
		"method of three":    {tag("method", func(x []string) []string { return append(x, "x") }), snp07.WhyShape},
		"payload of three":   {tag("payload", func(x []string) []string { return append(x, "x") }), snp07.WhyShape},
		"payload of one":     {tag("payload", func(x []string) []string { return x[:1] }), snp07.WhyShape},
		"payload twice":      {func(e *nip01.Event) { e.Tags = append(e.Tags, slices.Clone(findTag(e, "payload"))) }, snp07.WhyShape},
		"payload upper case": {tag("payload", func(x []string) []string { return []string{x[0], strings.ToUpper(x[1])} }), snp07.WhyPayloadMismatch},
		"payload one letter upper": {tag("payload", func(x []string) []string {
			i := strings.IndexAny(x[1], "abcdef")
			return []string{x[0], x[1][:i] + strings.ToUpper(x[1][i:i+1]) + x[1][i+1:]}
		}), snp07.WhyPayloadMismatch},
	} {
		if _, r := a.Verify(signed(c.f), m, body); r == nil || r.Code != snp07.CodeAuthInvalid || r.Metadata["why"] != c.why {
			t.Errorf("%s: %v, want why %s", name, r, c.why)
		}
	}
}

// FuzzAuthPayloadCase: any payload spelling other than the exact lowercase hex hash is refused, and the exact one is
// accepted — never a second spelling of one hash.
func FuzzAuthPayloadCase(f *testing.F) {
	f.Add(uint64(0))
	f.Add(uint64(1))
	f.Add(^uint64(0))
	now := nowT()
	body := []byte{0x0a, 0x01, 'g'}
	m := snp07v1.Templates_ChainInfo_FullMethodName
	f.Fuzz(func(t *testing.T, mask uint64) {
		ev := snp07.AuthEvent(endpoint, m, body, now)
		p := findTag(ev, "payload")
		want := p[1]
		var sb strings.Builder
		for i, ch := range want {
			if mask>>(uint(i)%64)&1 == 1 && ch >= 'a' && ch <= 'f' {
				ch -= 'a' - 'A'
			}
			sb.WriteRune(ch)
		}
		p[1] = sb.String()
		if err := ev.Sign(snp07test.Hex(snp07test.Client)); err != nil {
			t.Fatal(err)
		}
		a := snp07.AuthCheck{EndpointURL: endpoint, Now: func() time.Time { return now }}
		_, r := a.Verify(ev, m, body)
		if (r == nil) != (p[1] == want) {
			t.Fatalf("payload %q: %v", p[1], r)
		}
	})
}

func findTag(e *nip01.Event, name string) []string {
	for _, x := range e.Tags {
		if len(x) > 0 && x[0] == name {
			return x
		}
	}
	panic("no " + name + " tag")
}
