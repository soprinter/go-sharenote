package snp07_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip98"
	"github.com/soprinter/go-sharenote/v3/internal/strictjson"
	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07test"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v3/types"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// P3R4-ATT-01 / AUD-01 (P3F4-1): a submission has one parse — its bytes must be the canonical protobuf of the
// message they decode to — so the NSP and every reader of a report re-run the same check on the same fields.
func TestSubmissionCanonical(t *testing.T) {
	f := honest(t)
	b := f.Mine()
	good, err := snp07.SubmissionBytes(b.Submission)
	if err != nil {
		t.Fatal(err)
	}
	m, r := snp07.ReadSubmission(good)
	if r != nil || !proto.Equal(m, b.Submission) {
		t.Fatal("the canonical bytes refused:", r)
	}
	for _, nc := range snp07test.NonCanonicalOf(b.Submission) {
		if _, r := snp07.ReadSubmission(nc.Raw); r == nil || r.Code != snp07.CodeBlockMalformed || r.Signable() {
			t.Fatalf("%s: %v", nc.Name, r)
		}
	}
	// A default value written explicitly, a group wire type for a known field, a truncated field.
	empty := append(bytes.Clone(good), protowire.AppendBytes(protowire.AppendTag(nil, 99, protowire.BytesType), nil)...)
	for name, raw := range map[string][]byte{
		"an empty unknown field":     empty,
		"handle written empty first": append(protowire.AppendBytes(protowire.AppendTag(nil, 8, protowire.BytesType), nil), good...),
		"truncated":                  good[:len(good)-1],
		"header as a group":          append(bytes.Clone(good), protowire.AppendTag(nil, 5, protowire.StartGroupType)...),
	} {
		if _, r := snp07.ReadSubmission(raw); r == nil {
			t.Fatal(name, "accepted")
		}
	}
	// A message holding an unknown field has no canonical bytes: the client's own check refuses it (step 1).
	withUnknown := proto.Clone(b.Submission).(*snp07v1.BlockSubmission)
	withUnknown.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1))
	if _, own := snp07.OwnCheck(f.Template, f.Registry, snp07test.Algorithm, withUnknown); own != snp07.CodeBlockMalformed {
		t.Fatal("own check of a message with an unknown field:", own)
	}
	if _, own := snp07.OwnCheck(f.Template, f.Registry, snp07test.Algorithm, b.Submission); own != "" {
		t.Fatal("own check of the honest submission:", own)
	}
	if d, _ := snp07.SubmissionDigest(b.Submission); d != sha256.Sum256(good) {
		t.Fatal("SubmissionDigest is not over the canonical bytes")
	}
}

// Property: every message the encoder writes reads back, byte for byte, and nothing else of the same fields does.
func TestSubmissionCanonicalProperty(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 11))
	bs := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(rng.Uint32())
		}
		return b
	}
	for range 2000 {
		m := &snp07v1.BlockSubmission{TemplateId: bs(rng.IntN(4)), Group: strings.Repeat("g", rng.IntN(3)), Token: bs(rng.IntN(3)),
			Header: bs(rng.IntN(2) * 80), Coinbase: bs(rng.IntN(5)), Handle: bs(rng.IntN(2)), ZchainLeaf: bs(rng.IntN(2) * 32)}
		for range rng.IntN(3) {
			m.CoinbaseBranch = append(m.CoinbaseBranch, bs(rng.IntN(33)))
		}
		for range rng.IntN(3) {
			m.Aux = append(m.Aux, &snp07v1.AuxCommit{Chain: strings.Repeat("c", rng.IntN(3)), Slot: uint32(rng.IntN(300)), Height: rng.Uint64() >> rng.IntN(64)})
		}
		raw, err := snp07.SubmissionBytes(m)
		if err != nil {
			t.Fatal(err)
		}
		got, r := snp07.ReadSubmission(raw)
		if r != nil || !proto.Equal(got, m) {
			t.Fatalf("round trip refused: %v", r)
		}
		// The message written twice: a singular field set twice is never canonical.
		singular := len(m.GetTemplateId())+len(m.GetGroup())+len(m.GetToken())+len(m.GetHeader())+len(m.GetCoinbase())+
			len(m.GetHandle())+len(m.GetZchainLeaf()) > 0
		if _, r := snp07.ReadSubmission(append(bytes.Clone(raw), raw...)); singular && r == nil {
			t.Fatal("a message written twice accepted")
		}
	}
}

func FuzzReadSubmission(f *testing.F) {
	b := honest(f).Mine()
	good, _ := snp07.SubmissionBytes(b.Submission)
	f.Add(good)
	for _, nc := range snp07test.NonCanonicalOf(b.Submission) {
		f.Add(nc.Raw)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		m, r := snp07.ReadSubmission(raw)
		if r != nil {
			return
		}
		again, err := snp07.SubmissionBytes(m)
		if err != nil || !bytes.Equal(again, raw) {
			t.Fatal("an accepted submission is not its own canonical encoding")
		}
	})
}

// rawCodec sends bytes as they are: a client that writes a non-canonical submission.
type rawCodec struct{}

func (rawCodec) Name() string { return "proto" }
func (rawCodec) Marshal(v any) ([]byte, error) {
	return *(v.(*[]byte)), nil
}
func (rawCodec) Unmarshal(data []byte, v any) error {
	return proto.Unmarshal(data, v.(proto.Message))
}

// Over gRPC: the NSP refuses non-canonical submission bytes at step 1, unsigned and before its handler (P3F4-1).
func TestSubmitBlockNonCanonicalOverGRPC(t *testing.T) {
	now := nowT()
	conn, srv := serve(t, now)
	b := honest(t).Mine()
	send := func(raw []byte) error {
		ev := snp07.AuthEvent(endpoint, snp07v1.Templates_SubmitBlock_FullMethodName, raw, now)
		if err := ev.Sign(snp07test.Hex(snp07test.Client)); err != nil {
			t.Fatal(err)
		}
		h, _ := nip98.AuthHeader(ev)
		ctx := metadata.AppendToOutgoingContext(context.Background(), snp07.MetadataAuth, h)
		return conn.Invoke(ctx, snp07v1.Templates_SubmitBlock_FullMethodName, &raw, new(snp07v1.BlockResult), grpc.ForceCodec(rawCodec{}))
	}
	good, _ := snp07.SubmissionBytes(b.Submission)
	if err := send(good); err != nil {
		t.Fatal("canonical bytes refused:", err)
	}
	<-srv.auth
	for _, nc := range snp07test.NonCanonicalOf(b.Submission) {
		r, _ := snp07.ParseRefusal(send(nc.Raw))
		if r == nil || r.Code != snp07.CodeBlockMalformed {
			t.Fatalf("%s: %v", nc.Name, r)
		}
		if r.Receipt != nil {
			t.Fatalf("%s: signed", nc.Name)
		}
		select {
		case <-srv.auth:
			t.Fatalf("%s reached the handler", nc.Name)
		default:
		}
	}
}

// A report over bytes that are not canonical backs no false refusal, whatever they decode to (P3R4-ATT-01): the
// honest bytes with an unknown field appended re-run cleanly under a lenient parse, yet the claim is not backed.
func TestReportNonCanonicalSubmission(t *testing.T) {
	r, keys, _, f, b := receiptSetup(t)
	aux := []*snp07v1.ChainHeader{reportFor(t, f, b)}
	parent := &snp07v1.ChainHeader{Chain: string(snp07test.Parent), Header: bytes.Clone(b.Header[:])}
	ct := snp07.CheckedTemplateOf(f.Template)
	claim := map[types.ChainID]string{snp07test.Parent: snp07.ClaimFalseRefusal}
	for _, nc := range snp07test.NonCanonicalOf(b.Submission) {
		d := sha256.Sum256(nc.Raw)
		rr := resign(t, r, func(body *snp07v1.ReceiptBody) {
			body.SubmissionDigest = d[:]
			for _, c := range body.Chains {
				c.State, c.Reason, c.Delivered = snp07v1.State_STATE_REJECTED, snp07.CodeCoinbaseMismatch, false
			}
		})
		rep := &snp07v1.BlockReport{Receipt: rr, Parent: parent, Aux: aux, Template: ct, Submission: nc.Raw}
		if _, err := snp07.VerifyBlockReport(signedReport(t, rep, claim, nil), keys, f.Registry); !errors.Is(err, snp07.ErrReportClaim) {
			t.Fatalf("%s: %v", nc.Name, err)
		}
	}
}

// P3R4-ATT-05: the re-run's algorithm comes from the parent chain, which must be the bound template's.
func TestReportParentIsTemplateChain(t *testing.T) {
	r, keys, _, f, b := receiptSetup(t)
	aux := []*snp07v1.ChainHeader{reportFor(t, f, b)}
	refused := resign(t, r, func(body *snp07v1.ReceiptBody) {
		for _, c := range body.Chains {
			c.State, c.Reason, c.Delivered = snp07v1.State_STATE_REJECTED, snp07.CodeCoinbaseMismatch, false
		}
	})
	sub, _ := snp07.SubmissionBytes(b.Submission)
	rep := &snp07v1.BlockReport{Receipt: refused, Parent: &snp07v1.ChainHeader{Chain: string(snp07test.Aux), Header: bytes.Clone(b.Header[:])},
		Aux: aux, Template: snp07.CheckedTemplateOf(f.Template), Submission: sub}
	_, err := snp07.VerifyBlockReport(signedReport(t, rep, map[types.ChainID]string{snp07test.Parent: snp07.ClaimFalseRefusal}, nil), keys, f.Registry)
	if !errors.Is(err, snp07.ErrReport) || errors.Is(err, snp07.ErrReportClaim) {
		t.Fatal(err)
	}
}

// P3R4-ATT-03 (P3F4-3): withheld counts only over a pending, undelivered answer; the order of reports never
// changes the counts.
func TestReportCounterOrder(t *testing.T) {
	an := [32]byte{1}
	other := [32]byte{2}
	mk := func(a [32]byte, chain string, blk byte, claim string, st snp07v1.State, delivered bool) snp07.VerifiedReport {
		return snp07.VerifiedReport{Announcer: a, Claims: []snp07.ReportClaim{{Chain: types.ChainID(chain), Block: [32]byte{blk}, Claim: claim,
			State: st, Delivered: delivered, StillHeld: st == snp07v1.State_STATE_PENDING && !delivered}}}
	}
	out := func(types.ChainID, [32]byte) snp07.Landed { return snp07.LandedNo }
	reps := []snp07.VerifiedReport{
		mk(an, "a", 1, snp07.ClaimWithheld, snp07v1.State_STATE_ACCEPTED, true),
		mk(an, "a", 1, snp07.ClaimWithheld, snp07v1.State_STATE_PENDING, false),
		mk(an, "a", 2, snp07.ClaimWithheld, snp07v1.State_STATE_PENDING, true),
		mk(an, "a", 3, snp07.ClaimWithheld, snp07v1.State_STATE_ACCEPTED, false),
		mk(an, "b", 3, snp07.ClaimLate, snp07v1.State_STATE_ACCEPTED, true),
		mk(an, "a", 4, snp07.ClaimFalseRefusal, snp07v1.State_STATE_REJECTED, false),
		mk(other, "a", 1, snp07.ClaimWithheld, snp07v1.State_STATE_ACCEPTED, true),
	}
	rng := rand.New(rand.NewPCG(1, 2))
	for range 200 {
		rng.Shuffle(len(reps), func(i, j int) { reps[i], reps[j] = reps[j], reps[i] })
		var c snp07.ReportCounter
		total := 0
		for _, r := range reps {
			total += c.Add(r, out)
		}
		// accused: a/1 (pending undelivered, still held), a/4 (false-refusal); did not land: a/2, a/3, b/3 (late over
		// accepted, P3F5-2); other: a/1.
		nl := func(a [32]byte) int { return c.Count(a, snp07.StandingNotLanded) }
		if c.Against(an) != 2 || nl(an) != 3 || c.Against(other) != 0 || nl(other) != 1 || total != 2 {
			t.Fatalf("against %d, not landed %d, other %d/%d, total %d", c.Against(an), nl(an), c.Against(other), nl(other), total)
		}
	}
}

// P3R4-EXT-02 (P3F4-9): a claim tag has exactly three elements.
func TestClaimTagExactlyThree(t *testing.T) {
	r, keys, _, f, b := receiptSetup(t)
	aux := []*snp07v1.ChainHeader{reportFor(t, f, b)}
	parent := &snp07v1.ChainHeader{Chain: string(snp07test.Parent), Header: bytes.Clone(b.Header[:])}
	ev := signedReport(t, &snp07v1.BlockReport{Receipt: r, Parent: parent, Aux: aux},
		map[types.ChainID]string{snp07test.Parent: snp07.ClaimLate}, func(e *nip01.Event) {
			for i, tg := range e.Tags {
				if tg[0] == "claim" {
					e.Tags[i] = append(tg, "qualifier")
				}
			}
		})
	if _, err := snp07.VerifyBlockReport(ev, keys, f.Registry); !errors.Is(err, snp07.ErrReport) || errors.Is(err, snp07.ErrReportClaim) {
		t.Fatal(err)
	}
}

// P3R4-LAT-02 (P3F4-8): a content inside the value budget with lists no valid report holds is refused before any
// entry is read, and Go decodes it once (no re-marshal).
func TestReportContentListCaps(t *testing.T) {
	aux := strings.Repeat(`{"chain":"a"},`, 32760)
	flood := `{"aux":[` + aux[:len(aux)-1] + `]}`
	if len(flood) > snp07.MaxReportContent {
		t.Fatal("flood past 1 MiB")
	}
	// Refused at the list's length: the cost is the strict scan alone, never the 32 760 entries (Go was 59 ms / 42 MB
	// with the re-marshal). Compared with the scan itself, so the bound holds on a loaded host and under -race.
	best := func(f func()) time.Duration {
		d := time.Duration(1 << 62)
		for range 5 {
			start := time.Now()
			f()
			d = min(d, time.Since(start))
		}
		return d
	}
	scan := best(func() { _, _ = strictjson.Parse([]byte(flood)) })
	refuse := best(func() {
		if _, err := snp07.DecodeReportContent(flood); !errors.Is(err, snp07.ErrReport) {
			t.Fatal("32 760 aux headers decoded:", err)
		}
	})
	if refuse > 2*scan+2*time.Millisecond {
		t.Fatalf("a 460 kB list refused in %v, its scan %v", refuse, scan)
	}
	ok := `{"aux":[` + strings.TrimSuffix(strings.Repeat(`{"chain":"a"},`, snp07.MaxReportChains), ",") + `]}`
	if rep, err := snp07.DecodeReportContent(ok); err != nil || len(rep.GetAux()) != snp07.MaxReportChains {
		t.Fatal("255 aux headers:", err)
	}
	br := func(n int) string {
		return `{"template":{"coinbase_branch":[` + strings.TrimSuffix(strings.Repeat(`"`+base64.StdEncoding.EncodeToString(make([]byte, 32))+`",`, n), ",") + `]}}`
	}
	if _, err := snp07.DecodeReportContent(br(snp07.MaxReportBranch)); err != nil {
		t.Fatal("32 hashes:", err)
	}
	if _, err := snp07.DecodeReportContent(br(snp07.MaxReportBranch + 1)); !errors.Is(err, snp07.ErrReport) {
		t.Fatal("33 hashes:", err)
	}
}

// Decoding fills the message as protojson does for every content the strict reader takes.
func TestReportContentLikeProtojson(t *testing.T) {
	r, _, _, f, b := receiptSetup(t)
	sub, _ := snp07.SubmissionBytes(b.Submission)
	rep := &snp07v1.BlockReport{Receipt: r, Parent: &snp07v1.ChainHeader{Chain: string(snp07test.Parent), Header: bytes.Clone(b.Header[:])},
		Aux: []*snp07v1.ChainHeader{reportFor(t, f, b)}, Template: snp07.CheckedTemplateOf(f.Template), Submission: sub}
	ev, err := snp07.NewBlockReportOf(rep, map[types.ChainID]string{snp07test.Parent: snp07.ClaimLate}, time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	got, err := snp07.DecodeReportContent(ev.Content)
	if err != nil || !proto.Equal(got, rep) {
		t.Fatal("round trip:", err)
	}
}

// P3R4-COR-01 (P3F4-5): the authorization header is read by the strict event reader, never by encoding/json.
func TestReadAuthHeader(t *testing.T) {
	now := nowT()
	body := []byte{1, 2, 3}
	signed := func(content string) []byte {
		ev := snp07.AuthEvent(endpoint, snp07v1.Templates_ChainInfo_FullMethodName, body, now)
		ev.Content = content
		if err := ev.Sign(snp07test.Hex(snp07test.Client)); err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(ev)
		return raw
	}
	hdr := func(text []byte) string { return nip98.AuthScheme + base64.StdEncoding.EncodeToString(text) }
	if ev, err := snp07.ReadAuthHeader(hdr(signed(""))); err != nil || ev.PubKey == "" {
		t.Fatal(err)
	}
	for name, h := range map[string]string{
		"Content":   hdr(bytes.Replace(signed("x"), []byte(`"content":"x"`), []byte(`"content":"","Content":"x"`), 1)),
		"twice":     hdr(bytes.Replace(signed("x"), []byte(`"content":"x"`), []byte(`"content":"","content":"x"`), 1)),
		"FF":        hdr(bytes.Replace(signed("�"), []byte("�"), []byte{0xff}, 1)),
		"C0 AF":     hdr(bytes.Replace(signed("/"), []byte(`"content":"/"`), []byte("\"content\":\"\xc0\xaf\""), 1)),
		"unpadded":  nip98.AuthScheme + base64.RawStdEncoding.EncodeToString(unpaddable(signed)),
		"newline":   hdr(signed(""))[:30] + "\n" + hdr(signed(""))[30:],
		"url-safe":  nip98.AuthScheme + urlSafe(signed),
		"scheme":    "nostr " + strings.TrimPrefix(hdr(signed("")), nip98.AuthScheme),
		"empty":     nip98.AuthScheme,
		"too long":  hdr(signed(strings.Repeat("a", nip98.MaxHeader))),
		"not event": hdr([]byte(`[1,2]`)),
	} {
		if _, err := snp07.ReadAuthHeader(h); !errors.Is(err, snp07.ErrAuthHeader) {
			t.Fatal(name, "read:", err)
		}
	}
}

// urlSafe returns a signed text in the URL-safe alphabet, one whose standard base64 holds + or /.
func urlSafe(signed func(string) []byte) string {
	for i := range 1000 {
		if std := base64.StdEncoding.EncodeToString(signed(strings.Repeat("~", i))); strings.ContainsAny(std, "+/") {
			return base64.URLEncoding.EncodeToString(signed(strings.Repeat("~", i)))
		}
	}
	panic("unreachable")
}

// unpaddable returns a signed text whose base64 needs padding.
func unpaddable(signed func(string) []byte) []byte {
	for _, c := range []string{"a", "ab", "abc"} {
		if t := signed(c); len(t)%3 != 0 {
			return t
		}
	}
	panic("unreachable")
}

// Over gRPC, nspd's reader refuses the lenient-only header: auth-invalid, why header (P3F5-8).
func TestAuthHeaderOverGRPC(t *testing.T) {
	now := nowT()
	conn, _ := serve(t, now)
	signed := &snp07v1.ChainInfoRequest{Chains: []string{"flokicoin-regtest"}}
	body, _ := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	ev := snp07.AuthEvent(endpoint, snp07v1.Templates_ChainInfo_FullMethodName, body, now)
	ev.Content = "x"
	if err := ev.Sign(snp07test.Hex(snp07test.Client)); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(ev)
	raw = bytes.Replace(raw, []byte(`"content":"x"`), []byte(`"content":"","Content":"x"`), 1)
	ctx := metadata.AppendToOutgoingContext(context.Background(), snp07.MetadataAuth, nip98.AuthScheme+base64.StdEncoding.EncodeToString(raw))
	err := conn.Invoke(ctx, snp07v1.Templates_ChainInfo_FullMethodName, signed, new(snp07v1.ChainInfoResponse))
	if r, _ := snp07.ParseRefusal(err); r == nil || r.Code != snp07.CodeAuthInvalid || r.Metadata["why"] != snp07.WhyHeader {
		t.Fatal("a case-variant key accepted:", err)
	}
}

func FuzzReadAuthHeader(f *testing.F) {
	f.Add("Nostr eyJpZCI6IiJ9")
	f.Add("Nostr " + base64.StdEncoding.EncodeToString([]byte(`{"kind":1,"content":"","Content":"x"}`)))
	f.Fuzz(func(t *testing.T, h string) {
		ev, err := snp07.ReadAuthHeader(h)
		if err == nil && ev == nil {
			t.Fatal("no event, no error")
		}
	})
}

// P3R4-AUD-02 / ATT-02 (P3F4-2): the token carries the template digest under the NSP's MAC.
func TestTemplateToken(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	keys := func(id byte) ([]byte, bool) { return key, id == 3 }
	digest, err := snp07.TemplateDigestOf(honest(t).Template)
	if err != nil {
		t.Fatal(err)
	}
	input := []byte("nspd-token-v1 input")
	tok, err := snp07.MintToken(3, key, digest, input)
	if err != nil || len(tok) != snp07.TokenSize || len(tok) > 64 {
		t.Fatal(len(tok), err)
	}
	if d, id, err := snp07.OpenToken(tok, keys, input); err != nil || d != digest || id != 3 {
		t.Fatal("open:", err)
	}
	for i := range tok {
		for _, bit := range []byte{1, 0x80} {
			mut := bytes.Clone(tok)
			mut[i] ^= bit
			if _, _, err := snp07.OpenToken(mut, keys, input); err == nil {
				t.Fatalf("byte %d flipped: opened", i)
			}
		}
	}
	if _, _, err := snp07.OpenToken(tok, keys, append(bytes.Clone(input), 0)); !errors.Is(err, snp07.ErrTokenMAC) {
		t.Fatal("another submission:", err)
	}
	if _, _, err := snp07.OpenToken(tok[:63], keys, input); !errors.Is(err, snp07.ErrTokenForm) {
		t.Fatal("63 bytes:", err)
	}
	if _, _, err := snp07.OpenToken(append(bytes.Clone(tok), 0), keys, input); !errors.Is(err, snp07.ErrTokenForm) {
		t.Fatal("65 bytes:", err)
	}
	if _, _, err := snp07.OpenToken(tok, func(byte) ([]byte, bool) { return nil, false }, input); !errors.Is(err, snp07.ErrTokenKey) {
		t.Fatal("unknown key:", err)
	}
	if _, err := snp07.MintToken(1, key[:31], digest, input); !errors.Is(err, snp07.ErrTokenKey) {
		t.Fatal("31-byte key:", err)
	}
	// A digest swapped in under another key id or another template fails the MAC.
	other := bytes.Clone(tok)
	copy(other[2:34], bytes.Repeat([]byte{9}, 32))
	if _, _, err := snp07.OpenToken(other, keys, input); !errors.Is(err, snp07.ErrTokenMAC) {
		t.Fatal("swapped digest:", err)
	}
}

// P3R4-MON-01 (P3F4-4) and MON-02: a held hash is a duplicate whatever its age; a cap outside 31–400 d credits nothing.
func TestCreditHashBeforeHorizon(t *testing.T) {
	const day = 86400
	v := snp07.Version{ID: strings.Repeat("1", 64), CreatedAt: 1, EffectiveAt: 1, Hourly: true, PriceMsat: 3600, MinHours: 1}
	book := snp07.Book{Versions: []snp07.Version{v}}
	p := snp07.Payment{Hash: [32]byte{5}, Msat: 3600, SettledAt: 1_000_000, Version: v.ID}
	out, err := snp07.Credit(snp07.Account{}, p, book, 1_000_000, 31*day)
	if err != nil {
		t.Fatal(err)
	}
	again, err := snp07.Credit(out.Account, p, book, 1_000_000+36*day, 31*day)
	if !errors.Is(err, snp07.ErrDuplicate) || again.Account.CreditSeq != out.Account.CreditSeq {
		t.Fatal("re-delivered past the horizon:", err)
	}
	for _, c := range []uint64{0, 31*day - 1, 400*day + 1, 1 << 63} {
		if _, err := snp07.Credit(snp07.Account{}, p, book, 1_000_000, c); !errors.Is(err, snp07.ErrCapRange) || snp07.ErrorCode(err) != "cap-range" {
			t.Fatal(c, err)
		}
	}
}

// P3R4-COR-07 / PAR-05, UX-L01 / PAR-04: every listed code is emitted, and the job errors have theirs.
func TestErrorCodesP3F4(t *testing.T) {
	for code, err := range map[string]error{"time-roll": snp07.ErrTimeRoll, "delta-parent": snp07.ErrDeltaParent,
		"cap-range": snp07.ErrCapRange, "adjust-body": fmt.Errorf("%w: %w", snp07.ErrAdjustBody, snp07.ErrAdjustDelta)} {
		if got := snp07.ErrorCode(err); got != code {
			t.Fatal(code, got)
		}
	}
}
