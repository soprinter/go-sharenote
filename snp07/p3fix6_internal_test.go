package snp07

import (
	"testing"

	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v3/types/typesv1"
	"google.golang.org/protobuf/proto"
)

// junkSubmission is P3R6-LAT-01's in-bound junk: 255 AuxCommits of 1-byte fields, each with 30 empty branch hashes,
// under an unknown token — canonical, inside every step-1 bound, ≈ 20 KiB.
func junkSubmission(t testing.TB) []byte {
	t.Helper()
	m := &snp07v1.BlockSubmission{TemplateId: []byte{1}, Group: "g", Token: []byte{2}, Announcement: "a", Header: []byte{3},
		Coinbase: []byte{4}, Handle: []byte{5}, ZchainLeaf: []byte{6}}
	for range MaxSubmissionAux {
		a := &snp07v1.AuxCommit{Chain: "a", Scheme: typesv1.MergeScheme_MERGE_SCHEME_AUXPOW, Slot: 1, Height: 1, Header: []byte{1},
			Coinbase: []byte{1}, Handle: []byte{1}}
		for range MaxSubmissionBranch {
			a.CoinbaseBranch = append(a.CoinbaseBranch, []byte{})
		}
		m.Aux = append(m.Aux, a)
	}
	raw, err := Canonical(m)
	if err != nil {
		t.Fatal(err)
	}
	if !CanonicalSubmissionWire(raw) || len(raw) < 20_000 {
		t.Fatalf("junk not in bounds: %d bytes", len(raw))
	}
	return raw
}

// P3R6-LAT-01 (P3F6-5): step 2 runs on the wire head inside the codec, before proto.Unmarshal — a submission Admit
// refuses is never parsed: the message stays empty, and the steps-1/2 pass allocates nothing.
func TestAdmitBeforeUnmarshal(t *testing.T) {
	raw := junkSubmission(t)
	unknown := NewRefusal(CodeTemplateUnknown, "no such template")
	calls := 0
	v := &Verifier{Admit: func(h SubmissionHead) *Refusal {
		calls++
		if string(h.Token) != "\x02" || string(h.TemplateID) != "\x01" || string(h.Group) != "g" || string(h.Announcement) != "a" || h.Aux != MaxSubmissionAux {
			t.Fatalf("head %+v", h)
		}
		return unknown
	}}
	var sub snp07v1.BlockSubmission
	if r := v.admitSubmission(raw, &sub); r != unknown || calls != 1 || proto.Size(&sub) != 0 {
		t.Fatalf("refusal %v, calls %d, parsed %d bytes", r, calls, proto.Size(&sub))
	}
	if a := testing.AllocsPerRun(50, func() { _ = v.admitSubmission(raw, &sub) }); a != 0 {
		t.Fatalf("steps 1-2 on refused junk: %v allocs", a)
	}
	// The codec keeps the refusal for the interceptor (no second scan, P3R6-LAT-02); the message stays empty.
	c := serverCodec{v}
	var m snp07v1.BlockSubmission
	if err := c.Unmarshal(raw, &m); err != nil || proto.Size(&m) != 0 {
		t.Fatal(err)
	}
	got, _ := v.digests.LoadAndDelete(&m)
	if rec, ok := got.(received); !ok || rec.refusal != unknown || len(rec.raw) != len(raw) {
		t.Fatalf("stored %#v", got)
	}
	// Admitted: parsed once.
	v.Admit = func(SubmissionHead) *Refusal { return nil }
	if r := v.admitSubmission(raw, &sub); r != nil || len(sub.GetAux()) != MaxSubmissionAux {
		t.Fatal(r)
	}
}

// BenchmarkAdmitJunk is the keyless-junk cost P3R6-LAT-01 measured at 1.29 ms / 2 576 allocs per submission.
func BenchmarkAdmitJunk(b *testing.B) {
	raw := junkSubmission(b)
	unknown := NewRefusal(CodeTemplateUnknown, "no such template")
	v := &Verifier{Admit: func(SubmissionHead) *Refusal { return unknown }}
	var sub snp07v1.BlockSubmission
	b.ReportAllocs()
	b.SetBytes(int64(len(raw)))
	for b.Loop() {
		_ = v.admitSubmission(raw, &sub)
	}
}
