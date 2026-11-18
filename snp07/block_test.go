package snp07_test

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"testing"

	"github.com/soprinter/go-sharenote/v3/snp01"
	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07test"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"google.golang.org/protobuf/proto"
)

// remined returns m with its header re-mined over its coinbase and branch at the template's version, time and prev.
func remined(t *snp07.Template, m *snp07v1.BlockSubmission) *snp07v1.BlockSubmission {
	br := snp02.Branch{}
	for _, h := range m.CoinbaseBranch {
		br = append(br, h...)
	}
	root := br.Root(merkle(m.Coinbase), 0)
	for n := uint32(0); ; n++ {
		h := snp02.NewHeader(t.Version, t.PrevBlock, root, t.Time, t.Bits, n)
		pw, _ := snp02.ParentHash(snp07test.Algorithm, &h)
		if snp02.IsBlock(pw, t.Bits) {
			m.Header = bytes.Clone(h[:])
			return m
		}
	}
}

func TestCheckBlockHonest(t *testing.T) {
	f := honest(t)
	b := f.Mine()
	bc, r := snp07.CheckBlock(f.Template, f.Registry, snp07test.Algorithm, b.Submission)
	if r != nil || len(bc.Submit()) != 2 || bc.PoW != b.PoW {
		t.Fatalf("%v %+v", r, bc)
	}
	// The client's view agrees with the NSP's: the same chains cleared.
	_, cleared, err := f.Template.Cleared(f.Registry, snp07test.Algorithm, &b.Header)
	if err != nil || len(cleared) != 2 || cleared[0].Block != bc.Chains[0].Block || cleared[1].Block != bc.Chains[1].Block {
		t.Fatal("client and NSP disagree on the cleared chains", err)
	}
	// A block need not be a share: the note of a header that clears bits but not T(z) is still submitted.
	rec := snp07test.Record()
	rec.ZBit = snp01.ZBit{Z: 255}
	j, _ := snp07.NewJob(f.Template, rec)
	cb, _ := j.Coinbase(make([]byte, 8))
	m := remined(f.Template, j.Submission(snp07test.Group, cb, b.Header))
	if _, r := snp07.CheckBlock(f.Template, f.Registry, snp07test.Algorithm, m); r != nil {
		t.Fatal("a block that is no share refused:", r)
	}
}

// TestCheckBlockCoinbaseBytes: a client that changes any byte of the coinbase other than the aux root and the
// extra-nonce — a fee stripped, a payee changed, an output added — and re-mines is refused coinbase-mismatch (or,
// for the commitment's tree fields, block-malformed never accepted), always signable.
func TestCheckBlockCoinbaseBytes(t *testing.T) {
	f := honest(t)
	tpl := f.Template
	b := f.Mine()
	ca := len(tpl.CoinbaseHead)
	ea := ca + snp02.CommitmentSize + len(tpl.CoinbaseMiddle)
	r := rand.New(rand.NewPCG(3, 4))
	for i := 0; i < len(b.Coinbase); i++ {
		free := (i >= ca+4 && i < ca+36) || (i >= ea && i < ea+tpl.ExtranonceSize)
		if !free && r.IntN(3) != 0 {
			continue // a third of the fixed bytes, each run
		}
		m := proto.Clone(b.Submission).(*snp07v1.BlockSubmission)
		m.Coinbase = bytes.Clone(m.Coinbase)
		m.Coinbase[i] ^= 0x5a
		bc, ref := snp07.CheckBlock(tpl, f.Registry, snp07test.Algorithm, remined(tpl, m))
		switch {
		case free && i >= ea:
			if ref != nil {
				t.Fatalf("extra-nonce byte %d refused: %v", i, ref)
			}
		case free: // the aux root: the parent goes on, the aux chain is refused
			if ref != nil || bc.Chains[1].Reason != snp07.ReasonAuxRootMismatch {
				t.Fatalf("root byte %d: %v %+v", i, ref, bc.Chains)
			}
		default:
			if ref == nil || ref.Code != snp07.CodeCoinbaseMismatch || !ref.Signable() {
				t.Fatalf("byte %d accepted or refused wrongly: %v", i, ref)
			}
		}
	}
}

// TestCheckBlockReuse: a token or a submission of one template is no proof for another.
func TestCheckBlockReuse(t *testing.T) {
	f := honest(t)
	b := f.Mine()
	other := snp07test.TemplateFromJSON(snp07test.TemplateToJSON(f.Template))
	other.ID, other.Token = []byte("tpl-0002"), []byte("token-0002")
	if _, r := snp07.CheckBlock(other, f.Registry, snp07test.Algorithm, b.Submission); r == nil || r.Code != snp07.CodeTemplateUnknown || r.Signable() {
		t.Fatal("a submission of another template accepted:", r)
	}
	m := proto.Clone(b.Submission).(*snp07v1.BlockSubmission)
	m.TemplateId, m.Token = other.ID, f.Template.Token
	if _, r := snp07.CheckBlock(other, f.Registry, snp07test.Algorithm, m); r == nil || r.Code != snp07.CodeTemplateUnknown {
		t.Fatal("another template's token reused:", r)
	}
	if r := snp07.CheckSubmissionSize(snp07.MaxSubmission); r != nil {
		t.Fatal("64 KiB refused")
	}
	if r := snp07.CheckSubmissionSize(snp07.MaxSubmission + 1); r == nil || r.Signable() {
		t.Fatal("64 KiB + 1 accepted or signable")
	}
}

func TestSubmissionDigest(t *testing.T) {
	f := honest(t)
	b := f.Mine()
	d1, _ := snp07.SubmissionDigest(b.Submission)
	m := proto.Clone(b.Submission).(*snp07v1.BlockSubmission)
	d2, _ := snp07.SubmissionDigest(m)
	m.Handle = []byte("other")
	d3, _ := snp07.SubmissionDigest(m)
	if d1 != d2 || d1 == d3 {
		t.Fatal("submission digest")
	}
}

// FuzzCheckBlock: CheckBlock never panics on any submission, and accepts nothing whose header does not clear.
func FuzzCheckBlock(f *testing.F) {
	fx := snp07test.New(snp07test.Default)
	b := fx.Mine()
	seed, _ := proto.Marshal(b.Submission)
	f.Add(seed)
	f.Add(seed[:40])
	f.Fuzz(func(t *testing.T, raw []byte) {
		var m snp07v1.BlockSubmission
		if proto.Unmarshal(raw, &m) != nil {
			return
		}
		bc, r := snp07.CheckBlock(fx.Template, fx.Registry, snp07test.Algorithm, &m)
		if r == nil && len(bc.Chains) == 0 {
			t.Fatal("accepted with no chain cleared")
		}
		if r != nil && r.Signable() && len(bc.Chains) == 0 {
			t.Fatal("signable refusal before the proof of work")
		}
	})
}

func TestJob(t *testing.T) {
	f := honest(t)
	j, err := snp07.NewJob(f.Template, snp07test.Record())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.HeaderAt([32]byte{}, f.Template.Version|0x40000000, f.Template.Time, 0); !errors.Is(err, snp07.ErrVersionMask) {
		t.Fatal("version outside the mask:", err)
	}
	if _, err := j.HeaderAt([32]byte{}, f.Template.Version, f.Template.Time+601, 0); !errors.Is(err, snp07.ErrTimeRoll) {
		t.Fatal("time + 601:", err)
	}
	if _, err := j.HeaderAt([32]byte{}, f.Template.Version, f.Template.Time+600, 0); err != nil {
		t.Fatal("time + 600:", err)
	}
	// An extra-nonce holding the whole marker is the miner's to skip.
	if _, err := j.Coinbase([]byte{0xfa, 0xbe, 0x6d, 0x6d, 0, 0, 0, 0}); !errors.Is(err, snp07.ErrExtranonceMarker) {
		t.Fatal("marker extra-nonce:", err)
	}
	b := f.Mine()
	n, err := snp01.Verify(mustNote(t, b))
	if err != nil || !snp02.IsBlock(n.H, f.Template.Bits) {
		t.Fatal("the merged note does not verify under SNP-02:", err)
	}
}

func mustNote(t *testing.T, b *snp07test.Block) []byte {
	raw, err := b.Job.Note(b.Coinbase, b.Header)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
