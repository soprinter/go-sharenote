package snp07

import (
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	"github.com/soprinter/go-sharenote/v3/internal/vectors"
	"github.com/soprinter/go-sharenote/v3/snp01"
	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
)

type jsonTemplate struct {
	ID             string   `json:"id"`
	Announcement   string   `json:"announcement"`
	Height         uint64   `json:"height"`
	Version        int32    `json:"version"`
	PrevBlock      string   `json:"prev_block"`
	Time           uint32   `json:"time"`
	Bits           uint32   `json:"bits"`
	VersionMask    uint32   `json:"version_mask"`
	Clean          bool     `json:"clean"`
	CoinbaseHead   string   `json:"coinbase_head"`
	CoinbaseMiddle string   `json:"coinbase_middle"`
	CoinbaseTail   string   `json:"coinbase_tail"`
	ExtranonceSize uint32   `json:"extranonce_size"`
	CoinbaseBranch []string `json:"coinbase_branch"`
	TreeSize       uint32   `json:"tree_size"`
	MerkleNonce    uint32   `json:"merkle_nonce"`
	Slot           uint32   `json:"slot"`
	AuxBranch      []string `json:"aux_branch"`
}

func (j jsonTemplate) proto(t testing.TB) *snp07v1.Template {
	hs := func(ss []string) [][]byte {
		out := make([][]byte, len(ss))
		for i, s := range ss {
			out[i] = unhex(t, s)
		}
		return out
	}
	return &snp07v1.Template{Id: j.ID, Announcement: j.Announcement, Height: j.Height, Version: j.Version,
		PrevBlock: unhex(t, j.PrevBlock), Time: j.Time, Bits: j.Bits, VersionMask: j.VersionMask, Clean: j.Clean,
		CoinbaseHead: unhex(t, j.CoinbaseHead), CoinbaseMiddle: unhex(t, j.CoinbaseMiddle), CoinbaseTail: unhex(t, j.CoinbaseTail),
		ExtranonceSize: j.ExtranonceSize, CoinbaseBranch: hs(j.CoinbaseBranch), TreeSize: j.TreeSize,
		MerkleNonce: j.MerkleNonce, Slot: j.Slot, AuxBranch: hs(j.AuxBranch)}
}

type vecFile struct {
	FeePPM       uint64       `json:"announcement_fee_ppm"`
	PayoutScript string       `json:"payout_script"`
	NSPScript    string       `json:"nsp_script"`
	Tip          string       `json:"tip"`
	Template     jsonTemplate `json:"template"`
	Job          struct {
		Identity, ZBit, Binding, Algorithm       string
		ZChainHash                               string `json:"zchain_hash"`
		AuxRoot                                  string `json:"aux_root"`
		Commitment, Extranonce, Coinbase, Header string
		MerkleRoot                               string `json:"merkle_root"`
		ShareTarget                              string `json:"share_target"`
	} `json:"job"`
	ShareTargets []struct {
		Case        string
		Bits        uint32
		ZBit        string
		ShareTarget string `json:"share_target"`
		BlockTarget string `json:"block_target"`
	} `json:"share_targets"`
	Headers []struct {
		Case                 string
		Bits                 uint32
		ZBit, H              string
		Share, Block, Submit bool
	}
	Note struct {
		Record, Verdict, H string
		IsBlock            bool `json:"is_block"`
	}
	Dropped []struct {
		Case     string
		Check    int
		Template jsonTemplate
	}
	Accepted string `json:"accepted_announcement"`
	Versions []struct {
		Case     string
		Accepted string
		FeePPM   uint64 `json:"fee_ppm"`
		Template jsonTemplate
		Check    *int
	}
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func loadVec(t testing.TB) (vecFile, Terms) {
	var v vecFile
	vectors.Load(t, "snp07.json", &v)
	terms := Terms{Announcement: v.Accepted, FeePPM: v.FeePPM, PayoutScript: unhex(t, v.PayoutScript)}
	copy(terms.Tip[:], unhex(t, v.Tip))
	return v, terms
}

func TestVectorsChecks(t *testing.T) {
	v, terms := loadVec(t)
	if err := Check(v.Template.proto(t), terms); err != nil {
		t.Fatalf("good template dropped: %v", err)
	}
	if len(v.Dropped) != 11 {
		t.Fatalf("%d dropped templates", len(v.Dropped))
	}
	for _, d := range v.Dropped {
		if got := CheckOf(Check(d.Template.proto(t), terms)); got != d.Check {
			t.Errorf("%s: failed check %d, want %d", d.Case, got, d.Check)
		}
	}
}

// TestR4C10AcceptedVersion: client check 3 is against the version the client accepted for the stream — a template
// naming an older or not yet accepted version is dropped whatever it pays, and the accepted one's fee bounds the NSP
// output (SNP-07 §Client checks).
func TestR4C10AcceptedVersion(t *testing.T) {
	v, base := loadVec(t)
	if len(v.Versions) != 9 {
		t.Fatalf("%d version cases", len(v.Versions))
	}
	for _, c := range v.Versions {
		terms := base
		terms.Announcement, terms.FeePPM = c.Accepted, c.FeePPM
		want := 0
		if c.Check != nil {
			want = *c.Check
		}
		err := Check(c.Template.proto(t), terms)
		if got := CheckOf(err); got != want {
			t.Errorf("%s: check %d (%v), want %d", c.Case, got, err, want)
		}
		if want == 3 && c.Template.Announcement != c.Accepted && !errors.Is(err, ErrVersion) {
			t.Errorf("%s: %v, want ErrVersion", c.Case, err)
		}
	}
	// no version accepted: every template is dropped
	if got := CheckOf(Check(v.Template.proto(t), Terms{FeePPM: v.FeePPM, PayoutScript: base.PayoutScript, Tip: base.Tip})); got != 3 {
		t.Fatalf("no accepted version: check %d", got)
	}
}

// TestR4A08BitsWithNoTarget: a template whose bits encode no target fails client check 1 with ErrBitsTarget, so it
// never reaches ShareTarget or ClassifyHeader.
func TestR4A08BitsWithNoTarget(t *testing.T) {
	v, terms := loadVec(t)
	n := 0
	for _, d := range v.Dropped {
		if d.Check != 1 {
			continue
		}
		n++
		if err := Check(d.Template.proto(t), terms); !errors.Is(err, ErrBitsTarget) || CheckOf(err) != 1 {
			t.Errorf("%s: %v", d.Case, err)
		}
		if _, err := ShareTarget(snp01.MustParseZBit("8z00"), d.Template.Bits); !errors.Is(err, ErrBitsTarget) {
			t.Errorf("%s: ShareTarget %v", d.Case, err)
		}
	}
	if n != 5 {
		t.Fatalf("%d bits cases", n)
	}
}

func TestVectorsJob(t *testing.T) {
	v, _ := loadVec(t)
	tpl, err := FromProto(v.Template.proto(t))
	if err != nil {
		t.Fatal(err)
	}
	j := v.Job
	rec := snp01.Record{Algorithm: j.Algorithm, ZBit: snp01.MustParseZBit(j.ZBit), Binding: unhex(t, j.Binding)}
	copy(rec.Identity[:], unhex(t, j.Identity))
	job, err := NewJob(&tpl, rec)
	if err != nil {
		t.Fatal(err)
	}
	eq := func(name string, got []byte, want string) {
		if hex.EncodeToString(got) != want {
			t.Errorf("%s: %x, want %s", name, got, want)
		}
	}
	eq("zchain_hash", job.ZChainHash[:], j.ZChainHash)
	eq("aux_root", job.AuxRoot[:], j.AuxRoot)
	eq("commitment", job.Commitment[:], j.Commitment)
	cb, err := job.Coinbase(unhex(t, j.Extranonce))
	if err != nil {
		t.Fatal(err)
	}
	eq("coinbase", cb, j.Coinbase)
	mr := job.MerkleRoot(cb)
	eq("merkle_root", mr[:], j.MerkleRoot)
	want := unhex(t, j.Header)
	nonce := uint32(want[76]) | uint32(want[77])<<8 | uint32(want[78])<<16 | uint32(want[79])<<24
	hdr, err := job.Header(mr, tpl.Version, nonce)
	if err != nil {
		t.Fatal(err)
	}
	eq("header", hdr[:], j.Header)
	note, err := job.Note(cb, hdr)
	if err != nil {
		t.Fatal(err)
	}
	eq("note", note, v.Note.Record)
	n, err := snp01.Verify(note)
	if err != nil || v.Note.Verdict != "ATTRIBUTED" || hex.EncodeToString(n.H[:]) != v.Note.H {
		t.Fatalf("note: %v %x", err, n.H)
	}
	if snp02.IsBlock(n.H, tpl.Bits) != v.Note.IsBlock {
		t.Fatal("is_block")
	}
	if _, err := CheckSubmission(note, tpl.Bits); (err == nil) != v.Note.IsBlock {
		t.Fatal(err)
	}
	if st, err := job.ShareTarget(); err != nil || fmt.Sprintf("%064x", st) != j.ShareTarget {
		t.Fatalf("share target %x %v, want %s", st, err, j.ShareTarget)
	}
}

// TestR3A16ShareTargetsAndHeaders: a job's share target is the easier of T(z) and the parent target of bits, and a
// client submits every header that clears bits, a block that is no share included (SNP-07 §Blocks).
func TestR3A16ShareTargetsAndHeaders(t *testing.T) {
	v, _ := loadVec(t)
	if len(v.ShareTargets) == 0 || len(v.Headers) == 0 {
		t.Fatal("no share_targets or headers")
	}
	for _, c := range v.ShareTargets {
		st, err := ShareTarget(snp01.MustParseZBit(c.ZBit), c.Bits)
		if err != nil || fmt.Sprintf("%064x", st) != c.ShareTarget || fmt.Sprintf("%064x", snp02.CompactTarget(c.Bits)) != c.BlockTarget {
			t.Errorf("%s: %x %v, want %s", c.Case, st, err, c.ShareTarget)
		}
	}
	for _, c := range v.Headers {
		var h [32]byte
		copy(h[:], unhex(t, c.H))
		o, err := ClassifyHeader(&h, snp01.MustParseZBit(c.ZBit), c.Bits)
		if err != nil || o.Share != c.Share || o.Block != c.Block || o.Submit() != c.Submit {
			t.Errorf("%s: %+v %v, want share %v block %v submit %v", c.Case, o, err, c.Share, c.Block, c.Submit)
		}
	}
	if _, err := ShareTarget(snp01.MustParseZBit("8z00"), 0); !errors.Is(err, ErrBitsTarget) {
		t.Fatal(err)
	}
	if _, err := ClassifyHeader(&[32]byte{}, snp01.ZBit{}, 0x207fffff); err == nil {
		t.Fatal("a Z-bit out of range")
	}
}

// TestR5D12OutputSumAndFeeBound: client check 3 drops a template whose outputs sum past 2^64 - 1 (ErrValue) and any
// template checked under a fee above 10^6 ppm (ErrFeeTerms), as in sharenotejs and sharenotelib (SNP-07 check 3).
func TestR5D12OutputSumAndFeeBound(t *testing.T) {
	v, base := loadVec(t)
	n := 0
	for _, d := range v.Dropped {
		if d.Case == "outputs summing past 2^64 - 1, all to the client" {
			n++
			if err := Check(d.Template.proto(t), base); CheckOf(err) != 3 || !errors.Is(err, ErrValue) {
				t.Errorf("%s: %v, want check 3 ErrValue", d.Case, err)
			}
		}
	}
	for _, c := range v.Versions {
		if c.FeePPM > 1_000_000 {
			n++
			terms := base
			terms.Announcement, terms.FeePPM = c.Accepted, c.FeePPM
			if err := Check(c.Template.proto(t), terms); CheckOf(err) != 3 || !errors.Is(err, ErrFeeTerms) {
				t.Errorf("%s: %v, want check 3 ErrFeeTerms", c.Case, err)
			}
		}
	}
	if n != 3 {
		t.Fatalf("%d R5-D-12 cases, want 3", n)
	}
}
