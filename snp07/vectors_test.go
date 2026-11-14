package snp07

import (
	"encoding/hex"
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
	} `json:"job"`
	Note struct {
		Record, Verdict, H string
		IsBlock            bool `json:"is_block"`
	}
	Dropped []struct {
		Case     string
		Check    int
		Template jsonTemplate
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
	terms := Terms{FeePPM: v.FeePPM, PayoutScript: unhex(t, v.PayoutScript)}
	copy(terms.Tip[:], unhex(t, v.Tip))
	return v, terms
}

func TestVectorsChecks(t *testing.T) {
	v, terms := loadVec(t)
	if err := Check(v.Template.proto(t), terms); err != nil {
		t.Fatalf("good template dropped: %v", err)
	}
	if len(v.Dropped) != 5 {
		t.Fatalf("%d dropped templates", len(v.Dropped))
	}
	for _, d := range v.Dropped {
		if got := CheckOf(Check(d.Template.proto(t), terms)); got != d.Check {
			t.Errorf("%s: failed check %d, want %d", d.Case, got, d.Check)
		}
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
}
