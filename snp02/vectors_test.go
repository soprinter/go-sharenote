package snp02

import (
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/soprinter/go-sharenote/v2/internal/vectors"
	"github.com/soprinter/go-sharenote/v2/snp01"
)

type mergedFile struct {
	Vectors []struct {
		Algorithm, Record string
		ZChainHash        string `json:"zchain_hash"`
		Slot              uint32
		AuxRoot           string `json:"aux_root"`
		H, Verdict        string
		Size              int
		Rejects           []struct{ Case, Check, Verdict, Record string }
	}
	Skip struct{ Case, Record, Verdict string }
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVectorsMerged(t *testing.T) {
	var v mergedFile
	vectors.Load(t, "snp02-merged.json", &v)
	if len(v.Vectors) != 2 {
		t.Fatalf("%d vectors", len(v.Vectors))
	}
	for _, c := range v.Vectors {
		raw := unhex(t, c.Record)
		n, err := snp01.Verify(raw)
		if err != nil || c.Verdict != "ATTRIBUTED" {
			t.Fatalf("%s: %v", c.Algorithm, err)
		}
		if len(raw) != c.Size || n.Algorithm != c.Algorithm || hex.EncodeToString(n.H[:]) != c.H {
			t.Fatalf("%s: size %d H %x", c.Algorithm, len(raw), n.H)
		}
		zh, err := ZChainHash(n.Record)
		if err != nil || hex.EncodeToString(zh[:]) != c.ZChainHash {
			t.Fatalf("%s: z-chain hash %x", c.Algorithm, zh)
		}
		p, err := UnpackProof(n.Nonce)
		if err != nil {
			t.Fatal(err)
		}
		if p.AuxMask != c.Slot || Slot(1, p.AuxBranch.Len()) != c.Slot {
			t.Fatalf("%s: slot %d", c.Algorithm, p.AuxMask)
		}
		if root := p.AuxBranch.Root(zh, p.AuxMask); hex.EncodeToString(root[:]) != c.AuxRoot {
			t.Fatalf("%s: aux root %x", c.Algorithm, root)
		}
		// The proof re-packs to the same bytes, and the note rebuilds from its parts.
		again, err := BuildNote(n.Record, &p)
		if err != nil || string(again) != string(raw) {
			t.Fatalf("%s: rebuild %v", c.Algorithm, err)
		}
		for _, r := range c.Rejects {
			_, err := snp01.Verify(unhex(t, r.Record))
			if snp01.VerdictOf(err) != snp01.Reject {
				t.Errorf("%s / %s: %v", c.Algorithm, r.Case, err)
			}
			if got := fmt.Sprintf("5.%d", StepOf(err)); got != r.Check {
				t.Errorf("%s / %s: failed step %s (%v), want %s", c.Algorithm, r.Case, got, err, r.Check)
			}
		}
	}
	_, err := snp01.Verify(unhex(t, v.Skip.Record))
	if snp01.VerdictOf(err).String() != v.Skip.Verdict {
		t.Fatalf("skip: %v", err)
	}
}
