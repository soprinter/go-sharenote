package snp01

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/vectors"
)

type vecFile struct {
	Scale struct {
		S0, S50, S99 uint64
		Table        string `json:"sha256_of_table"`
	}
	ZBits []struct {
		ZBit, Target, Weight string
	} `json:"zbits"`
	Readback []struct{ Target, ZBit string }
	Adding   []struct {
		Notes        []string
		Weight, ZBit string
	}
	Records []struct {
		Case, Record, Verdict, Section string
	}
	WorkedExample struct{ Record, H, Target, Verdict string } `json:"worked_example"`
	Events        []struct {
		Case    string
		Event   nip01.Event
		Verdict string
	}
	Split []struct {
		Reward int64
		Notes  []string
		Shares []int64
	}
	OneAlgorithm []struct {
		Case, Algorithm string
		Notes           []string
		Weight, Error   *string
	} `json:"one_algorithm"`
}

func load(t *testing.T) vecFile {
	var v vecFile
	vectors.Load(t, "snp01.json", &v)
	return v
}

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVectorsScale(t *testing.T) {
	v := load(t)
	if Scale(0) != v.Scale.S0 || Scale(50) != v.Scale.S50 || Scale(99) != v.Scale.S99 {
		t.Fatalf("checkpoints: %d %d %d", Scale(0), Scale(50), Scale(99))
	}
	parts := make([]string, 100)
	for i := range parts {
		parts[i] = fmt.Sprint(Scale(i))
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, ",")))
	if hex.EncodeToString(sum[:]) != v.Scale.Table {
		t.Fatalf("table hash %x", sum)
	}
}

func TestVectorsZBits(t *testing.T) {
	for _, c := range load(t).ZBits {
		z, err := ParseZBit(c.ZBit)
		if err != nil {
			t.Fatal(c.ZBit, err)
		}
		if got := fmt.Sprintf("%064x", z.Target()); got != c.Target {
			t.Errorf("%s target %s want %s", c.ZBit, got, c.Target)
		}
		if got := z.Weight().String(); got != c.Weight {
			t.Errorf("%s weight %s want %s", c.ZBit, got, c.Weight)
		}
		if back, _ := FromTarget(z.Target()); z.Z <= 247 && back != z { // exact reversal holds for z ≤ 247
			t.Errorf("%s reads back as %s", c.ZBit, back)
		}
	}
}

func TestVectorsReadback(t *testing.T) {
	for _, c := range load(t).Readback {
		tg, _ := new(big.Int).SetString(c.Target, 16)
		z, err := FromTarget(tg)
		if err != nil || z.String() != c.ZBit {
			t.Errorf("target %s: %v %v want %s", c.Target, z, err, c.ZBit)
		}
	}
}

func TestVectorsAdding(t *testing.T) {
	for _, c := range load(t).Adding {
		sum := new(big.Int)
		for _, s := range c.Notes {
			sum.Add(sum, MustParseZBit(s).Weight())
		}
		z, err := FromWeight(sum)
		if sum.String() != c.Weight || err != nil || z.String() != c.ZBit {
			t.Errorf("%v: %s %v %v, want %s %s", c.Notes, sum, z, err, c.Weight, c.ZBit)
		}
	}
}

func TestVectorsRecords(t *testing.T) {
	for _, c := range load(t).Records {
		_, err := Verify(mustHex(t, c.Record))
		if got := VerdictOf(err).String(); got != c.Verdict {
			t.Errorf("%s: %s (%v), want %s", c.Case, got, err, c.Verdict)
		}
		// The check named by the vector is the one that decided.
		var want int
		if n, ok := strings.CutPrefix(c.Section, "Verification check "); ok {
			var aerr error
			if want, aerr = strconv.Atoi(n); aerr != nil {
				t.Fatalf("%s: section %q names no check number", c.Case, c.Section)
			}
		}
		if e, ok := err.(*Error); want != 0 && (!ok || e.Check != want) {
			t.Errorf("%s: decided by %v, want check %d", c.Case, err, want)
		}
	}
}

func TestVectorsWorkedExample(t *testing.T) {
	w := load(t).WorkedExample
	n, err := Verify(mustHex(t, w.Record))
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(n.H[:]) != w.H || fmt.Sprintf("%064x", n.ZBit.Target()) != w.Target {
		t.Fatalf("H %x target %x", n.H, n.ZBit.Target())
	}
	if n.ZBit.String() != "20z00" || n.Algorithm != AlgSHA256D || len(n.Binding) != 0 {
		t.Fatalf("fields %+v", n.Record)
	}
	// Re-encoding the parsed record gives the same bytes.
	b, err := n.MarshalBinary()
	if err != nil || hex.EncodeToString(b) != w.Record {
		t.Fatalf("re-encode %x %v", b, err)
	}
}

func TestVectorsEvents(t *testing.T) {
	for _, c := range load(t).Events {
		ev := c.Event
		_, err := AcceptEvent(&ev)
		if got := VerdictOf(err).String(); got != c.Verdict {
			t.Errorf("%s: %s (%v), want %s", c.Case, got, err, c.Verdict)
		}
	}
	// The builder reproduces the valid event exactly.
	valid := load(t).Events[0].Event
	ev, err := NoteEvent(mustHex(t, valid.Content), valid.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(ev, valid) {
		t.Fatalf("built %+v\nwant  %+v", ev, valid)
	}
}

func TestVectorsSplit(t *testing.T) {
	for _, c := range load(t).Split {
		rs := make([]Recipient, len(c.Notes))
		for i, s := range c.Notes {
			rs[i] = Recipient{Weight: MustParseZBit(s).Weight(), MinH: [32]byte{byte(i)}}
		}
		got, err := Split(big.NewInt(c.Reward), rs)
		if err != nil {
			t.Fatal(err)
		}
		for i := range got {
			if got[i].Int64() != c.Shares[i] {
				t.Fatalf("shares %v want %v", got, c.Shares)
			}
		}
	}
}

// TestR3A14OneAlgorithm: notes summed in a Tally of the first note's algorithm; a note in another algorithm is
// ErrMixedAlgorithms, never left out, and each proof counts once (SNP-01 §Adding notes).
func TestR3A14OneAlgorithm(t *testing.T) {
	v := load(t)
	if len(v.OneAlgorithm) == 0 {
		t.Fatal("no one_algorithm cases")
	}
	for _, c := range v.OneAlgorithm {
		var tl *Tally
		var err error
		for _, r := range c.Notes {
			n, verr := Verify(mustHex(t, r))
			if verr != nil {
				t.Fatal(c.Case, verr)
			}
			if tl == nil {
				tl = NewTally(n.Algorithm)
			}
			if _, err = tl.Add(&n); err != nil {
				break
			}
		}
		switch {
		case tl.Algorithm() != c.Algorithm:
			t.Errorf("%s: algorithm %s", c.Case, tl.Algorithm())
		case c.Error != nil && (*c.Error != "mixed-algorithms" || !errors.Is(err, ErrMixedAlgorithms)):
			t.Errorf("%s: %v, want %s", c.Case, err, *c.Error)
		case c.Error == nil && (err != nil || tl.Weight().String() != *c.Weight):
			t.Errorf("%s: %v %v, want %s", c.Case, err, tl.Weight(), *c.Weight)
		}
	}
}
