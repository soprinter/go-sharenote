package snp01

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"testing"

	"github.com/nbd-wtf/go-nostr"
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
		Event   nostr.Event
		Verdict string
	}
	Split []struct {
		Reward int64
		Notes  []string
		Shares []int64
	}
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
	if ev.ID != valid.ID || ev.String() != valid.String() {
		t.Fatalf("built %s\nwant  %s", ev, valid)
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
