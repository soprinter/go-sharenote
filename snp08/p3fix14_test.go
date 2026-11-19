package snp08

import (
	"errors"
	"math/big"
	"math/rand/v2"
	"strconv"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
)

// trialSplit is the packer Rumors had before P3R14-LAT-01, kept as the reference: greedy, each item tried by building
// the part with it and measuring the JSON. It returns the number of items in each part, or nil when one fits nowhere.
func trialSplit(rp Report, maxBytes int) []int {
	rp.Count = len(rp.Workers)
	var items [][][]string
	for i := range rp.Workers {
		items = append(items, workerTags(&rp.Workers[i]))
	}
	for _, f := range rp.Found {
		items = append(items, [][]string{foundTag(f)})
	}
	global := rp.globalTags()
	fits := func(group [][][]string) bool {
		r := nip01.Event{PubKey: bob, CreatedAt: 1, Kind: KindReport, Tags: append([][]string{}, global...)}
		for _, it := range group {
			r.Tags = append(r.Tags, it...)
		}
		r.Tags = append(r.Tags, []string{"part", "99999", "99999"})
		r.ID = evt.ID(&r)
		return evt.RumorSize(&r) <= maxBytes
	}
	if !fits(nil) { // the repeated tags alone do not fit a part
		return nil
	}
	var sizes []int
	var cur [][][]string
	for _, it := range items {
		if next := append(append([][][]string{}, cur...), it); fits(next) {
			cur = next
			continue
		}
		if !fits([][][]string{it}) {
			return nil
		}
		if len(cur) > 0 {
			sizes = append(sizes, len(cur))
		}
		cur = [][][]string{it}
	}
	return append(sizes, len(cur))
}

// itemsIn counts the workers and found blocks of a part.
func itemsIn(r *nip01.Event) int { return evt.Count(r, "worker") + evt.Count(r, "found") }

// P3R14-LAT-01 (GO-SHARENOTE-0002): the linear packer splits exactly as the trial-build packer did — same parts, same
// sizes — for any report and any limit, every part within it and reading back; one item too big for any part is
// ErrReportItemSize in both.
func FuzzReportSplitLinear(f *testing.F) {
	f.Add(uint64(1), uint64(2), 600, uint8(0))
	f.Add(uint64(5), uint64(8), 1500, uint8(1))
	f.Add(uint64(9), uint64(3), 260, uint8(0))
	f.Fuzz(func(t *testing.T, a, b uint64, maxBytes int, scope uint8) {
		sc := []Scope{ScopeOwner, ScopeGuest}[scope%2]
		rp := sampleReport(rand.New(rand.NewPCG(a, b)), sc)
		if maxBytes < 1 || maxBytes > 1<<16 {
			return
		}
		out, err := rp.Rumors(bob, 1, maxBytes)
		cp := rp
		cp.Count = len(cp.Workers)
		whole := evt.RumorSize(func() *nip01.Event { r, _ := cp.Rumors(bob, 1, 0); return &r[0] }())
		if whole <= maxBytes {
			if err != nil || len(out) != 1 {
				t.Fatal("fits whole:", err, len(out))
			}
			return
		}
		want := trialSplit(rp, maxBytes)
		if want == nil {
			if !errors.Is(err, ErrReportItemSize) {
				t.Fatal("an item that fits nowhere:", err)
			}
			return
		}
		if err != nil || len(out) != len(want) {
			t.Fatalf("parts %d, want %d: %v", len(out), len(want), err)
		}
		for i := range out {
			if itemsIn(&out[i]) != want[i] || evt.RumorSize(&out[i]) > maxBytes {
				t.Fatalf("part %d: %d items (want %d), %d bytes", i, itemsIn(&out[i]), want[i], evt.RumorSize(&out[i]))
			}
		}
	})
}

// TagSize adds: a rumor's JSON is its size without tags plus each tag's TagSize and one comma between tags, for tags
// with escapes, non-ASCII text and HTML characters too.
func TestTagSizeAdds(t *testing.T) {
	tags := [][]string{{"e", eID}, {"worker", "a<b>&\"\\\né ", "x"}, {}, {"part", "1", "2"}}
	r := nip01.Event{PubKey: bob, Kind: KindReport, Tags: tags[:0]}
	empty := evt.RumorSize(&r) - 2 // "[]"
	sum := 2 + len(tags) - 1
	for _, tg := range tags {
		sum += evt.TagSize(tg)
	}
	r.Tags = tags
	if got := evt.RumorSize(&r); got != empty+sum {
		t.Fatal(got, empty+sum)
	}
}

// bigReport is an owner report of n workers, each with since and shares tags.
func bigReport(n int) Report {
	rp := Report{Scope: ScopeOwner, E: eID, State: StateMining, Since: 1, Work: WorkUsual, Queue: 1}
	for i := range n {
		rp.Workers = append(rp.Workers, Worker{Name: "rig-" + strconv.Itoa(i), Algorithm: "scrypt-aux", Rate: big.NewInt(int64(i) * 1000),
			LastShare: 1731000000, Since: 1730000000, Shares: &Shares{uint64(i), 1, 2}})
	}
	return rp
}

// Scale (P3R14-LAT-01): splitting is linear — twice the workers allocate less than three times as much, and a split
// costs a bounded multiple of the unsplit build, not one trial build per worker.
func TestReportSplitScale(t *testing.T) {
	if testing.Short() {
		t.Skip("scale")
	}
	allocs := func(n, maxBytes int) float64 {
		rp := bigReport(n)
		return testing.AllocsPerRun(2, func() {
			if _, err := rp.Rumors(bob, 1, maxBytes); err != nil {
				t.Fatal(err)
			}
		})
	}
	n1, n2 := allocs(2000, 65536), allocs(4000, 65536)
	if n2 > 3*n1 {
		t.Fatalf("2000 workers %.0f allocs, 4000 workers %.0f: not linear", n1, n2)
	}
	split, whole := allocs(10000, 65536), allocs(10000, 0)
	if split > 3*whole {
		t.Fatalf("10000 workers split %.0f allocs, unsplit %.0f", split, whole)
	}
}

// P3R14-LAT-02 (GO-SHARENOTE-0015) + the cross-part rules: a rule only the whole report shows — a worker named twice,
// a block found twice — is refused whether the report is split or not.
func TestReportCrossPartRules(t *testing.T) {
	rp := bigReport(40)
	rp.Workers[39].Name = rp.Workers[0].Name
	for _, maxBytes := range []int{0, 1000} {
		if _, err := rp.Rumors(bob, 1, maxBytes); !errors.Is(err, ErrReport) {
			t.Fatalf("maxBytes %d: a worker named twice across parts: %v", maxBytes, err)
		}
	}
	if err := rp.Check(); !errors.Is(err, ErrReport) {
		t.Fatal("Check:", err)
	}
	rp = bigReport(40)
	fb := FoundBlock{Chain: "dogecoin-regtest", Hash: eID, State: BlockAccepted}
	rp.Found = []FoundBlock{fb, fb}
	for _, maxBytes := range []int{0, 1000} {
		if _, err := rp.Rumors(bob, 1, maxBytes); !errors.Is(err, ErrReport) {
			t.Fatalf("maxBytes %d: a block found twice across parts: %v", maxBytes, err)
		}
	}
}

func BenchmarkReportRumors10k(b *testing.B) {
	rp := bigReport(10000)
	for _, maxBytes := range []int{0, 65536} {
		b.Run(strconv.Itoa(maxBytes), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := rp.Rumors(bob, 1, maxBytes); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
