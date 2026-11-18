package snp07

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sync"
	"testing"

	"github.com/soprinter/go-sharenote/v3/snp01"
	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"google.golang.org/protobuf/proto"
)

// Attack and misuse cases of plan-nspd §17 (ErrMarkerEdge, Proto reuse).

var edgeRecord = snp01.Record{Algorithm: snp02.AlgSHA256DAux, Identity: [32]byte{0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98}, ZBit: snp01.ZBit{Z: 1}}

// TestMarkerEdgeBothSidesAndAcross: a template with a partial marker on both sides of the extra-nonce is refused
// (one side is enough); every way an extra-nonce of the template's size could complete a marker across its left edge,
// its right edge, or inside it is either refused by Check (edges) or by Coinbase (inside) — never mined.
func TestMarkerEdgeBothSidesAndAcross(t *testing.T) {
	base, terms := good(t)
	nonce := func(b2, b3 byte) uint32 { return binary.LittleEndian.Uint32([]byte{3, 0, b2, b3}) }
	for k := 1; k < 4; k++ {
		for j := 1; j < 4; j++ {
			// k marker bytes end the left side, the last j marker bytes start the right side.
			left := snp02.Marker[:k]
			var mid byte
			var n uint32 = 3
			switch k {
			case 1:
				mid = left[0]
			case 2:
				n, mid = nonce(0, left[0]), left[1]
			case 3:
				n, mid = nonce(left[0], left[1]), left[2]
			}
			var tailHead [3]byte = [3]byte{0xff, 0xff, 0xff}
			copy(tailHead[:], snp02.Marker[4-j:])
			m := withEdges(base, n, mid, tailHead)
			if err := Check(m, terms); !errors.Is(err, ErrMarkerEdge) || CheckOf(err) != 2 {
				t.Errorf("left %d right %d: %v", k, j, err)
			}
		}
	}
	// A clean template: every placement of the whole marker inside the extra-nonce is refused by Coinbase, and every
	// partial marker at either end of it leaves exactly one marker.
	tpl, err := FromProto(base)
	if err != nil {
		t.Fatal(err)
	}
	if err := tpl.Check(terms); err != nil {
		t.Fatal(err)
	}
	job, err := NewJob(&tpl, edgeRecord)
	if err != nil {
		t.Fatal(err)
	}
	size := tpl.ExtranonceSize
	for at := 0; at+4 <= size; at++ {
		en := make([]byte, size)
		copy(en[at:], snp02.Marker[:])
		if _, err := job.Coinbase(en); !errors.Is(err, ErrExtranonceMarker) {
			t.Errorf("marker at %d: %v", at, err)
		}
	}
	for k := 1; k < 4; k++ {
		for _, en := range [][]byte{
			append(append([]byte{}, snp02.Marker[k:]...), make([]byte, size-(4-k))...), // a suffix at its start
			append(make([]byte, size-k), snp02.Marker[:k]...),                          // a prefix at its end
		} {
			cb, err := job.Coinbase(en)
			if err != nil || bytes.Count(cb, snp02.Marker[:]) != 1 {
				t.Errorf("partial %x: %v", en, err)
			}
		}
	}
}

// FuzzMarkerEdge: whatever the bytes beside the extra-nonce and the extra-nonce itself, a template passing Check gives
// a coinbase with exactly one marker, or Coinbase refuses an extra-nonce holding the whole marker.
func FuzzMarkerEdge(f *testing.F) {
	base, terms := good(f)
	f.Add(uint32(3), byte(0xFA), []byte{0xBE, 0x6D, 0x6D}, []byte{0, 0, 0, 0, 0, 0, 0, 0})
	f.Add(uint32(3), byte(0x08), []byte{0x6D, 0xff, 0xff}, []byte{0, 0, 0, 0, 0xFA, 0xBE, 0x6D, 0x6D})
	f.Fuzz(func(t *testing.T, nonce uint32, midLast byte, tailHead, en []byte) {
		var th [3]byte
		copy(th[:], tailHead)
		m := withEdges(base, nonce, midLast, th)
		if Check(m, terms) != nil {
			return
		}
		tpl, err := FromProto(m)
		if err != nil {
			t.Fatal(err)
		}
		job, err := NewJob(&tpl, edgeRecord)
		if err != nil {
			return // the aux root met the edges: the client's to skip (ErrAuxRootMarker)
		}
		ext := make([]byte, tpl.ExtranonceSize)
		copy(ext, en)
		cb, err := job.Coinbase(ext)
		if bytes.Contains(ext, snp02.Marker[:]) {
			if !errors.Is(err, ErrExtranonceMarker) {
				t.Fatalf("extra-nonce %x holds the marker: %v", ext, err)
			}
			return
		}
		if err != nil || bytes.Count(cb, snp02.Marker[:]) != 1 {
			t.Fatalf("passing template, extra-nonce %x: %d markers, %v", ext, bytes.Count(cb, snp02.Marker[:]), err)
		}
	})
}

// TestProtoConcurrent: a prepared template shared by many goroutines encodes the same bytes from each (run with
// -race), and a caller appending to a message's branch slices does not reach the template or other messages.
func TestProtoConcurrent(t *testing.T) {
	m, _ := good(t)
	tpl, err := FromProto(m)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := proto.Marshal(m)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 200 {
				p := tpl.Proto()
				if b, err := proto.Marshal(p); err != nil || !bytes.Equal(b, want) {
					t.Error("concurrent Proto differs")
					return
				}
				// Appends reallocate: the prepared slices are full (len = cap), so a caller extending its message
				// gets its own array.
				p.AuxBranch = append(p.AuxBranch, make([]byte, 32))
				p.CoinbaseBranch = append(p.CoinbaseBranch, make([]byte, 32))
				if len(p.AuxBranch) > 0 {
					p.AuxBranch[0] = append(p.AuxBranch[0], 0xEE)
				}
			}
		})
	}
	wg.Wait()
	if b, _ := proto.Marshal(tpl.Proto()); !bytes.Equal(b, want) {
		t.Fatal("a caller's appends reached the template")
	}
	// Merging into a message builds new slices too.
	dst := tpl.Proto()
	proto.Merge(dst, &snp07v1.Template{AuxBranch: [][]byte{make([]byte, 32)}})
	if b, _ := proto.Marshal(tpl.Proto()); !bytes.Equal(b, want) {
		t.Fatal("Merge reached the template")
	}
}
