package snp07

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"testing"

	"github.com/soprinter/go-sharenote/v3/snp01"
	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"google.golang.org/protobuf/proto"
)

// withEdges returns base with the merkle nonce, the middle's last byte and the tail's first 3 bytes (the input's
// sequence) set, the slot following the nonce.
func withEdges(base *snp07v1.Template, nonce uint32, midLast byte, tailHead [3]byte) *snp07v1.Template {
	m := proto.Clone(base).(*snp07v1.Template)
	m.MerkleNonce = nonce
	m.Slot = snp02.Slot(nonce, len(m.AuxBranch))
	m.CoinbaseMiddle = append([]byte{}, m.CoinbaseMiddle...)
	m.CoinbaseMiddle[len(m.CoinbaseMiddle)-1] = midLast
	m.CoinbaseTail = append([]byte{}, m.CoinbaseTail...)
	copy(m.CoinbaseTail, tailHead[:])
	return m
}

func TestCheckMarkerEdge(t *testing.T) {
	base, terms := good(t)
	ff := [3]byte{0xff, 0xff, 0xff}
	nonce := func(b2, b3 byte) uint32 { return binary.LittleEndian.Uint32([]byte{3, 0, b2, b3}) }
	cases := []struct {
		name string
		m    *snp07v1.Template
		edge bool
	}{
		{"middle ends FA", withEdges(base, 3, 0xFA, ff), true},
		{"nonce and middle end FA BE", withEdges(base, nonce(0, 0xFA), 0xBE, ff), true},
		{"nonce and middle end FA BE 6D", withEdges(base, nonce(0xFA, 0xBE), 0x6D, ff), true},
		{"tail starts 6D", withEdges(base, 3, 0x08, [3]byte{0x6D, 0xff, 0xff}), true},
		{"tail starts 6D 6D", withEdges(base, 3, 0x08, [3]byte{0x6D, 0x6D, 0xff}), true},
		{"tail starts BE 6D 6D", withEdges(base, 3, 0x08, [3]byte{0xBE, 0x6D, 0x6D}), true},
		{"middle ends 6D", withEdges(base, 3, 0x6D, ff), false},
		{"tail starts FA", withEdges(base, 3, 0x08, [3]byte{0xFA, 0xff, 0xff}), false},
		{"nonce ends FA, middle not BE", withEdges(base, nonce(0, 0xFA), 0x08, ff), false},
	}
	for _, c := range cases {
		err := Check(c.m, terms)
		if got := errors.Is(err, ErrMarkerEdge); got != c.edge || (c.edge && CheckOf(err) != 2) || (!c.edge && err != nil) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// TestMarkerEdgeProperty: a template passing Check yields a coinbase with one marker for every extra-nonce that
// does not hold the marker itself; one refused for its edges has an extra-nonce forming a second marker.
func TestMarkerEdgeProperty(t *testing.T) {
	base, terms := good(t)
	r := rand.New(rand.NewPCG(5, 6))
	pick := func() byte { return []byte{0xFA, 0xBE, 0x6D, 0x00, 0xFF}[r.IntN(5)] }
	rec := snp01.Record{Algorithm: snp02.AlgSHA256DAux, Identity: [32]byte{0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98}, ZBit: snp01.ZBit{Z: 1}}
	passed, edged := 0, 0
	for range 3000 {
		m := withEdges(base, binary.LittleEndian.Uint32([]byte{pick(), pick(), pick(), pick()}), pick(), [3]byte{pick(), pick(), pick()})
		err := Check(m, terms)
		tpl, _ := FromProto(m)
		if err == nil {
			job, jerr := NewJob(&tpl, rec)
			if jerr != nil {
				continue // the root met the edges: the client's to skip (ErrAuxRootMarker)
			}
			passed++
			for range 20 {
				en := make([]byte, tpl.ExtranonceSize)
				for i := range en {
					en[i] = pick()
				}
				cb, cerr := job.Coinbase(en)
				holds := bytes.Contains(en, snp02.Marker[:])
				if holds != errors.Is(cerr, ErrExtranonceMarker) || (cerr == nil && bytes.Count(cb, snp02.Marker[:]) != 1) {
					t.Fatalf("passing template, extra-nonce %x: %v", en, cerr)
				}
			}
			continue
		}
		if !errors.Is(err, ErrMarkerEdge) {
			continue
		}
		edged++
		// Find the extra-nonce completing the marker on either side.
		commit := snp02.Commitment{TreeSize: tpl.TreeSize, MerkleNonce: tpl.MerkleNonce}.Bytes()
		found := false
		for k := 1; k < 4 && !found; k++ {
			for _, en := range [][]byte{
				append(append([]byte{}, snp02.Marker[k:]...), make([]byte, tpl.ExtranonceSize-(4-k))...),
				append(make([]byte, tpl.ExtranonceSize-k), snp02.Marker[:k]...),
			} {
				cb, _ := tpl.Coinbase(commit, en)
				if bytes.Count(cb, snp02.Marker[:]) > 1 {
					found = true
				}
			}
		}
		if !found {
			t.Fatalf("refused for its edges, but no extra-nonce forms a second marker: %x %x", m.CoinbaseMiddle, m.CoinbaseTail[:3])
		}
	}
	if passed < 100 || edged < 100 {
		t.Fatalf("generator covers too little: %d passed, %d refused for edges", passed, edged)
	}
}

func TestProtoReuse(t *testing.T) {
	m, _ := good(t)
	tpl, err := FromProto(m)
	if err != nil {
		t.Fatal(err)
	}
	if n := testing.AllocsPerRun(100, func() { _ = tpl.Proto() }); n != 1 {
		t.Fatalf("a prepared template's Proto allocates %v times, want 1 (the message)", n)
	}
	a, b := tpl.Proto(), tpl.Proto()
	if !proto.Equal(a, m) || len(a.CoinbaseBranch) > 0 && &a.CoinbaseBranch[0] != &b.CoinbaseBranch[0] {
		t.Fatal("prepared slices are reused and equal the source")
	}
	// A template built field by field works unprepared, and after PrepareProto reuses its slices.
	fresh := Template{ID: tpl.ID, PrevBlock: tpl.PrevBlock, ExtranonceSize: 8, CoinbaseBranch: snp02.NewBranch([32]byte{1}, [32]byte{2}),
		AuxBranch: snp02.NewBranch([32]byte{3})}
	if p := fresh.Proto(); len(p.CoinbaseBranch) != 2 || p.CoinbaseBranch[1][0] != 2 || p.AuxBranch[0][0] != 3 {
		t.Fatal("unprepared Proto")
	}
	fresh.PrepareProto()
	if n := testing.AllocsPerRun(100, func() { _ = fresh.Proto() }); n != 1 {
		t.Fatal("prepared Proto allocates", n)
	}
	// Replacing a branch after preparing: Proto follows the new branch.
	fresh.CoinbaseBranch = snp02.NewBranch([32]byte{9})
	if p := fresh.Proto(); len(p.CoinbaseBranch) != 1 || p.CoinbaseBranch[0][0] != 9 {
		t.Fatal("stale views used")
	}
	// A hash changed in place shows through (the views alias the branch).
	fresh.AuxBranch[0] = 7
	if fresh.Proto().AuxBranch[0][0] != 7 {
		t.Fatal("in-place change")
	}
	empty := Template{}
	empty.PrepareProto()
	if p := empty.Proto(); p.CoinbaseBranch != nil || p.AuxBranch != nil {
		t.Fatal("empty branches")
	}
}
