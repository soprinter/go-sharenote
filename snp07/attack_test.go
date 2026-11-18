package snp07_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07test"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"google.golang.org/protobuf/proto"
)

// Attack and misuse cases of plan-nspd §17 (ErrMarkerEdge, shared templates encoded for many clients).

// withEdges returns a copy of f's template with the merkle nonce (the commitment's last 4 bytes), the middle's last
// byte and the tail's first 3 bytes (the input's sequence) set; the slots follow the nonce and the aux branch is
// recomputed.
func withEdges(f *snp07test.Fixture, nonce uint32, midLast byte, tailHead [3]byte) *snp07.Template {
	t := snp07test.TemplateFromJSON(snp07test.TemplateToJSON(f.Template))
	h := t.Tree.AuxBranch.Len()
	t.Tree.MerkleNonce = nonce
	t.Tree.Slot = snp02.Slot(nonce, h)
	for i := range t.Aux {
		c, _ := f.Registry.Lookup(t.Aux[i].Chain)
		t.Aux[i].Slot = snp02.SlotOf(c.AuxChainID, nonce, h)
	}
	snp07test.Rebranch(f.Registry, t)
	t.CoinbaseMiddle = append([]byte{}, t.CoinbaseMiddle...)
	t.CoinbaseMiddle[len(t.CoinbaseMiddle)-1] = midLast
	t.CoinbaseTail = append([]byte{}, t.CoinbaseTail...)
	copy(t.CoinbaseTail, tailHead[:])
	return t
}

// TestMarkerEdgeBothSidesAndAcross: a template with a partial marker on both sides of the extra-nonce is refused
// (one side is enough); every way an extra-nonce of the template's size could complete a marker across its left edge,
// its right edge, or inside it is either refused by Check (edges) or by Coinbase (inside) — never mined.
func TestMarkerEdgeBothSidesAndAcross(t *testing.T) {
	f := honest(t)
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
			tailHead := [3]byte{0xff, 0xff, 0xff}
			copy(tailHead[:], snp02.Marker[4-j:])
			m := withEdges(f, n, mid, tailHead)
			if _, err := snp07.Check(m, f.Terms); !errors.Is(err, snp07.ErrMarkerEdge) || snp07.CheckOf(err) != 2 {
				t.Errorf("left %d right %d: %v", k, j, err)
			}
		}
	}
	// A clean template: every placement of the whole marker inside the extra-nonce is refused by Coinbase, and every
	// partial marker at either end of it leaves exactly one marker.
	tpl := f.Template
	if _, err := snp07.Check(tpl, f.Terms); err != nil {
		t.Fatal(err)
	}
	job, err := snp07.NewJob(tpl, snp07test.Record())
	if err != nil {
		t.Fatal(err)
	}
	size := tpl.ExtranonceSize
	for at := 0; at+4 <= size; at++ {
		en := make([]byte, size)
		copy(en[at:], snp02.Marker[:])
		if _, err := job.Coinbase(en); !errors.Is(err, snp07.ErrExtranonceMarker) {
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
	fx := honest(f)
	f.Add(uint32(3), byte(0xFA), []byte{0xBE, 0x6D, 0x6D}, []byte{0, 0, 0, 0, 0, 0, 0, 0})
	f.Add(uint32(3), byte(0x08), []byte{0x6D, 0xff, 0xff}, []byte{0, 0, 0, 0, 0xFA, 0xBE, 0x6D, 0x6D})
	f.Add(uint32(7), byte(0x08), []byte{0xff, 0xff, 0xff}, []byte{0xBE, 0x6D, 0x6D, 0, 0, 0, 0xFA, 0xBE})
	f.Fuzz(func(t *testing.T, nonce uint32, midLast byte, tailHead, en []byte) {
		var th [3]byte
		copy(th[:], tailHead)
		m := withEdges(fx, nonce, midLast, th)
		if _, err := snp07.Check(m, fx.Terms); err != nil {
			return
		}
		job, err := snp07.NewJob(m, snp07test.Record())
		if err != nil {
			return // the aux root met the edges: the client's to skip (ErrAuxRootMarker)
		}
		ext := make([]byte, m.ExtranonceSize)
		copy(ext, en)
		cb, err := job.Coinbase(ext)
		if bytes.Contains(ext, snp02.Marker[:]) {
			if !errors.Is(err, snp07.ErrExtranonceMarker) {
				t.Fatalf("extra-nonce %x holds the marker: %v", ext, err)
			}
			return
		}
		if err != nil || bytes.Count(cb, snp02.Marker[:]) != 1 {
			t.Fatalf("passing template, extra-nonce %x: %d markers, %v", ext, bytes.Count(cb, snp02.Marker[:]), err)
		}
	})
}

// TestEncoderSharedTemplate: one template shared by many goroutines, each encoding it on its own stream (an NSP
// serving one template to many clients), encodes the same bytes from each (run with -race), and a caller appending to
// a message's slices (branches, coinbase parts, handles, ids, features) does not reach the template or other messages.
func TestEncoderSharedTemplate(t *testing.T) {
	tpl := honest(t).Template
	// Spare capacity past each field's length: an unclipped field would let a caller's append write into it.
	spare := func(b []byte) []byte { return append(make([]byte, 0, len(b)+16), b...) }
	tpl.CoinbaseHead, tpl.CoinbaseMiddle, tpl.CoinbaseTail = spare(tpl.CoinbaseHead), spare(tpl.CoinbaseMiddle), spare(tpl.CoinbaseTail)
	tpl.Handle, tpl.ID, tpl.Token = spare(tpl.Handle), spare(tpl.ID), spare(tpl.Token)
	tpl.Features = append(make([]string, 0, len(tpl.Features)+4), tpl.Features...)
	if len(tpl.Aux) > 0 {
		tpl.Aux[0].Coinbase, tpl.Aux[0].Handle = spare(tpl.Aux[0].Coinbase), spare(tpl.Aux[0].Handle)
	}
	want, _ := proto.Marshal((&snp07.Encoder{}).Full(tpl))
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 200 {
				p := (&snp07.Encoder{}).Full(tpl)
				if b, err := proto.Marshal(p); err != nil || !bytes.Equal(b, want) {
					t.Error("concurrent Full differs")
					return
				}
				// Appends reallocate: the branch slices are full (len = cap), so a caller extending its message
				// gets its own array.
				full := p.GetFull()
				full.CoinbaseBranch = append(full.CoinbaseBranch, make([]byte, 32))
				full.CoinbaseBranch[0] = append(full.CoinbaseBranch[0], 0xEE)
				tree := full.GetTree()
				tree.AuxBranch = append(tree.AuxBranch, make([]byte, 32))
				tree.AuxBranch[0] = append(tree.AuxBranch[0], 0xEE)
				if c := full.GetAux()[0].GetCommit(); c != nil && len(c.CoinbaseBranch) > 0 {
					c.CoinbaseBranch[0] = append(c.CoinbaseBranch[0], 0xEE)
				}
				// The coinbase parts, handles, ids and features are the template's own slices, clipped the same way.
				full.CoinbaseHead = append(full.CoinbaseHead, 0xEE)
				full.CoinbaseMiddle = append(full.CoinbaseMiddle, 0xEE)
				full.CoinbaseTail = append(full.CoinbaseTail, 0xEE)
				full.Handle = append(full.Handle, 0xEE)
				full.Features = append(full.Features, "injected")
				p.Id = append(p.Id, 0xEE)
				p.Token = append(p.Token, 0xEE)
				if c := full.GetAux()[0].GetCommit(); c != nil {
					c.Coinbase = append(c.Coinbase, 0xEE)
					c.Handle = append(c.Handle, 0xEE)
				}
			}
		})
	}
	wg.Wait()
	if b, _ := proto.Marshal((&snp07.Encoder{}).Full(tpl)); !bytes.Equal(b, want) {
		t.Fatal("a caller's appends reached the template")
	}
	untouched := func(name string, b []byte) {
		if tail := b[len(b):cap(b)]; bytes.IndexByte(tail, 0xEE) >= 0 {
			t.Errorf("a caller's append wrote into the template's %s", name)
		}
	}
	untouched("coinbase head", tpl.CoinbaseHead)
	untouched("coinbase middle", tpl.CoinbaseMiddle)
	untouched("coinbase tail", tpl.CoinbaseTail)
	untouched("handle", tpl.Handle)
	untouched("id", tpl.ID)
	untouched("token", tpl.Token)
	if len(tpl.Aux) > 0 {
		untouched("aux coinbase", tpl.Aux[0].Coinbase)
		untouched("aux handle", tpl.Aux[0].Handle)
	}
	if f := tpl.Features[:cap(tpl.Features)]; slices.Contains(f, "injected") {
		t.Error("a caller's append wrote into the template's features")
	}
	// Merging into a message builds new slices too.
	dst := (&snp07.Encoder{}).Full(tpl)
	proto.Merge(dst, &snp07v1.Template{Body: &snp07v1.Template_Full{Full: &snp07v1.Full{CoinbaseBranch: [][]byte{make([]byte, 32)}}}})
	if b, _ := proto.Marshal((&snp07.Encoder{}).Full(tpl)); !bytes.Equal(b, want) {
		t.Fatal("Merge reached the template")
	}
}
