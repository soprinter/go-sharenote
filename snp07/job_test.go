package snp07

import (
	"bytes"
	"errors"
	"testing"

	"github.com/soprinter/go-sharenote/v2/snp01"
	"github.com/soprinter/go-sharenote/v2/snp02"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// vecJob returns the vector's template (decoded) and its job record.
func vecJob(t testing.TB) (Template, snp01.Record) {
	v, _ := loadVec(t)
	tpl, err := FromProto(v.Template.proto(t))
	if err != nil {
		t.Fatal(err)
	}
	rec := snp01.Record{Algorithm: v.Job.Algorithm, ZBit: snp01.MustParseZBit(v.Job.ZBit), Binding: unhex(t, v.Job.Binding)}
	copy(rec.Identity[:], unhex(t, v.Job.Identity))
	return tpl, rec
}

// mineAt finds a header at time on j (Z-bit 1z00 or easier) whose H clears the job's Z-bit.
func mineAt(t testing.TB, j *Job, cb []byte, time uint32) snp02.Header {
	mr := j.MerkleRoot(cb)
	for n := uint32(0); ; n++ {
		hdr := snp02.NewHeader(j.Template.Version, j.Template.PrevBlock, mr, time, j.Template.Bits, n)
		h, _ := snp02.ParentHash(j.Record.Algorithm, &hdr)
		if snp01.WorkMeets(&h, j.Record.ZBit) {
			return hdr
		}
	}
}

func TestTimeRolling(t *testing.T) {
	tpl, rec := vecJob(t)
	tpl.Bits = 0x207fffff // every share is a block
	rec.ZBit = snp01.ZBit{Z: 1}
	job, err := NewJob(&tpl, rec)
	if err != nil {
		t.Fatal(err)
	}
	for d, ok := range map[int64]bool{-1: false, 0: true, 1: true, 599: true, 600: true, 601: false} {
		time := uint32(int64(tpl.Time) + d)
		if err := tpl.CheckTime(time); (err == nil) != ok || (err != nil && !errors.Is(err, ErrTimeRoll)) {
			t.Errorf("time %+d: %v", d, err)
		}
		hdr, err := job.HeaderAt([32]byte{}, tpl.Version, time, 7)
		if (err == nil) != ok {
			t.Errorf("HeaderAt time %+d: %v", d, err)
		} else if ok && (hdr.Time() != time || hdr.Nonce() != 7) {
			t.Errorf("HeaderAt time %+d: header time %d", d, hdr.Time())
		}
		// The NSP accepts a block at every time in the range and refuses one outside it.
		cb, _ := job.Coinbase(make([]byte, tpl.ExtranonceSize))
		note, err := job.Note(cb, mineAt(t, job, cb, time))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := CheckSubmission(note, tpl.Bits); err != nil {
			t.Fatalf("time %+d: %v", d, err)
		}
		_, err = tpl.CheckSubmission(note)
		if ok && err != nil || !ok && status.Code(err) != codes.InvalidArgument {
			t.Errorf("Template.CheckSubmission time %+d: %v", d, err)
		}
	}
	if hdr, err := job.Header([32]byte{}, tpl.Version, 1); err != nil || hdr.Time() != tpl.Time {
		t.Fatal("Header is HeaderAt the template's time", err)
	}
	if _, err := job.HeaderAt([32]byte{}, tpl.Version|1, tpl.Time, 0); !errors.Is(err, ErrVersionMask) {
		t.Fatal(err)
	}
	// time + 600 past 2^32 − 1: the range ends at the largest time.
	end := Template{Time: 0xffffff00}
	if end.CheckTime(0xffffffff) != nil || end.CheckTime(0xfffffeff) == nil {
		t.Fatal("range at the end of uint32")
	}
	if _, err := tpl.CheckSubmission([]byte("junk")); status.Code(err) != codes.InvalidArgument {
		t.Fatal(err)
	}
}

func TestMarkers(t *testing.T) {
	tpl, rec := vecJob(t)
	job, err := NewJob(&tpl, rec)
	if err != nil {
		t.Fatal(err)
	}
	n := tpl.ExtranonceSize
	bad := [][]byte{
		append(append([]byte{}, snp02.Marker[:]...), make([]byte, n-4)...),
		append(make([]byte, n-4), snp02.Marker[:]...),
		append(append(make([]byte, 2), snp02.Marker[:]...), make([]byte, n-6)...),
	}
	for _, x := range bad {
		if _, err := job.Coinbase(x); !errors.Is(err, ErrExtranonceMarker) {
			t.Errorf("%x: %v", x, err)
		}
	}
	if _, err := job.Coinbase(append(make([]byte, n-3), 0xfa, 0xbe, 0x6d)); err != nil {
		t.Fatal("three marker bytes are no marker", err)
	}
	// A marker across the extra-nonce's edges: the tail starting 6D 6D, the middle ending FA BE.
	edge := tpl
	edge.CoinbaseTail = append([]byte{0x6d, 0x6d}, tpl.CoinbaseTail...)
	ej, _ := NewJob(&edge, rec)
	if _, err := ej.Coinbase(append(make([]byte, n-2), 0xfa, 0xbe)); !errors.Is(err, ErrExtranonceMarker) {
		t.Fatal("marker across the extra-nonce's end", err)
	}
	edge = tpl
	edge.CoinbaseMiddle = append(append([]byte{}, tpl.CoinbaseMiddle...), 0xfa, 0xbe)
	ej, _ = NewJob(&edge, rec)
	if _, err := ej.Coinbase(append([]byte{0x6d, 0x6d}, make([]byte, n-2)...)); !errors.Is(err, ErrExtranonceMarker) {
		t.Fatal("marker across the extra-nonce's start", err)
	}
	if _, err := job.Coinbase(make([]byte, n+1)); err == nil || errors.Is(err, ErrExtranonceMarker) {
		t.Fatal("wrong size", err)
	}
	// An aux root with a marker — inside it, across the marker's end into it, or across its end into tree_size.
	flat := tpl
	flat.AuxBranch, flat.TreeSize, flat.Slot = nil, 1, 0 // the root is the z-chain hash, committed byte-reversed
	rootWith := func(at int, b []byte) (zh [32]byte) {   // zh whose committed (reversed) root holds b at offset at
		var c [32]byte
		copy(c[at:], b)
		return BlockIDFromDisplayBytes(c)
	}
	for _, at := range []int{0, 10, 28} {
		zh := rootWith(at, snp02.Marker[:])
		if _, err := NewJobFromHash(&flat, rec, zh); !errors.Is(err, ErrAuxRootMarker) {
			t.Errorf("marker at root[%d]: %v", at, err)
		}
	}
	tsz := snp02.Commitment{TreeSize: 1}.Bytes() // tree_size 1, little-endian: 01 00 00 00 — no completion of FA BE 6D
	zh := rootWith(29, []byte{0xfa, 0xbe, 0x6d})
	if _, err := NewJobFromHash(&flat, rec, zh); err != nil || tsz[36] == 0x6d {
		t.Fatal("three marker bytes before tree_size are no marker", err)
	}
	flat.TreeSize = 0x6d // 6D 00 00 00 after FA BE 6D
	if _, err := NewJobFromHash(&flat, rec, zh); !errors.Is(err, ErrAuxRootMarker) {
		t.Fatal("marker across the root's end", err)
	}
}

func TestNewJobFromHashAndMint(t *testing.T) {
	tpl, rec := vecJob(t)
	job, err := NewJob(&tpl, rec)
	if err != nil {
		t.Fatal(err)
	}
	zh, _ := snp02.ZChainHash(rec)
	fh, err := NewJobFromHash(&tpl, rec, zh)
	if err != nil || fh.ZChainHash != job.ZChainHash || fh.AuxRoot != job.AuxRoot || fh.Commitment != job.Commitment {
		t.Fatal("NewJobFromHash differs from NewJob", err)
	}
	bad := rec
	bad.Identity = [32]byte{}
	if _, err := NewJobFromHash(&tpl, bad, zh); !errors.Is(err, snp01.ErrEncode) {
		t.Fatal(err)
	}
	if _, err := NewJob(&tpl, bad); !errors.Is(err, snp01.ErrEncode) {
		t.Fatal(err)
	}
	if _, err := NewJobFromHash(&tpl, snp01.Record{Algorithm: snp01.AlgSHA256D, Identity: rec.Identity, ZBit: rec.ZBit}, zh); err == nil {
		t.Fatal("non-aux")
	}
	long := rec
	long.Binding = make([]byte, snp01.MaxField+1)
	if _, err := NewJobFromHash(&tpl, long, zh); !errors.Is(err, snp01.ErrEncode) {
		t.Fatal(err)
	}

	// Mint is Note then snp01.Verify.
	rec.ZBit = snp01.ZBit{Z: 1}
	easy, _ := NewJob(&tpl, rec)
	cb, _ := easy.Coinbase(make([]byte, tpl.ExtranonceSize))
	hdr := mineAt(t, easy, cb, tpl.Time)
	n, err := easy.Mint(cb, hdr)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := easy.Note(cb, hdr)
	v, err := snp01.Verify(raw)
	if err != nil || v.H != n.H || !bytes.Equal(v.Raw, n.Raw) || v.Record.Identity != n.Record.Identity {
		t.Fatal("Mint differs from Note + Verify", err)
	}
	// A header that misses the Z-bit is refused as Verify refuses it.
	miss := hdr
	for k := uint32(0); ; k++ {
		miss.SetNonce(k)
		h, _ := snp02.ParentHash(rec.Algorithm, &miss)
		if !snp01.WorkMeets(&h, rec.ZBit) {
			break
		}
	}
	if _, err := easy.Mint(cb, miss); !errors.Is(err, snp01.ErrWork) {
		t.Fatal("a header missing the Z-bit", err)
	}
	// A record changed after NewJob is checked in full: an invalid identity is refused.
	easy.Record.Identity = [32]byte{}
	if _, err := easy.Mint(cb, hdr); !errors.Is(err, snp01.ErrEncode) {
		t.Fatal(err)
	}
}

func TestBlockIDBytes(t *testing.T) {
	var raw [32]byte
	for i := range raw {
		raw[i] = byte(i)
	}
	d := BlockIDToDisplayBytes(raw)
	if d[0] != 31 || d[31] != 0 || BlockIDFromDisplayBytes(d) != raw {
		t.Fatal(d)
	}
	back, err := BlockIDFromDisplay(BlockIDToDisplay(raw))
	if err != nil || back != raw {
		t.Fatal(err)
	}
	s := BlockIDToDisplay(raw)
	if s[:2] != "1f" {
		t.Fatal(s)
	}
}

func BenchmarkMint(b *testing.B) {
	tpl, rec := vecJob(b)
	rec.ZBit = snp01.ZBit{Z: 1}
	job, _ := NewJob(&tpl, rec)
	cb, _ := job.Coinbase(make([]byte, tpl.ExtranonceSize))
	hdr := mineAt(b, job, cb, tpl.Time)
	b.Run("Note+Verify", func(b *testing.B) {
		for b.Loop() {
			raw, _ := job.Note(cb, hdr)
			if _, err := snp01.Verify(raw); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Mint", func(b *testing.B) {
		for b.Loop() {
			if _, err := job.Mint(cb, hdr); err != nil {
				b.Fatal(err)
			}
		}
	})
}
