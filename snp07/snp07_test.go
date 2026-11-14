package snp07

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/soprinter/go-sharenote/v2/snp01"
	"github.com/soprinter/go-sharenote/v2/snp02"
	"github.com/soprinter/go-sharenote/v2/snp07/snp07v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func good(t testing.TB) (*snp07v1.Template, Terms) {
	v, terms := loadVec(t)
	return v.Template.proto(t), terms
}

// outputs returns a coinbase tail (sequence, outputs, lock time) paying pairs.
func tail(pairs ...snp02.TxOut) []byte {
	b := binary.LittleEndian.AppendUint32(nil, 0xffffffff)
	b = snp02.AppendCompactSize(b, uint64(len(pairs)))
	for _, p := range pairs {
		b = binary.LittleEndian.AppendUint64(b, p.Value)
		b = snp02.AppendCompactSize(b, uint64(len(p.Script)))
		b = append(b, p.Script...)
	}
	return binary.LittleEndian.AppendUint32(b, 0)
}

func TestChecksEachEdge(t *testing.T) {
	base, terms := good(t)
	payout := terms.PayoutScript
	other := append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x66}, 20)...)
	nsp := append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x55}, 20)...)
	const v = 5000000000
	cases := []struct {
		name  string
		mut   func(m *snp07v1.Template)
		terms func(tr *Terms)
		check int
		err   error
	}{
		{"prev_block 31 bytes", func(m *snp07v1.Template) { m.PrevBlock = m.PrevBlock[:31] }, nil, 1, ErrPrevBlock},
		{"extra-nonce 3", func(m *snp07v1.Template) { m.ExtranonceSize = 3 }, nil, 1, ErrExtranonce},
		{"extra-nonce 17", func(m *snp07v1.Template) { m.ExtranonceSize = 17 }, nil, 1, ErrExtranonce},
		{"branch hash 31 bytes", func(m *snp07v1.Template) { m.CoinbaseBranch = [][]byte{make([]byte, 31)} }, nil, 1, ErrBranchHash},
		{"31 aux hashes", func(m *snp07v1.Template) { m.AuxBranch = make([][]byte, 31) }, nil, 1, ErrBranchLength},
		{"coinbase does not parse", func(m *snp07v1.Template) { m.CoinbaseTail = m.CoinbaseTail[:len(m.CoinbaseTail)-1] }, nil, 1, snp02.ErrCoinbaseTruncated},
		{"script length disagrees with extranonce_size", func(m *snp07v1.Template) { m.ExtranonceSize = 9 }, nil, 1, nil},
		{"marker in an output script", func(m *snp07v1.Template) {
			m.CoinbaseTail = tail(snp02.TxOut{Value: v, Script: payout}, snp02.TxOut{Script: snp02.Marker[:]})
		}, nil, 2, ErrMarker},
		{"commitment outside the first script", func(m *snp07v1.Template) {
			// head ends the script with a 0-byte script; the commitment would follow as the next field.
			h := append([]byte{}, m.CoinbaseHead...)
			h[41] = 0 // script length 0
			m.CoinbaseHead = h
		}, nil, 1, nil},
		{"tree size", func(m *snp07v1.Template) { m.TreeSize = 1 }, nil, 2, ErrTreeSize},
		{"slot", func(m *snp07v1.Template) { m.Slot ^= 1 }, nil, 2, ErrSlot},
		{"zero-value output to anyone", func(m *snp07v1.Template) {
			m.CoinbaseTail = tail(snp02.TxOut{Value: v, Script: payout}, snp02.TxOut{Script: other})
		}, nil, 0, nil},
		{"NSP output exactly the fee", func(m *snp07v1.Template) {
			m.CoinbaseTail = tail(snp02.TxOut{Value: v - v/100, Script: payout}, snp02.TxOut{Value: v / 100, Script: nsp})
		}, nil, 0, nil},
		{"NSP output one unit above the fee", func(m *snp07v1.Template) {
			m.CoinbaseTail = tail(snp02.TxOut{Value: v - v/100 - 1, Script: payout}, snp02.TxOut{Value: v/100 + 1, Script: nsp})
		}, nil, 3, ErrFee},
		{"two NSP outputs", func(m *snp07v1.Template) {
			m.CoinbaseTail = tail(snp02.TxOut{Value: v, Script: payout}, snp02.TxOut{Value: 1, Script: nsp}, snp02.TxOut{Value: 1, Script: other})
		}, nil, 3, ErrPaysOther},
		{"no fee announced, any NSP output", func(m *snp07v1.Template) {}, func(tr *Terms) { tr.FeePPM = 0 }, 3, ErrFee},
		{"another payout script", func(m *snp07v1.Template) {}, func(tr *Terms) { tr.PayoutScript = other }, 3, ErrPaysOther},
		{"fee terms above 100%", func(m *snp07v1.Template) {}, func(tr *Terms) { tr.FeePPM = 1_000_001 }, 3, ErrFeeTerms},
		{"values overflow", func(m *snp07v1.Template) {
			m.CoinbaseTail = tail(snp02.TxOut{Value: ^uint64(0), Script: payout}, snp02.TxOut{Value: 1, Script: payout})
		}, nil, 3, ErrValue},
		{"stale tip", func(m *snp07v1.Template) {}, func(tr *Terms) { tr.Tip[0] ^= 1 }, 4, ErrStale},
		{"tip given in raw order", func(m *snp07v1.Template) {}, func(tr *Terms) { copy(tr.Tip[:], base.PrevBlock) }, 4, ErrStale},
	}
	for _, c := range cases {
		m := proto.Clone(base).(*snp07v1.Template)
		c.mut(m)
		tr := terms
		if c.terms != nil {
			c.terms(&tr)
		}
		err := Check(m, tr)
		if CheckOf(err) != c.check || c.err != nil && !errors.Is(err, c.err) {
			t.Errorf("%s: %v, want check %d (%v)", c.name, err, c.check, c.err)
		}
	}
	// Two-input coinbases that parse but put the commitment or the extra-nonce in the second input's script.
	outs := tail(snp02.TxOut{Value: v - v/100, Script: payout}, snp02.TxOut{Value: v / 100, Script: nsp})
	out0 := make([]byte, 36)
	seq := []byte{0xff, 0xff, 0xff, 0xff}
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	inSecond := proto.Clone(base).(*snp07v1.Template)
	inSecond.CoinbaseHead = cat([]byte{1, 0, 0, 0, 2}, out0, []byte{4, 3, 0x2a, 0, 0}, seq, out0, []byte{1 + 44 + 1 + 8, 0x2c})
	inSecond.CoinbaseMiddle = []byte{8}
	inSecond.CoinbaseTail = outs
	if err := Check(inSecond, terms); !errors.Is(err, ErrMarker) {
		t.Errorf("commitment in the second input: %v", err)
	}
	extraSecond := proto.Clone(base).(*snp07v1.Template)
	extraSecond.CoinbaseHead = cat([]byte{1, 0, 0, 0, 2}, out0, []byte{4 + 1 + 44, 3, 0x2a, 0, 0, 0x2c})
	extraSecond.CoinbaseMiddle = cat(seq, out0, []byte{9, 8})
	extraSecond.CoinbaseTail = outs
	if err := Check(extraSecond, terms); !errors.Is(err, ErrExtranonceIn) {
		t.Errorf("extra-nonce in the second input: %v", err)
	}
	if CheckOf(errors.New("x")) != 0 {
		t.Fatal("CheckOf")
	}
}

func TestTemplateRoundTrip(t *testing.T) {
	m, _ := good(t)
	tpl, err := FromProto(m)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(tpl.Proto(), m) {
		t.Fatal("proto round trip")
	}
	if _, err := tpl.Coinbase([snp02.CommitmentSize]byte{}, make([]byte, 7)); err == nil {
		t.Fatal("wrong extra-nonce size")
	}
	raw, err := BlockIDFromDisplay(BlockIDToDisplay([32]byte{1, 2, 3}))
	if err != nil || raw != [32]byte{1, 2, 3} {
		t.Fatal(raw, err)
	}
	if d := BlockIDToDisplay([32]byte{31: 0xab}); d[:2] != "ab" {
		t.Fatal(d)
	}
	for _, bad := range []string{"", "zz", "00"} {
		if _, err := BlockIDFromDisplay(bad); err == nil {
			t.Errorf("%q", bad)
		}
	}
}

func TestJobEdges(t *testing.T) {
	m, _ := good(t)
	tpl, _ := FromProto(m)
	v, _ := loadVec(t)
	rec := snp01.Record{Algorithm: v.Job.Algorithm, ZBit: snp01.MustParseZBit("8z00")}
	copy(rec.Identity[:], unhex(t, v.Job.Identity))
	if _, err := NewJob(&tpl, snp01.Record{Algorithm: snp01.AlgSHA256D, Identity: rec.Identity, ZBit: rec.ZBit}); err == nil {
		t.Fatal("non-aux job")
	}
	bad := rec
	bad.Identity = [32]byte{}
	if _, err := NewJob(&tpl, bad); err == nil {
		t.Fatal("invalid identity")
	}
	job, err := NewJob(&tpl, rec)
	if err != nil {
		t.Fatal(err)
	}
	// Version rolling: bits inside version_mask may change, others not.
	if _, err := job.Header([32]byte{}, tpl.Version|0x00002000, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := job.Header([32]byte{}, tpl.Version|1, 0); !errors.Is(err, ErrVersionMask) {
		t.Fatal(err)
	}
	// A different binding changes the commitment, not the template.
	rec2 := rec
	rec2.Binding = []byte{1}
	job2, _ := NewJob(&tpl, rec2)
	if job2.Commitment == job.Commitment {
		t.Fatal("binding not committed")
	}
	// A note mined on a checked template verifies under SNP-02, with any extra-nonce.
	cb, _ := job.Coinbase([]byte{9, 9, 9, 9, 9, 9, 9, 9})
	mr := job.MerkleRoot(cb)
	z := snp01.ZBit{Z: 1}
	job.Record.ZBit = z
	jz, _ := NewJob(&tpl, job.Record)
	cb, _ = jz.Coinbase([]byte{9, 9, 9, 9, 9, 9, 9, 9})
	mr = jz.MerkleRoot(cb)
	for n := uint32(0); ; n++ {
		hdr, _ := jz.Header(mr, tpl.Version, n)
		h, _ := snp02.ParentHash(rec.Algorithm, &hdr)
		if !snp01.WorkMeets(&h, z) {
			continue
		}
		note, err := jz.Note(cb, hdr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := snp01.Verify(note); err != nil {
			t.Fatal(err)
		}
		if _, err := CheckSubmission(note, 0x03000001); status.Code(err) != codes.InvalidArgument {
			t.Fatal("a header that does not clear bits", err)
		}
		break
	}
	if _, err := CheckSubmission([]byte("junk"), tpl.Bits); status.Code(err) != codes.InvalidArgument {
		t.Fatal(err)
	}
	plain, _ := snp01.Mine(t.Context(), snp01.Record{Algorithm: snp01.AlgSHA256D, Identity: rec.Identity, ZBit: snp01.ZBit{Z: 1}}, 0)
	if _, err := CheckSubmission(plain, 0x2100ffff); status.Code(err) != codes.InvalidArgument {
		t.Fatal("non-merged note", err)
	}
	if status.Code(TemplateNotFound("x")) != codes.NotFound {
		t.Fatal("not found")
	}
}

// FuzzCheck: the client checks and job assembly never panic on any template.
func FuzzCheck(f *testing.F) {
	m, _ := good(f)
	b, _ := proto.Marshal(m)
	f.Add(b)
	f.Add([]byte{})
	_, terms := good(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		var m snp07v1.Template
		if proto.Unmarshal(b, &m) != nil {
			return
		}
		err := Check(&m, terms)
		tpl, ferr := FromProto(&m)
		if ferr != nil {
			if CheckOf(err) != 1 {
				t.Fatalf("shape error not check 1: %v", err)
			}
			return
		}
		var id [32]byte
		id[0] = 1
		job, jerr := NewJob(&tpl, snp01.Record{Algorithm: snp02.AlgSHA256DAux, Identity: [32]byte{0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98}, ZBit: snp01.ZBit{Z: 1}})
		if jerr != nil {
			t.Fatal(jerr)
		}
		cb, _ := job.Coinbase(make([]byte, tpl.ExtranonceSize))
		hdr, _ := job.Header(job.MerkleRoot(cb), tpl.Version, 0)
		_, _ = job.Note(cb, hdr)
	})
}
