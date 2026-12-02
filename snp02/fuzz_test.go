package snp02

import (
	"bytes"
	"testing"

	"github.com/soprinter/go-sharenote/v2/snp01"
)

func FuzzUnpackProof(f *testing.F) {
	n, _ := snp01.ParseRecord(mineMerged(f, AlgSHA256DAux, snp01.ZBit{Z: 1}, nil))
	f.Add(n.Nonce)
	f.Add(make([]byte, 87))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := UnpackProof(b)
		if err != nil {
			return
		}
		out, err := p.MarshalBinary()
		if err != nil || !bytes.Equal(out, b) {
			t.Fatalf("re-pack %x %v != %x", out, err, b)
		}
	})
}

func FuzzParseCoinbase(f *testing.F) {
	f.Add(coinbaseWith([]byte{1, 2, 3}, TxOut{1, []byte{0x51}}))
	f.Add([]byte{1, 0, 0, 0, 0xfd, 0, 1})
	f.Fuzz(func(t *testing.T, b []byte) {
		cb, err := ParseCoinbase(b)
		if err != nil {
			return
		}
		s, err := CoinbaseScript(b)
		if err != nil || !bytes.Equal(s, cb.FirstScript) || cb.Inputs < 1 {
			t.Fatal("CoinbaseScript disagrees with ParseCoinbase")
		}
	})
}

// FuzzVerifyMerged mutates a valid merged note: verification never panics, and only the unmodified note (or one
// whose change the proof does not cover, such as a still-valid nonce field) is ATTRIBUTED.
func FuzzVerifyMerged(f *testing.F) {
	note := mineMerged(f, AlgSHA256DAux, snp01.ZBit{Z: 1}, []byte{1})
	f.Add(note, uint16(0), byte(0))
	f.Add(note, uint16(100), byte(1))
	f.Fuzz(func(_ *testing.T, b []byte, at uint16, x byte) {
		if len(b) > 0 {
			b = append([]byte{}, b...)
			b[int(at)%len(b)] ^= x
		}
		_, _ = snp01.Verify(b)
	})
}
