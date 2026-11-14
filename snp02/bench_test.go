package snp02

import (
	"encoding/hex"
	"testing"

	"github.com/soprinter/go-sharenote/v3/internal/vectors"
	"github.com/soprinter/go-sharenote/v3/snp01"
)

func benchVector(b *testing.B, alg string) {
	var v mergedFile
	vectors.Load(b, "snp02-merged.json", &v)
	for _, c := range v.Vectors {
		if c.Algorithm != alg {
			continue
		}
		raw, _ := hex.DecodeString(c.Record)
		var n snp01.Note
		b.ReportAllocs()
		for b.Loop() {
			if err := snp01.VerifyInto(&n, raw); err != nil {
				b.Fatal(err)
			}
		}
	}
}

func BenchmarkVerifySHA256dAux(b *testing.B) { benchVector(b, AlgSHA256DAux) }
func BenchmarkVerifyScryptAux(b *testing.B)  { benchVector(b, AlgScryptAux) }

func BenchmarkUnpackProof(b *testing.B) {
	var v mergedFile
	vectors.Load(b, "snp02-merged.json", &v)
	raw, _ := hex.DecodeString(v.Vectors[0].Record)
	r, _ := snp01.ParseRecord(raw)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := UnpackProof(r.Nonce); err != nil {
			b.Fatal(err)
		}
	}
}
