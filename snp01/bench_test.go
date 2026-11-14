package snp01

import (
	"context"
	"testing"
)

func BenchmarkVerifySHA256d(b *testing.B) {
	rec := workedExample(b)
	var n Note
	b.ReportAllocs()
	for b.Loop() {
		if err := VerifyInto(&n, rec); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyScrypt(b *testing.B) {
	rec, err := Mine(context.Background(), Record{Algorithm: AlgScrypt, Identity: gen, ZBit: ZBit{2, 0}}, 0)
	if err != nil {
		b.Fatal(err)
	}
	var n Note
	b.ReportAllocs()
	for b.Loop() {
		if err := VerifyInto(&n, rec); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseRecord(b *testing.B) {
	rec := workedExample(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ParseRecord(rec); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkTargetBytes(b *testing.B) {
	z := ZBit{34, 10}
	b.ReportAllocs()
	for b.Loop() {
		_ = z.TargetBytes()
	}
}
