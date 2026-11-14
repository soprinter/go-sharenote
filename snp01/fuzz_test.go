package snp01

import (
	"bytes"
	"testing"
)

// FuzzParseRecord: parsing never panics; a record that passes checks 1–4 re-encodes to exactly its input (the
// format is canonical), and Verify agrees with ParseRecord on checks 1–4.
func FuzzParseRecord(f *testing.F) {
	f.Add(workedExample(f))
	f.Add([]byte("SN4U\x01\x00\x06scrypt"))
	f.Add(raw(AlgScrypt, gen, 1, 0, []byte{1, 2}, []byte{3}))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := ParseRecord(b)
		if err != nil {
			if v := VerdictOf(err); v != Reject && v != Skip {
				t.Fatalf("parse error with verdict %v", v)
			}
			return
		}
		out, err := r.MarshalBinary()
		if err != nil || !bytes.Equal(out, b) {
			t.Fatalf("re-encode %x %v != %x", out, err, b)
		}
		if _, err := Verify(b); err != nil && VerdictOf(err) != Reject {
			t.Fatalf("parsed record verdict %v", err)
		}
	})
}

func FuzzParseZBit(f *testing.F) {
	for _, s := range []string{"20z00", "1z00", "255z99", "0z00", "256z00", "12z5"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		z, err := ParseZBit(s)
		if err != nil {
			return
		}
		if !z.Valid() || z.String() != s {
			t.Fatalf("%q → %v", s, z)
		}
	})
}

func FuzzParseKey(f *testing.F) {
	f.Add("sha256d:00000e47d8d39787c3a2f7969cfed5400eb7b47e8a80f0d428131903957d9911")
	f.Fuzz(func(t *testing.T, s string) {
		k, err := ParseKey(s)
		if err == nil && k.String() != s {
			t.Fatalf("%q → %q", s, k)
		}
	})
}
