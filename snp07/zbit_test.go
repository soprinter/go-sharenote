package snp07

import (
	"errors"
	"math/big"
	"testing"

	"github.com/soprinter/go-sharenote/v2/snp01"
	"github.com/soprinter/go-sharenote/v2/snp02"
)

func TestMaxZBitForBits(t *testing.T) {
	for bits, want := range map[uint32]string{
		0x207fffff: "1z00",  // regtest
		0x1d00ffff: "32z00", // difficulty 1
		0x20008000: "9z00",  // a power of two: T(9z00) = 2^247 exactly
		0x17034219: "",      // mainnet-like: checked by the property below
		0x1903a30c: "",
		0x01010000: "255z99", // target 1: every Z-bit reaches it
		0x21008000: "1z00",   // 2^255 = T(1z00)
	} {
		got, err := MaxZBitForBits(bits)
		if err != nil {
			t.Fatalf("%08x: %v", bits, err)
		}
		if want != "" && got.String() != want {
			t.Errorf("%08x: %s, want %s", bits, got, want)
		}
		// The largest: T(got) ≥ target, and the next Z-bit up (one more centi-bit) has a smaller target.
		target := snp02.CompactTarget(bits)
		if got.Target().Cmp(target) < 0 {
			t.Errorf("%08x: T(%s) below the parent target", bits, got)
		}
		next := got
		if next.CC == 99 {
			next = snp01.ZBit{Z: got.Z + 1}
		} else {
			next.CC++
		}
		if got != maxZBit && next.Target().Cmp(target) >= 0 {
			t.Errorf("%08x: %s is not the largest (%s also reaches)", bits, got, next)
		}
	}
	if z, _ := MaxZBitForBits(0x17034219); z.Z < 70 || z.Z > 80 {
		t.Fatalf("mainnet-like bits: %s", z)
	}
	for _, bits := range []uint32{0, 0x1d80ffff, 0x2100ffff, 0x21010000, 0xff7fffff} {
		if z, err := MaxZBitForBits(bits); !errors.Is(err, ErrBitsTarget) {
			t.Errorf("%08x: %s %v", bits, z, err)
		}
	}
	// 2^255 itself is T(1z00).
	if z, err := maxZBitFor(new(big.Int).Lsh(big.NewInt(1), 255)); err != nil || z.String() != "1z00" {
		t.Fatal(z, err)
	}
}

func TestClampZBit(t *testing.T) {
	want := snp01.MustParseZBit("20z00")
	if z, err := ClampZBit(want, 0x207fffff); err != nil || z.String() != "1z00" {
		t.Fatalf("regtest: %s %v", z, err)
	}
	if z, err := ClampZBit(snp01.MustParseZBit("1z00"), 0x207fffff); err != nil || z.String() != "1z00" {
		t.Fatalf("regtest at the bound: %s %v", z, err)
	}
	if z, err := ClampZBit(want, 0x17034219); err != nil || z != want {
		t.Fatalf("mainnet-like: %s %v", z, err)
	}
	if z, err := ClampZBit(snp01.MustParseZBit("33z00"), 0x1d00ffff); err != nil || z.String() != "32z00" {
		t.Fatalf("difficulty 1: %s %v", z, err)
	}
	if _, err := ClampZBit(snp01.ZBit{}, 0x207fffff); !errors.Is(err, snp01.ErrZBitRange) {
		t.Fatal(err)
	}
	if _, err := ClampZBit(want, 0); !errors.Is(err, ErrBitsTarget) {
		t.Fatal(err)
	}
}

