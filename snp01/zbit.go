package snp01

import (
	"errors"
	"fmt"
	"math/big"
	"math/bits"
	"strconv"
)

// ZBit is a denomination `NNzcc`: Z whole bits (1–255) and CC centi-bits (0–99), as committed in a record's two
// z-bit bytes.
type ZBit struct {
	Z  uint8
	CC uint8
}

// Errors of Z-bit parsing and read-back.
var (
	ErrZBitSyntax = errors.New("snp01: Z-bit is not canonical NNzcc")
	ErrZBitRange  = errors.New("snp01: Z-bit out of range (1 <= z <= 255, cc <= 99)")
	ErrNoZBit     = errors.New("snp01: value has no Z-bit (target above 2^255, or reading back above 247z)")
)

// Valid reports whether z ≥ 1 and cc ≤ 99.
func (z ZBit) Valid() bool { return z.Z >= 1 && z.CC <= 99 }

// String formats the canonical form: z in decimal without leading zeros, `z`, cc as two digits (`20z00`, `34z10`).
func (z ZBit) String() string {
	b := make([]byte, 0, 6)
	return string(z.AppendText(b))
}

// AppendText appends the canonical form to dst.
func (z ZBit) AppendText(dst []byte) []byte {
	dst = strconv.AppendUint(dst, uint64(z.Z), 10)
	return append(dst, 'z', '0'+z.CC/10, '0'+z.CC%10)
}

// MarshalText implements encoding.TextMarshaler.
func (z ZBit) MarshalText() ([]byte, error) {
	if !z.Valid() {
		return nil, ErrZBitRange
	}
	return z.AppendText(nil), nil
}

// UnmarshalText implements encoding.TextUnmarshaler with ParseZBit.
func (z *ZBit) UnmarshalText(b []byte) error {
	v, err := parseZBit(b)
	if err != nil {
		return err
	}
	*z = v
	return nil
}

// ParseZBit parses the canonical form only: `[1-9][0-9]*z[0-9][0-9]` with z ≤ 255.
func ParseZBit(s string) (ZBit, error) { return parseZBit([]byte(s)) }

func parseZBit(s []byte) (ZBit, error) {
	n := len(s)
	if n < 4 || s[n-3] != 'z' || s[0] < '1' || s[0] > '9' || !digit(s[n-2]) || !digit(s[n-1]) {
		return ZBit{}, ErrZBitSyntax
	}
	z := 0
	for _, c := range s[:n-3] {
		if !digit(c) {
			return ZBit{}, ErrZBitSyntax
		}
		z = z*10 + int(c-'0')
		if z > 255 {
			return ZBit{}, ErrZBitRange
		}
	}
	return ZBit{Z: uint8(z), CC: (s[n-2]-'0')*10 + s[n-1] - '0'}, nil
}

func digit(c byte) bool { return c >= '0' && c <= '9' }

// MustParseZBit is ParseZBit for constants; it panics on error.
func MustParseZBit(s string) ZBit {
	z, err := ParseZBit(s)
	if err != nil {
		panic(err)
	}
	return z
}

// scale is the normative scale table S[0..99] (SNP-01 §Scale table), generated with integers at start-up.
var scale = func() (s [100]uint64) {
	for cc := range s {
		s[cc] = scaleEntry(cc)
	}
	return s
}()

// scaleEntry is S_cc = round(a^(1/100)) for a = 2^(4800−cc), exactly as the spec's reference algorithm: n = the
// floor of the 100th root by binary search, then round to nearest by comparing (2n+1)^100 with a·2^100.
func scaleEntry(cc int) uint64 {
	a := new(big.Int).Lsh(big.NewInt(1), uint(4800-cc))
	hundred := big.NewInt(100)
	lo, hi := uint64(0), uint64(1)<<49
	var m, p big.Int
	for lo < hi {
		mid := (lo + hi + 1) / 2
		p.Exp(m.SetUint64(mid), hundred, nil)
		if p.Cmp(a) <= 0 {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	p.Exp(m.SetUint64(2*lo+1), hundred, nil)
	if p.Cmp(a.Lsh(a, 100)) <= 0 {
		return lo + 1
	}
	return lo
}

// Scale returns S_cc of the scale table, cc in 0..99.
func Scale(cc int) uint64 { return scale[cc] }

// ScaleTable returns a copy of the scale table S[0..99].
func ScaleTable() [100]uint64 { return scale }

// TargetBytes returns T(z, cc) = ⌊2^(256−z) · S_cc / 2^48⌋ as 32 big-endian bytes, without allocating. z must be
// valid.
func (z ZBit) TargetBytes() (t [32]byte) {
	s := scale[z.CC]
	shift := 208 - int(z.Z) // T = S · 2^(256−z−48)
	if shift < 0 {
		putWord(&t, 0, s>>uint(-shift))
		return t
	}
	limb, bit := shift/64, uint(shift%64)
	putWord(&t, limb, s<<bit)
	if bit > 0 && limb < 3 {
		putWord(&t, limb+1, s>>(64-bit))
	}
	return t
}

// putWord ORs w into the 64-bit limb i (0 = least significant) of the big-endian 256-bit t.
func putWord(t *[32]byte, i int, w uint64) {
	off := 24 - 8*i
	for k := 0; k < 8; k++ {
		t[off+7-k] |= byte(w >> (8 * k))
	}
}

// Target returns T(z, cc) (SNP-01 §From Z-bit to target).
func (z ZBit) Target() *big.Int {
	t := z.TargetBytes()
	return new(big.Int).SetBytes(t[:])
}

var two384 = new(big.Int).Lsh(big.NewInt(1), 384)

// Weight returns w = ⌊2^384 / T⌋, the note's value D = 2^256/T scaled by 2^128 (SNP-01 §From target to value).
func (z ZBit) Weight() *big.Int { return WeightOf(z.Target()) }

// WeightOf returns ⌊2^384 / t⌋ for a target t > 0.
func WeightOf(t *big.Int) *big.Int { return new(big.Int).Quo(two384, t) }

// Cmp compares two Z-bits by their targets, as SNP-01 compares denominations: −1 when z is smaller than o (a larger
// target), 0 when their targets are equal, +1 when z is larger (a smaller target).
func (z ZBit) Cmp(o ZBit) int {
	a, b := z.TargetBytes(), o.TargetBytes()
	for i := range a {
		if a[i] != b[i] {
			if a[i] > b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// AtLeast reports whether z's target is at most o's target — z is worth at least o.
func (z ZBit) AtLeast(o ZBit) bool { return z.Cmp(o) >= 0 }

// MaxReadBackZ is the largest z a read-back gives (SNP-01 §Adding notes).
const MaxReadBackZ = 247

// FromTarget reads a target back as a Z-bit (SNP-01 §Adding notes): z = 256 − bitlen(T), plus one when T is a
// power of two, and cc the largest c with T(z, c) ≥ T. The map reverses exactly for 1 ≤ z ≤ 247; a target that would
// read back above that is out of range (ErrNoZBit).
func FromTarget(t *big.Int) (ZBit, error) {
	if t.Sign() <= 0 {
		return ZBit{}, ErrNoZBit
	}
	bl := t.BitLen()
	z := 256 - bl
	if isPow2(t) {
		z++
	}
	if z < 1 || z > MaxReadBackZ {
		return ZBit{}, ErrNoZBit
	}
	zb := ZBit{Z: uint8(z)}
	for cc := 99; cc >= 0; cc-- {
		zb.CC = uint8(cc)
		if zb.Target().Cmp(t) >= 0 {
			return zb, nil
		}
	}
	return ZBit{}, fmt.Errorf("snp01: no cc for target %x", t) // unreachable: T(z, 0) ≥ T by the choice of z
}

func isPow2(t *big.Int) bool {
	w := t.Bits()
	n := 0
	for _, x := range w {
		n += bits.OnesCount64(uint64(x))
	}
	return n == 1
}

// FromWeight reads a summed weight back as a Z-bit: T_total = ⌊2^384 / W⌋, then FromTarget.
func FromWeight(w *big.Int) (ZBit, error) {
	if w.Sign() <= 0 {
		return ZBit{}, ErrNoZBit
	}
	return FromTarget(new(big.Int).Quo(two384, w))
}
