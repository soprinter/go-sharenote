package sharenote

import (
	"fmt"
	"math/big"
	"strconv"
	"strings"
)

// scaleBits is the fixed-point scale of the denomination scale table (NIP-SN
// §Z-Arithmetic): every entry S[cc] is 2**(48 - cc/100) rounded half away from
// zero, so target(z,cc) = (2**(256-z) * S[cc]) >> 48.
const scaleBits = 48

// scaleTable is the normative denomination scale table S[0..99]
// (vectors/scale-table.json): S[cc] = round_half_away(2**(48 - cc/100)), with
// S[0] = 2**48. It is authored once and read at runtime — never recomputed with
// exp2 — so every platform resolves a label to the identical target with no
// floating-point divergence (NIP-SN §Z-Arithmetic).
var scaleTable = [100]int64{
	281474976710656, 279530687024667, 277599827528556, 275682305453224, 273778028670377,
	271886905688097, 270008845646447, 268143758313103, 266291554079025, 264452143954145,
	262625439563097, 260811353140964, 259009797529070, 257220686170786, 255443933107372,
	253679452973851, 251927160994904, 250186972980797, 248458805323338, 246742574991859,
	245038199529225, 243345597047876, 241664686225891, 239995386303078, 238337617077099,
	236691298899613, 235056352672450, 233432699843812, 231820262404496, 230218962884149,
	228628724347546, 227049470390891, 225481125138147, 223923613237393, 222376859857200,
	220840790683039, 219315331913707, 217800410257785, 216295952930114, 214801887648299,
	213318142629235, 211844646585660, 210381328722730, 208928118734616, 207484946801125,
	206051743584350, 204628440225334, 203214968340765, 201811260019689, 200417247820245,
	199032864766430, 197658044344876, 196292720501658, 194936827639116, 193590300612709,
	192253074727881, 190925085736954, 189606269836042, 188296563661983, 186995904289297,
	185704229227163, 184421476416415, 183147584226560, 181882491452819, 180626137313186,
	179378461445504, 178139403904572, 176908905159257, 175686906089641, 174473347984174,
	173268172536857, 172071321844442, 170882738403647, 169702365108392, 168530145247060,
	167366022499769, 166209940935666, 165061845010243, 163921679562664, 162789389813116,
	161664921360180, 160548220178213, 159439232614756, 158337905387954, 157244185583997,
	156158020654576, 155079358414361, 154008147038492, 152944335060090, 151887871367783,
	150838705203251, 149796786158788, 148762064174879, 147734489537795, 146714012877205,
	145700585163805, 144694157706960, 143694682152365, 142702110479724, 141716395000440,
}

// two256 is the constant 2**256.
var two256 = new(big.Int).Lsh(big.NewInt(1), 256)

// labelTargetInt returns the canonical 256-bit target of a denomination label
// (z, cc): target(z,cc) = (2**(256-z) * S[cc]) >> 48 (NIP-SN §Z-Arithmetic,
// "label -> target"). It assumes 1 <= z <= 256 and 0 <= cc <= 99; callers that
// accept untrusted input validate the range first (see [LabelToTarget]).
func labelTargetInt(z, cc int) *big.Int {
	t := new(big.Int).Lsh(big.NewInt(1), uint(256-z))
	t.Mul(t, big.NewInt(scaleTable[cc]))
	return t.Rsh(t, scaleBits)
}

// targetLabelInt resolves a 256-bit target to its canonical denomination
// components (z, cc) by the exact integer map (NIP-SN §Z-Arithmetic,
// "target -> label"): z = floor(log2(2**256/T)) with the exact power-of-two
// correction, then cc = max{ c in [0,99] : target(z,c) >= T }. There is no
// 1e-9 epsilon (a removed float-era artifact); the result is bit-identical to
// vectors/check.py's target_to_label across the lattice.
func targetLabelInt(target *big.Int) (z, cc int) {
	if target == nil || target.Sign() <= 0 {
		return 0, 0
	}
	// z = z0+1 if (T << (z0+1)) <= 2**256 else z0. The +1 handles exact powers
	// of two, where a bare 256-bitlength is off by one.
	z0 := 256 - target.BitLen()
	zc := z0 + 1
	if zc < 0 {
		// target > 2**256 (not a representable note); clamp to the zero label.
		return 0, 0
	}
	shifted := new(big.Int).Lsh(target, uint(zc))
	if shifted.Cmp(two256) <= 0 {
		z = zc
	} else {
		z = z0
	}
	if z < 0 {
		z = 0
	}
	// cc = the greatest canonical denomination whose target still admits T.
	for c := 99; c >= 0; c-- {
		if labelTargetInt(z, c).Cmp(target) >= 0 {
			return z, c
		}
	}
	return z, 0
}

// parseZcc splits a denomination label "NNzcc" into its integer components,
// accepting any case (the "z" separator may be upper or lower). cc may be one or
// two digits; an absent cc is read as zero.
func parseZcc(label string) (z, cc int, err error) {
	s := strings.ToLower(strings.TrimSpace(label))
	i := strings.IndexByte(s, 'z')
	if i <= 0 {
		return 0, 0, fmt.Errorf("sharenote: %q is not a NNzcc label", label)
	}
	if z, err = strconv.Atoi(s[:i]); err != nil {
		return 0, 0, fmt.Errorf("sharenote: label %q has a non-integer z: %w", label, err)
	}
	rest := s[i+1:]
	if rest == "" {
		return z, 0, nil
	}
	if cc, err = strconv.Atoi(rest); err != nil {
		return 0, 0, fmt.Errorf("sharenote: label %q has non-integer centibits: %w", label, err)
	}
	return z, cc, nil
}

// LabelToTarget returns the canonical 256-bit integer target that a denomination
// label resolves to, by the exact integer map of NIP-SN §Z-Arithmetic
// (target(z,cc) = (2**(256-z)·S[cc]) >> 48). Parsing accepts any case; the
// emitted form elsewhere is lowercase (§Wire Conventions). z must be in [1,255]
// — z = 0 overflows 32 bytes and is rejected — and cc in [0,99]. This is the
// value side of a label: a validator compares exact targets, never labels (A2).
func LabelToTarget(label string) (*big.Int, error) {
	z, cc, err := parseZcc(label)
	if err != nil {
		return nil, err
	}
	if z < 1 {
		return nil, fmt.Errorf("sharenote: label %q has z = 0 (target overflow — unrepresentable)", label)
	}
	if z > 255 {
		return nil, fmt.Errorf("sharenote: label %q has z = %d > 255 (target underflow)", label, z)
	}
	if cc < 0 || cc > 99 {
		return nil, fmt.Errorf("sharenote: label %q has centibits %d outside [0,99]", label, cc)
	}
	return labelTargetInt(z, cc), nil
}

// TargetToLabel renders a 256-bit integer target as its canonical lowercase
// denomination label "NNzcc" (NIP-SN §Z-Arithmetic, "target -> label"; §Wire
// Conventions "MUST emit lowercase"). The label is display/routing only and
// never verifies or values a proof (A2).
func TargetToLabel(target *big.Int) string {
	z, cc := targetLabelInt(target)
	return fmt.Sprintf("%dz%02d", z, cc)
}

// DifficultyToLabel renders an exact continuous difficulty D as its canonical
// lowercase denomination label, via the effective target floor(2**256 / D)
// (NIP-SN §Z-Arithmetic). This is the display label of an aggregated, deduped
// D-sum (SNP-03 `total`): the exact D is authoritative, the label a lossy
// projection (A2). A non-positive difficulty yields "0z00".
func DifficultyToLabel(d *big.Rat) string {
	if d == nil || d.Sign() <= 0 {
		return "0z00"
	}
	// T = floor(2**256 / D) = floor(2**256 * Den / Num).
	t := new(big.Int).Mul(two256, d.Denom())
	t.Quo(t, d.Num())
	return TargetToLabel(t)
}
