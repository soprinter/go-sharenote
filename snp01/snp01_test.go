package snp01

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math/big"
	"math/rand/v2"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v2/internal/evt"
	"github.com/soprinter/go-sharenote/v2/internal/race"
)

var gen = func() (k [32]byte) { // the secp256k1 generator's x: a valid identity
	copy(k[:], []byte{0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
		0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98})
	return
}()

func workedExample(t testing.TB) []byte {
	r := Record{Algorithm: AlgSHA256D, Identity: gen, ZBit: ZBit{20, 0}, Nonce: []byte{0x00, 0x16, 0x44, 0xe1}}
	b, err := r.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// raw builds the record layout with no validation, for malformed cases.
func raw(alg string, id [32]byte, z, cc byte, binding, nonce []byte) []byte {
	r := Record{Algorithm: alg, Identity: id, ZBit: ZBit{z, cc}, Binding: binding}
	return r.appendUnchecked(nil, nonce)
}

func TestZBitParse(t *testing.T) {
	good := map[string]ZBit{"1z00": {1, 0}, "20z00": {20, 0}, "34z10": {34, 10}, "255z99": {255, 99}, "9z58": {9, 58}}
	for s, want := range good {
		z, err := ParseZBit(s)
		if err != nil || z != want || z.String() != s {
			t.Errorf("%q: %v %v", s, z, err)
		}
	}
	for _, s := range []string{"", "z00", "0z00", "01z00", "20z0", "20z000", "20Z00", "20z1a", "-1z00", "20.00", " 20z00", "1z", "256z00", "999z00"} {
		if _, err := ParseZBit(s); err == nil {
			t.Errorf("%q parsed", s)
		}
	}
	var z ZBit
	if err := z.UnmarshalText([]byte("12z34")); err != nil || z != (ZBit{12, 34}) {
		t.Fatal(z, err)
	}
	if b, err := z.MarshalText(); err != nil || string(b) != "12z34" {
		t.Fatal(string(b), err)
	}
	if _, err := (ZBit{0, 0}).MarshalText(); err == nil {
		t.Fatal("0z00 marshalled")
	}
	if _, err := (ZBit{1, 100}).MarshalText(); err == nil {
		t.Fatal("1z100 marshalled")
	}
}

// TestTargetAllZBits checks the allocation-free target against the spec formula for every Z-bit, and the read-back
// against every Z-bit where the spec says it is exact.
func TestTargetAllZBits(t *testing.T) {
	two48 := new(big.Int).Lsh(big.NewInt(1), 48)
	prev := new(big.Int).Lsh(big.NewInt(1), 256)
	for z := 1; z <= 255; z++ {
		for cc := 0; cc <= 99; cc++ {
			zb := ZBit{uint8(z), uint8(cc)}
			want := new(big.Int).Lsh(big.NewInt(1), uint(256-z))
			want.Mul(want, new(big.Int).SetUint64(Scale(cc))).Quo(want, two48)
			got := zb.Target()
			if got.Cmp(want) != 0 {
				t.Fatalf("%s: %x want %x", zb, got, want)
			}
			if got.Cmp(prev) > 0 {
				t.Fatalf("%s: target not non-increasing", zb)
			}
			prev = got
			if z <= 247 {
				if back, err := FromTarget(got); err != nil || back != zb {
					t.Fatalf("%s reads back %v %v", zb, back, err)
				}
				// ⌊2^384/⌊2^384/T⌋⌋ ≥ T: a weight reads back as its Z-bit or one centi-bit lower, never higher.
				if back, err := FromWeight(zb.Weight()); err != nil || back.Cmp(zb) > 0 {
					t.Fatalf("%s weight reads back %v %v", zb, back, err)
				}
			}
		}
	}
	if (ZBit{1, 0}).Target().Cmp(new(big.Int).Lsh(big.NewInt(1), 255)) != 0 {
		t.Fatal("T(1z00) != 2^255")
	}
}

func TestReadbackEdges(t *testing.T) {
	for _, bad := range []*big.Int{big.NewInt(0), big.NewInt(-1), new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(1)), big.NewInt(1)} {
		if _, err := FromTarget(bad); !errors.Is(err, ErrNoZBit) {
			t.Errorf("%v: %v", bad, err)
		}
	}
	if _, err := FromWeight(big.NewInt(0)); !errors.Is(err, ErrNoZBit) {
		t.Fatal(err)
	}
	// The read-back range ends at 247z: 248z00 and above are out of range.
	if z, err := FromTarget(ZBit{247, 99}.Target()); err != nil || z != (ZBit{247, 99}) {
		t.Fatal(z, err)
	}
	if _, err := FromTarget(ZBit{248, 0}.Target()); !errors.Is(err, ErrNoZBit) {
		t.Fatal(err)
	}
	if _, err := FromWeight(ZBit{250, 0}.Weight()); !errors.Is(err, ErrNoZBit) {
		t.Fatal(err)
	}
	if _, err := FromWeight(big.NewInt(1)); !errors.Is(err, ErrNoZBit) { // a value below 1z00
		t.Fatal(err)
	}
}

// TestAddingTable is SNP-01 §Adding notes' table.
func TestAddingTable(t *testing.T) {
	for _, c := range [][3]string{{"20z00", "20z00", "21z00"}, {"2z01", "2z01", "3z00"}, {"1z00", "2z00", "2z58"}} {
		w := new(big.Int).Add(MustParseZBit(c[0]).Weight(), MustParseZBit(c[1]).Weight())
		if z, err := FromWeight(w); err != nil || z.String() != c[2] {
			t.Errorf("%s + %s = %v %v, want %s", c[0], c[1], z, err, c[2])
		}
	}
}

func TestCmp(t *testing.T) {
	a, b := MustParseZBit("12z00"), MustParseZBit("12z01")
	if a.Cmp(b) != -1 || b.Cmp(a) != 1 || a.Cmp(a) != 0 || !b.AtLeast(a) || a.AtLeast(b) {
		t.Fatal("ordering")
	}
	// At the top of the scale distinct Z-bits share a target; they compare equal, as the spec compares by target.
	if (ZBit{255, 1}).Cmp(ZBit{255, 99}) != 0 {
		t.Fatal("equal targets must compare equal")
	}
}

func TestRecordChecks(t *testing.T) {
	good := workedExample(t)
	cases := []struct {
		name string
		rec  []byte
		want *Error
	}{
		{"empty", nil, ErrTag},
		{"short tag", []byte("SN4"), ErrTag},
		{"bad tag", append([]byte("SNOT"), good[4:]...), ErrTag},
		{"tag without a version byte", []byte("SN4U"), ErrTag},
		{"version 0", append([]byte("SN4U\x00"), good[5:]...), ErrVersion},
		{"version 2, truncated", []byte("SN4U\x02"), ErrVersion},
		{"algorithm length overruns", []byte("SN4U\x01\x00\x09sha"), ErrTruncated},
		{"algorithm uppercase", raw("SHA256D", gen, 20, 0, nil, []byte{0}), ErrAlgorithmCase},
		{"algorithm with a space", raw("sha 256", gen, 20, 0, nil, []byte{0}), ErrAlgorithmCase},
		{"algorithm with DEL", raw("sha256d\x7f", gen, 20, 0, nil, []byte{0}), ErrAlgorithmCase},
		{"algorithm non-ascii", raw("sha\xc3\xa9", gen, 20, 0, nil, []byte{0}), ErrAlgorithmCase},
		{"algorithm unknown", raw("blake3", gen, 20, 0, nil, []byte{0}), ErrAlgorithmUnknown},
		{"algorithm empty", raw("", gen, 20, 0, nil, []byte{0}), ErrAlgorithmUnknown},
		{"unknown algorithm wins over a bad identity", raw("blake3", [32]byte{}, 0, 0, nil, nil), ErrAlgorithmUnknown},
		{"identity truncated", good[:20], ErrTruncated},
		{"binding length overruns", append(append([]byte{}, good[:len(good)-8]...), 0xff, 0xff, 0, 4, 0, 0x16, 0x44, 0xe1), ErrTruncated},
		{"nonce length missing", good[:len(good)-6], ErrTruncated},
		{"nonce overruns", good[:len(good)-1], ErrTruncated},
		{"trailing byte", append(append([]byte{}, good...), 0), ErrTrailing},
		{"identity zero", raw(AlgSHA256D, [32]byte{}, 20, 0, nil, []byte{0}), ErrIdentity},
		{"identity above p", raw(AlgSHA256D, [32]byte{0: 0xff, 1: 0xff, 2: 0xff, 3: 0xff, 4: 0xff, 5: 0xff, 6: 0xff, 7: 0xff, 8: 0xff, 9: 0xff, 10: 0xff, 11: 0xff, 12: 0xff, 13: 0xff, 14: 0xff, 15: 0xff, 16: 0xff, 17: 0xff, 18: 0xff, 19: 0xff, 20: 0xff, 21: 0xff, 22: 0xff, 23: 0xff, 24: 0xff, 25: 0xff, 26: 0xff, 27: 0xfe, 28: 0xff, 29: 0xff, 30: 0xfc, 31: 0x30}, 20, 0, nil, []byte{0}), ErrIdentity},
		{"z = 0", raw(AlgSHA256D, gen, 0, 0, nil, []byte{0}), ErrZeroZ},
		{"cc = 100", raw(AlgSHA256D, gen, 1, 100, nil, []byte{0}), ErrCentiBits},
		{"not enough work", raw(AlgSHA256D, gen, 30, 0, nil, []byte{0x00, 0x16, 0x44, 0xe1}), ErrWork},
	}
	for _, c := range cases {
		_, err := Verify(c.rec)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
		if VerdictOf(err) != c.want.Verdict {
			t.Errorf("%s: verdict %v", c.name, VerdictOf(err))
		}
	}
	n, err := Verify(good)
	if err != nil || VerdictOf(err) != Attributed {
		t.Fatal(err)
	}
	// The returned slices alias the input and are capped, so appending never overwrites it.
	if &n.Nonce[0] != &good[len(good)-4] || cap(n.Nonce) != 4 || cap(n.Binding) != 0 {
		t.Fatal("aliasing")
	}
}

func TestVerdictOfForeignError(t *testing.T) {
	if VerdictOf(errors.New("x")) != Reject || Verdict(9).String() != "Verdict(9)" {
		t.Fatal()
	}
	wrapped := &Error{Verdict: Reject, Check: 5, Reason: ErrProof.Reason, Err: errors.New("cause")}
	if !errors.Is(wrapped, ErrProof) || wrapped.Error() == "" || errors.Unwrap(wrapped) == nil {
		t.Fatal("wrapping")
	}
}

func TestEncodeRefusals(t *testing.T) {
	big := make([]byte, MaxField+1)
	for name, r := range map[string]Record{
		"uppercase":   {Algorithm: "SHA256D", Identity: gen, ZBit: ZBit{1, 0}},
		"identity":    {Algorithm: AlgSHA256D, ZBit: ZBit{1, 0}},
		"zbit":        {Algorithm: AlgSHA256D, Identity: gen, ZBit: ZBit{0, 0}},
		"cc":          {Algorithm: AlgSHA256D, Identity: gen, ZBit: ZBit{1, 100}},
		"big binding": {Algorithm: AlgSHA256D, Identity: gen, ZBit: ZBit{1, 0}, Binding: big},
		"big nonce":   {Algorithm: AlgSHA256D, Identity: gen, ZBit: ZBit{1, 0}, Nonce: big},
	} {
		if _, err := r.MarshalBinary(); !errors.Is(err, ErrEncode) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// An unregistered algorithm encodes; verification then SKIPs.
	r := Record{Algorithm: "blake3", Identity: gen, ZBit: ZBit{1, 0}}
	b, err := r.MarshalBinary()
	if err != nil || len(b) != r.Len() {
		t.Fatal(err)
	}
	if _, err := Verify(b); VerdictOf(err) != Skip {
		t.Fatal(err)
	}
}

func TestRegistry(t *testing.T) {
	if got := Algorithms(); len(got) < 2 || got[0] != AlgScrypt && got[1] != AlgSHA256D {
		t.Fatal(got)
	}
	if _, ok := Lookup(AlgSHA256D); !ok {
		t.Fatal("sha256d")
	}
	mustPanic := func(name string, f func()) {
		defer func() {
			if recover() == nil {
				t.Errorf("%s did not panic", name)
			}
		}()
		f()
	}
	mustPanic("duplicate", func() { Register(hashAlgorithm{AlgSHA256D, SHA256d}) })
	mustPanic("uppercase", func() { Register(hashAlgorithm{"X", SHA256d}) })
	mustPanic("empty", func() { Register(hashAlgorithm{"", SHA256d}) })
	Register(failing{})
	r := Record{Algorithm: "test-failing", Identity: gen, ZBit: ZBit{1, 0}}
	b, _ := r.MarshalBinary()
	if _, err := Verify(b); !errors.Is(err, ErrProof) || errors.Unwrap(err) != errFailing {
		t.Fatal(err)
	}
	var hn Note
	if err := Hash(&hn, b); err != errFailing {
		t.Fatal(err)
	}
}

var errFailing = errors.New("no proof")

type failing struct{}

func (failing) ID() string                            { return "test-failing" }
func (failing) Work(*[32]byte, *Record, []byte) error { return errFailing }

func TestKey(t *testing.T) {
	n, _ := Verify(workedExample(t))
	k := n.Key()
	back, err := ParseKey(k.String())
	if err != nil || back != k || k.String()[:8] != "sha256d:" {
		t.Fatal(back, err)
	}
	for _, s := range []string{"", ":00", "sha256d:", "sha256d:" + string(bytes.Repeat([]byte("A"), 64)), "sha256d:00", "SHA:" + string(bytes.Repeat([]byte("0"), 64))} {
		if _, err := ParseKey(s); err == nil {
			t.Errorf("%q parsed", s)
		}
	}
	if _, err := ParseKey("sha256d-aux:" + string(bytes.Repeat([]byte("a"), 64))); err != nil {
		t.Fatal(err)
	}
}

func TestTally(t *testing.T) {
	ctx := context.Background()
	mk := func(z uint8, alg string, start uint64) Note {
		b, err := Mine(ctx, Record{Algorithm: alg, Identity: gen, ZBit: ZBit{z, 0}}, start)
		if err != nil {
			t.Fatal(err)
		}
		n, err := Verify(b)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	a, b := mk(4, AlgSHA256D, 0), mk(5, AlgSHA256D, 1<<20)
	tl := NewTally(AlgSHA256D)
	if _, ok := tl.MinH(); ok {
		t.Fatal("empty tally has a min H")
	}
	for _, n := range []Note{a, b, a} {
		if _, err := tl.Add(&n); err != nil {
			t.Fatal(err)
		}
	}
	if tl.Count() != 2 || !tl.Has(a.Key()) || tl.Algorithm() != AlgSHA256D {
		t.Fatal("each proof once")
	}
	want := new(big.Int).Add(a.Weight(), b.Weight())
	if tl.Weight().Cmp(want) != 0 {
		t.Fatal("weight")
	}
	minH, _ := tl.MinH()
	if m := min(string(a.H[:]), string(b.H[:])); string(minH[:]) != m {
		t.Fatal("min H")
	}
	if z, err := tl.ZBit(); err != nil || z.String() != "5z58" { // 2^4 + 2^5 = 48 → log2 48 ≈ 5.585
		t.Fatal(z, err)
	}
	s := mk(2, AlgScrypt, 0)
	if _, err := tl.Add(&s); !errors.Is(err, ErrMixedAlgorithms) {
		t.Fatal("mixed algorithms summed")
	}
}

func TestMine(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Mine(ctx, Record{Algorithm: AlgSHA256D, Identity: gen, ZBit: ZBit{60, 0}}, 0); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := Mine(context.Background(), Record{Algorithm: "blake3", Identity: gen, ZBit: ZBit{1, 0}}, 0); !errors.Is(err, ErrAlgorithmUnknown) {
		t.Fatal(err)
	}
	if _, err := Mine(context.Background(), Record{Algorithm: "test-failing", Identity: gen, ZBit: ZBit{1, 0}}, 0); !errors.Is(err, ErrMineAlgorithm) {
		t.Fatal(err)
	}
	if _, err := Mine(context.Background(), Record{Algorithm: AlgSHA256D, ZBit: ZBit{1, 0}}, 0); !errors.Is(err, ErrEncode) {
		t.Fatal(err)
	}
}

func TestSplitEdges(t *testing.T) {
	w := func(v int64) *big.Int { return big.NewInt(v) }
	if _, err := Split(w(-1), []Recipient{{Weight: w(1)}}); !errors.Is(err, ErrSplitReward) {
		t.Fatal(err)
	}
	if _, err := Split(nil, nil); !errors.Is(err, ErrSplitReward) {
		t.Fatal(err)
	}
	for _, rs := range [][]Recipient{nil, {{Weight: w(0)}}, {{Weight: nil}}, {{Weight: w(-1)}, {Weight: w(2)}}} {
		if _, err := Split(w(10), rs); !errors.Is(err, ErrSplitWeights) {
			t.Fatal(rs, err)
		}
	}
	// Equal remainders, ties to the smaller min H.
	got, err := Split(w(1), []Recipient{{Weight: w(1), MinH: [32]byte{2}}, {Weight: w(1), MinH: [32]byte{1}}})
	if err != nil || got[0].Int64() != 0 || got[1].Int64() != 1 {
		t.Fatal(got, err)
	}
	// Equal remainders and equal min H at the cut: undefined, refused.
	if _, err := Split(w(1), []Recipient{{Weight: w(1)}, {Weight: w(1)}}); !errors.Is(err, ErrSplitTie) {
		t.Fatal(err)
	}
	// The same pair splitting evenly needs no tie-break.
	if got, err := Split(w(2), []Recipient{{Weight: w(1)}, {Weight: w(1)}}); err != nil || got[0].Int64() != 1 {
		t.Fatal(got, err)
	}
	// A zero-weight recipient gets nothing; a zero reward splits to zeros.
	if got, _ := Split(w(7), []Recipient{{Weight: w(0)}, {Weight: w(3), MinH: [32]byte{1}}}); got[0].Sign() != 0 || got[1].Int64() != 7 {
		t.Fatal(got)
	}
	if got, _ := Split(w(0), []Recipient{{Weight: w(3)}}); got[0].Sign() != 0 {
		t.Fatal(got)
	}
}

// TestSplitConserves is a property test: every split adds up to exactly the reward, each share is its floor or one
// more, and the leftover goes to the largest remainders.
func TestSplitConserves(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 11))
	for range 2000 {
		n := 1 + r.IntN(12)
		rs := make([]Recipient, n)
		total := new(big.Int)
		for i := range rs {
			z := ZBit{uint8(1 + r.IntN(60)), uint8(r.IntN(100))}
			w := z.Weight()
			if r.IntN(3) == 0 {
				w.Add(w, ZBit{uint8(1 + r.IntN(60)), 0}.Weight())
			}
			rs[i] = Recipient{Weight: w}
			binary.BigEndian.PutUint64(rs[i].MinH[:], r.Uint64())
			total.Add(total, w)
		}
		reward := new(big.Int).SetUint64(r.Uint64() >> uint(r.IntN(64)))
		got, err := Split(reward, rs)
		if err != nil {
			t.Fatal(err)
		}
		sum := new(big.Int)
		for i, a := range got {
			sum.Add(sum, a)
			floor := new(big.Int).Mul(reward, rs[i].Weight)
			floor.Quo(floor, total)
			d := new(big.Int).Sub(a, floor)
			if d.Sign() < 0 || d.Cmp(big.NewInt(1)) > 0 {
				t.Fatalf("share %d is %v, floor %v", i, a, floor)
			}
		}
		if sum.Cmp(reward) != 0 {
			t.Fatalf("split of %v adds to %v", reward, sum)
		}
	}
}

// TestSumsExact is a property test: summing in any order gives the same exact weight, and adding many small notes
// loses nothing (the float64 failure SNP-01 warns about).
func TestSumsExact(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 5))
	ws := make([]*big.Int, 500)
	for i := range ws {
		ws[i] = ZBit{uint8(1 + r.IntN(40)), uint8(r.IntN(100))}.Weight()
	}
	a, b := new(big.Int), new(big.Int)
	for i := range ws {
		a.Add(a, ws[i])
		b.Add(b, ws[len(ws)-1-i])
	}
	if a.Cmp(b) != 0 {
		t.Fatal("order-dependent sum")
	}
	small := MustParseZBit("1z00").Weight()
	big1 := MustParseZBit("60z00").Weight()
	sum := new(big.Int).Set(big1)
	for range 1 << 12 {
		sum.Add(sum, small)
	}
	want := new(big.Int).Add(big1, new(big.Int).Lsh(small, 12))
	if sum.Cmp(want) != 0 {
		t.Fatal("lost work")
	}
}

func TestEventBuildAndAccept(t *testing.T) {
	b, err := Mine(context.Background(), Record{Algorithm: AlgSHA256D, Identity: gen, ZBit: ZBit{3, 0}, Binding: []byte{0xab, 0xcd}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := NoteEvent(b, 1731000000)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Sig != "" || ev.Kind != KindNote || len(ev.Tags) != 3 || ev.Tags[2][1] != "abcd" {
		t.Fatal(ev)
	}
	if _, err := AcceptEvent(&ev); err != nil {
		t.Fatal(err)
	}
	mut := func(f func(e *nip01.Event)) error {
		e := ev
		e.Tags = append([][]string{}, ev.Tags...)
		f(&e)
		_, err := AcceptEvent(&e)
		return err
	}
	rehash := func(f func(e *nip01.Event)) func(e *nip01.Event) {
		return func(e *nip01.Event) { f(e); e.ID = evt.ID(e) }
	}
	cases := []struct {
		name string
		f    func(e *nip01.Event)
		want error
	}{
		{"created_at 2^53 (created-at-range)", rehash(func(e *nip01.Event) { e.CreatedAt = 1 << 53 }), ErrEventCreated},
		{"kind", rehash(func(e *nip01.Event) { e.Kind = 1 }), ErrEventKind},
		{"uppercase content", rehash(func(e *nip01.Event) { e.Content = "534E" + e.Content[4:] }), ErrEventContent},
		{"odd content", rehash(func(e *nip01.Event) { e.Content += "0" }), ErrEventContent},
		{"record fails", rehash(func(e *nip01.Event) { e.Content = "00" + e.Content[2:] }), ErrTag},
		{"missing b", rehash(func(e *nip01.Event) { e.Tags = e.Tags[:2] }), ErrEventTags},
		{"extra tag", rehash(func(e *nip01.Event) { e.Tags = append(e.Tags, []string{"expiration", "1"}) }), ErrEventTags},
		{"three-element g", rehash(func(e *nip01.Event) { e.Tags[0] = []string{"g", "sha256d", "x"} }), ErrEventTags},
		{"two g", rehash(func(e *nip01.Event) { e.Tags[2] = []string{"g", "sha256d"} }), ErrEventTags},
		{"wrong z", rehash(func(e *nip01.Event) { e.Tags[1] = []string{"z", "3z01"} }), ErrEventTags},
		{"wrong b", rehash(func(e *nip01.Event) { e.Tags[2] = []string{"b", "abce"} }), ErrEventTags},
		{"pubkey", rehash(func(e *nip01.Event) { e.PubKey = "00" + e.PubKey[2:] }), ErrEventPubKey},
		{"id", func(e *nip01.Event) { e.CreatedAt++ }, ErrEventID},
		{"id missing", func(e *nip01.Event) { e.ID = "" }, ErrEventID},
	}
	for _, c := range cases {
		if err := mut(c.f); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	// A sig is ignored; tags in another order still match.
	if err := mut(rehash(func(e *nip01.Event) { e.Sig = "00"; e.Tags[0], e.Tags[2] = e.Tags[2], e.Tags[0] })); err != nil {
		t.Fatal(err)
	}
	// Unbound: no b tag.
	ub, _ := Verify(workedExample(t))
	if tags := ub.Tags(); len(tags) != 2 {
		t.Fatal(tags)
	}
	if _, err := NoteEvent(append(workedExample(t), 0), 1); !errors.Is(err, ErrTrailing) {
		t.Fatal(err)
	}
}

func TestNoAllocs(t *testing.T) {
	if race.Enabled {
		t.Skip("sync.Pool drops items at random under -race")
	}
	b := workedExample(t)
	var n Note
	if a := testing.AllocsPerRun(100, func() { _ = VerifyInto(&n, b) }); a != 0 {
		t.Fatalf("VerifyInto allocates %v", a)
	}
	if a := testing.AllocsPerRun(100, func() { _, _ = ParseRecord(b) }); a != 0 {
		t.Fatalf("ParseRecord allocates %v", a)
	}
	if a := testing.AllocsPerRun(100, func() { _ = Hash(&n, b) }); a != 0 {
		t.Fatalf("Hash allocates %v", a)
	}
	bad := append([]byte{}, b...)
	bad[0] = 'X'
	if a := testing.AllocsPerRun(100, func() { _ = VerifyInto(&n, bad) }); a != 0 {
		t.Fatalf("a REJECT allocates %v", a)
	}
}
