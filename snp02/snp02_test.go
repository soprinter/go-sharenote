package snp02

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/big"
	"testing"

	"github.com/soprinter/go-sharenote/v2/internal/pow"
	"github.com/soprinter/go-sharenote/v2/internal/race"
	"github.com/soprinter/go-sharenote/v2/snp01"
)

var alice = func() (k [32]byte) {
	copy(k[:], unhexMust("a64db41e2968c849c2a5615ba0d6e816734a6d3e6ea6ecd6f3acb7d59daa9102"))
	return
}()

func unhexMust(s string) []byte {
	b := make([]byte, len(s)/2)
	for i := range b {
		var v byte
		for _, c := range s[2*i : 2*i+2] {
			v <<= 4
			switch {
			case c >= '0' && c <= '9':
				v |= byte(c - '0')
			default:
				v |= byte(c-'a') + 10
			}
		}
		b[i] = v
	}
	return b
}

func dsha(b []byte) (h [32]byte) { pow.Sha256d(&h, b); return }

// TestSlotExample is SNP-02 §Commitment's worked example: n = 1, h = 2 gives slot 1.
func TestSlotExample(t *testing.T) {
	r := uint32(1)
	r = r*1103515245 + 12345
	if r != 1103527590 {
		t.Fatal(r)
	}
	r += ChainID
	if r != 1103548916 {
		t.Fatal(r)
	}
	r = r*1103515245 + 12345
	if r != 3965185309 || Slot(1, 2) != 1 {
		t.Fatal(r, Slot(1, 2))
	}
	for n := uint32(0); n < 100; n++ {
		if Slot(n, 0) != 0 {
			t.Fatal("h = 0: the z-chain is alone")
		}
	}
	// Two chains land in the same slot exactly when their ids agree in the lowest h bits.
	for h := 0; h <= 8; h++ {
		other := ChainID ^ (1 << uint(h))
		for n := uint32(0); n < 50; n++ {
			if SlotOf(other, n, h) != Slot(n, h) || SlotOf(ChainID^(1<<uint(h+1))^1, n, h+1) == Slot(n, h+1) {
				t.Fatalf("h %d n %d", h, n)
			}
		}
	}
}

func TestCommitmentRoundTrip(t *testing.T) {
	c := Commitment{Root: dsha([]byte("root")), TreeSize: 4, MerkleNonce: 7}
	b := c.Bytes()
	if !bytes.Equal(b[:4], Marker[:]) || b[4] != c.Root[31] || binary.LittleEndian.Uint32(b[36:]) != 4 {
		t.Fatalf("%x", b)
	}
	script := append(append([]byte{0x03, 1, 0, 0, 0x2c}, b[:]...), 4, 0, 0, 0, 0)
	got, err := FindCommitment(script)
	if err != nil || got != c {
		t.Fatal(got, err)
	}
	if _, err := FindCommitment([]byte{1, 2, 3}); !errors.Is(err, ErrMarkerCount) {
		t.Fatal(err)
	}
	if _, err := FindCommitment(append(script, Marker[:]...)); !errors.Is(err, ErrMarkerCount) {
		t.Fatal(err)
	}
	if _, err := FindCommitment(script[:4+5+30]); !errors.Is(err, ErrMarkerRoom) {
		t.Fatal(err)
	}
}

func coinbaseWith(script []byte, outputs ...TxOut) []byte {
	cb := binary.LittleEndian.AppendUint32(nil, 1)
	cb = AppendCompactSize(cb, 1)
	cb = append(cb, make([]byte, 32)...)
	cb = binary.LittleEndian.AppendUint32(cb, 0xffffffff)
	cb = AppendCompactSize(cb, uint64(len(script)))
	cb = append(cb, script...)
	cb = binary.LittleEndian.AppendUint32(cb, 0xffffffff)
	cb = AppendCompactSize(cb, uint64(len(outputs)))
	for _, o := range outputs {
		cb = binary.LittleEndian.AppendUint64(cb, o.Value)
		cb = AppendCompactSize(cb, uint64(len(o.Script)))
		cb = append(cb, o.Script...)
	}
	return binary.LittleEndian.AppendUint32(cb, 0)
}

func TestCoinbaseParse(t *testing.T) {
	script := bytes.Repeat([]byte{0x51}, 300) // a 300-byte script: compact size FD 2C 01
	cb := coinbaseWith(script, TxOut{5000000000, []byte{0x51}}, TxOut{0, []byte{0x6a}})
	got, err := ParseCoinbase(cb)
	if err != nil || !bytes.Equal(got.FirstScript, script) || len(got.Outputs) != 2 || got.Outputs[0].Value != 5000000000 || got.Inputs != 1 || got.Version != 1 {
		t.Fatal(got, err)
	}
	if s, err := CoinbaseScript(cb); err != nil || !bytes.Equal(s, script) {
		t.Fatal(err)
	}
	// SplitCoinbase: the coinbase at the start, whatever follows it.
	if c, rest, err := SplitCoinbase(append(append([]byte{}, cb...), 7, 8)); err != nil || !bytes.Equal(c, cb) || !bytes.Equal(rest, []byte{7, 8}) {
		t.Fatal(err)
	}
	if c, rest, err := SplitCoinbase(cb); err != nil || len(c) != len(cb) || len(rest) != 0 {
		t.Fatal(err)
	}
	if _, _, err := SplitCoinbase(cb[:len(cb)-1]); !errors.Is(err, ErrCoinbaseTruncated) {
		t.Fatal(err)
	}
	cases := map[string]struct {
		b    []byte
		want error
	}{
		"empty":            {nil, ErrCoinbaseTruncated},
		"no inputs":        {append([]byte{1, 0, 0, 0, 0}, cb[5:]...), ErrCoinbaseNoInputs},
		"trailing":         {append(append([]byte{}, cb...), 0), ErrCoinbaseTrailing},
		"truncated":        {cb[:len(cb)-1], ErrCoinbaseTruncated},
		"cut in outpoint":  {cb[:20], ErrCoinbaseTruncated},
		"cut in script":    {cb[:50], ErrCoinbaseTruncated},
		"non-minimal FD":   {coinbaseNonMinimal([]byte{0xfd, 0x05, 0x00}), ErrCompactSize},
		"non-minimal FE":   {coinbaseNonMinimal([]byte{0xfe, 0xff, 0xff, 0x00, 0x00}), ErrCompactSize},
		"non-minimal FF":   {coinbaseNonMinimal([]byte{0xff, 1, 0, 0, 0, 0, 0, 0, 0}), ErrCompactSize},
		"huge script size": {coinbaseNonMinimal([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}), ErrCoinbaseTruncated},
		"cut compact":      {[]byte{1, 0, 0, 0, 0xfd, 1}, ErrCoinbaseTruncated},
	}
	for name, c := range cases {
		if _, err := ParseCoinbase(c.b); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	// Several inputs: the first one's script is the one returned.
	multi := binary.LittleEndian.AppendUint32(nil, 2)
	multi = append(multi, 2)
	for _, s := range [][]byte{{0xaa}, {0xbb, 0xbb}} {
		multi = append(multi, make([]byte, 36)...)
		multi = append(multi, byte(len(s)))
		multi = append(multi, s...)
		multi = append(multi, 0, 0, 0, 0)
	}
	multi = append(multi, 0, 0, 0, 0, 0)
	if got, err := ParseCoinbase(multi); err != nil || got.Inputs != 2 || !bytes.Equal(got.FirstScript, []byte{0xaa}) {
		t.Fatal(got, err)
	}
}

// coinbaseNonMinimal is a coinbase whose first script length uses the given compact-size bytes.
func coinbaseNonMinimal(size []byte) []byte {
	cb := []byte{1, 0, 0, 0, 1}
	cb = append(cb, make([]byte, 36)...)
	cb = append(cb, size...)
	return append(cb, make([]byte, 5+4+1+4)...)
}

func TestCompactSizeRoundTrip(t *testing.T) {
	for _, n := range []uint64{0, 0xfc, 0xfd, 0xffff, 0x10000, 0xffffffff, 0x100000000, ^uint64(0)} {
		b := AppendCompactSize(nil, n)
		r := reader{b: b}
		got, err := r.compact()
		if err != nil || got != n || r.i != len(b) {
			t.Fatalf("%d: %x %d %v", n, b, got, err)
		}
	}
}

// TestBranchExample is SNP-02 §Merkle branches: a tree of height 2 with the z-chain in slot 1, branch [#3, #2].
func TestBranchExample(t *testing.T) {
	leaves := [4][32]byte{dsha([]byte{0}), dsha([]byte{1}), dsha([]byte{2}), dsha([]byte{3})}
	pair := func(a, b [32]byte) [32]byte { return dsha(append(a[:], b[:]...)) }
	n1, n2 := pair(leaves[0], leaves[1]), pair(leaves[2], leaves[3])
	root := pair(n1, n2)
	b := NewBranch(leaves[0], n2)
	if b.Root(leaves[1], 0b01) != root {
		t.Fatal("slot 1")
	}
	if b.Root(leaves[1], 0b10) == root {
		t.Fatal("order matters")
	}
	if b.Len() != 2 || b.At(1) != n2 || len(b.Hashes()) != 2 {
		t.Fatal("accessors")
	}
	tree, err := NewAuxTree(1, map[uint32][32]byte{ChainID: leaves[1], 0x0001: leaves[0]}, MaxAuxHeight)
	if err != nil {
		t.Fatal(err)
	}
	br, slot, ok := tree.Branch(ChainID)
	if !ok || br.Root(leaves[1], slot) != tree.Root() || slot != Slot(1, tree.Height) {
		t.Fatal("tree branch")
	}
	if _, _, ok := tree.Branch(0x7777); ok {
		t.Fatal("unknown chain")
	}
	if c := tree.Commitment(); c.TreeSize != 1<<uint(tree.Height) || c.Root != tree.Root() {
		t.Fatal(c)
	}
}

func TestAuxTree(t *testing.T) {
	zh := dsha([]byte("z"))
	alone, err := NewAuxTree(9, map[uint32][32]byte{ChainID: zh}, MaxAuxHeight)
	if err != nil || alone.Height != 0 || alone.Root() != zh {
		t.Fatal("alone: h = 0 and the z-chain hash is the root")
	}
	if br, slot, _ := alone.Branch(ChainID); br.Len() != 0 || slot != 0 {
		t.Fatal(br, slot)
	}
	// A chain agreeing with the z-chain in its lowest bits forces a taller tree.
	other := ChainID ^ 0b1000
	tr, err := NewAuxTree(5, map[uint32][32]byte{ChainID: zh, other: dsha([]byte("o"))}, MaxAuxHeight)
	if err != nil || tr.Height != 4 {
		t.Fatal(tr.Height, err)
	}
	for id, leaf := range map[uint32][32]byte{ChainID: zh, other: dsha([]byte("o"))} {
		br, slot, _ := tr.Branch(id)
		if br.Root(leaf, slot) != tr.Root() {
			t.Fatal("branch", id)
		}
	}
	if _, err := NewAuxTree(1, nil, MaxAuxHeight); err == nil {
		t.Fatal("empty tree")
	}
	if _, err := NewAuxTree(1, map[uint32][32]byte{1: {}, 1 | 1<<8: {}}, MaxAuxHeight); !errors.Is(err, ErrSlotsCollide) {
		t.Fatal(err)
	}
}

func TestCoinbaseBranch(t *testing.T) {
	cb := dsha([]byte("coinbase"))
	for n := 0; n <= 9; n++ {
		txs := [][32]byte{cb}
		for i := range n {
			txs = append(txs, dsha([]byte{byte(i)}))
		}
		// The Bitcoin merkle root of all transactions.
		level := append([][32]byte{}, txs...)
		for len(level) > 1 {
			if len(level)%2 == 1 {
				level = append(level, level[len(level)-1])
			}
			next := make([][32]byte, len(level)/2)
			for i := range next {
				next[i] = dsha(append(level[2*i][:], level[2*i+1][:]...))
			}
			level = next
		}
		if CoinbaseBranch(txs[1:]).Root(cb, 0) != level[0] {
			t.Fatalf("%d transactions", n+1)
		}
	}
}

func TestProofLayout(t *testing.T) {
	p := Proof{Header: NewHeader(0x20000000, [32]byte{1}, [32]byte{2}, 3, 0x1e0fffff, 5), Coinbase: []byte{9, 9},
		CoinbaseBranch: NewBranch([32]byte{7}), AuxBranch: NewBranch([32]byte{8}, [32]byte{9}), AuxMask: 1}
	b, err := p.MarshalBinary()
	if err != nil || len(b) != p.Len() {
		t.Fatal(err)
	}
	q, err := UnpackProof(b)
	if err != nil || q.Header != p.Header || !bytes.Equal(q.Coinbase, p.Coinbase) || !bytes.Equal(q.AuxBranch, p.AuxBranch) || q.AuxMask != 1 {
		t.Fatal(q, err)
	}
	for name, c := range map[string]struct {
		b    []byte
		want error
	}{
		"short header":   {b[:50], ErrProofTruncated},
		"coinbase cut":   {b[:83], ErrProofTruncated},
		"no branch":      {b[:84], ErrProofTruncated},
		"branch cut":     {b[:90], ErrProofTruncated},
		"no mask":        {b[:len(b)-1], ErrProofTruncated},
		"trailing":       {append(append([]byte{}, b...), 0), ErrProofTrailing},
		"31 aux hashes":  {append(append(append([]byte{}, b[:85+32]...), 31), make([]byte, 31*32+4)...), ErrBranchLength},
		"31 coinbase br": {append(append([]byte{}, b[:84]...), 31), ErrBranchLength},
	} {
		if _, err := UnpackProof(c.b); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	long := p
	long.AuxBranch = make(Branch, 32*31)
	if _, err := long.MarshalBinary(); !errors.Is(err, ErrBranchLength) {
		t.Fatal(err)
	}
	long = p
	long.Coinbase = make([]byte, MaxProof)
	if _, err := long.MarshalBinary(); !errors.Is(err, ErrProofSize) {
		t.Fatal(err)
	}
	long = p
	long.AuxBranch = make(Branch, 33)
	if _, err := long.MarshalBinary(); err == nil {
		t.Fatal("ragged branch")
	}
}

func TestHeader(t *testing.T) {
	h := NewHeader(-2, [32]byte{1}, [32]byte{2}, 3, 4, 5)
	if h.Version() != -2 || h.PrevBlock() != [32]byte{1} || h.MerkleRoot() != [32]byte{2} || h.Time() != 3 || h.Bits() != 4 || h.Nonce() != 5 {
		t.Fatal(h)
	}
	h.SetNonce(6)
	h.SetVersion(7)
	if h.Nonce() != 6 || h.Version() != 7 {
		t.Fatal()
	}
	// SNP-02 §Examples: bits 1e0fffff is 00000fffff00…
	want, _ := new(big.Int).SetString("00000fffff000000000000000000000000000000000000000000000000000000", 16)
	if CompactTarget(0x1e0fffff).Cmp(want) != 0 {
		t.Fatalf("%x", CompactTarget(0x1e0fffff))
	}
	if CompactTarget(0x03123456).Int64() != 0x123456 || CompactTarget(0x02123456).Int64() != 0x1234 || CompactTarget(0x04923456).Sign() != 0 || CompactTarget(0xff7fffff).Sign() != 0 {
		t.Fatal("compact edges")
	}
	var hv [32]byte
	copy(hv[:], unhexMust("0ac77cf95931e11f2c628dff19e6928cd1ff355fe7fcd67cb1260bc2c84126ad"))
	if IsBlock(hv, 0x1e0fffff) || !IsBlock([32]byte{}, 0x1e0fffff) || IsBlock([32]byte{}, 0x04923456) {
		t.Fatal("is block")
	}
}

// mineMerged builds a full merged note in alg at Z-bit z, the z-chain alone with another chain in the tree.
func mineMerged(t testing.TB, alg string, z snp01.ZBit, binding []byte) []byte {
	rec := snp01.Record{Algorithm: alg, Identity: alice, ZBit: z, Binding: binding}
	zh, err := ZChainHash(rec)
	if err != nil {
		t.Fatal(err)
	}
	tree, err := NewAuxTree(3, map[uint32][32]byte{ChainID: zh, 0x0062: dsha([]byte("other chain"))}, MaxAuxHeight)
	if err != nil {
		t.Fatal(err)
	}
	aux, slot, _ := tree.Branch(ChainID)
	c := tree.Commitment().Bytes()
	script := append(append([]byte{0x03, 0x2a, 0, 0, 0x2c}, c[:]...), 0x04, 1, 2, 3, 4)
	cb := coinbaseWith(script, TxOut{5000000000, []byte{0x51}})
	txs := [][32]byte{dsha([]byte("tx1")), dsha([]byte("tx2"))}
	cbb := CoinbaseBranch(txs)
	var cbid [32]byte
	pow.Sha256d(&cbid, cb)
	hdr := NewHeader(0x20000000, [32]byte{0x11}, cbb.Root(cbid, 0), 1731000000, 0x1e0fffff, 0)
	for n := uint32(0); ; n++ {
		hdr.SetNonce(n)
		h, err := ParentHash(alg, &hdr)
		if err != nil {
			t.Fatal(err)
		}
		if snp01.WorkMeets(&h, z) {
			break
		}
	}
	note, err := BuildNote(rec, &Proof{Header: hdr, Coinbase: cb, CoinbaseBranch: cbb, AuxBranch: aux, AuxMask: slot})
	if err != nil {
		t.Fatal(err)
	}
	return note
}

func TestBuildAndVerify(t *testing.T) {
	for _, alg := range []string{AlgSHA256DAux, AlgScryptAux} {
		note := mineMerged(t, alg, snp01.ZBit{Z: 5}, []byte{0xab})
		n, err := snp01.Verify(note)
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		p, _ := UnpackProof(n.Nonce)
		if want, _ := ParentHash(alg, &p.Header); n.H != want {
			t.Fatal("H is the reversed parent hash")
		}
		// Relabelling any committed field breaks the commitment (step 3).
		for name, f := range map[string]func(r *snp01.Record){
			"identity": func(r *snp01.Record) {
				copy(r.Identity[:], unhexMust("5d45cb81aa765d69ca52e3869491ecf0e8fdf6a63d64e65b5213647ee4973ae5"))
			},
			"binding": func(r *snp01.Record) { r.Binding = []byte{0xac} },
			"z-bit":   func(r *snp01.Record) { r.ZBit = snp01.ZBit{Z: 4} },
		} {
			r := n.Record
			f(&r)
			b, _ := r.MarshalBinary()
			if _, err := snp01.Verify(b); StepOf(err) != 3 {
				t.Errorf("%s / relabelled %s: %v", alg, name, err)
			}
		}
	}
	if _, err := BuildNote(snp01.Record{Algorithm: snp01.AlgSHA256D}, &Proof{}); err == nil {
		t.Fatal("non-aux build")
	}
	if _, err := ParentHash(snp01.AlgSHA256D, &Header{}); err == nil {
		t.Fatal("ParentHash of a base algorithm")
	}
	if b, ok := Base(AlgScryptAux); !ok || b != snp01.AlgScrypt || IsAux("blake3-aux") {
		t.Fatal("Base")
	}
	if _, err := ZChainHash(snp01.Record{Algorithm: AlgSHA256DAux}); err == nil {
		t.Fatal("invalid identity hashed")
	}
	if StepOf(errors.New("x")) != 0 {
		t.Fatal("StepOf")
	}
}

func TestEstimateRate(t *testing.T) {
	r, err := EstimateRate([]*big.Int{snp01.MustParseZBit("20z00").Target(), snp01.MustParseZBit("21z00").Target()}, 3)
	if err != nil || r.Cmp(big.NewRat(3<<20, 3)) != 0 { // (2^20 + 2^21) / 3
		t.Fatal(r, err)
	}
	if _, err := EstimateRate(nil, 0); err == nil {
		t.Fatal("t = 0")
	}
	if _, err := EstimateRate([]*big.Int{big.NewInt(0)}, 1); err == nil {
		t.Fatal("zero target")
	}
}

func TestNoAllocs(t *testing.T) {
	if race.Enabled {
		t.Skip("sync.Pool drops items at random under -race")
	}
	note := mineMerged(t, AlgSHA256DAux, snp01.ZBit{Z: 2}, nil)
	var n snp01.Note
	_ = snp01.VerifyInto(&n, note)
	if a := testing.AllocsPerRun(100, func() {
		if err := snp01.VerifyInto(&n, note); err != nil {
			t.Fatal(err)
		}
	}); a != 0 {
		t.Fatalf("merged-note verification allocates %v", a)
	}
}
