// Package snp07test builds SNP-07 fixtures for tests and the vector generator: a regtest group (flokicoin-regtest
// parent, dogecoin-regtest aux, scrypt-aux), a template an honest NSP serves for it, the terms a client checks it
// against, a job, a block mined on it and the submission. Every value is fixed, so a fixture is the same bytes on
// every run.
package snp07test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"

	"github.com/flokiorg/go-flokicoin/crypto"
	"github.com/flokiorg/go-flokicoin/crypto/schnorr"
	"github.com/soprinter/go-sharenote/v2/internal/pow"
	"github.com/soprinter/go-sharenote/v2/snp01"
	"github.com/soprinter/go-sharenote/v2/snp02"
	"github.com/soprinter/go-sharenote/v2/snp07"
	"github.com/soprinter/go-sharenote/v2/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v2/types"
)

// The fixture's chains, group and algorithm.
const (
	Parent    = types.FlokicoinRegtest
	Aux       = types.DogecoinRegtest
	Group     = "scrypt-regtest"
	Algorithm = snp02.AlgScryptAux
	Bits      = 0x207fffff
	Version1  = "1111111111111111111111111111111111111111111111111111111111111111"
	Version2  = "2222222222222222222222222222222222222222222222222222222222222222"
)

// Scripts: the client's payouts and the NSP's fee script per chain (P2PKH, none holding FA BE 6D 6D).
var (
	PayoutParent = p2pkh(0x11)
	PayoutAux    = p2pkh(0x22)
	FeeParent    = p2pkh(0x33)
	FeeAux       = p2pkh(0x44)
)

func p2pkh(b byte) []byte {
	return append(append([]byte{0x76, 0xa9, 0x14}, bytes.Repeat([]byte{b}, 20)...), 0x88, 0xac)
}

// Key returns a fixed secret key: SHA-256 of label.
func Key(label string) *crypto.PrivateKey {
	var h [32]byte
	pow.Sha256d(&h, []byte(label))
	k, _ := crypto.PrivKeyFromBytes(h[:])
	return k
}

// XOnly returns k's 32-byte x-only public key.
func XOnly(k *crypto.PrivateKey) (out [32]byte) {
	copy(out[:], schnorr.SerializePubKey(k.PubKey()))
	return out
}

// Hex returns k's secret as 64 hex characters, for nmilat's Event.Sign.
func Hex(k *crypto.PrivateKey) string { return hex.EncodeToString(k.Serialize()) }

// Options shape a fixture.
type Options struct {
	PPMParent   uint32 // the parent's fee (0 = no fee)
	PPMAux      uint32 // the aux chain's fee
	ParentValue uint64 // V of the parent coinbase
	AuxValue    uint64 // V of the aux coinbase
	NoAux       bool   // a template with no aux chain
	ParentShift bool   // the NSP takes f − 1 on the parent
	MerkleNonce uint32
}

// Default is the fixture of the vectors: 1 % on the parent, no fee on the aux chain; each coinbase worth exactly the
// chain's subsidy at the template's height (flokicoin-regtest at 120: 1000 coins; dogecoin-regtest at 300: 125 000
// coins), the floor of client check 4.
var Default = Options{PPMParent: 10_000, ParentValue: 100_000_000_000, AuxValue: 12_500_000_000_000, MerkleNonce: 7}

// Fixture is a template with everything around it.
type Fixture struct {
	Opts     Options
	Registry *types.Registry
	Template *snp07.Template
	Terms    *snp07.Terms
}

// TxOut is one coinbase output.
func txOut(v uint64, script []byte) []byte {
	b := binary.LittleEndian.AppendUint64(nil, v)
	b = snp02.AppendCompactSize(b, uint64(len(script)))
	return append(b, script...)
}

// Outputs returns the outputs §Outputs requires for value v at ppm, as raw bytes with their count.
func Outputs(v uint64, ppm uint32, payout, fee []byte, shift bool) []byte {
	f := snp07.FeeOf(v, ppm)
	if shift && f > 0 {
		f--
	}
	var outs [][]byte
	outs = append(outs, txOut(v-f, payout))
	if f > 0 {
		outs = append(outs, txOut(f, fee))
	}
	b := snp02.AppendCompactSize(nil, uint64(len(outs)))
	for _, o := range outs {
		b = append(b, o...)
	}
	return b
}

// AuxCoinbase is a one-input coinbase for an aux chain at height with outs.
func AuxCoinbase(height uint32, outs []byte) []byte {
	b := []byte{1, 0, 0, 0, 1}
	b = append(b, make([]byte, 32)...)
	b = append(b, 0xff, 0xff, 0xff, 0xff)
	script, _ := snp07.HeightPush(uint64(height))
	b = snp02.AppendCompactSize(b, uint64(len(script)))
	b = append(b, script...)
	b = append(b, 0xff, 0xff, 0xff, 0xff)
	b = append(b, outs...)
	return append(b, 0, 0, 0, 0)
}

// ParentParts splits a parent coinbase into head, middle and tail around the commitment and an 8-byte extra-nonce,
// both pushed in the first input's script after the BIP34 height push.
func ParentParts(height uint32, outs []byte) (head, middle, tail []byte) {
	head = []byte{1, 0, 0, 0, 1}
	head = append(head, make([]byte, 32)...)
	head = append(head, 0xff, 0xff, 0xff, 0xff)
	push, _ := snp07.HeightPush(uint64(height))
	scriptLen := len(push) + 1 + snp02.CommitmentSize + 1 + 8
	head = append(head, byte(scriptLen))
	head = append(head, push...)
	head = append(head, 0x2c)
	middle = []byte{0x08}
	tail = append([]byte{0xff, 0xff, 0xff, 0xff}, outs...)
	tail = append(tail, 0, 0, 0, 0)
	return head, middle, tail
}

// New builds the fixture for opts.
func New(opts Options) *Fixture {
	reg := types.Default()
	pc, _ := reg.Lookup(Parent)
	ac, _ := reg.Lookup(Aux)
	auxList := []types.ChainID{Aux}
	if opts.NoAux {
		auxList = nil
	}
	g, err := reg.CheckGroup(Parent, auxList)
	if err != nil {
		panic(err)
	}
	t := &snp07.Template{
		ID: []byte("tpl-0001"), Token: []byte("token-0001-mac"), Announcement: Version1, Chain: Parent,
		Handle: []byte("drv1:h1"), Height: 120, Version: 0x20000000 | int32(pc.VersionField()) | int32(pc.AuxPoWFlag),
		Time: 1_800_000_000, Bits: Bits, VersionMask: g.VersionMask, Clean: true, ExtranonceSize: 8,
	}
	for i := range t.PrevBlock {
		t.PrevBlock[i] = byte(i + 1)
	}
	head, middle, tail := ParentParts(120, Outputs(opts.ParentValue, opts.PPMParent, PayoutParent, FeeParent, opts.ParentShift))
	t.CoinbaseHead, t.CoinbaseMiddle, t.CoinbaseTail = head, middle, tail
	t.CoinbaseBranch = snp02.NewBranch([32]byte{0xb1}, [32]byte{0xb2})

	ids := []uint32{snp02.ChainID}
	if !opts.NoAux {
		ids = append(ids, ac.AuxChainID)
		cb := AuxCoinbase(300, Outputs(opts.AuxValue, opts.PPMAux, PayoutAux, FeeAux, false))
		var root [32]byte
		pow.Sha256d(&root, cb)
		var prev [32]byte
		for i := range prev {
			prev[i] = byte(0xa0 + i)
		}
		hdr := snp02.NewHeader(0x00620104, prev, root, 1_800_000_000, Bits, 0)
		t.Aux = []snp07.AuxCommit{{Chain: Aux, Scheme: types.MergeAuxPoW, Height: 300, Header: hdr, Coinbase: cb, Handle: []byte("drv2:h1")}}
	}
	h, err := snp02.HeightFor(ids, snp02.MaxAuxHeight)
	if err != nil {
		panic(err)
	}
	t.Tree = snp07.AuxTree{TreeSize: 1 << uint(h), MerkleNonce: opts.MerkleNonce, Slot: snp02.Slot(opts.MerkleNonce, h)}
	if !opts.NoAux {
		t.Aux[0].Slot = snp02.SlotOf(ac.AuxChainID, opts.MerkleNonce, h)
	}
	Rebranch(reg, t)

	fees := map[types.ChainID]snp07.ChainFee{Parent: {PPM: opts.PPMParent, Script: FeeParent}}
	if !opts.NoAux {
		fees[Aux] = snp07.ChainFee{PPM: opts.PPMAux, Script: FeeAux}
	}
	terms := &snp07.Terms{
		Accepted: snp07.VersionTerms{ID: Version1, Parent: Parent, Aux: []types.ChainID{Aux}, Fees: fees},
		Payouts:  map[types.ChainID][]byte{Parent: PayoutParent, Aux: PayoutAux},
		Registry: reg,
	}
	if opts.NoAux {
		terms.Accepted.Aux = nil
		delete(terms.Payouts, Aux)
	}
	return &Fixture{Opts: opts, Registry: reg, Template: t, Terms: terms}
}

// Rebranch recomputes the template's aux_branch from its AuxCommits (after a test changed one).
func Rebranch(reg *types.Registry, t *snp07.Template) {
	h := 0
	for 1<<uint(h) < int(t.Tree.TreeSize) {
		h++
	}
	leaves := make([][32]byte, 1<<uint(h))
	for _, a := range t.Aux {
		c, _ := reg.Lookup(a.Chain)
		leaves[a.Slot], _ = c.BlockHash(a.Header[:])
	}
	var b snp02.Branch
	idx := t.Tree.Slot
	var buf [64]byte
	for len(leaves) > 1 {
		s := leaves[idx^1]
		b = append(b, s[:]...)
		next := make([][32]byte, len(leaves)/2)
		for i := range next {
			copy(buf[:32], leaves[2*i][:])
			copy(buf[32:], leaves[2*i+1][:])
			pow.Sha256d(&next[i], buf[:])
		}
		leaves, idx = next, idx>>1
	}
	t.Tree.AuxBranch = b
}

// Miner is the fixture's miner identity.
var Miner = Key("snp07test miner")

// Record is the job record of the fixture: the miner's identity, Z-bit 1z00, a 32-byte binding.
func Record() snp01.Record {
	return snp01.Record{Algorithm: Algorithm, Identity: XOnly(Miner), ZBit: snp01.ZBit{Z: 1}, Binding: bytes.Repeat([]byte{0xcd}, 32)}
}

// Block is a header mined on the fixture's job, with its coinbase and the submission.
type Block struct {
	Job        *snp07.Job
	Coinbase   []byte
	Header     snp02.Header
	PoW        [32]byte
	Submission *snp07v1.BlockSubmission
}

// Mine finds the first nonce whose header clears the parent's bits (and so, at regtest bits, the aux chain's).
func (f *Fixture) Mine() *Block {
	j, err := snp07.NewJob(f.Template, Record())
	if err != nil {
		panic(err)
	}
	extra := []byte{0, 1, 2, 3, 4, 5, 6, 7}
	cb, err := j.Coinbase(extra)
	if err != nil {
		panic(err)
	}
	mr := j.MerkleRoot(cb)
	for n := uint32(0); ; n++ {
		hdr, err := j.Header(mr, f.Template.Version, n)
		if err != nil {
			panic(err)
		}
		h, _ := snp02.ParentHash(Algorithm, &hdr)
		if snp02.IsBlock(h, f.Template.Bits) {
			return &Block{Job: j, Coinbase: cb, Header: hdr, PoW: h, Submission: j.Submission(Group, cb, hdr)}
		}
	}
}

// MustHex decodes hex or panics.
func MustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(fmt.Sprint("snp07test: ", err))
	}
	return b
}
