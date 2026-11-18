package snp07

import (
	"bytes"
	"errors"
	"fmt"
	"math/bits"

	"github.com/soprinter/go-sharenote/v3/internal/pow"
	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/types"
)

// ChainFee is a version's fee for one chain (SNP-03 ServiceTerms.fees): PPM parts per million of the coinbase's
// value to Script; PPM 0 is no_fee.
type ChainFee struct {
	PPM    uint32
	Script []byte
}

// VersionTerms is what the client checks need of one version of the NSP's terms for the group it mines: the
// version's event id, the group's parent, its usable aux chains (registry-known, fee set — SNP-03 §Usable groups)
// and a fee per chain. The caller derives it from the SNP-03 terms; this package does not parse them.
type VersionTerms struct {
	ID     string
	Parent types.ChainID
	Aux    []types.ChainID
	Fees   map[types.ChainID]ChainFee
}

func (v *VersionTerms) hasAux(c types.ChainID) bool {
	for _, a := range v.Aux {
		if a == c {
			return true
		}
	}
	return false
}

// TipView answers the tip rule of SNP-07 §Chain events for one chain: whether a template whose prev_block for chain
// is prev may be mined. TipTracker implements it from a ChainEvents stream.
type TipView interface {
	Mineable(chain types.ChainID, prev [32]byte) bool
}

// Terms is what a client checks every template of a stream against.
type Terms struct {
	// Accepted is the version the client accepted for the group.
	Accepted VersionTerms
	// AutoAccept returns the terms of version id when it is a newer version auto-acceptable from Accepted for the
	// group (SNP-03 §Auto-accept); false otherwise. Nil accepts nothing but Accepted.
	AutoAccept func(id string) (VersionTerms, bool)
	// Payouts is the client's WorkRequest: a script per chain it mines, the parent included.
	Payouts map[types.ChainID][]byte
	// Registry gives aux chain ids, block hashes and version masks.
	Registry *types.Registry
	// Tips is the client's view of each chain's tip; nil skips check 7 (only for a caller that checks it apart).
	Tips TipView
}

// CheckError is a failed client check (SNP-07 §Client checks, 1–7).
type CheckError struct {
	Check int
	Err   error
}

func (e *CheckError) Error() string { return fmt.Sprintf("snp07: client check %d: %v", e.Check, e.Err) }
func (e *CheckError) Unwrap() error { return e.Err }

// CheckOf returns the client check an error failed: the CheckError's number, 1 for a shape error of decoding, 0 for
// nil or a delivery error.
func CheckOf(err error) int {
	var ce *CheckError
	switch {
	case err == nil, Reopens(err):
		return 0
	case errors.As(err, &ce):
		return ce.Check
	}
	return 1
}

// Client check failures.
var (
	ErrNoTarget     = errors.New("snp07: bits encode no target above zero")
	ErrCoinbase     = errors.New("snp07: the assembled coinbase does not parse")
	ErrCommitPlace  = errors.New("snp07: the commitment is not inside the first input's script")
	ErrExtranonceIn = errors.New("snp07: the extra-nonce is not inside the first input's script")
	ErrMarker       = errors.New("snp07: FA BE 6D 6D occurs in the parent coinbase outside the commitment")
	ErrMarkerEdge   = errors.New("snp07: the bytes beside the extra-nonce begin or end FA BE 6D 6D, so some extra-nonces form a second marker")
	ErrTreeSize     = errors.New("snp07: tree_size is not 2^len(aux_branch), or above 2^8")
	ErrSlot         = errors.New("snp07: tree.slot is not the z-chain's slot for merkle_nonce")
	ErrAuxSlot      = errors.New("snp07: an AuxCommit's slot is not its chain's slot, or two slots coincide")
	ErrAuxBranch    = errors.New("snp07: aux_branch is not the z-chain leaf's siblings in the template's tree")
	ErrVersion      = errors.New("snp07: the template's announcement is neither the accepted version nor one auto-acceptable from it")
	ErrParentChain  = errors.New("snp07: the template's chain is not the group's parent")
	ErrAuxChain     = errors.New("snp07: an AuxCommit is for a chain the group lacks, the client did not list, or the registry cannot place")
	ErrFeeTerms     = errors.New("snp07: the version has no usable fee for a chain of the template")
	ErrNoPayout     = errors.New("snp07: the client lists no payout for the parent")
	ErrValue        = errors.New("snp07: a coinbase's output values sum past 2^64 - 1")
	ErrNoOutputs    = errors.New("snp07: a coinbase has no output")
	ErrPayee        = errors.New("snp07: a coinbase's first output does not pay the client's script V - f'")
	ErrFee          = errors.New("snp07: a coinbase's fee is not the version's fee for its chain")
	ErrFeeScript    = errors.New("snp07: a coinbase's fee output does not pay the version's fee script")
	ErrExtraOutput  = errors.New("snp07: a coinbase has a non-zero output beyond the client's and the fee")
	ErrAuxScheme    = errors.New("snp07: an AuxCommit's merge scheme is not known")
	ErrAuxMerkle    = errors.New("snp07: an aux coinbase and its branch do not reach the aux header's merkle root")
	ErrMask         = errors.New("snp07: version_mask sets a bit the registry does not allow for every chain of the group")
	ErrStale        = errors.New("snp07: a prev_block is a block the client knows to be older than, or a sibling of, its viewed tip")
)

// Check runs the client checks 1–7 of SNP-07 §Client checks on a template a Stream produced, in order, and returns
// the version the template is served under — Accepted or a newer version auto-acceptable from it, which the client
// then takes as accepted — or the first failure as a *CheckError. It is a pure function.
func Check(t *Template, terms *Terms) (VersionTerms, error) {
	reg := terms.Registry
	if reg == nil {
		reg = types.Default()
	}
	// 1. Well-formed: the shapes held when the template decoded; here the targets and the coinbases.
	if snp02.CompactTarget(t.Bits).Sign() <= 0 {
		return VersionTerms{}, &CheckError{1, ErrNoTarget}
	}
	for i := range t.Aux {
		if snp02.CompactTarget(t.Aux[i].Header.Bits()).Sign() <= 0 {
			return VersionTerms{}, &CheckError{1, fmt.Errorf("%w (%s)", ErrNoTarget, t.Aux[i].Chain)}
		}
	}
	commit := snp02.Commitment{TreeSize: t.Tree.TreeSize, MerkleNonce: t.Tree.MerkleNonce}.Bytes()
	cb, err := t.Coinbase(commit, make([]byte, t.ExtranonceSize))
	if err != nil {
		return VersionTerms{}, &CheckError{1, err}
	}
	parsed, err := snp02.ParseCoinbase(cb)
	if err != nil {
		return VersionTerms{}, &CheckError{1, fmt.Errorf("%w: %v", ErrCoinbase, err)}
	}
	start := firstScriptOffset(cb)
	end := start + len(parsed.FirstScript)
	commitAt, extraAt := t.commitAt(), t.extraAt()
	if commitAt < start || commitAt+snp02.CommitmentSize > end {
		return VersionTerms{}, &CheckError{1, ErrCommitPlace}
	}
	if extraAt < start || extraAt+t.ExtranonceSize > end {
		return VersionTerms{}, &CheckError{1, ErrExtranonceIn}
	}
	auxOuts := make([][]snp02.TxOut, len(t.Aux))
	for i := range t.Aux {
		p, err := snp02.ParseCoinbase(t.Aux[i].Coinbase)
		if err != nil {
			return VersionTerms{}, &CheckError{1, fmt.Errorf("%w (%s): %v", ErrCoinbase, t.Aux[i].Chain, err)}
		}
		auxOuts[i] = p.Outputs
	}

	// 2. One tree.
	h := t.Tree.AuxBranch.Len()
	switch {
	case bytes.Count(cb, snp02.Marker[:]) != 1:
		return VersionTerms{}, &CheckError{2, ErrMarker}
	case markerEdge(cb, extraAt, extraAt+t.ExtranonceSize):
		return VersionTerms{}, &CheckError{2, ErrMarkerEdge}
	case h > MaxAuxTreeHeight || t.Tree.TreeSize != uint32(1)<<uint(h):
		return VersionTerms{}, &CheckError{2, ErrTreeSize}
	case t.Tree.Slot != snp02.Slot(t.Tree.MerkleNonce, h):
		return VersionTerms{}, &CheckError{2, ErrSlot}
	}
	leaves := make([][32]byte, 1<<uint(h))
	used := map[uint32]bool{t.Tree.Slot: true}
	for i := range t.Aux {
		a := &t.Aux[i]
		c, ok := reg.Lookup(a.Chain)
		if !ok || !c.HasAuxChainID {
			return VersionTerms{}, &CheckError{3, fmt.Errorf("%w: %s", ErrAuxChain, a.Chain)}
		}
		if a.Slot != snp02.SlotOf(c.AuxChainID, t.Tree.MerkleNonce, h) || used[a.Slot] {
			return VersionTerms{}, &CheckError{2, fmt.Errorf("%w: %s", ErrAuxSlot, a.Chain)}
		}
		used[a.Slot] = true
		if leaves[a.Slot], err = c.BlockHash(a.Header[:]); err != nil {
			return VersionTerms{}, &CheckError{2, err}
		}
	}
	if !bytes.Equal(siblings(leaves, t.Tree.Slot), t.Tree.AuxBranch) {
		return VersionTerms{}, &CheckError{2, ErrAuxBranch}
	}

	// 3. Version.
	v := terms.Accepted
	if t.Announcement != v.ID {
		nv, ok := VersionTerms{}, false
		if terms.AutoAccept != nil {
			nv, ok = terms.AutoAccept(t.Announcement)
		}
		if !ok || nv.ID != t.Announcement {
			return VersionTerms{}, &CheckError{3, ErrVersion}
		}
		v = nv
	}
	if t.Chain != v.Parent {
		return VersionTerms{}, &CheckError{3, ErrParentChain}
	}
	payout, ok := terms.Payouts[t.Chain]
	if !ok {
		return VersionTerms{}, &CheckError{3, ErrNoPayout}
	}
	fees := make([]ChainFee, len(t.Aux))
	parentFee, ok := v.Fees[t.Chain]
	if !ok || parentFee.PPM > 1_000_000 {
		return VersionTerms{}, &CheckError{3, fmt.Errorf("%w: %s", ErrFeeTerms, t.Chain)}
	}
	for i := range t.Aux {
		c := t.Aux[i].Chain
		if _, listed := terms.Payouts[c]; !listed || !v.hasAux(c) {
			return VersionTerms{}, &CheckError{3, fmt.Errorf("%w: %s", ErrAuxChain, c)}
		}
		f, ok := v.Fees[c]
		if !ok || f.PPM > 1_000_000 {
			return VersionTerms{}, &CheckError{3, fmt.Errorf("%w: %s", ErrFeeTerms, c)}
		}
		fees[i] = f
	}

	// 4. Outputs.
	if err := CheckOutputs(parsed.Outputs, payout, parentFee, true); err != nil {
		return VersionTerms{}, &CheckError{4, fmt.Errorf("%s: %w", t.Chain, err)}
	}
	for i := range t.Aux {
		if err := CheckOutputs(auxOuts[i], terms.Payouts[t.Aux[i].Chain], fees[i], false); err != nil {
			return VersionTerms{}, &CheckError{4, fmt.Errorf("%s: %w", t.Aux[i].Chain, err)}
		}
	}

	// 5. Aux blocks.
	for i := range t.Aux {
		a := &t.Aux[i]
		if a.Scheme != types.MergeAuxPoW {
			return VersionTerms{}, &CheckError{5, fmt.Errorf("%w: %s", ErrAuxScheme, a.Chain)}
		}
		var id [32]byte
		pow.Sha256d(&id, a.Coinbase)
		if a.CoinbaseBranch.Root(id, 0) != a.Header.MerkleRoot() {
			return VersionTerms{}, &CheckError{5, fmt.Errorf("%w: %s", ErrAuxMerkle, a.Chain)}
		}
	}

	// 6. Mask.
	g, err := reg.CheckGroup(v.Parent, v.Aux)
	if err != nil {
		return VersionTerms{}, &CheckError{6, err}
	}
	if t.VersionMask&^g.VersionMask != 0 {
		return VersionTerms{}, &CheckError{6, ErrMask}
	}

	// 7. Tip.
	if terms.Tips != nil {
		if !terms.Tips.Mineable(t.Chain, t.PrevBlock) {
			return VersionTerms{}, &CheckError{7, fmt.Errorf("%w: %s", ErrStale, t.Chain)}
		}
		for i := range t.Aux {
			if !terms.Tips.Mineable(t.Aux[i].Chain, t.Aux[i].Header.PrevBlock()) {
				return VersionTerms{}, &CheckError{7, fmt.Errorf("%w: %s", ErrStale, t.Aux[i].Chain)}
			}
		}
	}
	return v, nil
}

// siblings returns the branch of the leaf at slot in the tree over leaves (a power of two in count): the sibling at
// each level, from the leaf up. The leaf's own value does not enter it.
func siblings(leaves [][32]byte, slot uint32) snp02.Branch {
	lvl := leaves
	var b snp02.Branch
	var buf [64]byte
	idx := slot
	for len(lvl) > 1 {
		sib := lvl[idx^1]
		b = append(b, sib[:]...)
		next := make([][32]byte, len(lvl)/2)
		for i := range next {
			copy(buf[:32], lvl[2*i][:])
			copy(buf[32:], lvl[2*i+1][:])
			pow.Sha256d(&next[i], buf[:])
		}
		lvl, idx = next, idx>>1
	}
	return b
}

// AuxRoot returns the aux tree's root with zchainLeaf at the z-chain's slot and each AuxCommit's block hash at its
// slot (zero leaves elsewhere), as the commitment carries it. Unknown chains give an error.
func AuxRoot(reg *types.Registry, tree AuxTree, aux []AuxCommit, zchainLeaf [32]byte) ([32]byte, error) {
	h := tree.AuxBranch.Len()
	if h > MaxAuxTreeHeight || tree.Slot >= 1<<uint(h) {
		return [32]byte{}, ErrTreeSize
	}
	leaves := make([][32]byte, 1<<uint(h))
	for i := range aux {
		c, ok := reg.Lookup(aux[i].Chain)
		if !ok || aux[i].Slot >= uint32(len(leaves)) {
			return [32]byte{}, fmt.Errorf("%w: %s", ErrAuxChain, aux[i].Chain)
		}
		hash, err := c.BlockHash(aux[i].Header[:])
		if err != nil {
			return [32]byte{}, err
		}
		leaves[aux[i].Slot] = hash
	}
	leaves[tree.Slot] = zchainLeaf
	var buf [64]byte
	for len(leaves) > 1 {
		next := make([][32]byte, len(leaves)/2)
		for i := range next {
			copy(buf[:32], leaves[2*i][:])
			copy(buf[32:], leaves[2*i+1][:])
			pow.Sha256d(&next[i], buf[:])
		}
		leaves = next
	}
	return leaves[0], nil
}

// markerEdge reports whether an extra-nonce at cb[from:to] could form a marker with the bytes beside it: cb[:from]
// ends with the marker's first k bytes, or cb[to:] starts with its last k bytes, for some k of 1 to 3. An extra-nonce
// of at least 4 bytes keeps one marker from touching both sides, and one holding the whole marker is the miner's to
// skip (Job.Coinbase).
func markerEdge(cb []byte, from, to int) bool {
	m := snp02.Marker[:]
	for k := 1; k < len(m); k++ {
		if from >= k && bytes.Equal(cb[from-k:from], m[:k]) {
			return true
		}
		if to+k <= len(cb) && bytes.Equal(cb[to:to+k], m[len(m)-k:]) {
			return true
		}
	}
	return false
}

// firstScriptOffset returns where the first input's script starts in a coinbase that parsed.
func firstScriptOffset(cb []byte) int {
	i := 4
	i += compactLen(cb[i])
	i += 36
	return i + compactLen(cb[i])
}

func compactLen(p byte) int {
	switch p {
	case 0xfd:
		return 3
	case 0xfe:
		return 5
	case 0xff:
		return 9
	}
	return 1
}

// FeeOf is ⌊v × ppm / 10⁶⌋ on 128-bit integers (SNP-07 §Outputs); ppm is at most 10⁶.
func FeeOf(v uint64, ppm uint32) uint64 {
	hi, lo := bits.Mul64(v, uint64(ppm))
	q, _ := bits.Div64(hi, lo, 1_000_000) // hi < 10⁶ since ppm ≤ 10⁶
	return q
}

// CheckOutputs checks a coinbase's outputs against SNP-07 §Outputs: with V their sum and f = FeeOf(V, fee.PPM), the
// first pays payout V − f′, the second pays fee.Script f′ only when f′ > 0, and every later one is worth zero;
// f′ = f, or on the parent f − 1 as well.
func CheckOutputs(outs []snp02.TxOut, payout []byte, fee ChainFee, parent bool) error {
	if fee.PPM > 1_000_000 {
		return ErrFeeTerms
	}
	if len(outs) == 0 {
		return ErrNoOutputs
	}
	var v, c uint64
	for _, o := range outs {
		if v, c = bits.Add64(v, o.Value, 0); c != 0 {
			return ErrValue
		}
	}
	f := FeeOf(v, fee.PPM)
	fp, rest := uint64(0), 1
	if len(outs) > 1 && outs[1].Value > 0 {
		fp, rest = outs[1].Value, 2
	}
	if fp != f && (!parent || f == 0 || fp != f-1) {
		return ErrFee
	}
	if fp > 0 && !bytes.Equal(outs[1].Script, fee.Script) {
		return ErrFeeScript
	}
	if !bytes.Equal(outs[0].Script, payout) || outs[0].Value != v-fp {
		return ErrPayee
	}
	for _, o := range outs[rest:] {
		if o.Value != 0 {
			return ErrExtraOutput
		}
	}
	return nil
}
