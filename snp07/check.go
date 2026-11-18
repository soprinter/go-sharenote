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

// TipHeights is the part of a TipView that knows heights (TipTracker): the height a template whose prev_block for
// chain is prev must carry — the viewed tip's height + 1 — or false when the view cannot tell. A TipView that
// implements it makes check 7 compare the template's heights, which the subsidy floor of check 4 reads.
type TipHeights interface {
	NextHeight(chain types.ChainID, prev [32]byte) (uint64, bool)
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
	ErrNoTarget      = errors.New("snp07: bits encode no target above zero")
	ErrCoinbase      = errors.New("snp07: the assembled coinbase does not parse")
	ErrCommitPlace   = errors.New("snp07: the commitment is not inside the first input's script, after its height push")
	ErrExtranonceIn  = errors.New("snp07: the extra-nonce is not inside the first input's script, after its height push")
	ErrMarker        = errors.New("snp07: FA BE 6D 6D occurs in the parent coinbase outside the commitment")
	ErrMarkerEdge    = errors.New("snp07: the bytes beside the extra-nonce begin or end FA BE 6D 6D, so some extra-nonces form a second marker")
	ErrTreeSize      = errors.New("snp07: tree_size is not 2^len(aux_branch), or above 2^8")
	ErrSlot          = errors.New("snp07: tree.slot is not the z-chain's slot for merkle_nonce")
	ErrAuxSlot       = errors.New("snp07: an AuxCommit's slot is not its chain's slot, or two slots coincide")
	ErrAuxBranch     = errors.New("snp07: aux_branch is not the z-chain leaf's siblings in the template's tree")
	ErrVersion       = errors.New("snp07: the template's announcement is neither the accepted version nor one auto-acceptable from it")
	ErrParentChain   = errors.New("snp07: the template's chain is not the group's parent")
	ErrAuxChain      = errors.New("snp07: an AuxCommit is for a chain the group lacks, the client did not list, or the registry cannot place")
	ErrFeeTerms      = errors.New("snp07: the version has no usable fee for a chain of the template")
	ErrNoPayout      = errors.New("snp07: the client lists no payout for the parent")
	ErrValue         = errors.New("snp07: a coinbase's output values sum past 2^64 - 1")
	ErrNoOutputs     = errors.New("snp07: a coinbase has no output")
	ErrPayee         = errors.New("snp07: a coinbase's first output does not pay the client's script V - f'")
	ErrFee           = errors.New("snp07: a coinbase's fee is not the version's fee for its chain")
	ErrFeeScript     = errors.New("snp07: a coinbase's fee output does not pay the version's fee script")
	ErrExtraOutput   = errors.New("snp07: a coinbase has a non-zero output beyond the client's and the fee")
	ErrAuxScheme     = errors.New("snp07: an AuxCommit's merge scheme is not known")
	ErrAuxMerkle     = errors.New("snp07: an aux coinbase and its branch do not reach the aux header's merkle root")
	ErrMask          = errors.New("snp07: version_mask sets a bit the registry does not allow for every chain of the group")
	ErrStale         = errors.New("snp07: a prev_block is a block the client knows to be older than, or a sibling of, its viewed tip")
	ErrHeight        = errors.New("snp07: a height is not the viewed tip's height + 1")
	ErrUnderClaimed  = errors.New("snp07: a coinbase's value is below the chain's block subsidy at its height")
	ErrZeroOutput    = errors.New("snp07: a zero-value output other than one witness commitment on a segwit chain")
	ErrScriptSig     = errors.New("snp07: the parent coinbase's first input script carries more than 16 bytes besides the height push, the commitment and the extra-nonce")
	ErrCoinbaseShape = errors.New("snp07: a coinbase has not exactly one input with a null prevout (32 zero bytes, index ffffffff) and a lock time below its height")
	ErrHeightPush    = errors.New("snp07: a coinbase's first input script does not start with its template height as a minimal BIP34 push")
)

// MaxCoinbaseFree is how many bytes the NSP may add to the parent coinbase's first input script besides the height
// push, the commitment and the extra-nonce (SNP-07 client check 1): too few to commit to another chain's block.
const MaxCoinbaseFree = 16

// HeightPush is the BIP34 height push a coinbase's first input script starts with (SNP-07 client check 1), as a
// node builds it (`CScript() << height`): OP_0 for 0, OP_1…OP_16 for 1…16, else one push of the height's minimal
// little-endian script number (a 0x00 byte appended when the top bit is set), 1 to 8 bytes. A height of 2^63 or more
// has no push: false.
func HeightPush(height uint64) ([]byte, bool) {
	switch {
	case height >= 1<<63:
		return nil, false
	case height == 0:
		return []byte{0x00}, true
	case height <= 16:
		return []byte{0x50 + byte(height)}, true
	}
	var num []byte
	for h := height; h > 0; h >>= 8 {
		num = append(num, byte(h))
	}
	if num[len(num)-1]&0x80 != 0 {
		num = append(num, 0x00)
	}
	return append([]byte{byte(len(num))}, num...), true
}

// MaxHeightLock is the first lock time a node reads as a time, not a height (Bitcoin's LOCKTIME_THRESHOLD).
const MaxHeightLock = 500_000_000

// checkCoinbaseShape is client check 1's fixed coinbase structure (P3F2-2, P3F8-6): exactly one input, its previous
// output null (32 zero bytes, index ffffffff) and a lock time below height (the template's, or the AuxCommit's for an
// aux coinbase) and below MaxHeightLock — a coinbase as consensus has it, final in the block at height whatever its
// sequence (BIP54's height − 1 and the usual 0 both), so no second input's script carries bytes past the 16-byte bound
// and no parent block is invalid by its shape. cb parsed as p.
func checkCoinbaseShape(cb []byte, p *snp02.Coinbase, height uint64) error {
	if p.Inputs != 1 || p.LockTime >= MaxHeightLock || uint64(p.LockTime) >= height {
		return ErrCoinbaseShape
	}
	at := 4 + compactLen(cb[4])
	for _, b := range cb[at : at+32] {
		if b != 0 {
			return ErrCoinbaseShape
		}
	}
	if !bytes.Equal(cb[at+32:at+36], []byte{0xff, 0xff, 0xff, 0xff}) {
		return ErrCoinbaseShape
	}
	return nil
}

// checkHeightPush checks that a coinbase's first input script starts with HeightPush(height) (P3F2-3): the push a
// BIP34 node enforces, so the subsidy floor of check 4 reads a height the NSP cannot change without invalidating the
// block. It returns the push's length.
func checkHeightPush(script []byte, height uint64) (int, error) {
	push, ok := HeightPush(height)
	if !ok || !bytes.HasPrefix(script, push) {
		return 0, ErrHeightPush
	}
	return len(push), nil
}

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
	if err := checkCoinbaseShape(cb, &parsed, t.Height); err != nil {
		return VersionTerms{}, &CheckError{1, err}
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
	pushLen, err := checkHeightPush(parsed.FirstScript, t.Height)
	if err != nil {
		return VersionTerms{}, &CheckError{1, err}
	}
	// The commitment and the extra-nonce sit after the push, so rolling neither changes the height (P3R3-COR-04).
	if commitAt < start+pushLen {
		return VersionTerms{}, &CheckError{1, ErrCommitPlace}
	}
	if extraAt < start+pushLen {
		return VersionTerms{}, &CheckError{1, ErrExtranonceIn}
	}
	if len(parsed.FirstScript)-pushLen-snp02.CommitmentSize-t.ExtranonceSize > MaxCoinbaseFree {
		return VersionTerms{}, &CheckError{1, ErrScriptSig}
	}
	auxOuts := make([][]snp02.TxOut, len(t.Aux))
	for i := range t.Aux {
		a := &t.Aux[i]
		p, err := snp02.ParseCoinbase(a.Coinbase)
		if err != nil {
			return VersionTerms{}, &CheckError{1, fmt.Errorf("%w (%s): %v", ErrCoinbase, a.Chain, err)}
		}
		if err := checkCoinbaseShape(a.Coinbase, &p, a.Height); err != nil {
			return VersionTerms{}, &CheckError{1, fmt.Errorf("%w (%s)", err, a.Chain)}
		}
		if _, err := checkHeightPush(p.FirstScript, a.Height); err != nil {
			return VersionTerms{}, &CheckError{1, fmt.Errorf("%w (%s)", err, a.Chain)}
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
	rule := func(c types.ChainID, height uint64, payout []byte, fee ChainFee, parent bool) OutputRule {
		r := OutputRule{Payout: payout, Fee: fee, Parent: parent}
		if rc, ok := reg.Lookup(c); ok {
			r.Segwit = rc.Addresses.Segwit()
			if sat, ok := rc.Subsidy(height); ok {
				r.Floor = sat
			}
		}
		return r
	}
	if err := CheckOutputs(parsed.Outputs, rule(t.Chain, t.Height, payout, parentFee, true)); err != nil {
		return VersionTerms{}, &CheckError{4, fmt.Errorf("%s: %w", t.Chain, err)}
	}
	for i := range t.Aux {
		a := &t.Aux[i]
		if err := CheckOutputs(auxOuts[i], rule(a.Chain, a.Height, terms.Payouts[a.Chain], fees[i], false)); err != nil {
			return VersionTerms{}, &CheckError{4, fmt.Errorf("%s: %w", a.Chain, err)}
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

	// 7. Tip, and the height on the viewed tip.
	if terms.Tips != nil {
		heights, _ := terms.Tips.(TipHeights)
		tipCheck := func(c types.ChainID, prev [32]byte, height uint64) error {
			if !terms.Tips.Mineable(c, prev) {
				return &CheckError{7, fmt.Errorf("%w: %s", ErrStale, c)}
			}
			if heights != nil {
				if want, ok := heights.NextHeight(c, prev); ok && want != height {
					return &CheckError{7, fmt.Errorf("%w: %s", ErrHeight, c)}
				}
			}
			return nil
		}
		if err := tipCheck(t.Chain, t.PrevBlock, t.Height); err != nil {
			return VersionTerms{}, err
		}
		for i := range t.Aux {
			if err := tipCheck(t.Aux[i].Chain, t.Aux[i].Header.PrevBlock(), t.Aux[i].Height); err != nil {
				return VersionTerms{}, err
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

// OutputRule is what one coinbase's outputs are checked against (SNP-07 §Outputs): the client's payout script, the
// version's fee for the chain, whether it is the parent (the one-unit shift allowed), whether the chain has segwit
// (one zero-value witness commitment allowed) and the floor of V — the chain's block subsidy at the template's
// height when the registry computes it there, else 0.
type OutputRule struct {
	Payout []byte
	Fee    ChainFee
	Parent bool
	Segwit bool
	Floor  uint64
}

// WitnessCommitmentPrefix opens a segwit coinbase's witness commitment script (BIP141): OP_RETURN, a 36-byte push,
// the tag aa21a9ed; the commitment hash follows, 38 bytes in all.
var WitnessCommitmentPrefix = []byte{0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed}

// IsWitnessCommitment reports whether script is a witness commitment: WitnessCommitmentPrefix and a 32-byte hash.
func IsWitnessCommitment(script []byte) bool {
	return len(script) == 38 && bytes.HasPrefix(script, WitnessCommitmentPrefix)
}

// CheckOutputs checks a coinbase's outputs against SNP-07 §Outputs: with V their sum (at least r.Floor) and
// f = FeeOf(V, fee.PPM), the first pays r.Payout V − f′, the second pays the fee script f′ only when f′ > 0, and
// after them comes at most one more output, worth zero: the witness commitment, on a segwit chain only;
// f′ = f, or on the parent f − 1 as well.
func CheckOutputs(outs []snp02.TxOut, r OutputRule) error {
	fee := r.Fee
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
	if v < r.Floor {
		return ErrUnderClaimed
	}
	f := FeeOf(v, fee.PPM)
	fp, rest := uint64(0), 1
	if len(outs) > 1 && outs[1].Value > 0 {
		fp, rest = outs[1].Value, 2
	}
	if fp != f && (!r.Parent || f == 0 || fp != f-1) {
		return ErrFee
	}
	if fp > 0 && !bytes.Equal(outs[1].Script, fee.Script) {
		return ErrFeeScript
	}
	if !bytes.Equal(outs[0].Script, r.Payout) || outs[0].Value != v-fp {
		return ErrPayee
	}
	for _, o := range outs[rest:] {
		if o.Value != 0 {
			return ErrExtraOutput
		}
	}
	if extra := outs[rest:]; len(extra) > 1 || (len(extra) == 1 && (!r.Segwit || !IsWitnessCommitment(extra[0].Script))) {
		return ErrZeroOutput
	}
	return nil
}
