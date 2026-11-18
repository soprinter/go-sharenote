package snp07

import (
	"bytes"
	"crypto/sha256"
	"fmt"

	"github.com/soprinter/go-sharenote/v3/internal/pow"
	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v3/types"
	"google.golang.org/protobuf/proto"
)

// MaxSubmission is the largest SubmitBlock request, in bytes (SNP-07 §Blocks step 1).
const MaxSubmission = 64 << 10

// ReasonAuxRootMismatch is the ChainResult reason of an aux chain whose part of a submission failed its check.
const ReasonAuxRootMismatch = "aux-root-mismatch"

// ChainBlock is one chain whose target a header cleared: its block hash, its height and, for an aux chain whose
// check failed, the reason it is rejected.
type ChainBlock struct {
	Chain  types.ChainID
	Block  [32]byte // raw byte order
	Height uint64
	Reason string // "" or ReasonAuxRootMismatch
}

// Cleared returns the proof of work of header under the group's SNP-02 algorithm alg (big-endian, as H) and the
// chains of t whose target it clears — the parent's bits and each aux header's bits — parent first, then the aux
// chains in the template's order (SNP-07 §Blocks: a client tests every header against every chain; B-5). Block
// hashes come from reg.
func (t *Template) Cleared(reg *types.Registry, alg string, header *snp02.Header) ([32]byte, []ChainBlock, error) {
	h, err := snp02.ParentHash(alg, header)
	if err != nil {
		return h, nil, err
	}
	var out []ChainBlock
	if snp02.IsBlock(h, t.Bits) && header.Bits() == t.Bits {
		c, ok := reg.Lookup(t.Chain)
		if !ok {
			return h, nil, fmt.Errorf("%w: %s", ErrParentChain, t.Chain)
		}
		id, err := c.BlockHash(header[:])
		if err != nil {
			return h, nil, err
		}
		out = append(out, ChainBlock{Chain: t.Chain, Block: id, Height: t.Height})
	}
	for i := range t.Aux {
		a := &t.Aux[i]
		if !snp02.IsBlock(h, a.Header.Bits()) {
			continue
		}
		c, ok := reg.Lookup(a.Chain)
		if !ok {
			return h, nil, fmt.Errorf("%w: %s", ErrAuxChain, a.Chain)
		}
		id, err := c.BlockHash(a.Header[:])
		if err != nil {
			return h, nil, err
		}
		out = append(out, ChainBlock{Chain: a.Chain, Block: id, Height: a.Height})
	}
	return h, out, nil
}

// Submission returns the BlockSubmission for a header found on job j with coinbase: every field of SNP-07 §Blocks,
// the template's AuxCommits in full. The client stores it and sends the same message on every resubmission.
func (j *Job) Submission(group string, coinbase []byte, header snp02.Header) *snp07v1.BlockSubmission {
	t := j.Template
	m := &snp07v1.BlockSubmission{
		TemplateId: t.ID, Group: group, Token: t.Token, Announcement: t.Announcement,
		Header: bytes.Clone(header[:]), Coinbase: coinbase, CoinbaseBranch: splitBranch(t.CoinbaseBranch),
		Handle: t.Handle, ZchainLeaf: bytes.Clone(j.ZChainHash[:]),
	}
	for i := range t.Aux {
		m.Aux = append(m.Aux, t.Aux[i].Proto())
	}
	return m
}

// BlockCheck is the outcome of an NSP's check of a submission it accepted for processing (SNP-07 §Blocks steps 3–4):
// the proof of work and every chain whose target it clears, each to submit unless its Reason is set.
type BlockCheck struct {
	PoW    [32]byte
	Chains []ChainBlock
}

// Submit returns the chains to submit to their nodes: those cleared whose check passed.
func (b *BlockCheck) Submit() []ChainBlock {
	var out []ChainBlock
	for _, c := range b.Chains {
		if c.Reason == "" {
			out = append(out, c)
		}
	}
	return out
}

// CheckSubmissionSize is step 1: a request of more than MaxSubmission bytes is refused before it is parsed.
func CheckSubmissionSize(n int) *Refusal {
	if n > MaxSubmission {
		return NewRefusal(CodeBlockMalformed, "submission larger than 64 KiB")
	}
	return nil
}

// Signable reports whether a SubmitBlock refusal may carry a receipt: only coinbase-mismatch and block-malformed
// found after the proof-of-work check (CheckBlock sets AfterPoW for those). Nothing at or before that check is ever
// signed (SNP-07 §Receipts).
func (r *Refusal) Signable() bool {
	return r.afterPoW && (r.Code == CodeCoinbaseMismatch || r.Code == CodeBlockMalformed)
}

// CheckBlock is the NSP's block check (SNP-07 §Blocks steps 3–4, B-5) of a submission m for the template t it holds,
// under the group's SNP-02 algorithm alg, after the size check and the template lookup. It is a pure function:
//
//   - the header must be 80 bytes and zchain_leaf 32 (else block-malformed, before the proof of work — not
//     signable); token and announcement must be t's (else template-unknown);
//   - proof of work against the targets of t's chains from t alone: the header's bits must be t's, and no target
//     cleared ⇒ target-not-met;
//   - then (signable refusals) the header's version within version_mask of t's, its time within the rolling range,
//     its prev_block t's, and the coinbase and branch reaching the header's merkle root (block-malformed); the
//     branch t's and the coinbase t's byte for byte except the aux root in the commitment and the extra-nonce
//     (coinbase-mismatch);
//   - each aux chain cleared: the aux root from zchain_leaf and t's aux leaves equals the commitment's, and the
//     submitted AuxCommit equals t's; else that chain alone gets ReasonAuxRootMismatch.
func CheckBlock(t *Template, reg *types.Registry, alg string, m *snp07v1.BlockSubmission) (BlockCheck, *Refusal) {
	if len(m.GetHeader()) != snp02.HeaderSize || len(m.GetZchainLeaf()) != 32 {
		return BlockCheck{}, NewRefusal(CodeBlockMalformed, "header or zchain_leaf of the wrong size")
	}
	if !bytes.Equal(m.GetToken(), t.Token) || m.GetAnnouncement() != t.Announcement || !bytes.Equal(m.GetTemplateId(), t.ID) {
		return BlockCheck{}, NewRefusal(CodeTemplateUnknown, "token, announcement or id not the template's")
	}
	var hdr snp02.Header
	copy(hdr[:], m.GetHeader())
	if hdr.Bits() != t.Bits {
		return BlockCheck{}, NewRefusal(CodeTargetNotMet, "the header's bits are not the template's")
	}
	h, chains, err := t.Cleared(reg, alg, &hdr)
	if err != nil {
		return BlockCheck{}, NewRefusal(CodeBlockMalformed, err.Error())
	}
	if len(chains) == 0 {
		return BlockCheck{}, NewRefusal(CodeTargetNotMet, "the header clears no chain's target")
	}
	bc := BlockCheck{PoW: h, Chains: chains}
	after := func(code, msg string) (BlockCheck, *Refusal) {
		r := NewRefusal(code, msg)
		r.afterPoW = true
		return bc, r
	}
	switch {
	case uint32(hdr.Version()^t.Version)&^t.VersionMask != 0:
		return after(CodeBlockMalformed, "header version outside version_mask")
	case t.CheckTime(hdr.Time()) != nil:
		return after(CodeBlockMalformed, "header time outside the rolling range")
	case hdr.PrevBlock() != t.PrevBlock:
		return after(CodeBlockMalformed, "header prev_block is not the template's")
	}
	br, err := branch(m.GetCoinbaseBranch())
	if err != nil {
		return after(CodeBlockMalformed, err.Error())
	}
	cb := m.GetCoinbase()
	var id [32]byte
	pow.Sha256d(&id, cb)
	if br.Root(id, 0) != hdr.MerkleRoot() {
		return after(CodeBlockMalformed, "coinbase and branch do not reach the header's merkle root")
	}
	if !bytes.Equal(br, t.CoinbaseBranch) || !coinbaseMatches(t, cb) {
		return after(CodeCoinbaseMismatch, "coinbase differs from the template's")
	}
	// Each aux chain.
	var leaf [32]byte
	copy(leaf[:], m.GetZchainLeaf())
	root, err := AuxRoot(reg, t.Tree, t.Aux, leaf)
	var committed [32]byte
	for i := range 32 {
		committed[i] = cb[t.commitAt()+4+31-i]
	}
	rootOK := err == nil && root == committed
	for i := range bc.Chains {
		c := &bc.Chains[i]
		if c.Chain == t.Chain {
			continue
		}
		want, _ := t.AuxOf(c.Chain)
		if !rootOK || !submittedAux(m, want) {
			c.Reason = ReasonAuxRootMismatch
		}
	}
	return bc, nil
}

// coinbaseMatches reports whether cb is t's coinbase byte for byte except the 32-byte aux root inside the commitment
// and the extra-nonce.
func coinbaseMatches(t *Template, cb []byte) bool {
	if len(cb) != t.coinbaseLen() {
		return false
	}
	commit := snp02.Commitment{TreeSize: t.Tree.TreeSize, MerkleNonce: t.Tree.MerkleNonce}.Bytes()
	ca, ea := t.commitAt(), t.extraAt()
	return bytes.Equal(cb[:ca], t.CoinbaseHead) &&
		bytes.Equal(cb[ca:ca+4], commit[:4]) &&
		bytes.Equal(cb[ca+36:ca+snp02.CommitmentSize], commit[36:]) &&
		bytes.Equal(cb[ca+snp02.CommitmentSize:ea], t.CoinbaseMiddle) &&
		bytes.Equal(cb[ea+t.ExtranonceSize:], t.CoinbaseTail)
}

// submittedAux reports whether the submission carries want exactly once, equal field for field.
func submittedAux(m *snp07v1.BlockSubmission, want *AuxCommit) bool {
	n := 0
	ok := false
	for _, a := range m.GetAux() {
		if a.GetChain() != string(want.Chain) {
			continue
		}
		n++
		d, err := DecodeAuxCommit(a)
		ok = err == nil && d.Equal(want)
	}
	return n == 1 && ok
}

// SubmissionDigest is SHA-256 of a submission's deterministic encoding: with the block id, the key an NSP dedupes
// submissions by (byte-identical submissions join; a different one of the same header is processed on its own).
func SubmissionDigest(m *snp07v1.BlockSubmission) ([32]byte, error) {
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}
