package snp07

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v3/types"
	"google.golang.org/protobuf/proto"
)

// A false refusal (P3F2-4, SNP-07 §Blocks): every check of steps 3–4 is a function of the template and the
// submission, both of which the client holds, so a client re-runs them on its own submission (OwnCheck). A refusal
// its own check does not reproduce is false: a fault — the resubmit rule — never "final for that submission"; signed
// in a receipt, it backs a false-refusal claim in a block report, which a reader re-checks from the receipt's
// template_digest, the template's parent part and the submitted coinbase (parent refusals) or the AuxPoW
// (aux-root-mismatch).

// ErrTemplateParent is a TemplateParent with no digest: a field of the wrong size or an unknown field.
var ErrTemplateParent = errors.New("snp07: template parent part malformed (a field of the wrong size or an unknown field)")

// RefusalReason reports whether a ChainResult reason is a refusal of the submission itself — block-malformed,
// coinbase-mismatch (the parent part), aux-root-mismatch (one aux chain): the NSP's check found the block not
// submittable.
func RefusalReason(r string) bool {
	return r == CodeBlockMalformed || r == CodeCoinbaseMismatch || r == ReasonAuxRootMismatch
}

// TemplateParentOf is the parent part of t that the NSP's step-4 check reads, as receipts digest it.
func TemplateParentOf(t *Template) *snp07v1.TemplateParent {
	return &snp07v1.TemplateParent{
		Chain: string(t.Chain), Height: t.Height, Version: uint32(t.Version), PrevBlock: append([]byte(nil), t.PrevBlock[:]...),
		Time: t.Time, Bits: t.Bits, VersionMask: t.VersionMask, CoinbaseHead: t.CoinbaseHead,
		CoinbaseMiddle: t.CoinbaseMiddle, CoinbaseTail: t.CoinbaseTail, ExtranonceSize: uint32(t.ExtranonceSize),
		CoinbaseBranch: splitBranch(t.CoinbaseBranch), TreeSize: t.Tree.TreeSize, MerkleNonce: t.Tree.MerkleNonce,
	}
}

// TemplateDigest is SHA-256 of TemplateTag ‖ the canonical protobuf of tp (SNP-07 §Receipts): the receipt's
// template_digest. A part with a field of the wrong size (prev_block not 32 bytes, a branch hash not 32 bytes, more
// than snp02.MaxBranch of them, extranonce_size outside 4–16) or an unknown field has none.
func TemplateDigest(tp *snp07v1.TemplateParent) ([32]byte, error) {
	if _, err := templateOfParent(tp); err != nil {
		return [32]byte{}, err
	}
	c, err := Canonical(tp)
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: %v", ErrTemplateParent, err)
	}
	return sha256.Sum256(append([]byte(TemplateTag), c...)), nil
}

// TemplateDigestOf is TemplateDigest(TemplateParentOf(t)).
func TemplateDigestOf(t *Template) ([32]byte, error) { return TemplateDigest(TemplateParentOf(t)) }

// templateOfParent is the Template a step-4 re-check runs on: tp's fields, no aux chain.
func templateOfParent(tp *snp07v1.TemplateParent) (*Template, error) {
	if tp == nil || hasUnknown(tp.ProtoReflect()) || len(tp.GetPrevBlock()) != 32 ||
		tp.GetExtranonceSize() < MinExtranonce || tp.GetExtranonceSize() > MaxExtranonce {
		return nil, ErrTemplateParent
	}
	br, err := branch(tp.GetCoinbaseBranch())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTemplateParent, err)
	}
	t := &Template{Chain: types.ChainID(tp.GetChain()), Height: tp.GetHeight(), Version: int32(tp.GetVersion()),
		Time: tp.GetTime(), Bits: tp.GetBits(), VersionMask: tp.GetVersionMask(), CoinbaseHead: tp.GetCoinbaseHead(),
		CoinbaseMiddle: tp.GetCoinbaseMiddle(), CoinbaseTail: tp.GetCoinbaseTail(), ExtranonceSize: int(tp.GetExtranonceSize()),
		CoinbaseBranch: br, Tree: AuxTree{TreeSize: tp.GetTreeSize(), MerkleNonce: tp.GetMerkleNonce()}}
	copy(t.PrevBlock[:], tp.GetPrevBlock())
	return t, nil
}

// ParentPasses re-runs step 4's parent part (SNP-07 §Blocks) on the template part tp, the submitted parent header
// and coinbase with the template's branch, and reports whether it passes: then no parent refusal (block-malformed,
// coinbase-mismatch) the receipt signed holds. A header whose bits are not the template's never passes (a step-3
// case).
func ParentPasses(tp *snp07v1.TemplateParent, header snp02.Header, coinbase []byte) (bool, error) {
	t, err := templateOfParent(tp)
	if err != nil {
		return false, err
	}
	if header.Bits() != t.Bits {
		return false, nil
	}
	code, _ := checkParent(t, &header, splitBranch(t.CoinbaseBranch), coinbase)
	return code == "", nil
}

// OwnCheck is the client's own run of the NSP's check (SNP-07 §Blocks steps 1, 3 and 4) on the submission m it
// sends for template t: every chain the header clears, each with its block hash, height and aux reason, and the
// refusal code an honest NSP answers ("" none). With TemplateDigestOf(t) it fills a Submitted.
func OwnCheck(t *Template, reg *types.Registry, alg string, m *snp07v1.BlockSubmission) ([]ChainBlock, string) {
	if r := CheckSubmissionSize(proto.Size(m)); r != nil {
		return nil, r.Code
	}
	bc, r := CheckBlock(t, reg, alg, m)
	if r != nil {
		return bc.Chains, r.Code
	}
	return bc.Chains, ""
}

// FalseRefusal reports whether a SubmitBlock refusal code is false for a submission whose own check (OwnCheck) gave
// own: a request-class refusal of the submission itself (block-malformed, coinbase-mismatch, target-not-met) the
// client's own check does not reproduce.
func FalseRefusal(code, own string) bool {
	switch code {
	case CodeBlockMalformed, CodeCoinbaseMismatch, CodeTargetNotMet:
		return code != own
	}
	return false
}

// SubmitReactionOf is ReactionOf for a SubmitBlock refusal given the client's own check of its submission: a false
// refusal (FalseRefusal) is a fault — the endpoint is unhealthy and the resubmit rule applies — never "final for that
// submission" (P3F2-4).
func SubmitReactionOf(code string, md map[string]string, own string) RefusalReaction {
	if FalseRefusal(code, own) {
		return RefusalReaction{Class: ClassFault, Resubmit: true}
	}
	return ReactionOf("SubmitBlock", code, md)
}
