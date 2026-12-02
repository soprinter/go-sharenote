package snp07

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/soprinter/go-sharenote/v2/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v2/types"
)

// A false refusal (P3F2-4, SNP-07 §Blocks): every check of steps 3–4 is a function of the template and the
// submission, both of which the client holds, so a client re-runs them on its own submission (OwnCheck). A refusal
// its own check does not reproduce is false: a fault — the resubmit rule — never "final for that submission"; signed
// in a receipt, it backs a false-refusal claim in a block report. The receipt binds both inputs of the check
// (P3F3-1): template_digest the template's CheckedTemplate, submission_digest the submission bytes the NSP received,
// so a reader re-runs the NSP's whole check on the very bytes it refused (RefusalDisproved) — a client that earns an
// honest refusal with a broken submission and then sends the right bytes holds no evidence.

// ErrCheckedTemplate is a CheckedTemplate with no digest: a field of the wrong size, an AuxCommit of the wrong shape,
// a chain twice or an unknown field.
var ErrCheckedTemplate = errors.New("snp07: checked template malformed (a field of the wrong size, an AuxCommit of the wrong shape, a chain twice or an unknown field)")

// RefusalReason reports whether a ChainResult reason is a refusal of the submission itself — block-malformed,
// coinbase-mismatch (the parent part), aux-root-mismatch (one aux chain): the NSP's check found the block not
// submittable.
func RefusalReason(r string) bool {
	return r == CodeBlockMalformed || r == CodeCoinbaseMismatch || r == ReasonAuxRootMismatch
}

// CheckedTemplateOf is the part of t the NSP's block check reads (SNP-07 §Receipts), as receipts digest it: the
// parent fields, the whole tree and every AuxCommit in full, in the template's order.
func CheckedTemplateOf(t *Template) *snp07v1.CheckedTemplate {
	ct := &snp07v1.CheckedTemplate{
		Chain: string(t.Chain), Height: t.Height, Version: uint32(t.Version), PrevBlock: append([]byte(nil), t.PrevBlock[:]...),
		Time: t.Time, Bits: t.Bits, VersionMask: t.VersionMask, CoinbaseHead: t.CoinbaseHead,
		CoinbaseMiddle: t.CoinbaseMiddle, CoinbaseTail: t.CoinbaseTail, ExtranonceSize: uint32(t.ExtranonceSize),
		CoinbaseBranch: splitBranch(t.CoinbaseBranch), TreeSize: t.Tree.TreeSize, MerkleNonce: t.Tree.MerkleNonce,
		Slot: t.Tree.Slot, AuxBranch: splitBranch(t.Tree.AuxBranch),
	}
	for i := range t.Aux {
		ct.Aux = append(ct.Aux, t.Aux[i].Proto())
	}
	return ct
}

// TemplateDigest is SHA-256 of TemplateTag ‖ the canonical protobuf of ct (SNP-07 §Receipts): the receipt's
// template_digest. A CheckedTemplate with a field of the wrong size (prev_block or a branch hash not 32 bytes, more
// than snp02.MaxBranch of them, extranonce_size outside 4–16), an AuxCommit of the wrong shape, a chain twice, more
// than MaxAuxEntries AuxCommits or an unknown field has none.
func TemplateDigest(ct *snp07v1.CheckedTemplate) ([32]byte, error) {
	if _, err := templateOfChecked(ct); err != nil {
		return [32]byte{}, err
	}
	c, err := Canonical(ct)
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: %v", ErrCheckedTemplate, err)
	}
	return sha256.Sum256(append([]byte(TemplateTag), c...)), nil
}

// TemplateDigestOf is TemplateDigest(CheckedTemplateOf(t)).
func TemplateDigestOf(t *Template) ([32]byte, error) { return TemplateDigest(CheckedTemplateOf(t)) }

// templateOfChecked is the Template a re-run of the block check runs on: ct's fields; ID, Token and Announcement
// are left for the caller (a report takes them from the submission the receipt binds).
func templateOfChecked(ct *snp07v1.CheckedTemplate) (*Template, error) {
	if ct == nil || hasUnknown(ct.ProtoReflect()) || len(ct.GetPrevBlock()) != 32 ||
		ct.GetExtranonceSize() < MinExtranonce || ct.GetExtranonceSize() > MaxExtranonce || len(ct.GetAux()) > MaxAuxEntries {
		return nil, ErrCheckedTemplate
	}
	br, err := branch(ct.GetCoinbaseBranch())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCheckedTemplate, err)
	}
	ab, err := branch(ct.GetAuxBranch())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCheckedTemplate, err)
	}
	t := &Template{Chain: types.ChainID(ct.GetChain()), Height: ct.GetHeight(), Version: int32(ct.GetVersion()),
		Time: ct.GetTime(), Bits: ct.GetBits(), VersionMask: ct.GetVersionMask(), CoinbaseHead: ct.GetCoinbaseHead(),
		CoinbaseMiddle: ct.GetCoinbaseMiddle(), CoinbaseTail: ct.GetCoinbaseTail(), ExtranonceSize: int(ct.GetExtranonceSize()),
		CoinbaseBranch: br, Tree: AuxTree{TreeSize: ct.GetTreeSize(), MerkleNonce: ct.GetMerkleNonce(), Slot: ct.GetSlot(), AuxBranch: ab}}
	copy(t.PrevBlock[:], ct.GetPrevBlock())
	seen := make(map[types.ChainID]bool, len(ct.GetAux()))
	for _, m := range ct.GetAux() {
		a, err := DecodeAuxCommit(m)
		if err != nil || seen[a.Chain] {
			return nil, fmt.Errorf("%w: aux %q", ErrCheckedTemplate, m.GetChain())
		}
		seen[a.Chain] = true
		t.Aux = append(t.Aux, a)
	}
	return t, nil
}

// RefusalDisproved reports whether a block report disproves the refusal its receipt signed for chain c (SNP-07
// §Block report, P3F3-1): the report carries the template and the submission bytes; SHA-256 of the submission is the
// receipt's submission_digest and the template's digest its template_digest; the submission is the canonical
// protobuf of the BlockSubmission it decodes to (ReadSubmission, P3F4-1: one parse for every reader), names the
// receipt's template_id and group, its token hashes to the receipt's token_digest and its header is the report's
// parent header; and the NSP's check (CheckBlock, steps 3–4) re-run on them, under the group's algorithm alg, gives
// no refusal and clears c at the receipt's block hash and height with no reason. The digests are hashes: a reader
// calls this after the signatures (P3R3-LAT-03); the submission is at most MaxSubmission bytes (a cheap check of
// VerifyBlockReport). A reader judging several claims of one report re-runs once (Rerun).
func RefusalDisproved(rep *snp07v1.BlockReport, c *snp07v1.ChainResult, reg *types.Registry, alg string) bool {
	chains, ok := Rerun(rep, reg, alg)
	return ok && Disproves(chains, c)
}

// Rerun is the NSP's block check re-run on a report's evidence, once per report (P3R4-LAT-03): every chain the
// submission's header clears, each with its block hash, height and reason, when the template and the submission are
// the ones the receipt binds and the check gives no refusal; ok false otherwise (no evidence, other bytes, a
// non-canonical submission, a template without a digest, or a refusal the re-run reproduces).
func Rerun(rep *snp07v1.BlockReport, reg *types.Registry, alg string) ([]ChainBlock, bool) {
	raw := rep.GetSubmission()
	b := rep.GetReceipt().GetBody()
	if len(raw) == 0 || len(raw) > MaxSubmission || rep.GetTemplate() == nil {
		return nil, false
	}
	if d := SubmissionDigestOf(raw); !bytes.Equal(d[:], b.GetSubmissionDigest()) {
		return nil, false
	}
	td, err := TemplateDigest(rep.GetTemplate())
	if err != nil || !bytes.Equal(td[:], b.GetTemplateDigest()) {
		return nil, false
	}
	m, err := readSubmission(raw)
	if err != nil {
		return nil, false
	}
	tokenDigest := sha256.Sum256(m.GetToken())
	if !bytes.Equal(m.GetTemplateId(), b.GetTemplateId()) || m.GetGroup() != b.GetGroup() ||
		!bytes.Equal(tokenDigest[:], b.GetTokenDigest()) || !bytes.Equal(m.GetHeader(), rep.GetParent().GetHeader()) {
		return nil, false
	}
	t, err := templateOfChecked(rep.GetTemplate())
	if err != nil {
		return nil, false
	}
	t.ID, t.Token, t.Announcement = m.GetTemplateId(), m.GetToken(), m.GetAnnouncement()
	bc, r := CheckBlock(t, reg, alg, m)
	if r != nil {
		return nil, false
	}
	return bc.Chains, true
}

// Disproves reports whether a re-run's chains (Rerun) disprove the refusal signed for c: c cleared at the receipt's
// block hash and height, with no reason.
func Disproves(chains []ChainBlock, c *snp07v1.ChainResult) bool {
	for _, x := range chains {
		if string(x.Chain) == c.GetChain() {
			return x.Reason == "" && bytes.Equal(x.Block[:], c.GetBlock()) && x.Height == c.GetHeight()
		}
	}
	return false
}

// OwnCheck is the client's own run of the NSP's check (SNP-07 §Blocks steps 1, 3 and 4) on the submission m it
// sends — as its canonical protobuf, SubmissionBytes; a message with an unknown field has none and is
// block-malformed — for template t: every chain the header clears, each with its block hash, height and aux reason, and the
// refusal code an honest NSP answers ("" none). With TemplateDigestOf(t) and the digest of the bytes sent
// (SubmissionDigest) it fills a Submitted.
func OwnCheck(t *Template, reg *types.Registry, alg string, m *snp07v1.BlockSubmission) ([]ChainBlock, string) {
	raw, err := SubmissionBytes(m)
	if err != nil {
		return nil, CodeBlockMalformed // an unknown field: no canonical bytes, refused at step 1 (P3F4-1)
	}
	if r := CheckSubmissionSize(len(raw)); r != nil {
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
