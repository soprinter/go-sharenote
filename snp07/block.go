package snp07

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"github.com/soprinter/go-sharenote/v2/internal/pow"
	"github.com/soprinter/go-sharenote/v2/snp02"
	"github.com/soprinter/go-sharenote/v2/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v2/types"
	"google.golang.org/protobuf/proto"
)

// MaxSubmission is the largest SubmitBlock request, in bytes (SNP-07 §Blocks step 1).
const MaxSubmission = 64 << 10

// The reason codes of ChainResult.reason and BlockState.reason (SNP-07 §Verdicts): a closed, append-only list —
// never node text, which BlockState.node_text carries. A reason outside it is shown as unknown.
const (
	ReasonAuxRootMismatch = "aux-root-mismatch" // an aux chain whose part of a submission failed its check
	ReasonNotDelivered    = "not-delivered"     // the NSP never delivered the block: shown as "not sent by the NSP", never as a lost race
	ReasonUntracked       = "untracked"         // the NSP stopped following the block; the state is its last known
	ReasonNodeRejected    = "node-rejected"     // the nodes marked it invalid, or one replied with a rejection (node_text)
)

// reasonCodes is the reason list for display (SNP-07 §Verdicts): append-only — a reason a feature adds is appended
// here. It is NOT the v1 receipt list (receiptV1Reasons), which is frozen (P3F6-7).
var reasonCodes = []string{ReasonAuxRootMismatch, ReasonNotDelivered, ReasonUntracked, ReasonNodeRejected,
	CodeBlockMalformed, CodeCoinbaseMismatch}

// ReasonCodes returns a copy of the reason list for display (SNP-07 §Verdicts): the four reasons and the two signed
// refusal codes. A copy, so no importer changes what this package shows or accepts.
func ReasonCodes() []string { return slices.Clone(reasonCodes) }

// ReasonKnown reports whether r is "" or a code of the reason list for display (BlockReasonReaction). A v1 receipt
// is checked against its own frozen list instead (receiptV1Reasons).
func ReasonKnown(r string) bool { return r == "" || slices.Contains(reasonCodes, r) }

// receiptV1Reasons is the v1 receipt reason list (SNP-07 §Receipts, P3F6-7): frozen — a reason appended to the
// display list never widens what a snp07-receipt-v1 receipt may carry; a new one comes with a new receipt tag.
var receiptV1Reasons = [...]string{ReasonAuxRootMismatch, ReasonNotDelivered, ReasonUntracked, ReasonNodeRejected,
	CodeBlockMalformed, CodeCoinbaseMismatch}

// receiptV1Reason reports whether r may stand in a snp07-receipt-v1 ChainResult: "" or a v1 receipt reason.
func receiptV1Reason(r string) bool { return r == "" || slices.Contains(receiptV1Reasons[:], r) }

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
//   - step 2's part on t first, in the spec's order (Admits, P3R7-COR-06): template_id, token and announcement must
//     be t's (else template-unknown), and aux at most t's AuxCommits (else block-malformed, not signable); then
//     step 3's sizes: the header must be 80 bytes and zchain_leaf 32 (else block-malformed, before the proof of
//     work — not signable);
//   - proof of work against the targets of t's chains from t alone: the header's bits must be t's, and no target
//     cleared ⇒ target-not-met;
//   - then (signable refusals) the header's version within version_mask of t's, its time within the rolling range,
//     its prev_block t's, and the coinbase and branch reaching the header's merkle root (block-malformed); the
//     branch t's and the coinbase t's byte for byte except the aux root in the commitment and the extra-nonce
//     (coinbase-mismatch);
//   - each aux chain cleared: the aux root from zchain_leaf and t's aux leaves equals the commitment's, and the
//     submitted AuxCommit equals t's; else that chain alone gets ReasonAuxRootMismatch.
func CheckBlock(t *Template, reg *types.Registry, alg string, m *snp07v1.BlockSubmission) (BlockCheck, *Refusal) {
	if r := t.admits(m.GetTemplateId(), m.GetToken(), m.GetAnnouncement(), len(m.GetAux())); r != nil {
		return BlockCheck{}, r
	}
	if len(m.GetHeader()) != snp02.HeaderSize || len(m.GetZchainLeaf()) != 32 {
		return BlockCheck{}, NewRefusal(CodeBlockMalformed, "header or zchain_leaf of the wrong size")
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
	cb := m.GetCoinbase()
	if code, msg := checkParent(t, &hdr, m.GetCoinbaseBranch(), cb); code != "" {
		return after(code, msg)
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
	var sent map[string][]*snp07v1.AuxCommit // the submission's AuxCommits by chain, indexed once (P3F5-6)
	for i := range bc.Chains {
		c := &bc.Chains[i]
		if c.Chain == t.Chain {
			continue
		}
		if sent == nil {
			sent = make(map[string][]*snp07v1.AuxCommit, len(m.GetAux()))
			for _, a := range m.GetAux() {
				sent[a.GetChain()] = append(sent[a.GetChain()], a)
			}
		}
		want, _ := t.AuxOf(c.Chain)
		if !rootOK || !submittedAux(sent[string(c.Chain)], want) {
			c.Reason = ReasonAuxRootMismatch
		}
	}
	return bc, nil
}

// Admits is step 2's part on a template the NSP found for a submission's head (SNP-07 §Blocks step 2, P3F6-5): the
// submission's template id, token and announcement must be t's (else template-unknown), and it carries at most as many
// AuxCommits as t (else block-malformed): an admitted parse is bounded by the template, not by the step-1 bounds.
// Both refusals come before the proof of work, so neither is ever signed. An NSP calls it from Verifier.Admit, on the
// wire, before the message is built; CheckBlock runs the same check on the message.
func (t *Template) Admits(h SubmissionHead) *Refusal {
	return t.admitted(bytes.Equal(h.TemplateID, t.ID) && bytes.Equal(h.Token, t.Token) && string(h.Announcement) == t.Announcement, h.Aux)
}

func (t *Template) admits(id, token []byte, announcement string, aux int) *Refusal {
	return t.admitted(bytes.Equal(id, t.ID) && bytes.Equal(token, t.Token) && announcement == t.Announcement, aux)
}

func (t *Template) admitted(same bool, aux int) *Refusal {
	if !same {
		return NewRefusal(CodeTemplateUnknown, "token, announcement or id not the template's")
	}
	if aux > len(t.Aux) {
		return NewRefusal(CodeBlockMalformed, "more AuxCommits than the template's")
	}
	return nil
}

// checkParent is step 4's parent part (SNP-07 §Blocks): the header's version within version_mask of t's, its time
// within the rolling range, its prev_block t's, the coinbase and branch reaching the header's merkle root
// (block-malformed); the branch t's and the coinbase t's byte for byte except the aux root and the extra-nonce
// (coinbase-mismatch). It returns the refusal code and message, "" when the parent part passes.
func checkParent(t *Template, hdr *snp02.Header, branchHashes [][]byte, cb []byte) (string, string) {
	switch {
	case uint32(hdr.Version()^t.Version)&^t.VersionMask != 0:
		return CodeBlockMalformed, "header version outside version_mask"
	case t.CheckTime(hdr.Time()) != nil:
		return CodeBlockMalformed, "header time outside the rolling range"
	case hdr.PrevBlock() != t.PrevBlock:
		return CodeBlockMalformed, "header prev_block is not the template's"
	}
	br, err := branch(branchHashes)
	if err != nil {
		return CodeBlockMalformed, err.Error()
	}
	var id [32]byte
	pow.Sha256d(&id, cb)
	if br.Root(id, 0) != hdr.MerkleRoot() {
		return CodeBlockMalformed, "coinbase and branch do not reach the header's merkle root"
	}
	if !bytes.Equal(br, t.CoinbaseBranch) || !coinbaseMatches(t, cb) {
		return CodeCoinbaseMismatch, "coinbase differs from the template's"
	}
	return "", ""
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

// submittedAux reports whether the submission's AuxCommits for want's chain are exactly one, equal field for field.
func submittedAux(sent []*snp07v1.AuxCommit, want *AuxCommit) bool {
	if want == nil || len(sent) != 1 {
		return false
	}
	d, err := DecodeAuxCommit(sent[0])
	return err == nil && d.Equal(want)
}

// SubmissionDigestOf is SHA-256 of a submission's bytes as received: with the block id, the key an NSP dedupes
// submissions by (byte-identical submissions join; a different one of the same header is processed on its own). It
// costs no re-encoding on the submit path (P3R1-LAT-10).
func SubmissionDigestOf(received []byte) [32]byte { return sha256.Sum256(received) }

// SubmissionDigest is SHA-256 of a submission's canonical protobuf (SubmissionBytes) — the bytes Client sends — for
// a client that holds the message, not the bytes.
func SubmissionDigest(m *snp07v1.BlockSubmission) ([32]byte, error) {
	b, err := SubmissionBytes(m)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}

// SubmissionBytes is the one encoding of a submission an NSP takes (SNP-07 §Blocks step 1, P3F4-1): its canonical
// protobuf (Canonical). A message carrying an unknown field has none (ErrSubmissionForm).
func SubmissionBytes(m *snp07v1.BlockSubmission) ([]byte, error) {
	b, err := Canonical(m)
	if err != nil {
		return nil, ErrSubmissionForm
	}
	return b, nil
}

// ErrSubmissionForm is a submission whose bytes are not the canonical protobuf of the BlockSubmission they decode to.
var ErrSubmissionForm = errors.New("snp07: submission bytes are not a canonical BlockSubmission")

// ReadSubmission is step 1 of the NSP's block check on the bytes as received — the protobuf message inside the gRPC
// frame, uncompressed, binary codec (SNP-07 §Blocks, P3F4-1): at most MaxSubmission bytes, a BlockSubmission, and
// byte for byte that message's canonical protobuf — every field once and in number order, minimal varints, no
// default value written, no unknown field or group at any depth — and its lists within MaxSubmissionAux and
// MaxSubmissionBranch (P3F5-6). Anything else is block-malformed, before the proof of work, so never signed: each
// submission has exactly one parse, the one every reader of a report re-runs. The form is checked on the wire before
// any message is built (CanonicalSubmissionWire: one pass, no allocation).
func ReadSubmission(raw []byte) (*snp07v1.BlockSubmission, *Refusal) {
	if r := CheckSubmissionSize(len(raw)); r != nil {
		return nil, r
	}
	m, err := readSubmission(raw)
	if err != nil {
		return nil, errNotCanonical()
	}
	return m, nil
}

func errNotCanonical() *Refusal {
	return NewRefusal(CodeBlockMalformed, "submission is not a canonical BlockSubmission")
}

// IsCanonicalSubmission reports whether raw, the bytes m was decoded from, are m's canonical protobuf, by re-encoding
// m: the reference CanonicalSubmissionWire is tested against (it does not check the list bounds). The submit path uses
// CanonicalSubmissionWire, which builds nothing.
func IsCanonicalSubmission(m *snp07v1.BlockSubmission, raw []byte) bool {
	c, err := Canonical(m)
	return err == nil && bytes.Equal(c, raw)
}

func readSubmission(raw []byte) (*snp07v1.BlockSubmission, error) {
	if !CanonicalSubmissionWire(raw) {
		return nil, ErrSubmissionForm
	}
	var m snp07v1.BlockSubmission
	if err := proto.Unmarshal(raw, &m); err != nil {
		return nil, ErrSubmissionForm
	}
	return &m, nil
}
