package snp07

import (
	"github.com/soprinter/go-sharenote/v3/snp01"
	"github.com/soprinter/go-sharenote/v3/snp02"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Block is a BlockSubmission's record as the NSP checks it (SNP-07 §Blocks): a merged record that passes SNP-02
// §Verification checks 1–3, with its proof, its parent block id and its proof-of-work hash H. A client submits every
// header that clears bits, whatever its job's Z-bit, so a block is a share — a note at its Z-bit — only when Share.
type Block struct {
	Record snp01.Record // Nonce is the packed proof
	Raw    []byte
	Proof  snp02.Proof
	H      [32]byte // the parent proof of work, big-endian
	ID     [32]byte // the parent block id, SHA-256d of the header, raw byte order (BlockIDToDisplay)
}

// Share reports whether the block is also a share: H ≤ T(z) of its record's Z-bit.
func (b *Block) Share() bool { return snp01.WorkMeets(&b.H, b.Record.ZBit) }

// Note returns the block as a verified note, when it is also a share.
func (b *Block) Note() (snp01.Note, bool) {
	if !b.Share() {
		return snp01.Note{}, false
	}
	return snp01.Note{Record: b.Record, H: b.H, Raw: b.Raw}, true
}

// ParseBlock checks a BlockSubmission's record without its template: SNP-01 record checks 1–4 and SNP-02
// §Verification checks 1–3 in an -aux algorithm, with H set but not compared with the record's target. An NSP finds
// a block it already submitted by its ID before it looks the template up: a repeated SubmitBlock answers the block's
// earlier result, whether or not its template is still known (SNP-07 §Blocks). Failures are INVALID_ARGUMENT status
// errors.
func ParseBlock(note []byte) (Block, error) {
	var n snp01.Note
	if err := snp01.Hash(&n, note); err != nil {
		return Block{}, status.Errorf(codes.InvalidArgument, "not a merged record: %v", err)
	}
	if !snp02.IsAux(n.Algorithm) {
		return Block{}, status.Errorf(codes.InvalidArgument, "not a merged record (%s)", n.Algorithm)
	}
	p, err := snp02.UnpackProof(n.Nonce) // checked by Hash
	if err != nil {
		return Block{}, status.Errorf(codes.InvalidArgument, "record proof: %v", err)
	}
	b := Block{Record: n.Record, Raw: note, Proof: p, H: n.H}
	snp01.SHA256d(&b.ID, p.Header[:])
	return b, nil
}

// CheckSubmission is the NSP's check of a BlockSubmission's record for a known template (SNP-07 §Blocks): ParseBlock,
// and the header clears bits. The record need not be a share (Block.Share): the NSP checks the parent's proof of work
// against bits, not H ≤ T(z). Failures are INVALID_ARGUMENT status errors; an unknown or expired template (NOT_FOUND)
// is the caller's lookup.
func CheckSubmission(note []byte, bits uint32) (Block, error) {
	b, err := ParseBlock(note)
	if err != nil {
		return Block{}, err
	}
	if !snp02.IsBlock(b.H, bits) {
		return Block{}, status.Error(codes.InvalidArgument, "header does not clear bits")
	}
	return b, nil
}

// CheckSubmission is the NSP's check of a BlockSubmission's record for the template t it names: CheckSubmission
// with t's bits, and the header time within t's rolling range (time to time + 600 s), where the NSP MUST accept a
// block. A time outside it is an INVALID_ARGUMENT status error.
func (t *Template) CheckSubmission(note []byte) (Block, error) {
	b, err := CheckSubmission(note, t.Bits)
	if err != nil {
		return Block{}, err
	}
	if err := t.CheckTime(b.Proof.Header.Time()); err != nil {
		return Block{}, status.Error(codes.InvalidArgument, err.Error())
	}
	return b, nil
}

// TemplateNotFound is the status for an unknown or expired template id.
func TemplateNotFound(id string) error {
	return status.Errorf(codes.NotFound, "unknown or expired template %q", id)
}
