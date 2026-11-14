package snp07

import (
	"github.com/soprinter/go-sharenote/v2/snp01"
	"github.com/soprinter/go-sharenote/v2/snp02"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// CheckSubmission is the NSP's check of a BlockSubmission's note for a known template (SNP-07 §Blocks): the note
// must verify as a merged note (snp01.Verify with SNP-02's algorithms) and its header must clear the template's bits.
// Failures are INVALID_ARGUMENT status errors; an unknown or expired template (NOT_FOUND) is the caller's lookup.
func CheckSubmission(note []byte, bits uint32) (snp01.Note, error) {
	n, err := snp01.Verify(note)
	if err != nil {
		return snp01.Note{}, status.Errorf(codes.InvalidArgument, "note does not verify: %v", err)
	}
	if !snp02.IsAux(n.Algorithm) {
		return snp01.Note{}, status.Errorf(codes.InvalidArgument, "note is not a merged note (%s)", n.Algorithm)
	}
	if !snp02.IsBlock(n.H, bits) {
		return snp01.Note{}, status.Error(codes.InvalidArgument, "header does not clear bits")
	}
	return n, nil
}

// CheckSubmission is the NSP's check of a BlockSubmission's note for the template t it names: CheckSubmission
// with t's bits, and the header time within t's rolling range (time to time + 600 s), where the NSP MUST accept a
// block. A time outside it is an INVALID_ARGUMENT status error.
func (t *Template) CheckSubmission(note []byte) (snp01.Note, error) {
	n, err := CheckSubmission(note, t.Bits)
	if err != nil {
		return snp01.Note{}, err
	}
	p, err := snp02.UnpackProof(n.Nonce) // verified above
	if err != nil {
		return snp01.Note{}, status.Errorf(codes.InvalidArgument, "note proof: %v", err)
	}
	if err := t.CheckTime(p.Header.Time()); err != nil {
		return snp01.Note{}, status.Error(codes.InvalidArgument, err.Error())
	}
	return n, nil
}

// TemplateNotFound is the status for an unknown or expired template id.
func TemplateNotFound(id string) error {
	return status.Errorf(codes.NotFound, "unknown or expired template %q", id)
}
