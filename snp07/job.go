package snp07

import (
	"errors"
	"fmt"

	"github.com/soprinter/go-sharenote/v2/internal/pow"
	"github.com/soprinter/go-sharenote/v2/snp01"
	"github.com/soprinter/go-sharenote/v2/snp02"
)

// Job is a template turned into work for one identity, Z-bit and binding (SNP-07 §Templates, Building a job): the
// z-chain header's hash climbed up aux_branch with slot as side mask to the aux root, and the commitment carrying it.
// A new identity, Z-bit or binding needs a new Job, not a new template.
type Job struct {
	Template   *Template
	Record     snp01.Record // the z-chain header's fields; Nonce is empty
	ZChainHash [32]byte
	AuxRoot    [32]byte
	Commitment [snp02.CommitmentSize]byte
}

// ErrVersionMask is returned when a header version differs from the template's outside version_mask.
var ErrVersionMask = errors.New("snp07: version differs from the template's outside version_mask")

// NewJob builds the job for rec (its algorithm an -aux id; its nonce ignored) on t.
func NewJob(t *Template, rec snp01.Record) (*Job, error) {
	if !snp02.IsAux(rec.Algorithm) {
		return nil, fmt.Errorf("snp07: %q is not an -aux algorithm", rec.Algorithm)
	}
	rec.Nonce = nil
	zh, err := snp02.ZChainHash(rec)
	if err != nil {
		return nil, err
	}
	root := t.AuxBranch.Root(zh, t.Slot)
	return &Job{
		Template: t, Record: rec, ZChainHash: zh, AuxRoot: root,
		Commitment: snp02.Commitment{Root: root, TreeSize: t.TreeSize, MerkleNonce: t.MerkleNonce}.Bytes(),
	}, nil
}

// Coinbase assembles the coinbase for an extra-nonce of the template's size.
func (j *Job) Coinbase(extranonce []byte) ([]byte, error) {
	return j.Template.Coinbase(j.Commitment, extranonce)
}

// MerkleRoot returns the header's merkle root: the coinbase id climbed up coinbase_branch with side mask 0.
func (j *Job) MerkleRoot(coinbase []byte) [32]byte {
	var id [32]byte
	pow.Sha256d(&id, coinbase)
	return j.Template.CoinbaseBranch.Root(id, 0)
}

// Header assembles the parent header. version may differ from the template's only in version_mask bits.
func (j *Job) Header(merkleRoot [32]byte, version int32, nonce uint32) (snp02.Header, error) {
	t := j.Template
	if uint32(version^t.Version)&^t.VersionMask != 0 {
		return snp02.Header{}, ErrVersionMask
	}
	return snp02.NewHeader(version, t.PrevBlock, merkleRoot, t.Time, t.Bits, nonce), nil
}

// Note returns the merged note for a header found on this job with coinbase (SNP-02 §Building step 5). Verify it with
// snp01.Verify; it is a block when snp02.IsBlock(H, template bits).
func (j *Job) Note(coinbase []byte, header snp02.Header) ([]byte, error) {
	return snp02.BuildNote(j.Record, &snp02.Proof{
		Header: header, Coinbase: coinbase, CoinbaseBranch: j.Template.CoinbaseBranch,
		AuxBranch: j.Template.AuxBranch, AuxMask: j.Template.Slot,
	})
}
