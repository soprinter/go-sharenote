package snp07

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/soprinter/go-sharenote/v3/internal/pow"
	"github.com/soprinter/go-sharenote/v3/snp01"
	"github.com/soprinter/go-sharenote/v3/snp02"
)

// Job is a template turned into work for one identity, Z-bit and binding (SNP-07 §Templates, Building a job): the
// z-chain header's hash climbed up aux_branch with slot as side mask to the aux root, and the commitment carrying it.
// A new identity, Z-bit or binding needs a new Job, not a new template. Its fields are read-only once built.
type Job struct {
	Template   *Template
	Record     snp01.Record // the z-chain header's fields; Nonce is empty
	ZChainHash [32]byte
	AuxRoot    [32]byte
	Commitment [snp02.CommitmentSize]byte

	id snp01.ValidatedIdentity // Record's identity, validated once by NewJob
}

// Errors of building a job and its coinbase.
var (
	// ErrVersionMask is returned when a header version differs from the template's outside version_mask.
	ErrVersionMask = errors.New("snp07: version differs from the template's outside version_mask")
	// ErrAuxRootMarker is returned by NewJob when the aux root puts a second FA BE 6D 6D in the coinbase: a note
	// mined on it would fail SNP-02 §Verification. Another binding (or Z-bit) gives another root.
	ErrAuxRootMarker = errors.New("snp07: the aux root puts a second FA BE 6D 6D in the coinbase")
	// ErrExtranonceMarker is returned by Job.Coinbase for an extra-nonce that puts a second FA BE 6D 6D in the
	// coinbase: skip that extra-nonce.
	ErrExtranonceMarker = errors.New("snp07: the extra-nonce puts a second FA BE 6D 6D in the coinbase")
)

// NewJob builds the job for rec (its algorithm an -aux id; its nonce ignored) on t, a template that passed Check.
// It validates rec once — the identity's secp256k1 check included — and refuses an aux root that adds a commitment
// marker (ErrAuxRootMarker).
func NewJob(t *Template, rec snp01.Record) (*Job, error) {
	if !snp02.IsAux(rec.Algorithm) {
		return nil, fmt.Errorf("snp07: %q is not an -aux algorithm", rec.Algorithm)
	}
	id, ok := snp01.ValidateIdentity(rec.Identity)
	if !ok {
		return nil, fmt.Errorf("%w: identity is not a BIP-340 x-only key", snp01.ErrEncode)
	}
	rec.Nonce = nil
	hdr, err := id.AppendRecord(nil, &rec)
	if err != nil {
		return nil, err
	}
	var zh [32]byte
	pow.Sha256d(&zh, hdr)
	return newJob(t, rec, id, zh)
}

// NewJobFromHash is NewJob with the z-chain hash already computed — snp02.ZChainHash(rec), cached by a caller that
// builds jobs for one record on many templates. It validates rec's fields as NewJob does but trusts zchainHash: with
// a wrong hash every note of the job fails verification.
func NewJobFromHash(t *Template, rec snp01.Record, zchainHash [32]byte) (*Job, error) {
	if !snp02.IsAux(rec.Algorithm) {
		return nil, fmt.Errorf("snp07: %q is not an -aux algorithm", rec.Algorithm)
	}
	id, ok := snp01.ValidateIdentity(rec.Identity)
	if !ok {
		return nil, fmt.Errorf("%w: identity is not a BIP-340 x-only key", snp01.ErrEncode)
	}
	rec.Nonce = nil
	if _, err := id.AppendRecord(nil, &rec); err != nil {
		return nil, err
	}
	return newJob(t, rec, id, zchainHash)
}

func newJob(t *Template, rec snp01.Record, id snp01.ValidatedIdentity, zh [32]byte) (*Job, error) {
	root := t.Tree.AuxBranch.Root(zh, t.Tree.Slot)
	j := &Job{
		Template: t, Record: rec, ZChainHash: zh, AuxRoot: root,
		Commitment: snp02.Commitment{Root: root, TreeSize: t.Tree.TreeSize, MerkleNonce: t.Tree.MerkleNonce}.Bytes(),
		id:         id,
	}
	// The root (32 bytes after the commitment's marker) with the bytes around it must not form a marker: one that
	// overlaps the root starts after the marker's first byte and ends before the root's end + 3.
	around := make([]byte, 0, snp02.CommitmentSize+len(t.CoinbaseMiddle))
	around = append(append(around, j.Commitment[:]...), t.CoinbaseMiddle...)
	if bytes.Contains(around[1:min(len(around), 4+32+3)], snp02.Marker[:]) {
		return nil, ErrAuxRootMarker
	}
	return j, nil
}

// Coinbase assembles the coinbase for an extra-nonce of the template's size. It refuses an extra-nonce that puts a
// second commitment marker in the coinbase (ErrExtranonceMarker); the template must have passed Check, which rules
// out a marker anywhere else and a partial one beside the extra-nonce, so only an extra-nonce holding the whole
// marker is refused.
func (j *Job) Coinbase(extranonce []byte) ([]byte, error) {
	cb, err := j.Template.Coinbase(j.Commitment, extranonce)
	if err != nil {
		return nil, err
	}
	at := len(j.Template.CoinbaseHead) + snp02.CommitmentSize + len(j.Template.CoinbaseMiddle)
	if bytes.Contains(cb[max(at-3, 0):min(at+len(extranonce)+3, len(cb))], snp02.Marker[:]) {
		return nil, ErrExtranonceMarker
	}
	return cb, nil
}

// MerkleRoot returns the header's merkle root: the coinbase id climbed up coinbase_branch with side mask 0.
func (j *Job) MerkleRoot(coinbase []byte) [32]byte {
	var id [32]byte
	pow.Sha256d(&id, coinbase)
	return j.Template.CoinbaseBranch.Root(id, 0)
}

// Header assembles the parent header at the template's time. version may differ from the template's only in
// version_mask bits.
func (j *Job) Header(merkleRoot [32]byte, version int32, nonce uint32) (snp02.Header, error) {
	return j.HeaderAt(merkleRoot, version, j.Template.Time, nonce)
}

// HeaderAt is Header with a rolled time: from the template's time up to time + 600 s (ErrTimeRoll outside).
func (j *Job) HeaderAt(merkleRoot [32]byte, version int32, time, nonce uint32) (snp02.Header, error) {
	t := j.Template
	if uint32(version^t.Version)&^t.VersionMask != 0 {
		return snp02.Header{}, ErrVersionMask
	}
	if err := t.CheckTime(time); err != nil {
		return snp02.Header{}, err
	}
	return snp02.NewHeader(version, t.PrevBlock, merkleRoot, time, t.Bits, nonce), nil
}

// Note returns the merged record for a header found on this job with coinbase (SNP-02 §Building step 5): a note when
// its H ≤ T(z) (verify it with snp01.Verify, or use Mint), and a block to submit when snp02.IsBlock(H, template bits)
// — share or not (SNP-07 §Blocks).
func (j *Job) Note(coinbase []byte, header snp02.Header) ([]byte, error) {
	p := snp02.Proof{
		Header: header, Coinbase: coinbase, CoinbaseBranch: j.Template.CoinbaseBranch,
		AuxBranch: j.Template.Tree.AuxBranch, AuxMask: j.Template.Tree.Slot,
	}
	nonce, err := p.MarshalBinary()
	if err != nil {
		return nil, err
	}
	r := j.Record
	r.Nonce = nonce
	return j.id.AppendRecord(make([]byte, 0, r.Len()), &r)
}

// Mint builds the merged note for a header found on this job (Note) and verifies it (snp01.Verify, record checks
// 1–5), without running the identity's secp256k1 check again: NewJob ran it. The note is a block when
// snp02.IsBlock(note.H, template bits). A header that clears bits but not T(z) fails here (snp01.ErrWork) and is
// still a block: submit its Note.
func (j *Job) Mint(coinbase []byte, header snp02.Header) (snp01.Note, error) {
	raw, err := j.Note(coinbase, header)
	if err != nil {
		return snp01.Note{}, err
	}
	var n snp01.Note
	if err := j.id.VerifyInto(&n, raw); err != nil {
		return snp01.Note{}, err
	}
	return n, nil
}
