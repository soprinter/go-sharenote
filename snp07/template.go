package snp07

import (
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
)

// Extra-nonce size bounds (SNP-07 §Templates).
const (
	MinExtranonce = 4
	MaxExtranonce = 16
)

// Template is a decoded snp07v1.Template whose fields have their SNP-07 shapes: a 32-byte prev_block, branches of
// 32-byte hashes with at most 30 each, an extra-nonce of 4 to 16 bytes. Its slices alias the message.
type Template struct {
	ID             string
	Announcement   string
	Height         uint64
	Version        int32
	PrevBlock      [32]byte // raw byte order
	Time           uint32
	Bits           uint32
	VersionMask    uint32
	Clean          bool
	CoinbaseHead   []byte
	CoinbaseMiddle []byte
	CoinbaseTail   []byte
	ExtranonceSize int
	CoinbaseBranch snp02.Branch
	TreeSize       uint32
	MerkleNonce    uint32
	Slot           uint32
	AuxBranch      snp02.Branch

	// views are the branches split into 32-byte hashes, computed once (FromProto, PrepareProto) and put in every
	// message Proto builds, so Proto allocates no branch slices.
	coinbaseViews, auxViews [][]byte
}

// MaxTimeRoll is how far past the template's time a client may roll the header time, in seconds (SNP-07
// §Templates): the rolling range is time to time + 600.
const MaxTimeRoll = 600

// ErrTimeRoll is returned for a header time outside the template's rolling range.
var ErrTimeRoll = errors.New("snp07: header time outside the template's rolling range (time to time + 600 s)")

// CheckTime checks that a header time lies in the template's rolling range, time to time + MaxTimeRoll: a client
// rolls only within it, and an NSP accepts every block within it.
func (t *Template) CheckTime(time uint32) error {
	if time < t.Time || uint64(time) > uint64(t.Time)+MaxTimeRoll {
		return ErrTimeRoll
	}
	return nil
}

// Shape errors: a template that fails one does not parse (client check 1).
var (
	ErrPrevBlock    = errors.New("snp07: prev_block is not 32 bytes")
	ErrBranchHash   = errors.New("snp07: a branch hash is not 32 bytes")
	ErrBranchLength = errors.New("snp07: a branch holds more than 30 hashes")
	ErrExtranonce   = errors.New("snp07: extranonce_size is not between 4 and 16")
)

// FromProto decodes m, checking the field shapes.
func FromProto(m *snp07v1.Template) (Template, error) {
	t := Template{
		ID: m.GetId(), Announcement: m.GetAnnouncement(), Height: m.GetHeight(), Version: m.GetVersion(),
		Time: m.GetTime(), Bits: m.GetBits(), VersionMask: m.GetVersionMask(), Clean: m.GetClean(),
		CoinbaseHead: m.GetCoinbaseHead(), CoinbaseMiddle: m.GetCoinbaseMiddle(), CoinbaseTail: m.GetCoinbaseTail(),
		TreeSize: m.GetTreeSize(), MerkleNonce: m.GetMerkleNonce(), Slot: m.GetSlot(),
	}
	if len(m.GetPrevBlock()) != 32 {
		return Template{}, ErrPrevBlock
	}
	copy(t.PrevBlock[:], m.GetPrevBlock())
	if n := m.GetExtranonceSize(); n < MinExtranonce || n > MaxExtranonce {
		return Template{}, ErrExtranonce
	}
	t.ExtranonceSize = int(m.GetExtranonceSize())
	var err error
	if t.CoinbaseBranch, err = branch(m.GetCoinbaseBranch()); err != nil {
		return Template{}, err
	}
	if t.AuxBranch, err = branch(m.GetAuxBranch()); err != nil {
		return Template{}, err
	}
	t.PrepareProto()
	return t, nil
}

func branch(hs [][]byte) (snp02.Branch, error) {
	if len(hs) > snp02.MaxBranch {
		return nil, ErrBranchLength
	}
	b := make(snp02.Branch, 0, 32*len(hs))
	for _, h := range hs {
		if len(h) != 32 {
			return nil, ErrBranchHash
		}
		b = append(b, h...)
	}
	return b, nil
}

// PrepareProto splits the branches into their 32-byte hashes once, so every later Proto reuses them instead of
// allocating: an NSP serving one template to many clients, each with its own coinbase, prepares it once. Call it after
// the branches are final and before t is shared between goroutines; FromProto prepares the templates it decodes.
func (t *Template) PrepareProto() {
	t.coinbaseViews = split(t.CoinbaseBranch)
	t.auxViews = split(t.AuxBranch)
}

// Proto encodes t as a message. Its branch hashes alias t's branches (read-only); when t was prepared
// (PrepareProto) and its branches are still those it was prepared with, the message reuses the prepared slices and
// Proto allocates only the message. It never writes t, so concurrent calls are safe.
func (t *Template) Proto() *snp07v1.Template {
	return &snp07v1.Template{
		Id: t.ID, Announcement: t.Announcement, Height: t.Height, Version: t.Version, PrevBlock: t.PrevBlock[:],
		Time: t.Time, Bits: t.Bits, VersionMask: t.VersionMask, Clean: t.Clean, CoinbaseHead: t.CoinbaseHead,
		CoinbaseMiddle: t.CoinbaseMiddle, CoinbaseTail: t.CoinbaseTail, ExtranonceSize: uint32(t.ExtranonceSize),
		CoinbaseBranch: views(t.coinbaseViews, t.CoinbaseBranch), TreeSize: t.TreeSize, MerkleNonce: t.MerkleNonce,
		Slot: t.Slot, AuxBranch: views(t.auxViews, t.AuxBranch),
	}
}

// split returns b's hashes as slices of b.
func split(b snp02.Branch) [][]byte {
	if b.Len() == 0 {
		return nil
	}
	out := make([][]byte, b.Len())
	for i := range out {
		out[i] = b[32*i : 32*i+32 : 32*i+32]
	}
	return out
}

// views returns the prepared hashes when they still cover b — the same backing array and length — else splits b
// afresh. Hashes changed in place stay correct: the views alias them.
func views(prepared [][]byte, b snp02.Branch) [][]byte {
	if len(prepared) == b.Len() && (b.Len() == 0 || &prepared[0][0] == &b[0]) {
		return prepared
	}
	return split(b)
}

// Coinbase assembles coinbase_head ‖ commitment ‖ coinbase_middle ‖ extranonce ‖ coinbase_tail. The extra-nonce
// must be exactly ExtranonceSize bytes.
func (t *Template) Coinbase(commitment [snp02.CommitmentSize]byte, extranonce []byte) ([]byte, error) {
	if len(extranonce) != t.ExtranonceSize {
		return nil, fmt.Errorf("snp07: extra-nonce is %d bytes, the template wants %d", len(extranonce), t.ExtranonceSize)
	}
	cb := make([]byte, 0, len(t.CoinbaseHead)+snp02.CommitmentSize+len(t.CoinbaseMiddle)+len(extranonce)+len(t.CoinbaseTail))
	cb = append(cb, t.CoinbaseHead...)
	cb = append(cb, commitment[:]...)
	cb = append(cb, t.CoinbaseMiddle...)
	cb = append(cb, extranonce...)
	return append(cb, t.CoinbaseTail...), nil
}

// BlockIDFromDisplay converts a block id in display order (64 hex characters, as ChainEvent and BlockResult carry
// it) to raw byte order (as Template.prev_block carries it).
func BlockIDFromDisplay(s string) ([32]byte, error) {
	var raw [32]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return raw, fmt.Errorf("snp07: %q is not a 32-byte block id in hex", s)
	}
	for i := range raw {
		raw[i] = b[31-i]
	}
	return raw, nil
}

// BlockIDToDisplay converts a raw block id to display order hex.
func BlockIDToDisplay(raw [32]byte) string {
	b := reverse(raw)
	return hex.EncodeToString(b[:])
}

// BlockIDToDisplayBytes converts a raw block id (a header's SHA-256d, Template.prev_block) to display order bytes
// (ChainEvent and BlockResult ids decoded from hex): the bytes reversed.
func BlockIDToDisplayBytes(raw [32]byte) [32]byte { return reverse(raw) }

// BlockIDFromDisplayBytes converts a display order block id to raw byte order: the bytes reversed.
func BlockIDFromDisplayBytes(display [32]byte) [32]byte { return reverse(display) }
