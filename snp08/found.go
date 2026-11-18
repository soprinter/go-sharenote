package snp08

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/internal/pow"
	"github.com/soprinter/go-sharenote/v3/snp01"
	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/types"
)

// KindFound is a rig's public, signed event for a block it found that no note carries (SNP-08 §Found blocks).
const KindFound = 1732

// Found is a kind:1732 event: a block of Chain, its hash in display order, its header and, for an aux chain, its
// AuxPoW proof in the chain's merge-scheme encoding.
type Found struct {
	Rig       string
	CreatedAt uint64
	Chain     types.ChainID
	Block     string // 64 lowercase hex, display order
	Header    []byte
	AuxPoW    []byte // nil for a block whose own header carries the work
}

// Found event errors. A reader ignores an event failing any of them.
var (
	ErrFound       = errors.New("snp08: malformed found event")
	ErrFoundSig    = errors.New("snp08: found event is not signed by its rig key")
	ErrFoundChain  = errors.New("snp08: found event's chain is not one this reader can check")
	ErrFoundHash   = errors.New("snp08: found event's header does not hash to its block")
	ErrFoundWork   = errors.New("snp08: found event's work does not clear the target its bits encode")
	ErrFoundAuxPoW = errors.New("snp08: found event's AuxPoW does not link its block to the parent header")
)

// FoundErrorCode names a found-event failure for the vectors: created-at-range, auxpow-size, malformed, signature, chain, hash,
// work, auxpow; "" for nil.
func FoundErrorCode(err error) string {
	if errors.Is(err, ErrCreatedAt) {
		return evt.CreatedAtRange
	}
	if errors.Is(err, ErrAuxPoWTooLarge) {
		return "auxpow-size"
	}
	for _, c := range []struct {
		err  error
		code string
	}{{ErrFoundSig, "signature"}, {ErrFoundChain, "chain"}, {ErrFoundHash, "hash"}, {ErrFoundWork, "work"},
		{ErrFoundAuxPoW, "auxpow"}, {ErrFound, "malformed"}} {
		if errors.Is(err, c.err) {
			return c.code
		}
	}
	if err != nil {
		return "malformed"
	}
	return ""
}

// Event returns f's unsigned kind:1732 event: tags c, block, header and, for an aux chain, auxpow.
func (f *Found) Event() nip01.Event {
	ev := nip01.Event{PubKey: f.Rig, CreatedAt: f.CreatedAt, Kind: KindFound, Content: "", Tags: [][]string{
		{"c", string(f.Chain)}, {"block", f.Block}, {"header", hex.EncodeToString(f.Header)}}}
	if f.AuxPoW != nil {
		ev.Tags = append(ev.Tags, []string{"auxpow", hex.EncodeToString(f.AuxPoW)})
	}
	return ev
}

// Sign returns f's event signed with the rig's secret key (64 hex digits); the event's pubkey becomes its key.
func (f *Found) Sign(secret string) (nip01.Event, error) {
	ev := f.Event()
	if err := ev.Sign(secret); err != nil {
		return nip01.Event{}, fmt.Errorf("snp08: sign found event: %w", err)
	}
	return ev, nil
}

// ParseFound reads a kind:1732 event: created_at at most 2^53 − 1 (else ErrCreatedAt), signed by its pubkey (the rig's key), exactly one c (a ChainId), one block (64
// lowercase hex), one header (lowercase hex, not empty) and at most one auxpow (lowercase hex, not empty, at most
// MaxAuxPoW bytes — else ErrAuxPoWTooLarge, checked before decoding). Unknown tags are ignored. It does not check the block (Check).
func ParseFound(ev *nip01.Event) (Found, error) {
	if ev.Kind != KindFound {
		return Found{}, ErrKind
	}
	if evt.CheckCreatedAt(ev) != nil {
		return Found{}, ErrCreatedAt
	}
	if err := evt.CheckSigned(ev); err != nil {
		return Found{}, fmt.Errorf("%w: %w", ErrFoundSig, err)
	}
	f := Found{Rig: ev.PubKey, CreatedAt: ev.CreatedAt}
	bad := func(why string) (Found, error) { return f, fmt.Errorf("%w: %s", ErrFound, why) }
	one := func(name string) (string, bool) {
		if evt.Count(ev, name) != 1 {
			return "", false
		}
		return evt.Value(ev, name)
	}
	c, ok := one("c")
	if !ok || !types.ChainID(c).Valid() {
		return bad("c")
	}
	f.Chain = types.ChainID(c)
	if f.Block, ok = one("block"); !ok || !evt.IsHex64(f.Block) {
		return bad("block")
	}
	h, ok := one("header")
	if f.Header, ok = lowerHex(h, ok); !ok {
		return bad("header")
	}
	switch evt.Count(ev, "auxpow") {
	case 0:
	case 1:
		a, _ := evt.Value(ev, "auxpow")
		if len(a) > 2*MaxAuxPoW {
			return f, fmt.Errorf("%w: %w", ErrFoundAuxPoW, ErrAuxPoWTooLarge)
		}
		if f.AuxPoW, ok = lowerHex(a, true); !ok {
			return bad("auxpow")
		}
	default:
		return bad("auxpow repeated")
	}
	return f, nil
}

func lowerHex(s string, ok bool) ([]byte, bool) {
	if !ok || s == "" || len(s)%2 != 0 || !evt.IsLowerHex(s) {
		return nil, false
	}
	b, err := hex.DecodeString(s)
	return b, err == nil
}

// VerifyFound is ParseFound then Check against reg.
func VerifyFound(ev *nip01.Event, reg *types.Registry) (Found, error) {
	f, err := ParseFound(ev)
	if err != nil {
		return f, err
	}
	return f, f.Check(reg)
}

// powHash computes a header's proof-of-work hash under alg (sha256d or scrypt; Check has refused any other) into h,
// in raw byte order.
func powHash(alg string, h *[32]byte, header []byte) {
	if alg == snp01.AlgScrypt {
		pow.Scrypt(h, header)
		return
	}
	pow.Sha256d(h, header)
}

// clears reports whether a raw (little-endian) proof-of-work hash clears the target bits encode.
func clears(raw [32]byte, bits uint32) bool {
	var be [32]byte
	for i := range 32 {
		be[i] = raw[31-i]
	}
	return snp02.IsBlock(be, bits)
}

// Check is the reader's check of SNP-08 §Found blocks: the chain is in reg with a block-hash function and a
// proof-of-work algorithm this package computes (else ErrFoundChain); the header hashes to block by the chain's
// block-hash function (ErrFoundHash); and its work clears the target its own bits encode — on the header itself
// when there is no auxpow (the header's AuxPoW version flag clear), or through auxpow for a merge-mined chain: the
// chain takes the AuxPoW scheme, the header carries the AuxPoW flag and the chain's own chain id, and the proof
// links the block to its parent header (AuxPoW.Link; ErrFoundAuxPoW) whose work clears the target (ErrFoundWork).
func (f *Found) Check(reg *types.Registry) error {
	chain, ok := reg.Lookup(f.Chain)
	if !ok || chain.Algorithm != snp01.AlgSHA256D && chain.Algorithm != snp01.AlgScrypt {
		return fmt.Errorf("%w: %q", ErrFoundChain, f.Chain)
	}
	id, err := chain.BlockHash(f.Header)
	switch {
	case errors.Is(err, types.ErrBlockHashFunc):
		return fmt.Errorf("%w: %q", ErrFoundChain, f.Chain)
	case err != nil:
		return fmt.Errorf("%w: %w", ErrFoundHash, err)
	case displayHex(id) != f.Block:
		return ErrFoundHash
	}
	version := binary.LittleEndian.Uint32(f.Header[0:])
	bits := binary.LittleEndian.Uint32(f.Header[72:])
	flagged := chain.AuxPoWFlag != 0 && version&chain.AuxPoWFlag != 0
	var work [32]byte
	if f.AuxPoW == nil {
		if flagged {
			return fmt.Errorf("%w: the header's AuxPoW flag is set and no auxpow is given", ErrFoundAuxPoW)
		}
		powHash(chain.Algorithm, &work, f.Header)
	} else {
		if chain.MergeScheme != types.MergeAuxPoW || !chain.HasRole(types.RoleAux) || !chain.HasAuxChainID {
			return fmt.Errorf("%w: %q is not merge-mined", ErrFoundAuxPoW, f.Chain)
		}
		if !flagged || chain.ChainIDMask != 0 && chain.ReadChainID(version) != chain.AuxChainID {
			return fmt.Errorf("%w: the header's version lacks the AuxPoW flag or the chain's id", ErrFoundAuxPoW)
		}
		a, err := ParseAuxPoW(f.AuxPoW)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrFoundAuxPoW, err)
		}
		if err := a.Link(id, &chain); err != nil {
			return err
		}
		powHash(chain.Algorithm, &work, a.Parent[:])
	}
	if !clears(work, bits) {
		return ErrFoundWork
	}
	return nil
}

func displayHex(raw [32]byte) string {
	var d [32]byte
	for i := range 32 {
		d[i] = raw[31-i]
	}
	return hex.EncodeToString(d[:])
}

// FoundFilter is the filter of a rig's found events on chain: {"kinds":[1732], "authors":[rig], "#c":[chain]}.
func FoundFilter(rig string, chain types.ChainID) nip01.SubscriptionFilter {
	return nip01.SubscriptionFilter{Kinds: []int{KindFound}, Authors: []string{rig}, Tags: map[string][]string{"c": {string(chain)}}}
}
