package types

import (
	"errors"
	"math/bits"
	"slices"
	"time"

	"github.com/soprinter/go-sharenote/v3/internal/pow"
	"github.com/soprinter/go-sharenote/v3/types/typesv1"
)

// The enums of sharenote.types.v1, as generated. UNSPECIFIED (0) and any value a reader does not know mean "not
// supported" (D-a rule 2).
type (
	// Unit is the unit of an Amount.
	Unit = typesv1.Unit
	// MergeScheme is how a chain's blocks are merge-mined as an aux chain.
	MergeScheme = typesv1.MergeScheme
	// BlockHashFunc is the function that gives a block its id from its header.
	BlockHashFunc = typesv1.BlockHash
	// Network is the network a registry entry belongs to.
	Network = typesv1.Network
	// Role is what a chain can be in a merge-mined group.
	Role = typesv1.Role
	// HeaderFormat is the layout of a chain's block header.
	HeaderFormat = typesv1.HeaderFormat
)

// The enum values.
const (
	UnitChainSat       = typesv1.Unit_UNIT_CHAIN_SAT
	UnitChainMsat      = typesv1.Unit_UNIT_CHAIN_MSAT
	UnitLightningMsat  = typesv1.Unit_UNIT_LIGHTNING_MSAT
	MergeAuxPoW        = typesv1.MergeScheme_MERGE_SCHEME_AUXPOW
	BlockHashSHA256D   = typesv1.BlockHash_BLOCK_HASH_SHA256D
	NetworkMain        = typesv1.Network_NETWORK_MAIN
	NetworkTest        = typesv1.Network_NETWORK_TEST
	NetworkRegtest     = typesv1.Network_NETWORK_REGTEST
	NetworkUnspecified = typesv1.Network_NETWORK_UNSPECIFIED // unknown: never guessed
	NetworkAny         = typesv1.Network_NETWORK_ANY         // every network: the z-chain only
	// HeaderFormatBitcoin80 is the 80-byte Bitcoin header, the only v1 format.
	HeaderFormatBitcoin80 = typesv1.HeaderFormat_HEADER_FORMAT_BITCOIN80
	RoleParent         = typesv1.Role_ROLE_PARENT
	RoleAux            = typesv1.Role_ROLE_AUX
)

// BIP320VersionMask is the version bits BIP320 leaves to miners (13 to 28).
const BIP320VersionMask uint32 = 0x1fffe000

// HeaderSize is the size of a header of the v1 algorithms.
const HeaderSize = 80

// Decimals is the decimals of every registered chain: sat = 10⁻⁸ coin.
const Decimals = 8

// BlockRef names a block by height and id.
type BlockRef struct {
	Height uint64
	Hash   string // 64 lowercase hex, display order
}

// AddressFormats are the address formats of a chain. Only P2PKH, and P2WPKH where the chain has segwit, are payout
// addresses (N-11); P2SH versions are recognised to be refused with their reason.
type AddressFormats struct {
	P2PKH        byte   // base58check version of a P2PKH address
	SegwitHRP    string // bech32 human-readable part of a P2WPKH address; "" = no segwit
	P2SHVersions []byte // base58check versions of P2SH addresses, never accepted
}

// Segwit reports whether the chain has segwit, so accepts P2WPKH.
func (a AddressFormats) Segwit() bool { return a.SegwitHRP != "" }

// Chain is a registry record: the verifiable attributes of one chain on one network. Its slices are read-only;
// Registry.Lookup returns copies.
type Chain struct {
	ID        ChainID
	Name      string  // display name; error texts name chains by it
	Network   Network // NetworkAny only for the z-chain
	Genesis   string  // genesis block id, 64 lowercase hex, display order; "" only for the z-chain
	ForkBlock *BlockRef
	Algorithm string // proof-of-work id of its headers in the SNP-01 registry ("scrypt")
	Roles     []Role

	// AuxChainID is the chain id its node writes in its block versions and uses for its aux slot (when
	// HasAuxChainID). ChainIDMask is the version bits its node reads a chain id from, a parent's included (0 =
	// none): a dogecoin node reads all 16 upper bits, a bellscoin node 5 of them, a flokicoin node 6. AuxPoWFlag is
	// the version bit marking an AuxPoW block.
	AuxChainID    uint32
	HasAuxChainID bool
	ChainIDMask   uint32
	AuxPoWFlag    uint32

	MergeScheme          MergeScheme
	ParentGate           string   // a build gate a parent group of this chain needs ("" = none)
	RequiredCapabilities []string // driver capabilities a group with this chain needs
	Addresses            AddressFormats
	Decimals             uint8
	TargetInterval       time.Duration
	BlockHashFunc        BlockHashFunc
	SubsidyEras          []SubsidyEra // ascending From, the first from 0; nil for the z-chain
	// HeaderFormat is the layout of its headers: HeaderFormatBitcoin80, the only one a v1 registry takes (HeaderSize).
	HeaderFormat HeaderFormat
}

// HasRole reports whether the chain can take role r in a group.
func (c *Chain) HasRole(r Role) bool { return slices.Contains(c.Roles, r) }

// ReadChainID returns the chain id c's node reads from a block version: the ChainIDMask bits, shifted down; 0 when
// c's node reads none.
func (c *Chain) ReadChainID(version uint32) uint32 {
	if c.ChainIDMask == 0 {
		return 0
	}
	return (version & c.ChainIDMask) >> bits.TrailingZeros32(c.ChainIDMask)
}

// VersionField returns the version bits that carry c's chain id: AuxChainID in its ChainIDMask field (0 when c has
// none).
func (c *Chain) VersionField() uint32 {
	if !c.HasAuxChainID || c.ChainIDMask == 0 {
		return 0
	}
	return c.AuxChainID << bits.TrailingZeros32(c.ChainIDMask) & c.ChainIDMask
}

// SafeVersionMask is the version bits a miner may roll on c's headers as a parent: BIP320's bits without the
// chain-id field and the AuxPoW flag. A group narrows it further (Group.VersionMask).
func (c *Chain) SafeVersionMask() uint32 { return BIP320VersionMask &^ c.ChainIDMask &^ c.AuxPoWFlag }

// ErrHeaderSize is returned for a header that is not HeaderSize bytes.
var ErrHeaderSize = errors.New("types: a header is 80 bytes")

// ErrBlockHashFunc is returned by BlockHash for a chain whose block-hash function this package does not know.
var ErrBlockHashFunc = errors.New("types: unknown block-hash function")

// BlockHash returns the id of the block with header, in raw byte order (reverse it for display).
func (c *Chain) BlockHash(header []byte) ([32]byte, error) {
	var h [32]byte
	switch c.BlockHashFunc {
	case BlockHashSHA256D:
		if len(header) != HeaderSize {
			return h, ErrHeaderSize
		}
		pow.Sha256d(&h, header)
		return h, nil
	}
	return h, ErrBlockHashFunc
}

// clone returns c with its slices copied.
func (c Chain) clone() Chain {
	c.Roles = slices.Clone(c.Roles)
	c.RequiredCapabilities = slices.Clone(c.RequiredCapabilities)
	c.Addresses.P2SHVersions = slices.Clone(c.Addresses.P2SHVersions)
	c.SubsidyEras = slices.Clone(c.SubsidyEras)
	if c.ForkBlock != nil {
		fb := *c.ForkBlock
		c.ForkBlock = &fb
	}
	return c
}
