package types

import (
	"errors"
	"fmt"
	"math/bits"
	"slices"
	"sync"
	"time"

	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/snp01"
	"github.com/soprinter/go-sharenote/v3/snp02"
)

// coin is one coin in sat, on every chain.
const coin = 100_000_000

// Version-field layouts read from each node's source.
const (
	dogeFamilyMask uint32 = 0xFFFF0000 // dogecoin, pepecoin, trumpow: GetChainId() = nVersion >> 16
	bellsMask      uint32 = 0x001F0000 // bellscoin: MASK_AUXPOW_CHAINID_SHIFTED, read only on AuxPoW versions
	flokiMask      uint32 = 0x003F0000 // flokicoin: wire.ChainIDMask, bits 16–21
	auxPoWFlag     uint32 = 1 << 8     // VERSION_AUXPOW / wire.VersionAuxPow
)

func halving(from, base, interval, floor uint64) SubsidyEra {
	return SubsidyEra{From: from, Kind: EraHalving, Base: base, Interval: interval, Floor: floor}
}
func fixed(from, sat uint64) SubsidyEra { return SubsidyEra{From: from, Kind: EraFixed, Sat: sat} }
func unmodelled(from uint64) SubsidyEra { return SubsidyEra{From: from, Kind: EraUnmodelled} }

// dogeFamily returns a Dogecoin-style schedule: (base >> halvings) per interval until phases × interval, then
// 10 000 coins forever; before simplifiedFrom the reward is random (unmodelled).
func dogeFamily(simplifiedFrom, base, interval, phases uint64) []SubsidyEra {
	var eras []SubsidyEra
	if simplifiedFrom > 0 {
		eras = append(eras, unmodelled(0))
	}
	return append(eras, halving(simplifiedFrom, base, interval, 0), fixed(phases*interval, 10_000*coin))
}

// bells returns bellscoin's schedule: 2 coins below height 101 and in the AuxPoW start window, a random reward from
// 101 to 518 399 (unmodelled), 2 coins from 518 400.
func bells(auxStart, auxWindow uint64) []SubsidyEra {
	if auxStart < 101 {
		return []SubsidyEra{fixed(0, 2*coin), unmodelled(101), fixed(518_400, 2*coin)}
	}
	return []SubsidyEra{fixed(0, 2*coin), unmodelled(101), fixed(auxStart, 2*coin), unmodelled(auxStart + auxWindow),
		fixed(518_400, 2*coin)}
}

// builtin is the registry's content, read from each coin's source (chainparams.cpp, GetBlockSubsidy,
// primitives/pureheader.h; go-flokicoin chaincfg and wire) in soprinter/chains.
func builtin() []Chain {
	aux := []Role{RoleAux}
	return []Chain{
		{
			ID: ZChain, Name: "z-chain", Network: NetworkAny, Roles: aux,
			AuxChainID: snp02.ChainID, HasAuxChainID: true, MergeScheme: MergeAuxPoW, BlockHashFunc: BlockHashSHA256D, HeaderFormat: HeaderBitcoin80,
		},
		{
			ID: Flokicoin, Name: "Flokicoin", Network: NetworkMain,
			Genesis:   "c3474fa0b6c00824b01ce630d03f4ba49e11ced6373164b38ed2741dcd90ba84",
			Algorithm: snp01.AlgScrypt, Roles: []Role{RoleParent, RoleAux},
			AuxChainID: 0x21, HasAuxChainID: true, ChainIDMask: flokiMask, AuxPoWFlag: auxPoWFlag, MergeScheme: MergeAuxPoW,
			Addresses: AddressFormats{P2PKH: 0x23, SegwitHRP: "fc", P2SHVersions: []byte{0x05}},
			Decimals:  Decimals, TargetInterval: time.Minute, BlockHashFunc: BlockHashSHA256D, HeaderFormat: HeaderBitcoin80,
			SubsidyEras: []SubsidyEra{halving(0, 1000*coin, 210_000, 21*coin)},
		},
		{
			ID: FlokicoinRegtest, Name: "Flokicoin regtest", Network: NetworkRegtest,
			Genesis:   "fe35ecff929d98563ca9157264217f18d7f1662455d975ba661fe2ae25edec1c",
			Algorithm: snp01.AlgScrypt, Roles: []Role{RoleParent, RoleAux},
			AuxChainID: 0x21, HasAuxChainID: true, ChainIDMask: flokiMask, AuxPoWFlag: auxPoWFlag, MergeScheme: MergeAuxPoW,
			Addresses: AddressFormats{P2PKH: 0x6f, SegwitHRP: "fcrt", P2SHVersions: []byte{0xc4}},
			Decimals:  Decimals, TargetInterval: time.Minute, BlockHashFunc: BlockHashSHA256D, HeaderFormat: HeaderBitcoin80,
			SubsidyEras: []SubsidyEra{halving(0, 1000*coin, 150, 21*coin)},
		},
		{
			ID: Dogecoin, Name: "Dogecoin", Network: NetworkMain,
			Genesis:   "1a91e3dace36e2be3bf030a65679fe821aa1d6ef92e7c9902eb318182c355691",
			Algorithm: snp01.AlgScrypt, Roles: aux,
			AuxChainID: 0x62, HasAuxChainID: true, ChainIDMask: dogeFamilyMask, AuxPoWFlag: auxPoWFlag, MergeScheme: MergeAuxPoW,
			Addresses: AddressFormats{P2PKH: 30, P2SHVersions: []byte{22}},
			Decimals:  Decimals, TargetInterval: time.Minute, BlockHashFunc: BlockHashSHA256D, HeaderFormat: HeaderBitcoin80,
			SubsidyEras: dogeFamily(145_000, 500_000*coin, 100_000, 6),
		},
		{
			ID: DogecoinRegtest, Name: "Dogecoin regtest", Network: NetworkRegtest,
			Genesis:   "3d2160a3b5dc4a9d62e7e66a295f70313ac808440ef7400d6c0772171ce973a5",
			Algorithm: snp01.AlgScrypt, Roles: aux,
			AuxChainID: 0x62, HasAuxChainID: true, ChainIDMask: dogeFamilyMask, AuxPoWFlag: auxPoWFlag, MergeScheme: MergeAuxPoW,
			Addresses: AddressFormats{P2PKH: 0x6f, P2SHVersions: []byte{0xc4}},
			Decimals:  Decimals, TargetInterval: time.Second, BlockHashFunc: BlockHashSHA256D, HeaderFormat: HeaderBitcoin80,
			SubsidyEras: dogeFamily(0, 500_000*coin, 150, 6),
		},
		{
			ID: Pepecoin, Name: "Pepecoin", Network: NetworkMain,
			Genesis:   "37981c0c48b8d48965376c8a42ece9a0838daadb93ff975cb091f57f8c2a5faa",
			Algorithm: snp01.AlgScrypt, Roles: aux,
			AuxChainID: 0x3f, HasAuxChainID: true, ChainIDMask: dogeFamilyMask, AuxPoWFlag: auxPoWFlag, MergeScheme: MergeAuxPoW,
			Addresses: AddressFormats{P2PKH: 56, P2SHVersions: []byte{22}},
			Decimals:  Decimals, TargetInterval: time.Minute, BlockHashFunc: BlockHashSHA256D, HeaderFormat: HeaderBitcoin80,
			SubsidyEras: dogeFamily(0, 500_000*coin, 100_000, 6),
		},
		{
			ID: PepecoinRegtest, Name: "Pepecoin regtest", Network: NetworkRegtest,
			Genesis:   "770975b0f98319520694563de107ff94fd501c0d1c16f3a405868faf36b51c28",
			Algorithm: snp01.AlgScrypt, Roles: aux,
			AuxChainID: 0x3f, HasAuxChainID: true, ChainIDMask: dogeFamilyMask, AuxPoWFlag: auxPoWFlag, MergeScheme: MergeAuxPoW,
			Addresses: AddressFormats{P2PKH: 0x6f, P2SHVersions: []byte{0xc4}},
			Decimals:  Decimals, TargetInterval: time.Second, BlockHashFunc: BlockHashSHA256D, HeaderFormat: HeaderBitcoin80,
			SubsidyEras: dogeFamily(0, 500_000*coin, 150, 6),
		},
		{
			ID: Trumpow, Name: "Trumpow", Network: NetworkMain,
			Genesis:   "e81c430d51410470bcefcd8ecd4661bde27fb2ef14df54d48fb6c2cdaa0c1fde",
			Algorithm: snp01.AlgScrypt, Roles: aux,
			AuxChainID: 0xa8, HasAuxChainID: true, ChainIDMask: dogeFamilyMask, AuxPoWFlag: auxPoWFlag, MergeScheme: MergeAuxPoW,
			Addresses: AddressFormats{P2PKH: 65, P2SHVersions: []byte{28}},
			Decimals:  Decimals, TargetInterval: time.Minute, BlockHashFunc: BlockHashSHA256D, HeaderFormat: HeaderBitcoin80,
			SubsidyEras: dogeFamily(0, 1_000_000*coin, 100_000, 7),
		},
		{
			ID: TrumpowRegtest, Name: "Trumpow regtest", Network: NetworkRegtest,
			Genesis:   "0adc5031c521d2163977f517a611a6292cb87d74fbd544f8fe2684a6bb1c2d28",
			Algorithm: snp01.AlgScrypt, Roles: aux,
			AuxChainID: 0xa8, HasAuxChainID: true, ChainIDMask: dogeFamilyMask, AuxPoWFlag: auxPoWFlag, MergeScheme: MergeAuxPoW,
			Addresses: AddressFormats{P2PKH: 0x6f, P2SHVersions: []byte{0xc4}},
			Decimals:  Decimals, TargetInterval: time.Second, BlockHashFunc: BlockHashSHA256D, HeaderFormat: HeaderBitcoin80,
			SubsidyEras: dogeFamily(0, 1_000_000*coin, 150, 7),
		},
		{
			ID: Bellscoin, Name: "Bellscoin", Network: NetworkMain,
			Genesis:   "e5be24df57c43a82d15c2f06bda961296948f8f8eb48501bed1efb929afe0698",
			Algorithm: snp01.AlgScrypt, Roles: aux,
			AuxChainID: 0x10, HasAuxChainID: true, ChainIDMask: bellsMask, AuxPoWFlag: auxPoWFlag, MergeScheme: MergeAuxPoW,
			Addresses: AddressFormats{P2PKH: 25, SegwitHRP: "bel", P2SHVersions: []byte{30}},
			Decimals:  Decimals, TargetInterval: time.Minute, BlockHashFunc: BlockHashSHA256D, HeaderFormat: HeaderBitcoin80,
			SubsidyEras: bells(144_000, 1000),
		},
		{
			ID: BellscoinRegtest, Name: "Bellscoin regtest", Network: NetworkRegtest,
			Genesis:   "f97be01b640a39ac10c75da8d749bed0b065f25d9b28f51fe8070a6cdf976e1a",
			Algorithm: snp01.AlgScrypt, Roles: aux,
			AuxChainID: 0x10, HasAuxChainID: true, ChainIDMask: bellsMask, AuxPoWFlag: auxPoWFlag, MergeScheme: MergeAuxPoW,
			Addresses: AddressFormats{P2PKH: 0x6f, SegwitHRP: "bcrt", P2SHVersions: []byte{0xc4}},
			Decimals:  Decimals, TargetInterval: time.Minute, BlockHashFunc: BlockHashSHA256D, HeaderFormat: HeaderBitcoin80,
			SubsidyEras: bells(0, 5),
		},
		{
			ID: Litecoin, Name: "Litecoin", Network: NetworkMain,
			Genesis:   "12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2",
			Algorithm: snp01.AlgScrypt, Roles: []Role{RoleParent}, ParentGate: "mweb-parent",
			RequiredCapabilities: []string{"mweb"},
			Addresses:            AddressFormats{P2PKH: 48, SegwitHRP: "ltc", P2SHVersions: []byte{5, 50}},
			Decimals:             Decimals, TargetInterval: 150 * time.Second, BlockHashFunc: BlockHashSHA256D, HeaderFormat: HeaderBitcoin80,
			SubsidyEras: []SubsidyEra{halving(0, 50*coin, 840_000, 0)},
		},
		{
			ID: LitecoinRegtest, Name: "Litecoin regtest", Network: NetworkRegtest,
			Genesis:   "530827f38f93b43ed12af0b3ad25a288dc02ed74d6d7857862df51fc56c416f9",
			Algorithm: snp01.AlgScrypt, Roles: []Role{RoleParent}, ParentGate: "mweb-parent",
			RequiredCapabilities: []string{"mweb"},
			Addresses:            AddressFormats{P2PKH: 0x6f, SegwitHRP: "rltc", P2SHVersions: []byte{0xc4, 58}},
			Decimals:             Decimals, TargetInterval: 150 * time.Second, BlockHashFunc: BlockHashSHA256D, HeaderFormat: HeaderBitcoin80,
			SubsidyEras: []SubsidyEra{halving(0, 50*coin, 150, 0)},
		},
	}
}

// Registry is a set of chains keyed by ChainID. It is immutable once built, safe for concurrent use.
type Registry struct {
	chains map[ChainID]Chain
	order  []ChainID
}

var (
	defaultOnce sync.Once
	defaultReg  *Registry
)

// Default returns the built-in registry: the z-chain and the six chains on main net and regtest.
func Default() *Registry {
	defaultOnce.Do(func() {
		r, err := NewRegistry(builtin()...)
		if err != nil {
			panic(err) // the built-in entries are tested
		}
		defaultReg = r
	})
	return defaultReg
}

// ErrRegistry is wrapped by every NewRegistry refusal.
var ErrRegistry = errors.New("types: invalid registry entry")

// NewRegistry builds a registry from chains, refusing (ErrRegistry) an entry whose attributes are inconsistent: a bad
// id, genesis or fork block; an id whose network suffix (-regtest, -testnet) is not its network's; decimals other
// than 8 (B-12+); a header format other than HeaderBitcoin80; an unknown algorithm, role, merge scheme or block-hash function; an aux role without an aux chain id
// or AuxPoW; an aux chain id outside its mask or equal to the z-chain's; a subsidy schedule out of order. Across
// entries it refuses a repeated id, a repeated (genesis, fork block) and two chains of one network with one aux chain
// id. Address versions and segwit prefixes may be shared (dogecoin and dingocoin both use P2PKH 0x1E): an address is
// always read for a named chain (Chain.ParseAddress), never used to find one.
func NewRegistry(chains ...Chain) (*Registry, error) {
	r := &Registry{chains: make(map[ChainID]Chain, len(chains))}
	type genesisKey struct {
		genesis string
		fork    BlockRef
	}
	byGenesis := map[genesisKey]ChainID{}
	type netID struct {
		net Network
		id  uint32
	}
	byAuxID := map[netID]ChainID{}
	for _, c := range chains {
		if err := validate(&c); err != nil {
			return nil, err
		}
		if _, dup := r.chains[c.ID]; dup {
			return nil, fmt.Errorf("%w: %s listed twice", ErrRegistry, c.ID)
		}
		if c.ID != ZChain {
			k := genesisKey{genesis: c.Genesis}
			if c.ForkBlock != nil {
				k.fork = *c.ForkBlock
			}
			if other, dup := byGenesis[k]; dup {
				return nil, fmt.Errorf("%w: %s and %s share their genesis and fork block", ErrRegistry, other, c.ID)
			}
			byGenesis[k] = c.ID
		}
		if c.HasAuxChainID {
			k := netID{c.Network, c.AuxChainID}
			if other, dup := byAuxID[k]; dup {
				return nil, fmt.Errorf("%w: %s and %s share aux chain id 0x%X", ErrRegistry, other, c.ID, c.AuxChainID)
			}
			byAuxID[k] = c.ID
		}
		r.chains[c.ID] = c.clone()
		r.order = append(r.order, c.ID)
	}
	return r, nil
}

func validate(c *Chain) error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s: %s", ErrRegistry, c.ID, fmt.Sprintf(format, a...))
	}
	if !c.ID.Valid() {
		return fmt.Errorf("%w: %v", ErrRegistry, ErrChainID)
	}
	if c.Name == "" {
		return bad("no name")
	}
	if c.BlockHashFunc != BlockHashSHA256D {
		return bad("unknown block-hash function %v", c.BlockHashFunc)
	}
	if c.HeaderFormat != HeaderBitcoin80 {
		return bad("unknown header format %v", c.HeaderFormat)
	}
	if c.ID == ZChain {
		if !slices.Equal(c.Roles, []Role{RoleAux}) || !c.HasAuxChainID || c.AuxChainID != snp02.ChainID ||
			c.MergeScheme != MergeAuxPoW || c.Network != NetworkAny || c.Genesis != "" {
			return bad("the z-chain is an aux chain of id 0x534E on every network, without genesis")
		}
		return nil
	}
	switch {
	case !evt.IsHex64(c.Genesis):
		return bad("genesis is not 64 lowercase hex")
	case c.ForkBlock != nil && !evt.IsHex64(c.ForkBlock.Hash):
		return bad("fork block hash is not 64 lowercase hex")
	case c.Decimals != Decimals:
		return bad("%d decimals: every chain has 8 (sat = 10^-8 coin)", c.Decimals)
	case c.TargetInterval <= 0:
		return bad("no target interval")
	case len(c.Roles) == 0:
		return bad("no role")
	case c.HasAuxChainID && c.AuxChainID == snp02.ChainID:
		return bad("aux chain id 0x534E is the z-chain's")
	case c.HasAuxChainID && (c.ChainIDMask == 0 || c.VersionField()>>bits.TrailingZeros32(c.ChainIDMask) != c.AuxChainID):
		return bad("aux chain id 0x%X does not fit its chain-id mask 0x%08X", c.AuxChainID, c.ChainIDMask)
	case c.ParentGate != "" && !c.HasRole(RoleParent):
		return bad("a parent gate on a chain that cannot be a parent")
	}
	switch c.Network {
	case NetworkMain:
		// A main-net id never wears a test network's suffix: "dogecoin-regtest" names a regtest chain to an operator.
		for _, suffix := range []string{"-regtest", "-testnet"} {
			if len(c.ID) > len(suffix) && string(c.ID[len(c.ID)-len(suffix):]) == suffix {
				return bad("a main-net chain id does not end with %q", suffix)
			}
		}
	case NetworkRegtest, NetworkTest:
		suffix := map[Network]string{NetworkRegtest: "-regtest", NetworkTest: "-testnet"}[c.Network]
		if len(c.ID) <= len(suffix) || string(c.ID[len(c.ID)-len(suffix):]) != suffix {
			return bad("a %v chain id ends with %q", c.Network, suffix)
		}
	default:
		return bad("unknown network %v", c.Network)
	}
	if a, ok := snp01.Lookup(c.Algorithm); !ok || snp02.IsAux(a.ID()) {
		return bad("algorithm %q is not a parent proof of work of the SNP-01 registry", c.Algorithm)
	}
	seen := map[Role]bool{}
	for _, role := range c.Roles {
		if (role != RoleParent && role != RoleAux) || seen[role] {
			return bad("unknown or repeated role %v", role)
		}
		seen[role] = true
	}
	if c.HasRole(RoleAux) && (!c.HasAuxChainID || c.MergeScheme != MergeAuxPoW) {
		return bad("an aux chain needs an aux chain id and the AuxPoW merge scheme")
	}
	if c.MergeScheme != MergeAuxPoW && c.MergeScheme != 0 {
		return bad("unknown merge scheme %v", c.MergeScheme)
	}
	if hrp := c.Addresses.SegwitHRP; hrp != "" {
		for i := 0; i < len(hrp); i++ {
			if hrp[i] < 'a' || hrp[i] > 'z' {
				return bad("segwit prefix %q is not lowercase letters", hrp)
			}
		}
	}
	if slices.Contains(c.Addresses.P2SHVersions, c.Addresses.P2PKH) {
		return bad("P2PKH version is also a P2SH version")
	}
	if len(c.SubsidyEras) == 0 || c.SubsidyEras[0].From != 0 {
		return bad("the subsidy schedule starts at height 0")
	}
	for i, e := range c.SubsidyEras {
		switch {
		case i > 0 && e.From <= c.SubsidyEras[i-1].From:
			return bad("subsidy eras out of order")
		case e.Kind == EraHalving && e.Interval == 0:
			return bad("a halving era needs an interval")
		case e.Kind != EraFixed && e.Kind != EraHalving && e.Kind != EraUnmodelled:
			return bad("unknown subsidy era kind %d", e.Kind)
		}
	}
	return nil
}

// Lookup returns the chain with id, a copy.
func (r *Registry) Lookup(id ChainID) (Chain, bool) {
	c, ok := r.chains[id]
	if !ok {
		return Chain{}, false
	}
	return c.clone(), true
}

// Chains returns every chain, in registration order, as copies.
func (r *Registry) Chains() []Chain {
	out := make([]Chain, len(r.order))
	for i, id := range r.order {
		out[i] = r.chains[id].clone()
	}
	return out
}

// ByGenesis returns the chain with genesis (64 lowercase hex, display order) and fork block (nil for none), as a
// driver's node reports them.
func (r *Registry) ByGenesis(genesis string, fork *BlockRef) (Chain, bool) {
	for _, id := range r.order {
		c := r.chains[id]
		if c.ID == ZChain || c.Genesis != genesis {
			continue
		}
		if (c.ForkBlock == nil) == (fork == nil) && (fork == nil || *c.ForkBlock == *fork) {
			return c.clone(), true
		}
	}
	return Chain{}, false
}
