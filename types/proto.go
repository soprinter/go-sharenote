package types

import (
	"slices"

	"github.com/soprinter/go-sharenote/v3/types/typesv1"
)

// Proto encodes c as its registry record message. The P2SH versions, known only to name a refusal, are not part of
// it.
func (c *Chain) Proto() *typesv1.Chain {
	m := &typesv1.Chain{
		Id: string(c.ID), Name: c.Name, Network: c.Network, Genesis: c.Genesis, Algorithm: c.Algorithm,
		Roles: slices.Clone(c.Roles), ChainIdMask: c.ChainIDMask, AuxpowFlag: c.AuxPoWFlag, MergeScheme: c.MergeScheme,
		ParentGate: c.ParentGate, RequiredCapabilities: slices.Clone(c.RequiredCapabilities),
		Decimals: uint32(c.Decimals), TargetIntervalSeconds: uint32(c.TargetInterval.Seconds()), BlockHash: c.BlockHashFunc,
	}
	if c.ForkBlock != nil {
		m.ForkBlock = &typesv1.BlockRef{Height: c.ForkBlock.Height, Hash: c.ForkBlock.Hash}
	}
	if c.HasAuxChainID {
		id := c.AuxChainID
		m.AuxChainId = &id
	}
	if c.ID != ZChain {
		m.Addresses = &typesv1.AddressFormats{P2PkhVersion: uint32(c.Addresses.P2PKH), SegwitHrp: c.Addresses.SegwitHRP}
	}
	for _, e := range c.SubsidyEras {
		era := &typesv1.SubsidyEra{FromHeight: e.From}
		switch e.Kind {
		case EraFixed:
			era.Rule = &typesv1.SubsidyEra_FixedSat{FixedSat: e.Sat}
		case EraHalving:
			era.Rule = &typesv1.SubsidyEra_Halving{Halving: &typesv1.Halving{BaseSat: e.Base, Interval: e.Interval, FloorSat: e.Floor}}
		case EraUnmodelled:
			era.Rule = &typesv1.SubsidyEra_Unmodelled{Unmodelled: &typesv1.Unmodelled{}}
		}
		m.Subsidy = append(m.Subsidy, era)
	}
	return m
}
