package types

import (
	"encoding/json"
	"slices"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/soprinter/go-sharenote/v3/types/typesv1"
)

// Proto encodes c as its registry record message.
func (c *Chain) Proto() *typesv1.Chain {
	m := &typesv1.Chain{
		Id: string(c.ID), Name: c.Name, Network: c.Network, Genesis: c.Genesis, Algorithm: c.Algorithm,
		Roles: slices.Clone(c.Roles), ChainIdMask: c.ChainIDMask, AuxpowFlag: c.AuxPoWFlag, MergeScheme: c.MergeScheme,
		ParentGate: c.ParentGate, RequiredCapabilities: slices.Clone(c.RequiredCapabilities),
		Decimals: uint32(c.Decimals), TargetIntervalSeconds: uint32(c.TargetInterval.Seconds()), BlockHash: c.BlockHashFunc,
		HeaderFormat: c.HeaderFormat,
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
		for _, v := range c.Addresses.P2SHVersions {
			m.Addresses.P2ShVersions = append(m.Addresses.P2ShVersions, uint32(v))
		}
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

// Records returns every chain of r as its registry record in protojson (proto field names, enums by name, 64-bit
// integers as strings), decoded to generic JSON values with sorted keys, in registration order: the form of the
// cross-SDK registry vector (registry.json), which sharenotejs and sharenotelib compare their own registries with.
func (r *Registry) Records() ([]any, error) {
	opts := protojson.MarshalOptions{UseProtoNames: true}
	out := make([]any, 0, len(r.order))
	for _, id := range r.order {
		c := r.chains[id]
		b, err := opts.Marshal(c.Proto())
		if err != nil {
			return nil, err
		}
		var v any
		if err := json.Unmarshal(b, &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}
