package types

import (
	"bytes"
	"encoding/json"
	"slices"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/soprinter/go-sharenote/v2/types/typesv1"
)

// Proto encodes c as its registry record message, P2SH versions (recognised only to be refused) included.
func (c *Chain) Proto() *typesv1.Chain {
	m := &typesv1.Chain{
		Id: string(c.ID), Name: c.Name, Network: c.Network, Genesis: c.Genesis, Algorithm: c.Algorithm,
		Roles: slices.Clone(c.Roles), ChainIdMask: c.ChainIDMask, AuxpowFlag: c.AuxPoWFlag, MergeScheme: c.MergeScheme,
		ParentGate: c.ParentGate, RequiredCapabilities: slices.Clone(c.RequiredCapabilities),
		Decimals: uint32(c.Decimals), TargetIntervalSeconds: uint32(c.TargetInterval.Seconds()), BlockHash: c.BlockHashFunc, HeaderFormat: c.HeaderFormat,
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

// RegistryRecords returns every chain of r, in registration order, as the protojson of its record (proto field names,
// enum value names, unpopulated fields left out, 64-bit numbers as decimal strings) decoded into plain JSON values:
// the `registry` section of the shared types.json vectors, which every SDK's built-in registry must equal exactly.
func RegistryRecords(r *Registry) ([]any, error) {
	opts := protojson.MarshalOptions{UseProtoNames: true}
	out := []any{}
	for _, c := range r.Chains() {
		b, err := opts.Marshal(c.Proto())
		if err != nil {
			return nil, err
		}
		var v any
		d := json.NewDecoder(bytes.NewReader(b))
		d.UseNumber()
		if err := d.Decode(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}
