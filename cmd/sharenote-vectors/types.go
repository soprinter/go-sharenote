package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/soprinter/go-sharenote/v2/types"
	"github.com/soprinter/go-sharenote/v2/types/typesv1"
)

// types.json (sharenote.types.v1, SNP-03 §Shared types): every input computed against the SDK's built-in registry,
// never echoing an expectation. Per section, in input order:
//
//   - chain_ids: {"id", "valid"}
//   - addresses: {"chain", "address", "script", "error"}: the payout script as hex, or null and the error class
//   - payout_scripts: {"chain", "script", "address", "error"}
//   - amounts: {"error"}: null for a valid Amount
//   - amount_ops: {"op", "result", "remainder", "cmp", "error"}: amounts as {"unit", "chain", "value"}, null when
//     the op gives none
//   - groups: {"aux_height", "version_mask", "error"}
//   - registry: the SDK's own registry, every record (types.RegistryRecords), whatever the file holds
//
// An error class is the name of the Err… value (types.json's "error"); an error outside the list fails the run.

var typesErrClasses = []struct {
	err  error
	name string
}{
	{types.ErrMarkerPayload, "marker_payload"}, {types.ErrAddressType, "address_type"}, {types.ErrAddress, "address"},
	{types.ErrPayoutScript, "payout_script"}, {types.ErrAmountMixed, "amount_mixed"}, {types.ErrAmountRange, "amount_range"},
	{types.ErrAmount, "amount"}, {types.ErrChainID, "chain_id"}, {types.ErrUnknownChain, "unknown_chain"},
	{types.ErrGroupRole, "group_role"}, {types.ErrParentGate, "parent_gate"}, {types.ErrGroupDuplicate, "group_duplicate"},
	{types.ErrGroupNetwork, "group_network"}, {types.ErrGroupAlgorithm, "group_algorithm"},
	{types.ErrChainIDAlias, "chain_id_alias"}, {types.ErrAuxSeparation, "aux_separation"},
}

func typesErrClass(err error) (any, error) {
	if err == nil {
		return nil, nil
	}
	for _, c := range typesErrClasses {
		if errors.Is(err, c.err) {
			return c.name, nil
		}
	}
	return nil, fmt.Errorf("unclassified error %w", err)
}

type typesAmount struct {
	Unit  int32  `json:"unit"`
	Chain string `json:"chain"`
	Value string `json:"value"`
}

func (a typesAmount) parse() (types.Amount, error) {
	return types.ParseAmount(&typesv1.Amount{Unit: types.Unit(a.Unit), Chain: a.Chain, Value: a.Value})
}

func amountOut(a types.Amount) any {
	if !a.Valid() {
		return nil
	}
	m := a.Proto()
	return obj{"unit": int32(m.Unit), "chain": m.Chain, "value": m.Value}
}

func typesFile(b []byte) (obj, error) {
	var in struct {
		ChainIDs []struct {
			ID string `json:"id"`
		} `json:"chain_ids"`
		Addresses []struct {
			Chain   string `json:"chain"`
			Address string `json:"address"`
		} `json:"addresses"`
		PayoutScripts []struct {
			Chain  string `json:"chain"`
			Script string `json:"script"`
		} `json:"payout_scripts"`
		Amounts []struct {
			Amount typesAmount `json:"amount"`
		} `json:"amounts"`
		AmountOps []struct {
			Op string       `json:"op"`
			A  typesAmount  `json:"a"`
			B  *typesAmount `json:"b"`
		} `json:"amount_ops"`
		Groups []struct {
			Parent string   `json:"parent"`
			Aux    []string `json:"aux"`
			Gates  []string `json:"gates"`
		} `json:"groups"`
	}
	if err := json.Unmarshal(b, &in); err != nil {
		return nil, err
	}
	reg := types.Default()
	lookup := func(id string) (types.Chain, error) {
		c, ok := reg.Lookup(types.ChainID(id))
		if !ok {
			return c, fmt.Errorf("chain %q not in the registry", id)
		}
		return c, nil
	}
	out := obj{}

	ids := []any{}
	for _, c := range in.ChainIDs {
		_, err := types.ParseChainID(c.ID)
		ids = append(ids, obj{"id": c.ID, "valid": err == nil})
	}
	out["chain_ids"] = ids

	addrs := []any{}
	for _, c := range in.Addresses {
		ch, err := lookup(c.Chain)
		if err != nil {
			return nil, err
		}
		script, perr := ch.ParseAddress(c.Address)
		cls, err := typesErrClass(perr)
		if err != nil {
			return nil, err
		}
		var s any
		if perr == nil {
			s = hex.EncodeToString(script)
		}
		addrs = append(addrs, obj{"chain": c.Chain, "address": c.Address, "script": s, "error": cls})
	}
	out["addresses"] = addrs

	scripts := []any{}
	for _, c := range in.PayoutScripts {
		ch, err := lookup(c.Chain)
		if err != nil {
			return nil, err
		}
		raw, err := hex.DecodeString(c.Script)
		if err != nil {
			return nil, err
		}
		perr := ch.CheckPayoutScript(raw)
		cls, err := typesErrClass(perr)
		if err != nil {
			return nil, err
		}
		var a any
		if perr == nil {
			s, err := ch.Address(raw)
			if err != nil {
				return nil, err
			}
			a = s
		}
		scripts = append(scripts, obj{"chain": c.Chain, "script": c.Script, "address": a, "error": cls})
	}
	out["payout_scripts"] = scripts

	amts := []any{}
	for _, c := range in.Amounts {
		_, perr := c.Amount.parse()
		cls, err := typesErrClass(perr)
		if err != nil {
			return nil, err
		}
		amts = append(amts, obj{"error": cls})
	}
	out["amounts"] = amts

	ops := []any{}
	for _, c := range in.AmountOps {
		a, err := c.A.parse()
		if err != nil {
			return nil, fmt.Errorf("amount_ops %s: a: %w", c.Op, err)
		}
		var res, rem types.Amount
		var cmp any
		var oerr error
		switch c.Op {
		case "add", "sub", "cmp":
			if c.B == nil {
				return nil, fmt.Errorf("amount_ops %s: no b", c.Op)
			}
			bv, err := c.B.parse()
			if err != nil {
				return nil, fmt.Errorf("amount_ops %s: b: %w", c.Op, err)
			}
			switch c.Op {
			case "add":
				res, oerr = a.Add(bv)
			case "sub":
				res, oerr = a.Sub(bv)
			default:
				var n int
				if n, oerr = a.Cmp(bv); oerr == nil {
					cmp = n
				}
			}
		case "to_chain_msat":
			res, oerr = a.ToChainMsat()
		case "floor_sat":
			res, rem, oerr = a.FloorSat()
		default:
			return nil, fmt.Errorf("amount_ops: unknown op %q", c.Op)
		}
		cls, err := typesErrClass(oerr)
		if err != nil {
			return nil, err
		}
		o := obj{"op": c.Op, "result": nil, "remainder": nil, "cmp": cmp, "error": cls}
		if oerr == nil {
			o["result"], o["remainder"] = amountOut(res), amountOut(rem)
		}
		ops = append(ops, o)
	}
	out["amount_ops"] = ops

	groups := []any{}
	for _, c := range in.Groups {
		aux := make([]types.ChainID, len(c.Aux))
		for i, s := range c.Aux {
			aux[i] = types.ChainID(s)
		}
		g, gerr := reg.CheckGroup(types.ChainID(c.Parent), aux, c.Gates...)
		cls, err := typesErrClass(gerr)
		if err != nil {
			return nil, err
		}
		o := obj{"aux_height": nil, "version_mask": nil, "error": cls}
		if gerr == nil {
			o["aux_height"], o["version_mask"] = g.AuxHeight, g.VersionMask
		}
		groups = append(groups, o)
	}
	out["groups"] = groups

	recs, err := types.RegistryRecords(reg)
	if err != nil {
		return nil, err
	}
	out["registry"] = recs
	return out, nil
}
