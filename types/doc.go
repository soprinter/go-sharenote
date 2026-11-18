// Package types is sharenote.types.v1, the types every Sharenote proto shares so their versions do not couple (D-a
// rule 7): the chain registry keyed by ChainID, the chain attributes nspd, its drivers and clients read from it, and
// chain-tagged integer amounts.
//
// The registry (Default) holds the six chains of the v1 groups on main net and regtest — flokicoin (parent and aux,
// chain id 0x21), dogecoin (0x62), pepecoin (0x3f), bellscoin (0x10, read through a 5-bit mask), trumpow (0xa8) and
// litecoin (parent only, behind the mweb-parent gate) — and the z-chain (0x534E). Every fact is read from each
// coin's source. Registry.CheckGroup validates a group of merged chains at configuration time: roles, the parent
// gate, chain ids aliasing under a node's mask, separation in an aux tree of height at most 8, and the group's safe
// version-rolling mask.
//
// Money is integers: sat = 10⁻⁸ coin on every chain, chain msat = 10⁻¹¹ coin, Lightning msat; an Amount carries its
// unit and chain, and amounts of different (unit, chain) are never added or compared.
//
// The wire form is the proto in proto/sharenote/types/v1/types.proto, generated into typesv1 (go generate
// ./types); enums are the generated ones.
package types
