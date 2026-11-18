package types

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/soprinter/go-sharenote/v3/types/typesv1"
)

// MaxAmountDigits is the most decimal digits an Amount's value has.
const MaxAmountDigits = 40

// MsatPerSat is the chain msat in one sat.
const MsatPerSat = 1000

// Amount errors.
var (
	ErrAmount      = errors.New("types: invalid amount")
	ErrAmountMixed = errors.New("types: amounts of different (unit, chain) are never added or compared")
	ErrAmountRange = errors.New("types: amount out of range (negative, or more than 40 digits)")
)

var maxAmount = new(big.Int).Sub(new(big.Int).Exp(big.NewInt(10), big.NewInt(MaxAmountDigits), nil), big.NewInt(1))

// Tag is an amount's (unit, chain): amounts are added and compared only within one tag.
type Tag struct {
	Unit  Unit
	Chain ChainID // "" for UnitLightningMsat
}

// Amount is a non-negative integer amount of one unit of one chain (B-12, B-12+): UnitChainSat (10⁻⁸ coin, on
// chain), UnitChainMsat (10⁻¹¹ coin, accounting) or UnitLightningMsat (no chain). It is immutable; the zero Amount
// is invalid.
type Amount struct {
	tag   Tag
	value *big.Int
}

// NewAmount returns the amount value of unit on chain (chain "" for UnitLightningMsat, required otherwise). value is
// copied.
func NewAmount(unit Unit, chain ChainID, value *big.Int) (Amount, error) {
	switch unit {
	case UnitChainSat, UnitChainMsat:
		if !chain.Valid() {
			return Amount{}, fmt.Errorf("%w: %v needs a chain id, got %q", ErrAmount, unit, chain)
		}
	case UnitLightningMsat:
		if chain != "" {
			return Amount{}, fmt.Errorf("%w: a Lightning amount names no chain, got %q", ErrAmount, chain)
		}
	default:
		return Amount{}, fmt.Errorf("%w: unit %v not supported", ErrAmount, unit)
	}
	if value == nil || value.Sign() < 0 || value.Cmp(maxAmount) > 0 {
		return Amount{}, ErrAmountRange
	}
	return Amount{tag: Tag{unit, chain}, value: new(big.Int).Set(value)}, nil
}

// Sat returns v sat of chain.
func Sat(chain ChainID, v uint64) (Amount, error) {
	return NewAmount(UnitChainSat, chain, new(big.Int).SetUint64(v))
}

// ChainMsat returns v msat of chain.
func ChainMsat(chain ChainID, v uint64) (Amount, error) {
	return NewAmount(UnitChainMsat, chain, new(big.Int).SetUint64(v))
}

// LightningMsat returns v Lightning msat.
func LightningMsat(v uint64) Amount {
	a, _ := NewAmount(UnitLightningMsat, "", new(big.Int).SetUint64(v))
	return a
}

// Valid reports whether a was built by this package (the zero Amount is not).
func (a Amount) Valid() bool { return a.value != nil }

// Tag returns a's (unit, chain).
func (a Amount) Tag() Tag { return a.tag }

// Unit returns a's unit.
func (a Amount) Unit() Unit { return a.tag.Unit }

// Chain returns a's chain ("" for Lightning).
func (a Amount) Chain() ChainID { return a.tag.Chain }

// Value returns a copy of a's value.
func (a Amount) Value() *big.Int {
	if a.value == nil {
		return new(big.Int)
	}
	return new(big.Int).Set(a.value)
}

// Uint64 returns a's value when it fits in 64 bits.
func (a Amount) Uint64() (uint64, bool) {
	if a.value == nil || !a.value.IsUint64() {
		return 0, false
	}
	return a.value.Uint64(), true
}

// IsZero reports whether a's value is 0.
func (a Amount) IsZero() bool { return a.value == nil || a.value.Sign() == 0 }

func (a Amount) same(b Amount) error {
	if !a.Valid() || !b.Valid() {
		return ErrAmount
	}
	if a.tag != b.tag {
		return fmt.Errorf("%w: %s and %s", ErrAmountMixed, a.tagString(), b.tagString())
	}
	return nil
}

// Add returns a + b, of one tag.
func (a Amount) Add(b Amount) (Amount, error) {
	if err := a.same(b); err != nil {
		return Amount{}, err
	}
	return a.with(new(big.Int).Add(a.value, b.value))
}

// Sub returns a − b, of one tag; a result below zero is ErrAmountRange.
func (a Amount) Sub(b Amount) (Amount, error) {
	if err := a.same(b); err != nil {
		return Amount{}, err
	}
	return a.with(new(big.Int).Sub(a.value, b.value))
}

// Cmp compares a and b, of one tag: -1, 0 or +1.
func (a Amount) Cmp(b Amount) (int, error) {
	if err := a.same(b); err != nil {
		return 0, err
	}
	return a.value.Cmp(b.value), nil
}

func (a Amount) with(v *big.Int) (Amount, error) {
	if v.Sign() < 0 || v.Cmp(maxAmount) > 0 {
		return Amount{}, ErrAmountRange
	}
	return Amount{tag: a.tag, value: v}, nil
}

// ToChainMsat returns a chain amount in chain msat (× 1000 from sat); a Lightning amount is refused: chain and
// Lightning msat are different units (X-13).
func (a Amount) ToChainMsat() (Amount, error) {
	switch a.tag.Unit {
	case UnitChainMsat:
		return a, nil
	case UnitChainSat:
		return Amount{tag: Tag{UnitChainMsat, a.tag.Chain}, value: a.value}.with(new(big.Int).Mul(a.value, big.NewInt(MsatPerSat)))
	}
	return Amount{}, fmt.Errorf("%w: %s has no chain msat", ErrAmountMixed, a.tagString())
}

// FloorSat splits a chain msat amount into whole sat, rounded down, and the msat remainder (below 1000), which
// stays with the client or is carried (B-12).
func (a Amount) FloorSat() (sat, remainder Amount, err error) {
	if a.tag.Unit != UnitChainMsat || !a.Valid() {
		return Amount{}, Amount{}, fmt.Errorf("%w: FloorSat takes chain msat, not %s", ErrAmountMixed, a.tagString())
	}
	q, m := new(big.Int).QuoRem(a.value, big.NewInt(MsatPerSat), new(big.Int))
	return Amount{tag: Tag{UnitChainSat, a.tag.Chain}, value: q}, Amount{tag: a.tag, value: m}, nil
}

func (a Amount) tagString() string {
	switch a.tag.Unit {
	case UnitChainSat:
		return "sat of " + string(a.tag.Chain)
	case UnitChainMsat:
		return "msat of " + string(a.tag.Chain)
	case UnitLightningMsat:
		return "Lightning msat"
	}
	return "an invalid amount"
}

// String renders a as "1500 sat of dogecoin", "42 Lightning msat".
func (a Amount) String() string {
	if !a.Valid() {
		return "an invalid amount"
	}
	return a.value.String() + " " + a.tagString()
}

// Proto encodes a.
func (a Amount) Proto() *typesv1.Amount {
	return &typesv1.Amount{Unit: a.tag.Unit, Chain: string(a.tag.Chain), Value: a.Value().String()}
}

// ParseAmount decodes m strictly: a supported unit (UNSPECIFIED or an unknown value is refused, never guessed — D-a),
// a chain id for chain units and none for Lightning, and a value of decimal digits without sign or leading zero, at
// most 40 of them.
func ParseAmount(m *typesv1.Amount) (Amount, error) {
	s := m.GetValue()
	if len(s) == 0 || len(s) > MaxAmountDigits || (len(s) > 1 && s[0] == '0') {
		return Amount{}, fmt.Errorf("%w: value %q is not canonical decimal digits", ErrAmount, s)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return Amount{}, fmt.Errorf("%w: value %q is not canonical decimal digits", ErrAmount, s)
		}
	}
	v, _ := new(big.Int).SetString(s, 10)
	return NewAmount(m.GetUnit(), ChainID(m.GetChain()), v)
}
