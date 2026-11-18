package types

// EraKind is how a SubsidyEra computes the subsidy.
type EraKind uint8

// The era kinds.
const (
	EraFixed      EraKind = iota + 1 // Sat at every height
	EraHalving                       // Base >> (height / Interval), at least Floor; 0 once the shift reaches 64
	EraUnmodelled                    // drawn from a random function of the height or the previous block: not computed
)

// SubsidyEra is a chain's subsidy rule from height From to the next era's From.
type SubsidyEra struct {
	From     uint64
	Kind     EraKind
	Sat      uint64 // EraFixed
	Base     uint64 // EraHalving, in sat
	Interval uint64 // EraHalving, blocks per halving, counted from height 0
	Floor    uint64 // EraHalving, in sat
}

// Subsidy returns the block subsidy at height in sat, and whether the registry computes it there: false in an
// unmodelled era (dogecoin before 145 000, bellscoin's random rewards), where a caller must not compare a coinbase
// with it.
func (c *Chain) Subsidy(height uint64) (sat uint64, ok bool) {
	var era *SubsidyEra
	for i := range c.SubsidyEras {
		if c.SubsidyEras[i].From > height {
			break
		}
		era = &c.SubsidyEras[i]
	}
	if era == nil {
		return 0, false
	}
	switch era.Kind {
	case EraFixed:
		return era.Sat, true
	case EraHalving:
		shift := height / era.Interval
		v := uint64(0)
		if shift < 64 {
			v = era.Base >> shift
		}
		return max(v, era.Floor), true
	case EraUnmodelled: // not computed
	}
	return 0, false
}
