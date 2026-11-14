package snp09

import (
	"errors"
	"math"
	"time"
)

// Schedule fixes every epoch of a service: epoch e runs from E0 + e·Period to E0 + (e+1)·Period. Neither ever
// changes, so callers can predict every epoch. A schedule is configured by the service, and must pass Validate:
// every epoch below 2^32 then ends at most at MaxNumber, so every until it advertises is a valid price number. With
// E0 below 2^32 (any Unix time before 2106), Period is at most 2^21 − 1 seconds (about 24 days).
type Schedule struct {
	E0     int64 // Unix seconds, at least 0
	Period int64 // seconds, at least 1
}

// Validate checks the schedule: E0 at least 0, Period at least 1, and the end of the last epoch, E0 + 2^32·Period,
// at most MaxNumber (SNP-09 §Price: epoch below 2^32, numbers at most 2^53 − 1).
func (s Schedule) Validate() error {
	if s.E0 < 0 || s.E0 > MaxNumber || s.Period < 1 || s.Period > (MaxNumber-s.E0)>>32 {
		return ErrEpochSchedule
	}
	return nil
}

// At returns the epoch whose span holds now (0 before E0), capped at 2^32 − 1; 0 for a schedule that fails Validate.
func (s Schedule) At(now time.Time) uint32 {
	t := now.Unix()
	if s.Validate() != nil || t < s.E0 {
		return 0
	}
	return uint32(min((t-s.E0)/s.Period, math.MaxUint32))
}

// Until returns the Unix time epoch e ends: E0 + (e+1)·Period, at most MaxNumber; 0 (never the end of an epoch) for
// a schedule that fails Validate.
func (s Schedule) Until(e uint32) uint64 {
	if s.Validate() != nil {
		return 0
	}
	return uint64(s.E0) + (uint64(e)+1)*uint64(s.Period)
}

// Epochs is a service's epoch state. Highest and Floor are persisted by the service (and shared by all acceptors at
// one origin): the epoch never decreases, and after a possible loss of spent entries payments are refused until the
// epoch reaches Floor = h + 2.
type Epochs struct {
	Schedule
	Highest uint32 // the highest epoch issued
	Floor   uint32 // 0, or h + 2 after a possible loss of spent entries
}

// ErrEpochSchedule is returned for a schedule that fails Validate.
var ErrEpochSchedule = errors.New("snp09: epoch schedule out of range: E0 at least 0, period at least 1 second, " +
	"E0 + 2^32·period at most 2^53 − 1")

// Window returns the epoch to advertise and accept in at now, and advances Highest. The epoch is the schedule's,
// held at Highest if the clock steps back. While it is below Floor, the window advertises epoch Floor and until
// E0 + (Floor+1)·Period, and accepts nothing. It returns ErrEpochSchedule, and advances nothing, for a schedule that
// fails Validate.
func (e *Epochs) Window(now time.Time) (Window, error) {
	if err := e.Validate(); err != nil {
		return Window{}, err
	}
	cur := max(e.At(now), e.Highest)
	e.Highest = cur
	if cur < e.Floor {
		return Window{Epoch: e.Floor, Until: e.Until(e.Floor)}, nil
	}
	return Window{Epoch: cur, Until: e.Until(cur), Accepting: true}, nil
}

// Recover records that spent entries may have been lost while h was the highest epoch the service may have
// accepted in: payments are refused until the epoch reaches h + 2. Notes that may be spent are void; notes for later
// epochs stay valid.
func (e *Epochs) Recover(h uint32) {
	f := uint32(min(uint64(h)+2, math.MaxUint32))
	e.Floor = max(e.Floor, f)
}

// Droppable reports whether spent entries of epoch ep may be dropped, given the lowest epoch every acceptor has
// reached: once all reach ep + 2.
func Droppable(ep, lowestAcceptor uint32) bool { return uint64(lowestAcceptor) >= uint64(ep)+2 }
