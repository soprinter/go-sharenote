package snp09

import (
	"errors"
	"math"
	"time"
)

// Schedule fixes every epoch of a service: epoch e runs from E0 + e·Period to E0 + (e+1)·Period. Neither ever
// changes, so callers can predict every epoch.
type Schedule struct {
	E0     int64 // Unix seconds
	Period int64 // seconds, at least 1
}

// At returns the epoch whose span holds now (0 before E0), capped at 2^32 − 1.
func (s Schedule) At(now time.Time) uint32 {
	d := now.Unix() - s.E0
	if d < 0 || s.Period < 1 {
		return 0
	}
	return uint32(min(d/s.Period, math.MaxUint32))
}

// Until returns the Unix time epoch e ends: E0 + (e+1)·Period.
func (s Schedule) Until(e uint32) uint64 { return uint64(s.E0 + (int64(e)+1)*s.Period) }

// Epochs is a service's epoch state. Highest and Floor are persisted by the service (and shared by all acceptors at
// one origin): the epoch never decreases, and after a possible loss of spent entries payments are refused until the
// epoch reaches Floor = h + 2.
type Epochs struct {
	Schedule
	Highest uint32 // the highest epoch issued
	Floor   uint32 // 0, or h + 2 after a possible loss of spent entries
}

// ErrEpochSchedule is returned for a schedule whose period is below 1 second.
var ErrEpochSchedule = errors.New("snp09: epoch period must be at least 1 second")

// Window returns the epoch to advertise and accept in at now, and advances Highest. The epoch is the schedule's,
// held at Highest if the clock steps back. While it is below Floor, the window advertises epoch Floor and until
// E0 + (Floor+1)·Period, and accepts nothing.
func (e *Epochs) Window(now time.Time) (Window, error) {
	if e.Period < 1 {
		return Window{}, ErrEpochSchedule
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
