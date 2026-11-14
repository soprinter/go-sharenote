package snp09

import (
	"errors"
	"math"
	"math/bits"
	"time"
)

// Schedule fixes every epoch of a service: epoch e runs from E0 + e·Period to E0 + (e+1)·Period. Neither ever
// changes, so callers can predict every epoch. A schedule is configured by the service and must pass Validate. An
// epoch is usable while its number is below 2^32 and its until is at most MaxNumber (SNP-09 §Price); End reports
// the first epoch that is not, and Window and Recover refuse it.
type Schedule struct {
	E0     int64 // Unix seconds, at least 0
	Period int64 // seconds, at least 1
}

// Errors of epoch schedules.
var (
	// ErrEpochSchedule is returned for a schedule that fails Validate.
	ErrEpochSchedule = errors.New("snp09: epoch schedule out of range: E0 at least 0, period at least 1 second, " +
		"E0 + period at most 2^53 − 1")
	// ErrEpochRange is returned for an epoch whose number is at least 2^32 or whose until is above 2^53 − 1. A
	// service whose Window returns it has no price (ErrNoPrice): it passes a nil offer to Charge or Pay.
	ErrEpochRange = errors.New("snp09: epoch out of range: number at least 2^32 or until above 2^53 − 1")
)

// Validate checks the schedule: E0 at least 0, Period at least 1, and E0 + Period (the end of epoch 0) at most
// MaxNumber. E0 and Period are then each at most MaxNumber, so every until is computed without overflow.
func (s Schedule) Validate() error {
	if s.E0 < 0 || s.Period < 1 || s.E0 > MaxNumber || s.Period > MaxNumber-s.E0 {
		return ErrEpochSchedule
	}
	return nil
}

// End returns the Unix time epoch e ends, E0 + (e+1)·Period: ErrEpochSchedule for a schedule that fails Validate,
// ErrEpochRange when it is above MaxNumber.
func (s Schedule) End(e uint32) (uint64, error) {
	if err := s.Validate(); err != nil {
		return 0, err
	}
	hi, lo := bits.Mul64(uint64(e)+1, uint64(s.Period))
	if hi != 0 || lo > MaxNumber-uint64(s.E0) {
		return 0, ErrEpochRange
	}
	return uint64(s.E0) + lo, nil
}

// Until returns End(e), or 0 (never the end of an epoch) when End returns an error.
func (s Schedule) Until(e uint32) uint64 {
	u, _ := s.End(e)
	return u
}

// epoch returns the epoch whose span holds now (0 before E0), uncapped; the schedule is valid.
func (s Schedule) epoch(now time.Time) uint64 {
	t := now.Unix()
	if t < s.E0 {
		return 0
	}
	return uint64((t - s.E0) / s.Period)
}

// At returns the epoch whose span holds now (0 before E0), capped at 2^32 − 1; 0 for a schedule that fails
// Validate. Window refuses an epoch past the cap or whose until is above MaxNumber.
func (s Schedule) At(now time.Time) uint32 {
	if s.Validate() != nil {
		return 0
	}
	return uint32(min(s.epoch(now), math.MaxUint32))
}

// Epochs is a service's epoch state. Highest and Floor are persisted by the service (and shared by all acceptors at
// one origin): the epoch never decreases, and after a possible loss of spent entries payments are refused until the
// epoch reaches Floor = h + 2.
type Epochs struct {
	Schedule
	Highest uint32 // the highest epoch issued
	Floor   uint32 // 0, or h + 2 after a possible loss of spent entries
}

// Window returns the epoch to advertise and accept in at now, and advances Highest. The epoch is the schedule's,
// held at Highest if the clock steps back. While it is below Floor, the window advertises epoch Floor and until
// E0 + (Floor+1)·Period, and accepts nothing. It returns ErrEpochSchedule for a schedule that fails Validate, and
// ErrEpochRange when the epoch is at least 2^32 or the advertised until is above MaxNumber; either way it advances
// nothing.
func (e *Epochs) Window(now time.Time) (Window, error) {
	if err := e.Validate(); err != nil {
		return Window{}, err
	}
	at := max(e.epoch(now), uint64(e.Highest))
	if at > math.MaxUint32 {
		return Window{}, ErrEpochRange
	}
	cur := uint32(at)
	w := Window{Epoch: cur, Accepting: true}
	if cur < e.Floor {
		w = Window{Epoch: e.Floor}
	}
	u, err := e.End(w.Epoch)
	if err != nil {
		return Window{}, err
	}
	w.Until = u
	e.Highest = cur
	return w, nil
}

// Recover records that spent entries may have been lost while h was the highest epoch the service may have
// accepted in: payments are refused until the epoch reaches h + 2. Notes that may be spent are void; notes for later
// epochs stay valid. It returns ErrEpochSchedule for a schedule that fails Validate, and ErrEpochRange when h + 2 is
// at least 2^32 or its until is above MaxNumber, leaving Floor unchanged: the service then has no epoch left to
// advertise and must stop accepting payments.
func (e *Epochs) Recover(h uint32) error {
	f := uint64(h) + 2
	if f > math.MaxUint32 {
		if err := e.Validate(); err != nil {
			return err
		}
		return ErrEpochRange
	}
	if _, err := e.End(uint32(f)); err != nil {
		return err
	}
	e.Floor = max(e.Floor, uint32(f))
	return nil
}

// Droppable reports whether spent entries of epoch ep may be dropped, given the lowest epoch every acceptor has
// reached: once all reach ep + 2.
func Droppable(ep, lowestAcceptor uint32) bool { return uint64(lowestAcceptor) >= uint64(ep)+2 }
