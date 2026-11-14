package snp01

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
)

// Verdict is the outcome of verifying a note (SNP-01 §Verification).
type Verdict uint8

// The three verdicts.
const (
	// Attributed: valid — worth D = 2^256/T, credited to identity.
	Attributed Verdict = iota + 1
	// Reject: malformed, mismatched, or not enough work.
	Reject
	// Skip: unknown version or algorithm — cannot evaluate.
	Skip
)

func (v Verdict) String() string {
	switch v {
	case Attributed:
		return "ATTRIBUTED"
	case Reject:
		return "REJECT"
	case Skip:
		return "SKIP"
	}
	return fmt.Sprintf("Verdict(%d)", uint8(v))
}

// Error is a failed verification check: the check (1–6) that decided, its verdict and why. Err, when set, is the
// cause reported by an algorithm's Work (for example an SNP-02 proof step).
type Error struct {
	Verdict Verdict
	Check   int
	Reason  string
	Err     error
}

func (e *Error) Error() string {
	s := fmt.Sprintf("snp01: %s (check %d): %s", e.Verdict, e.Check, e.Reason)
	if e.Err != nil {
		s += ": " + e.Err.Error()
	}
	return s
}

func (e *Error) Unwrap() error { return e.Err }

// Is matches two *Error values by verdict, check and reason, so the sentinels below work with errors.Is even when
// a cause is attached.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Verdict == e.Verdict && t.Check == e.Check && t.Reason == e.Reason
}

// The record and event checks, as sentinel errors.
var (
	ErrTag              = &Error{Verdict: Reject, Check: 1, Reason: "the bytes do not start with SN4U and a version byte"}
	ErrVersion          = &Error{Verdict: Skip, Check: 2, Reason: "unknown version"}
	ErrAlgorithmCase    = &Error{Verdict: Reject, Check: 3, Reason: "algorithm is not lowercase ASCII"}
	ErrAlgorithmUnknown = &Error{Verdict: Skip, Check: 3, Reason: "algorithm is not a registry id"}
	ErrTruncated        = &Error{Verdict: Reject, Check: 4, Reason: "a length prefix runs past the end of the record"}
	ErrTrailing         = &Error{Verdict: Reject, Check: 4, Reason: "bytes left over after the nonce"}
	ErrIdentity         = &Error{Verdict: Reject, Check: 4, Reason: "identity is not a valid BIP-340 x-only key"}
	ErrZeroZ            = &Error{Verdict: Reject, Check: 4, Reason: "z is 0"}
	ErrCentiBits        = &Error{Verdict: Reject, Check: 4, Reason: "cc is above 99"}
	ErrWork             = &Error{Verdict: Reject, Check: 5, Reason: "H is above the target"}
	ErrProof            = &Error{Verdict: Reject, Check: 5, Reason: "the record carries no valid proof of work"}
)

// VerdictOf maps a verification error to its verdict: nil is ATTRIBUTED, an *Error its own verdict, and any other
// error REJECT.
func VerdictOf(err error) Verdict {
	if err == nil {
		return Attributed
	}
	var e *Error
	if errors.As(err, &e) {
		return e.Verdict
	}
	return Reject
}

// Note is an ATTRIBUTED record: its fields, its proof hash H and its bytes. Raw and the record's slices alias the
// verified bytes.
type Note struct {
	Record
	H   [32]byte
	Raw []byte
}

// Key returns the note's (algorithm, H).
func (n *Note) Key() Key { return Key{Algorithm: n.Algorithm, H: n.H} }

// Weight returns the note's weight ⌊2^384 / T⌋ from its committed Z-bit — never from H (A2).
func (n *Note) Weight() *big.Int { return n.ZBit.Weight() }

// Verify runs record checks 1–5 (SNP-01 §Verification). It returns the note when the verdict is ATTRIBUTED, else an
// error whose verdict VerdictOf reads. It does not allocate on success.
func Verify(raw []byte) (Note, error) {
	var n Note
	return n, VerifyInto(&n, raw)
}

// VerifyInto is Verify writing into n.
func VerifyInto(n *Note, raw []byte) error { return verifyInto(n, raw, nil) }

// verifyInto is VerifyInto; an identity equal to known (when not nil) is not validated again.
func verifyInto(n *Note, raw []byte, known *[32]byte) error {
	alg, err := parseRecord(&n.Record, raw, known)
	if err != nil {
		return err
	}
	if err := alg.Work(&n.H, &n.Record, raw); err != nil {
		var e *Error
		if errors.As(err, &e) {
			return err
		}
		return &Error{Verdict: Reject, Check: 5, Reason: ErrProof.Reason, Err: err}
	}
	if !WorkMeets(&n.H, n.ZBit) {
		return ErrWork
	}
	n.Raw = raw
	return nil
}

// WorkMeets reports whether H ≤ T(z) (check 5), H read as a big-endian integer.
func WorkMeets(h *[32]byte, z ZBit) bool {
	t := z.TargetBytes()
	return bytes.Compare(h[:], t[:]) <= 0
}

// Hash runs record checks 1–4 into n and sets n.H to the record's proof hash, without comparing it with the target
// (check 5): what a minter needs for a candidate record. n.Raw is set to raw. It does not allocate for the base
// algorithms.
func Hash(n *Note, raw []byte) error {
	alg, err := parseRecord(&n.Record, raw, nil)
	if err != nil {
		return err
	}
	n.Raw = raw
	return alg.Work(&n.H, &n.Record, raw)
}
