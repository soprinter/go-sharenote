package snp07

import (
	"bytes"
	"errors"
	"fmt"
	"math"

	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
)

// A block's signed states (SNP-07 §Verdicts, §Status receipts, H5-EV-1): the move table, the one rule that turns a
// block's signed verdicts into the state a client shows as the NSP's word, and the offline check of one block row's
// receipts. A client's write path and a third-party verifier run the same functions.

// ErrRowClaim is returned when a block row claims a state its signed verdicts do not give — a signed claim that is not the proven
// state, or a signed claim with no signed verdict, or a claim labelled the client's own word while a signed verdict
// exists.
var ErrRowClaim = errors.New("snp07: the row claims a state its signed verdicts do not give")

// final reports whether a verdict state never moves again (SNP-07 §Verdicts): rejected (never flips), matured and
// orphaned (final at maturity).
func final(s snp07v1.State) bool {
	return s == snp07v1.State_STATE_REJECTED || s == snp07v1.State_STATE_MATURED || s == snp07v1.State_STATE_ORPHANED
}

// validState reports whether s is a v1 verdict state (STATE_PENDING … STATE_ORPHANED).
func validState(s snp07v1.State) bool {
	return s >= snp07v1.State_STATE_PENDING && s <= snp07v1.State_STATE_ORPHANED
}

// CanMove reports whether a block's verdict may go from one state to the next a later reading gives (SNP-07
// §Verdicts): a state may stay (a new reason, a fresh receipt of the same verdict); rejected, matured and orphaned
// never move; nothing goes back to pending; pending, accepted and stale may reach any other state — a reading may
// miss the states in between (accepted and stale flip with reorgs, either can become matured or orphaned at
// maturity, and a side-branch block every node later marks invalid is rejected). Both must be v1 states.
func CanMove(from, to snp07v1.State) bool {
	switch {
	case !validState(from) || !validState(to):
		return false
	case from == to:
		return true
	case final(from), to == snp07v1.State_STATE_PENDING:
		return false
	default:
		return true
	}
}

// Verdict is one signed verdict of a block in the order the client received it: the state and reason a submit
// receipt's chain result or a status receipt signs, and its signed time (received_at or recorded_at, unix ms on the
// NSP's clock).
type Verdict struct {
	State  snp07v1.State
	Reason string
	At     uint64
}

// Conflict is a signed verdict the move table refuses, signed more than ReceiptSlack after the state it would move:
// evidence against the NSP (it signed both). Index is the verdict's, From the state it would have moved.
type Conflict struct {
	Index int
	From  snp07v1.State
	To    snp07v1.State
}

// ProvenState is what a block's signed verdicts give (Proven). Signed is false when there is none: the state is then
// the client's own word, never the NSP's. State, Reason and At are the verdict that stands (Index its position);
// Refused lists the refusals of a submission (RefusalReason: final for that submission, not a state of the block)
// set aside while another verdict exists; Ignored the verdicts that moved nothing — older by more than ReceiptSlack
// than the state they came after, or a move the table refuses within ReceiptSlack of it (clock skew between
// endpoints, never a conflict); Conflicts the refused moves signed later than that.
type ProvenState struct {
	Signed    bool
	State     snp07v1.State
	Reason    string
	At        uint64
	Index     int
	Refused   []int
	Ignored   []int
	Conflicts []Conflict
}

// Proven is the state a block's signed verdicts give, in the order the client received them (SNP-07 §Verdicts):
//
//   - A refusal (a chain result whose reason is a RefusalReason) is final for its submission, not a state of the
//     block: while any other verdict exists it is set aside (Refused); with only refusals, the first stands.
//   - The first other verdict stands; each next one v, after the standing state c: older than c by more than
//     ReceiptSlack (v.At + ReceiptSlack < c.At) moves nothing (a late arrival); else a move CanMove allows stands;
//     else, signed more than ReceiptSlack after c, it is a Conflict, and within ReceiptSlack it moves nothing (the
//     endpoints' clocks may differ by that much: arrival order decides).
//
// It is pure: a client's write path and a verifier of its export give the same state from the same list.
func Proven(vs []Verdict) ProvenState {
	p := ProvenState{Index: -1, Refused: []int{}, Ignored: []int{}, Conflicts: []Conflict{}}
	for i, v := range vs {
		if !RefusalReason(v.Reason) {
			continue
		}
		p.Refused = append(p.Refused, i)
	}
	for i, v := range vs {
		if RefusalReason(v.Reason) {
			continue
		}
		if !p.Signed {
			p = ProvenState{Signed: true, State: v.State, Reason: v.Reason, At: v.At, Index: i, Refused: p.Refused,
				Ignored: p.Ignored, Conflicts: p.Conflicts}
			continue
		}
		switch {
		case satAdd(v.At, ReceiptSlack) < p.At:
			p.Ignored = append(p.Ignored, i)
		case CanMove(p.State, v.State):
			p.State, p.Reason, p.At, p.Index = v.State, v.Reason, v.At, i
		case v.At > satAdd(p.At, ReceiptSlack):
			p.Conflicts = append(p.Conflicts, Conflict{Index: i, From: p.State, To: v.State})
		default:
			p.Ignored = append(p.Ignored, i)
		}
	}
	if !p.Signed && len(p.Refused) > 0 {
		v := vs[p.Refused[0]]
		p.Signed, p.State, p.Reason, p.At, p.Index, p.Refused = true, v.State, v.Reason, v.At, p.Refused[0], []int{}
	}
	return p
}

// satAdd is a + b, at most 2^64 − 1 (never wrapping: every SDK reads the same times the same way).
func satAdd(a, b uint64) uint64 {
	if a > math.MaxUint64-b {
		return math.MaxUint64
	}
	return a + b
}

// FirstReceived is the earliest received_at of a block row's submit receipts (false when it holds none): the start
// of every status receipt's window, recorded_at ≥ FirstReceived − ReceiptSlack (SNP-07 §Block states). A client's
// write path and a verifier of its export take this one bound (VerifyBlockRow; StatusAsked.SentAt).
func FirstReceived(rs []RowReceipt) (uint64, bool) {
	var lo uint64
	have := false
	for _, r := range rs {
		if r.Submit != nil {
			if at := r.Submit.GetBody().GetReceivedAt(); !have || at < lo {
				lo, have = at, true
			}
		}
	}
	return lo, have
}

// RowReceipt is one signed answer a client kept of a block, exactly one of Submit (a SubmitBlock answer) or Status
// (a BlockState's status receipt).
type RowReceipt struct {
	Submit *snp07v1.SubmitReceipt
	Status *snp07v1.StatusReceipt
}

// BlockRow is one chain's block of a submission as a client records it: the block (raw byte order) and height, the
// submission's announcer — the author of the version the submission names, bound by the caller to the NSP the row
// says it was sent to (never taken from a receipt or a version the receipts name: a client could pin a version of
// its own) — group, submitter (the client key) and SubmissionDigest (SHA-256 of the bytes sent), the
// signed answers kept, in the order received, and the state the row claims — ClaimSigned true: the NSP's signed
// verdict ClaimState / ClaimReason; false: the client's own word (no signed verdict).
type BlockRow struct {
	Chain            string
	Block            [32]byte
	Height           uint64
	Announcer        [32]byte
	Group            string
	Submitter        [32]byte
	SubmissionDigest [32]byte
	Receipts         []RowReceipt
	ClaimSigned      bool
	ClaimState       snp07v1.State
	ClaimReason      string
}

// RowError is a problem of one receipt of a block row (Index; -1: the row's claim). It unwraps to the snp07 error.
type RowError struct {
	Index int
	Err   error
}

func (e *RowError) Error() string {
	if e.Index < 0 {
		return e.Err.Error()
	}
	return fmt.Sprintf("receipt %d: %v", e.Index, e.Err)
}

func (e *RowError) Unwrap() error { return e.Err }

// VerifyBlockRow checks one block row offline (H5-EV-1) and returns what its signed verdicts prove. Every receipt
// must hold, else a *RowError names the first that does not:
//
//   - a submit receipt: VerifyReceipt under versions; its submitter, announcer, group and submission_digest are the
//     row's (ErrReceiptOther); it holds a chain result for the row's chain with the row's block and height
//     (ErrReceiptOther); received_at ≤ exportedAt + ReceiptSlack (ErrReceiptTime);
//   - a status receipt: VerifyStatus under versions; it names the row's submitter, announcer, group, chain, block and
//     height (ErrStatusOther); recorded_at within [FirstReceived − ReceiptSlack (no lower bound without a submit
//     receipt), exportedAt + ReceiptSlack] (ErrStatusTime).
//
// A zero Announcer verifies no receipt (ErrReceiptKey): the caller binds it. Times saturate at 2^64 − 1.
//
// Then Proven over the verdicts in the row's order, and the claim (ErrRowClaim, Index -1): with a signed verdict the
// row must claim it signed, state and reason exactly; without one, it must not claim a signed state. exportedAt is
// unix ms (the client's export time). versions are every announcement version the client pinned.
func VerifyBlockRow(row *BlockRow, versions []AnnouncedVersion, exportedAt uint64) (ProvenState, error) {
	hi := satAdd(exportedAt, ReceiptSlack)
	lo, _ := FirstReceived(row.Receipts)
	if lo > ReceiptSlack {
		lo -= ReceiptSlack
	} else {
		lo = 0
	}
	vs := make([]Verdict, 0, len(row.Receipts))
	for i, r := range row.Receipts {
		if row.Announcer == ([32]byte{}) {
			return ProvenState{}, &RowError{Index: i, Err: fmt.Errorf("%w: the row names no announcer", ErrReceiptKey)}
		}
		v, err := rowVerdict(row, r, versions, lo, hi)
		if err != nil {
			return ProvenState{}, &RowError{Index: i, Err: err}
		}
		vs = append(vs, v)
	}
	p := Proven(vs)
	switch {
	case p.Signed && (!row.ClaimSigned || row.ClaimState != p.State || row.ClaimReason != p.Reason):
		return p, &RowError{Index: -1, Err: fmt.Errorf("%w: claimed %s %q (signed %t), the signed verdicts give %s %q", ErrRowClaim,
			row.ClaimState, row.ClaimReason, row.ClaimSigned, p.State, p.Reason)}
	case !p.Signed && row.ClaimSigned:
		return p, &RowError{Index: -1, Err: fmt.Errorf("%w: claimed signed %s with no signed verdict", ErrRowClaim, row.ClaimState)}
	}
	return p, nil
}

// rowVerdict checks one receipt of row and returns its verdict for the row's chain.
func rowVerdict(row *BlockRow, r RowReceipt, versions []AnnouncedVersion, lo, hi uint64) (Verdict, error) {
	switch {
	case (r.Submit == nil) == (r.Status == nil):
		return Verdict{}, fmt.Errorf("%w: a row receipt holds neither or both kinds", ErrReceiptShape)
	case r.Submit != nil:
		if err := VerifyReceipt(r.Submit, versions); err != nil {
			return Verdict{}, err
		}
		b := r.Submit.GetBody()
		if !bytes.Equal(b.GetSubmitter(), row.Submitter[:]) || !bytes.Equal(b.GetAnnouncer(), row.Announcer[:]) ||
			b.GetGroup() != row.Group || !bytes.Equal(b.GetSubmissionDigest(), row.SubmissionDigest[:]) {
			return Verdict{}, ErrReceiptOther
		}
		var c *snp07v1.ChainResult
		for _, x := range b.GetChains() {
			if x.GetChain() == row.Chain {
				c = x
				break
			}
		}
		if c == nil || !bytes.Equal(c.GetBlock(), row.Block[:]) || c.GetHeight() != row.Height {
			return Verdict{}, ErrReceiptOther
		}
		if b.GetReceivedAt() > hi {
			return Verdict{}, ErrReceiptTime
		}
		return Verdict{State: c.GetState(), Reason: c.GetReason(), At: b.GetReceivedAt()}, nil
	default:
		if err := VerifyStatus(r.Status, versions); err != nil {
			return Verdict{}, err
		}
		b := r.Status.GetBody()
		if !bytes.Equal(b.GetSubmitter(), row.Submitter[:]) || !bytes.Equal(b.GetAnnouncer(), row.Announcer[:]) ||
			b.GetGroup() != row.Group || b.GetChain() != row.Chain || !bytes.Equal(b.GetBlock(), row.Block[:]) ||
			b.GetHeight() != row.Height {
			return Verdict{}, ErrStatusOther
		}
		if at := b.GetRecordedAt(); at < lo || at > hi {
			return Verdict{}, ErrStatusTime
		}
		return Verdict{State: b.GetState(), Reason: b.GetReason(), At: b.GetRecordedAt()}, nil
	}
}
