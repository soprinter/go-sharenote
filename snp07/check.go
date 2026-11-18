package snp07

import (
	"bytes"
	"errors"
	"fmt"
	"math/bits"

	"github.com/soprinter/go-sharenote/v3/snp02"
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
)

// Terms is what a client checks a template against: the announcement version it accepted for the stream, the
// client's payout script and the tip it knows from ChainEvents.
type Terms struct {
	// Announcement is the event id of the kind:31725 version the client accepted for the stream: the one it
	// subscribed under, or a newer version of the same announcement it has since accepted (SNP-07 client check 3).
	// A template naming any other version is dropped.
	Announcement string
	// FeePPM is the `fee` tag of that version, in parts per million (0 when absent).
	FeePPM uint64
	// PayoutScript is the script of the client's WorkRequest.
	PayoutScript []byte
	// Tip is the tip the client knows: a ChainEvents block id, in display order (byte-reversed from prev_block).
	Tip [32]byte
}

// CheckError is a failed client check (SNP-07 §Client checks, 1–4).
type CheckError struct {
	Check int
	Err   error
}

func (e *CheckError) Error() string { return fmt.Sprintf("snp07: client check %d: %v", e.Check, e.Err) }
func (e *CheckError) Unwrap() error { return e.Err }

// CheckOf returns the client check an error of Check failed, or 0.
func CheckOf(err error) int {
	var ce *CheckError
	if errors.As(err, &ce) {
		return ce.Check
	}
	return 0
}

// Client check failures.
var (
	ErrMarker       = errors.New("snp07: FA BE 6D 6D occurs outside the commitment, or the commitment is not in the first input's script")
	ErrTreeSize     = errors.New("snp07: tree_size is not 2^len(aux_branch)")
	ErrSlot         = errors.New("snp07: slot is not the z-chain's slot for merkle_nonce")
	ErrPaysOther    = errors.New("snp07: more than one non-zero output pays a script other than the client's")
	ErrFee          = errors.New("snp07: the NSP output exceeds the announced fee")
	ErrValue        = errors.New("snp07: output values overflow")
	ErrFeeTerms     = errors.New("snp07: announced fee above 1,000,000 parts per million")
	ErrStale        = errors.New("snp07: prev_block is not the known tip")
	ErrVersion      = errors.New("snp07: the template names an announcement version the client has not accepted for the stream")
	ErrExtranonceIn = errors.New("snp07: the extra-nonce is not in the first input's script")
	ErrMarkerEdge   = errors.New("snp07: the bytes beside the extra-nonce begin or end FA BE 6D 6D, so some extra-nonces form a second marker")
)

// Check runs the client checks on a template message, in order, and returns the first failure as a *CheckError —
// nil when the template may be mined. It is a pure function.
//
//  1. It parses: the field shapes (FromProto) hold, bits encode a target above zero (else ErrBitsTarget), and the
//     coinbase assembled with any commitment and any extra-nonce parses as an SNP-02 coinbase. Check uses an
//     all-zero root and extra-nonce, which cannot add a marker.
//  2. FA BE 6D 6D occurs in the assembled coinbase only as the commitment's own marker, and the commitment and the
//     extra-nonce lie inside the first input's script; no extra-nonce can complete a marker with the bytes beside it:
//     the 3 bytes before it do not end with a prefix of the marker, and the 3 bytes after it do not start with a
//     suffix of it (else ErrMarkerEdge); tree_size = 2^len(aux_branch); slot = the z-chain's slot for merkle_nonce.
//  3. The template names the version the client accepted, terms.Announcement (else ErrVersion, whatever it pays),
//     and the outputs pay as the NSP must: every non-zero output pays PayoutScript, except at most one — the NSP's — worth
//     at most FeePPM parts per million of the sum of all outputs (value · 10^6 ≤ total · FeePPM). The NSP output is
//     the at most one other non-zero output — no NSP script is needed; zero-value outputs may pay anything.
//  4. prev_block is the client's tip: Tip is in display order, so prev_block is compared byte-reversed.
func Check(m *snp07v1.Template, terms Terms) error {
	t, err := FromProto(m)
	if err != nil {
		return &CheckError{1, err}
	}
	return t.Check(terms)
}

// Check is Check for a decoded template (whose shapes FromProto already checked).
func (t *Template) Check(terms Terms) error {
	if snp02.CompactTarget(t.Bits).Sign() <= 0 {
		return &CheckError{1, ErrBitsTarget}
	}
	commit := snp02.Commitment{TreeSize: t.TreeSize, MerkleNonce: t.MerkleNonce}.Bytes()
	cb, err := t.Coinbase(commit, make([]byte, t.ExtranonceSize))
	if err != nil {
		return &CheckError{1, err}
	}
	parsed, err := snp02.ParseCoinbase(cb)
	if err != nil {
		return &CheckError{1, err}
	}
	// 2. The commitment and the extra-nonce sit in the first input's script, and the marker occurs only there.
	start := firstScriptOffset(cb)
	end := start + len(parsed.FirstScript)
	commitAt := len(t.CoinbaseHead)
	extraAt := commitAt + snp02.CommitmentSize + len(t.CoinbaseMiddle)
	switch {
	case bytes.Count(cb, snp02.Marker[:]) != 1 || commitAt < start || commitAt+snp02.CommitmentSize > end:
		return &CheckError{2, ErrMarker}
	case extraAt < start || extraAt+t.ExtranonceSize > end:
		return &CheckError{2, ErrExtranonceIn}
	case markerEdge(cb, extraAt, extraAt+t.ExtranonceSize):
		return &CheckError{2, ErrMarkerEdge}
	case t.TreeSize != uint32(1)<<uint(t.AuxBranch.Len()):
		return &CheckError{2, ErrTreeSize}
	case t.Slot != snp02.Slot(t.MerkleNonce, t.AuxBranch.Len()):
		return &CheckError{2, ErrSlot}
	}
	if t.Announcement != terms.Announcement {
		return &CheckError{3, ErrVersion}
	}
	if err := checkOutputs(parsed.Outputs, terms); err != nil {
		return &CheckError{3, err}
	}
	if reverse(t.PrevBlock) != terms.Tip {
		return &CheckError{4, ErrStale}
	}
	return nil
}

// markerEdge reports whether an extra-nonce at cb[from:to] could form a marker with the bytes beside it: cb[:from]
// ends with the marker's first k bytes, or cb[to:] starts with its last k bytes, for some k of 1 to 3. The bytes
// before it are the commitment's tree size and merkle nonce or coinbase_middle, both fixed by the template. An
// extra-nonce of at least 4 bytes keeps one marker from touching both sides, and one holding the whole marker is the
// miner's to skip (Job.Coinbase).
func markerEdge(cb []byte, from, to int) bool {
	m := snp02.Marker[:]
	for k := 1; k < len(m); k++ {
		if from >= k && bytes.Equal(cb[from-k:from], m[:k]) {
			return true
		}
		if to+k <= len(cb) && bytes.Equal(cb[to:to+k], m[len(m)-k:]) {
			return true
		}
	}
	return false
}

// reverse returns h byte-reversed: raw order to display order and back.
func reverse(h [32]byte) [32]byte {
	for i, j := 0, 31; i < j; i, j = i+1, j-1 {
		h[i], h[j] = h[j], h[i]
	}
	return h
}

// firstScriptOffset returns where the first input's script starts in a coinbase that parsed: after the version, the
// input count, the previous output and the script length.
func firstScriptOffset(cb []byte) int {
	i := 4
	i += compactLen(cb[i])
	i += 36
	return i + compactLen(cb[i])
}

func compactLen(p byte) int {
	switch p {
	case 0xfd:
		return 3
	case 0xfe:
		return 5
	case 0xff:
		return 9
	}
	return 1
}

func checkOutputs(outs []snp02.TxOut, terms Terms) error {
	if terms.FeePPM > 1_000_000 {
		return ErrFeeTerms
	}
	var total, nsp uint64
	others := 0
	for _, o := range outs {
		var carry uint64
		if total, carry = bits.Add64(total, o.Value, 0); carry != 0 {
			return ErrValue
		}
		if o.Value == 0 || bytes.Equal(o.Script, terms.PayoutScript) {
			continue
		}
		others++
		nsp = o.Value
	}
	if others > 1 {
		return ErrPaysOther
	}
	if others == 1 {
		hi, lo := bits.Mul64(total, terms.FeePPM)
		limit, _ := bits.Div64(hi, lo, 1_000_000) // hi < 10^6 since FeePPM ≤ 10^6
		if nsp > limit {
			return ErrFee
		}
	}
	return nil
}
