package snp07

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"github.com/flokiorg/go-flokicoin/crypto"
	"github.com/flokiorg/go-flokicoin/crypto/schnorr"
	"github.com/soprinter/go-sharenote/v2/snp07/snp07v1"
)

// StatusTag opens a status receipt's canonical encoding (SNP-07 §Status receipts).
const StatusTag = "snp07-status-v1"

// Status receipt errors: a receipt that is valid but does not count for the state it comes with (SNP-07 §Status
// receipts). The client shows that state as unsigned.
var (
	ErrStatusOther = errors.New("snp07: the status receipt names another block, state, key, group or endpoint")
	ErrStatusTime  = errors.New("snp07: the status receipt's recorded_at lies outside the client's window")
)

// appendStr appends a u16 length and s, or reports that s is too long.
func appendStr(out []byte, s []byte) ([]byte, bool) {
	if len(s) > math.MaxUint16 {
		return out, false
	}
	return append(binary.BigEndian.AppendUint16(out, uint16(len(s))), s...), true
}

// appendFixed appends s, or reports that it is not n bytes.
func appendFixed(out []byte, s []byte, n int) ([]byte, bool) {
	if len(s) != n {
		return out, false
	}
	return append(out, s...), true
}

// AppendStatusBytes appends a status body's canonical encoding (SNP-07 §Status receipts) to dst: the domain tag, the
// keys, block and submitter as 32 bytes, strings as u16 length + bytes, integers big-endian u64, the state as its
// enum number sign-extended. A body with an unknown field, a field of the wrong size, a state outside
// STATE_PENDING … STATE_ORPHANED or a reason neither empty nor a v1 receipt reason has none: ErrReceiptShape.
func AppendStatusBytes(dst []byte, b *snp07v1.StatusBody) ([]byte, error) {
	if b == nil || len(b.ProtoReflect().GetUnknown()) > 0 || b.GetState() < snp07v1.State_STATE_PENDING ||
		b.GetState() > snp07v1.State_STATE_ORPHANED || !receiptV1Reason(b.GetReason()) {
		return dst, ErrReceiptShape
	}
	out, all := append(dst, StatusTag...), true
	var ok bool
	out, ok = appendFixed(out, b.GetReceiptPubkey(), 32)
	all = all && ok
	out, ok = appendFixed(out, b.GetAnnouncer(), 32)
	all = all && ok
	out, ok = appendStr(out, []byte(b.GetGroup()))
	all = all && ok
	out, ok = appendFixed(out, b.GetSubmitter(), 32)
	all = all && ok
	out, ok = appendStr(out, []byte(b.GetChain()))
	all = all && ok
	out, ok = appendFixed(out, b.GetBlock(), 32)
	all = all && ok
	out = binary.BigEndian.AppendUint64(out, b.GetHeight())
	out = binary.BigEndian.AppendUint64(out, uint64(b.GetState()))
	out, ok = appendStr(out, []byte(b.GetReason()))
	all = all && ok
	out = binary.BigEndian.AppendUint64(out, b.GetRecordedAt())
	if !all {
		return dst, ErrReceiptShape
	}
	return out, nil
}

// StatusBytes is AppendStatusBytes into a new slice.
func StatusBytes(b *snp07v1.StatusBody) ([]byte, error) {
	return AppendStatusBytes(make([]byte, 0, 192), b)
}

// StatusDigest is SHA-256 of StatusBytes: what a status receipt's sig signs.
func StatusDigest(b *snp07v1.StatusBody) ([32]byte, error) {
	var buf [256]byte
	enc, err := AppendStatusBytes(buf[:0], b)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(enc), nil
}

// signDigest signs d with the signer's key.
func (s *ReceiptSigner) signDigest(d [32]byte) ([]byte, error) {
	sig, err := schnorr.Sign(s.sk, d[:], schnorr.FastSign())
	if err != nil {
		return nil, err
	}
	return sig.Serialize(), nil
}

// SignStatus signs a status body; body.receipt_pubkey must be the signer's key. An NSP signs once per verdict (at
// recorded_at) and sends the same receipt on every answer until the verdict changes.
func (s *ReceiptSigner) SignStatus(body *snp07v1.StatusBody) (*snp07v1.StatusReceipt, error) {
	if !bytes.Equal(body.GetReceiptPubkey(), s.pub[:]) {
		return nil, fmt.Errorf("%w: receipt_pubkey is not the signing key's", ErrReceiptShape)
	}
	d, err := StatusDigest(body)
	if err != nil {
		return nil, err
	}
	sig, err := s.signDigest(d)
	if err != nil {
		return nil, err
	}
	return &snp07v1.StatusReceipt{Body: body, Sig: sig}, nil
}

// SignStatus signs body with the receipt key sk.
func SignStatus(body *snp07v1.StatusBody, sk *crypto.PrivateKey) (*snp07v1.StatusReceipt, error) {
	return NewReceiptSigner(sk).SignStatus(body)
}

// verifySigned is the valid rule shared by the receipts (SNP-07 §Receipts): the key listed at t (checked first, it
// costs no signature check), then sig over d.
func verifySigned(versions []AnnouncedVersion, announcer, pub []byte, group string, t uint64, d [32]byte, sigb []byte) error {
	var an, rk [32]byte
	copy(an[:], announcer)
	copy(rk[:], pub)
	if !ReceiptKeyListed(versions, an, group, rk, t) {
		return ErrReceiptKey
	}
	pk, err := schnorr.ParsePubKey(pub)
	if err != nil {
		return ErrReceiptSig
	}
	sig, err := schnorr.ParseSignature(sigb)
	if err != nil || !sig.Verify(d[:], pk) {
		return ErrReceiptSig
	}
	return nil
}

// VerifyStatus checks that a status receipt is valid (SNP-07 §Status receipts): its tag "" or snp07-status-v1 (any
// other is ErrReceiptVersion, checked first), the body has its encoding, the key is listed at recorded_at and sig
// verifies.
func VerifyStatus(r *snp07v1.StatusReceipt, versions []AnnouncedVersion) error {
	if t := r.GetTag(); t != "" && t != StatusTag {
		return ErrReceiptVersion
	}
	b := r.GetBody()
	d, err := StatusDigest(b)
	if err != nil {
		return err
	}
	return verifySigned(versions, b.GetAnnouncer(), b.GetReceiptPubkey(), b.GetGroup(), b.GetRecordedAt(), d, r.GetSig())
}

// StatusAsked is what a client knows of a block it follows: its own key, the announcer and group of the block's
// submission, and its times — of the block's first submission (SentAt) and of the answer (AnsweredAt) — in unix ms
// on the NSP's clock. Any receipt key the version valid at recorded_at lists for an endpoint of the group counts
// (VerifyStatus): a verdict signed once at endpoint A counts when followed at endpoint B, and after a key rotation.
type StatusAsked struct {
	Submitter  [32]byte
	Announcer  [32]byte
	Group      string
	SentAt     uint64
	AnsweredAt uint64
}

// StatusNames checks that a status receipt counts for the BlockState it came with (SNP-07 §Status receipts): the
// body names the caller, the submission's announcer and group, and the state's chain, block, height, state and
// reason (else ErrStatusOther); recorded_at lies within [SentAt − 2 s, AnsweredAt + 2 s] (else ErrStatusTime). Its
// key is VerifyStatus's: any the version valid at recorded_at lists for an endpoint of the group.
func StatusNames(r *snp07v1.StatusReceipt, st *snp07v1.BlockState, a *StatusAsked) error {
	b := r.GetBody()
	if !bytes.Equal(b.GetSubmitter(), a.Submitter[:]) ||
		!bytes.Equal(b.GetAnnouncer(), a.Announcer[:]) || b.GetGroup() != a.Group || b.GetChain() != st.GetChain() ||
		!bytes.Equal(b.GetBlock(), st.GetBlock()) || b.GetHeight() != st.GetHeight() || b.GetState() != st.GetState() ||
		b.GetReason() != st.GetReason() {
		return ErrStatusOther
	}
	if !inWindow(b.GetRecordedAt(), a.SentAt, a.AnsweredAt) {
		return ErrStatusTime
	}
	return nil
}

// inWindow reports whether t lies within [sent − ReceiptSlack, answered + ReceiptSlack], saturating.
func inWindow(t, sent, answered uint64) bool {
	lo, hi := uint64(0), answered+ReceiptSlack
	if sent > ReceiptSlack {
		lo = sent - ReceiptSlack
	}
	if hi < answered {
		hi = math.MaxUint64
	}
	return t >= lo && t <= hi
}

// StateSigned reports whether a BlockState is the NSP's signed verdict: its receipt is present, valid and counts for
// it. A state without one is shown as unsigned and backs nothing.
func StateSigned(st *snp07v1.BlockState, versions []AnnouncedVersion, a *StatusAsked) error {
	r := st.GetReceipt()
	if r == nil {
		return fmt.Errorf("%w: no status receipt", ErrStatusOther)
	}
	if err := VerifyStatus(r, versions); err != nil {
		return err
	}
	return StatusNames(r, st, a)
}
