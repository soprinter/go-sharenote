package snp07

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"

	"github.com/flokiorg/go-flokicoin/crypto"
	"github.com/flokiorg/go-flokicoin/crypto/schnorr"
	"github.com/soprinter/go-sharenote/v2/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v2/types"
)

// ReceiptTag is the domain tag that opens a receipt's canonical encoding (SNP-07 §Receipts).
const ReceiptTag = "snp07-receipt-v1"

// MaxInstanceID is the longest ReceiptBody.instance_id, in bytes.
const MaxInstanceID = 64

// TemplateTag opens a template digest's input (SNP-07 §Receipts): TemplateDigest.
const TemplateTag = "snp07-template-v1"

// Receipt errors.
var (
	ErrReceiptShape = errors.New("snp07: receipt body has no canonical encoding (a field of the wrong size, a chain twice, an unknown field, a state or reason not of v1)")
	ErrReceiptSig   = errors.New("snp07: receipt signature does not verify under receipt_pubkey")
	ErrReceiptKey   = errors.New("snp07: no newest version at received_at of an announcer's service holding the receipt's group lists receipt_pubkey")
	ErrReceiptOther = errors.New("snp07: the receipt names another submission")
	ErrReceiptTime  = errors.New("snp07: the receipt's received_at lies outside the client's send-to-answer window")
	// ErrReceiptVersion is a receipt whose tag names an encoding this reader does not know (unknown-version): a
	// receipt of a newer version, neither valid nor forged to this reader.
	ErrReceiptVersion = errors.New("snp07: receipt signed under an encoding tag this reader does not know (unknown-version)")
	ErrFalseRefusal   = errors.New("snp07: the receipt signs a refusal the client's own check of its submission does not reproduce")
)

// ReceiptSlack is how far a receipt's received_at may lie outside the client's own send-to-answer window, in ms,
// after its clock offset (SNP-07 §Receipts, counts for a submission).
const ReceiptSlack = 2000

// ReceiptBytes returns a receipt body's canonical encoding: the domain tag, then each field in number order —
// strings and template_id as u16 length + bytes, keys and digests (template_digest and submission_digest included)
// as 32 bytes, integers
// as big-endian u64, chains as a u16 count then each chain, sorted by its chain bytes (SNP-07 §Receipts). A body
// without one (a field of the wrong size or too long, a chain twice) gives ErrReceiptShape.
//
// The body never gains a field under ReceiptTag: one carrying an unknown field, at any depth, has no v1 encoding and
// is refused (SNP-07 §Receipts), and so is a chain whose state is not a v1 State (0–6) or whose reason is neither
// empty nor a v1 reason code (P3F5-9): a value a feature adds comes under a new tag, never inside a v1 receipt. A
// chain's state is its enum number as an int32 sign-extended to 64 bits.
func ReceiptBytes(b *snp07v1.ReceiptBody) ([]byte, error) {
	if b == nil || len(b.ProtoReflect().GetUnknown()) > 0 {
		return nil, ErrReceiptShape
	}
	for _, c := range b.GetChains() {
		if c == nil || len(c.ProtoReflect().GetUnknown()) > 0 || !v1State(c.GetState()) || !receiptV1Reason(c.GetReason()) {
			return nil, ErrReceiptShape
		}
	}
	out := make([]byte, 0, 256)
	out = append(out, ReceiptTag...)
	var err error
	str := func(s []byte) {
		if len(s) > math.MaxUint16 {
			err = ErrReceiptShape
			return
		}
		out = binary.BigEndian.AppendUint16(out, uint16(len(s)))
		out = append(out, s...)
	}
	fixed := func(s []byte) {
		if len(s) != 32 {
			err = ErrReceiptShape
			return
		}
		out = append(out, s...)
	}
	if len(b.GetInstanceId()) > MaxInstanceID {
		return nil, ErrReceiptShape
	}
	str([]byte(b.GetInstanceId()))
	fixed(b.GetReceiptPubkey())
	fixed(b.GetAnnouncer())
	str([]byte(b.GetGroup()))
	fixed(b.GetSubmitter())
	str(b.GetTemplateId())
	fixed(b.GetTokenDigest())
	out = binary.BigEndian.AppendUint64(out, b.GetReceivedAt())
	chains := slices.Clone(b.GetChains())
	slices.SortFunc(chains, func(x, y *snp07v1.ChainResult) int { return bytes.Compare([]byte(x.GetChain()), []byte(y.GetChain())) })
	if len(chains) > math.MaxUint16 {
		return nil, ErrReceiptShape
	}
	out = binary.BigEndian.AppendUint16(out, uint16(len(chains)))
	for i, c := range chains {
		if i > 0 && chains[i-1].GetChain() == c.GetChain() {
			return nil, ErrReceiptShape
		}
		str([]byte(c.GetChain()))
		fixed(c.GetBlock())
		out = binary.BigEndian.AppendUint64(out, c.GetHeight())
		out = binary.BigEndian.AppendUint64(out, uint64(c.GetState()))
		str([]byte(c.GetReason()))
		var d uint64
		if c.GetDelivered() {
			d = 1
		}
		out = binary.BigEndian.AppendUint64(out, d)
		out = binary.BigEndian.AppendUint64(out, c.GetTipHeight())
	}
	out = binary.BigEndian.AppendUint64(out, b.GetJournalSeq())
	fixed(b.GetTemplateDigest())
	fixed(b.GetSubmissionDigest())
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ReceiptDigest is SHA-256 of ReceiptBytes: what sig signs.
func ReceiptDigest(b *snp07v1.ReceiptBody) ([32]byte, error) {
	enc, err := ReceiptBytes(b)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(enc), nil
}

// ReceiptSigner signs receipts with one receipt key, its x-only public key derived once: the NSP's hot path (≤ 100 µs
// per receipt, P3R1-LAT-02). It signs with BIP-340 without re-verifying its own signature (schnorr.FastSign): the
// key is the NSP's own, and the reader verifies every receipt anyway.
type ReceiptSigner struct {
	sk  *crypto.PrivateKey
	pub [32]byte
}

// NewReceiptSigner returns a signer for the receipt key sk.
func NewReceiptSigner(sk *crypto.PrivateKey) *ReceiptSigner {
	s := &ReceiptSigner{sk: sk}
	copy(s.pub[:], schnorr.SerializePubKey(sk.PubKey()))
	return s
}

// PubKey is the signer's x-only key: what ReceiptBody.receipt_pubkey carries.
func (s *ReceiptSigner) PubKey() [32]byte { return s.pub }

// Sign signs body (BIP-340 over ReceiptDigest); body.receipt_pubkey must be the signer's key.
func (s *ReceiptSigner) Sign(body *snp07v1.ReceiptBody) (*snp07v1.SubmitReceipt, error) {
	if !bytes.Equal(body.GetReceiptPubkey(), s.pub[:]) {
		return nil, fmt.Errorf("%w: receipt_pubkey is not the signing key's", ErrReceiptShape)
	}
	d, err := ReceiptDigest(body)
	if err != nil {
		return nil, err
	}
	sig, err := schnorr.Sign(s.sk, d[:], schnorr.FastSign())
	if err != nil {
		return nil, err
	}
	return &snp07v1.SubmitReceipt{Body: body, Sig: sig.Serialize()}, nil
}

// SignReceipt signs body with the receipt key sk: NewReceiptSigner(sk).Sign(body), for a single receipt.
func SignReceipt(body *snp07v1.ReceiptBody, sk *crypto.PrivateKey) (*snp07v1.SubmitReceipt, error) {
	return NewReceiptSigner(sk).Sign(body)
}

// AnnouncedVersion is one kind:31725 version of an NSP's terms as a receipt reader needs it: its author (the
// announcer), its service (d), its event id, its signed created_at (unix seconds), the ids of its groups and every
// Endpoint.receipt_pubkey it lists. A reader lists the versions it holds, those of ChainInfo with_events, and relays.
type AnnouncedVersion struct {
	Announcer   [32]byte
	Service     string
	ID          string
	CreatedAt   uint64
	Groups      []string
	ReceiptKeys [][32]byte
}

// newer reports whether a is newer than b in the version order (created_at, then the lower event id).
func (a *AnnouncedVersion) newer(b *AnnouncedVersion) bool {
	return a.CreatedAt > b.CreatedAt || (a.CreatedAt == b.CreatedAt && a.ID < b.ID)
}

// ReceiptKeyListed reports whether receipt key k counts for a receipt of announcer's group at receivedAt (unix ms):
// for some service of the announcer, the newest of its versions created at or before receivedAt (created_at × 1000
// ≤ receivedAt) holds group and lists k. A key an announcer dropped in a later version stops counting for receipts
// dated after that version (P3F-2) — whatever its other services list (P3R2-ATT-10).
func ReceiptKeyListed(versions []AnnouncedVersion, announcer [32]byte, group string, k [32]byte, receivedAt uint64) bool {
	newest := map[string]*AnnouncedVersion{}
	for i := range versions {
		v := &versions[i]
		if v.Announcer != announcer || v.CreatedAt > receivedAt/1000 {
			continue
		}
		if n, ok := newest[v.Service]; !ok || v.newer(n) {
			newest[v.Service] = v
		}
	}
	for _, v := range newest {
		if slices.Contains(v.Groups, group) && slices.Contains(v.ReceiptKeys, k) {
			return true
		}
	}
	return false
}

// VerifyReceipt checks that a receipt is valid (SNP-07 §Receipts): its tag is "" or snp07-receipt-v1 (any other tag is
// a newer encoding this reader does not know: ErrReceiptVersion, checked first), the body has its canonical encoding, the key is
// listed (ReceiptKeyListed — checked first, it costs no signature check) and sig verifies under receipt_pubkey over
// the canonical encoding.
func VerifyReceipt(r *snp07v1.SubmitReceipt, versions []AnnouncedVersion) error {
	if t := r.GetTag(); t != "" && t != ReceiptTag {
		return ErrReceiptVersion
	}
	b := r.GetBody()
	d, err := ReceiptDigest(b)
	if err != nil {
		return err
	}
	var an, rk [32]byte
	copy(an[:], b.GetAnnouncer())
	copy(rk[:], b.GetReceiptPubkey())
	if !ReceiptKeyListed(versions, an, b.GetGroup(), rk, b.GetReceivedAt()) {
		return ErrReceiptKey
	}
	pk, err := schnorr.ParsePubKey(b.GetReceiptPubkey())
	if err != nil {
		return ErrReceiptSig
	}
	sig, err := schnorr.ParseSignature(r.GetSig())
	if err != nil || !sig.Verify(d[:], pk) {
		return ErrReceiptSig
	}
	return nil
}

// Submitted is what a client sent in one SubmitBlock: the client key that signed the call, the announcer (the author
// of the version the submission names) and the group, the template id, its digest (TemplateDigest) and token, and
// the client's own run of the NSP's check on it (OwnCheck) — every chain the header clears with its block hash,
// height and reason, and the refusal code it gives ("" none) — and when it sent the call and got the answer, unix ms
// on the NSP's clock (local time + the endpoint's clock offset, SNP-07 §Auth). SubmissionDigest is SHA-256 of the
// bytes the client sent (SubmissionDigestOf; SubmissionDigest for a client that sends the deterministic encoding):
// the client keeps those bytes, a block report's false-refusal claim carries them. ReceiptPubkey is the
// receipt_pubkey the version lists for the endpoint called (SNP-03 Endpoint.receipt_pubkey, P3F7-7): a receipt
// signed with any other key — another endpoint's of the same version included — counts as missing.
type Submitted struct {
	ReceiptPubkey    [32]byte
	Submitter        [32]byte
	Announcer        [32]byte
	Group            string
	TemplateID       []byte
	TemplateDigest   [32]byte
	SubmissionDigest [32]byte
	Token            []byte
	Blocks           []ChainBlock
	Refusal          string
	SentAt           uint64
	AnsweredAt       uint64
}

// ReceiptNames checks that a receipt counts for a submission (SNP-07 §Receipts): its receipt_pubkey is the called
// endpoint's (P3F7-7), its submitter is the client key that sent it, announcer and group are the submission's, template_id, template_digest, token_digest and
// submission_digest match it,
// its chains are exactly the chains the header clears, each with its block hash and the template's height for that
// chain, a tip_height of at least that height − 1, and received_at lies in [SentAt − 2 s, AnsweredAt + 2 s]. A
// receipt for another submission counts as missing (ErrReceiptOther, ErrReceiptTime).
//
// Last, the signed reasons against the client's own check (P3F2-4): a chain answered with a refusal reason
// (block-malformed, coinbase-mismatch, aux-root-mismatch) the client's check does not give is a false refusal —
// ErrFalseRefusal: the receipt names the submission and is evidence (it backs a false-refusal claim), but the
// submission is unanswered (the resubmit rule).
func ReceiptNames(r *snp07v1.SubmitReceipt, s *Submitted) error {
	b := r.GetBody()
	td := sha256.Sum256(s.Token)
	if !bytes.Equal(b.GetReceiptPubkey(), s.ReceiptPubkey[:]) ||
		!bytes.Equal(b.GetSubmitter(), s.Submitter[:]) || !bytes.Equal(b.GetAnnouncer(), s.Announcer[:]) ||
		b.GetGroup() != s.Group || !bytes.Equal(b.GetTemplateId(), s.TemplateID) ||
		!bytes.Equal(b.GetTemplateDigest(), s.TemplateDigest[:]) || !bytes.Equal(b.GetSubmissionDigest(), s.SubmissionDigest[:]) ||
		!bytes.Equal(b.GetTokenDigest(), td[:]) || len(b.GetChains()) != len(s.Blocks) {
		return ErrReceiptOther
	}
	want := make(map[types.ChainID]*ChainBlock, len(s.Blocks))
	for i := range s.Blocks {
		want[s.Blocks[i].Chain] = &s.Blocks[i]
	}
	falseRefusal := false
	for _, c := range b.GetChains() {
		w, ok := want[types.ChainID(c.GetChain())]
		if !ok || !bytes.Equal(c.GetBlock(), w.Block[:]) || c.GetHeight() != w.Height ||
			(w.Height > 0 && c.GetTipHeight() < w.Height-1) {
			return ErrReceiptOther
		}
		delete(want, types.ChainID(c.GetChain()))
		if RefusalReason(c.GetReason()) && c.GetReason() != s.Refusal && c.GetReason() != w.Reason {
			falseRefusal = true
		}
	}
	lo, hi := uint64(0), s.AnsweredAt+ReceiptSlack
	if s.SentAt > ReceiptSlack {
		lo = s.SentAt - ReceiptSlack
	}
	if hi < s.AnsweredAt {
		hi = math.MaxUint64
	}
	if at := b.GetReceivedAt(); at < lo || at > hi {
		return ErrReceiptTime
	}
	if falseRefusal {
		return ErrFalseRefusal
	}
	return nil
}

// AnswerCounts reports whether a SubmitBlock answer settles the submission for the resubmit rule's receipt part: its
// receipt is present, valid and names the submission.
func AnswerCounts(r *snp07v1.SubmitReceipt, versions []AnnouncedVersion, s *Submitted) error {
	if r == nil {
		return fmt.Errorf("%w: no receipt", ErrReceiptOther)
	}
	if err := VerifyReceipt(r, versions); err != nil {
		return err
	}
	return ReceiptNames(r, s)
}

// v1State reports whether st is a State value of snp07-receipt-v1: STATE_UNSPECIFIED … STATE_ORPHANED (0–6).
func v1State(st snp07v1.State) bool {
	return st >= 0 && st <= 6 // the v1 States, frozen: STATE_UNSPECIFIED (0) … STATE_ORPHANED (6) (P3F6-7)
}
