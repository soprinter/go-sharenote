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
	"github.com/soprinter/go-sharenote/v3/snp07/snp07v1"
)

// ReceiptTag is the domain tag that opens a receipt's canonical encoding (SNP-07 §Receipts).
const ReceiptTag = "snp07-receipt-v1"

// MaxInstanceID is the longest ReceiptBody.instance_id, in bytes.
const MaxInstanceID = 64

// Receipt errors.
var (
	ErrReceiptShape = errors.New("snp07: receipt body has no canonical encoding (a field of the wrong size, or a chain twice)")
	ErrReceiptSig   = errors.New("snp07: receipt signature does not verify under receipt_pubkey")
	ErrReceiptKey   = errors.New("snp07: no version of the announcer created at or before received_at lists receipt_pubkey")
	ErrReceiptOther = errors.New("snp07: the receipt names another submission")
)

// ReceiptBytes returns a receipt body's canonical encoding: the domain tag, then each field in number order —
// strings and template_id as u16 length + bytes, keys and digests as 32 bytes, integers as big-endian u64, chains
// as a u16 count then each chain, sorted by its chain bytes (SNP-07 §Receipts). A body without one (a field of the
// wrong size or too long, a chain twice) gives ErrReceiptShape.
func ReceiptBytes(b *snp07v1.ReceiptBody) ([]byte, error) {
	if b == nil {
		return nil, ErrReceiptShape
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
	}
	out = binary.BigEndian.AppendUint64(out, b.GetJournalSeq())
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

// SignReceipt signs body with the receipt key sk (BIP-340 over ReceiptDigest). body.receipt_pubkey must be sk's
// x-only key.
func SignReceipt(body *snp07v1.ReceiptBody, sk *crypto.PrivateKey) (*snp07v1.SubmitReceipt, error) {
	if !bytes.Equal(body.GetReceiptPubkey(), schnorr.SerializePubKey(sk.PubKey())) {
		return nil, fmt.Errorf("%w: receipt_pubkey is not the signing key's", ErrReceiptShape)
	}
	d, err := ReceiptDigest(body)
	if err != nil {
		return nil, err
	}
	sig, err := schnorr.Sign(sk, d[:])
	if err != nil {
		return nil, err
	}
	return &snp07v1.SubmitReceipt{Body: body, Sig: sig.Serialize()}, nil
}

// AnnouncedKey is one receipt key a version of an NSP's terms lists: the version's author (the announcer), its
// signed created_at (unix seconds) and an Endpoint.receipt_pubkey in it. A reader lists one per (version, endpoint)
// of the kind:31725 versions it holds, those of ChainInfo with_events, and relays.
type AnnouncedKey struct {
	Announcer     [32]byte
	CreatedAt     uint64
	ReceiptPubkey [32]byte
}

// VerifyReceipt checks that a receipt is valid (SNP-07 §Receipts): sig verifies under receipt_pubkey over the
// canonical encoding, and some version signed by the body's announcer with created_at × 1000 ≤ received_at lists
// receipt_pubkey (any group, any endpoint).
func VerifyReceipt(r *snp07v1.SubmitReceipt, keys []AnnouncedKey) error {
	b := r.GetBody()
	d, err := ReceiptDigest(b)
	if err != nil {
		return err
	}
	pk, err := schnorr.ParsePubKey(b.GetReceiptPubkey())
	if err != nil {
		return ErrReceiptSig
	}
	sig, err := schnorr.ParseSignature(r.GetSig())
	if err != nil || !sig.Verify(d[:], pk) {
		return ErrReceiptSig
	}
	for _, k := range keys {
		if bytes.Equal(k.Announcer[:], b.GetAnnouncer()) && bytes.Equal(k.ReceiptPubkey[:], b.GetReceiptPubkey()) &&
			k.CreatedAt <= b.GetReceivedAt()/1000 {
			return nil
		}
	}
	return ErrReceiptKey
}

// Submitted is what a client sent in one SubmitBlock: the client key that signed the call, the template id and
// token, and the block hash of every chain the header clears.
type Submitted struct {
	Submitter  [32]byte
	TemplateID []byte
	Token      []byte
	Blocks     []ChainBlock
}

// ReceiptNames checks that a receipt counts for a submission (SNP-07 §Receipts): its submitter is the client key
// that sent it, template_id and token_digest match it, and its chains are exactly the chains the header clears, each
// with its block hash. A receipt for another submission counts as missing (ErrReceiptOther).
func ReceiptNames(r *snp07v1.SubmitReceipt, s *Submitted) error {
	b := r.GetBody()
	td := sha256.Sum256(s.Token)
	if !bytes.Equal(b.GetSubmitter(), s.Submitter[:]) || !bytes.Equal(b.GetTemplateId(), s.TemplateID) ||
		!bytes.Equal(b.GetTokenDigest(), td[:]) || len(b.GetChains()) != len(s.Blocks) {
		return ErrReceiptOther
	}
	for _, want := range s.Blocks {
		found := false
		for _, c := range b.GetChains() {
			if c.GetChain() == string(want.Chain) && bytes.Equal(c.GetBlock(), want.Block[:]) {
				found = true
				break
			}
		}
		if !found {
			return ErrReceiptOther
		}
	}
	return nil
}

// AnswerCounts reports whether a SubmitBlock answer settles the submission for the resubmit rule's receipt part: its
// receipt is present, valid and names the submission.
func AnswerCounts(r *snp07v1.SubmitReceipt, keys []AnnouncedKey, s *Submitted) error {
	if r == nil {
		return fmt.Errorf("%w: no receipt", ErrReceiptOther)
	}
	if err := VerifyReceipt(r, keys); err != nil {
		return err
	}
	return ReceiptNames(r, s)
}
