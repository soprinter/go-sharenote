package snp07

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip98"
	"github.com/soprinter/go-sharenote/v2/internal/evt"
	"github.com/soprinter/go-sharenote/v2/snp07/snp07v1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// AdjustURLPrefix opens an adjustment event's u tag: u = AdjustURLPrefix + the announcer's pubkey, 64 hex.
const AdjustURLPrefix = "snp07-adjust:"

// Adjustment errors.
var (
	ErrAdjustBody   = errors.New("snp07: adjustment body not canonical (unknown fields, or a Prepaid with more than announcement, paid_until and next)")
	ErrAdjustEvent  = errors.New("snp07: adjustment event not a valid kind:27235 over the body")
	ErrAdjustSigner = errors.New("snp07: adjustment signed by a key that is neither an operator key nor the announcer")
	ErrAdjustDelta  = errors.New("snp07: adjustment body's seconds is not paid_until − previous_paid_until, or its sign does not fit its reason")
	// ErrAdjustCounterpart: a transfer body without a 32-byte counterpart other than its own key, or a decrease body
	// with one (V1-XFER).
	ErrAdjustCounterpart = errors.New("snp07: adjustment body's counterpart does not fit its reason (a transfer names the other key, a decrease none)")
)

// Canonical returns m's canonical protobuf: every field in number order at every depth (a oneof case at its own
// number, which Go's deterministic encoder does not do), defaults omitted, repeated fields in their order, packed
// scalars packed. It refuses a message carrying unknown fields (at any depth), which have no canonical form.
func Canonical(m proto.Message) ([]byte, error) {
	if hasUnknown(m.ProtoReflect()) {
		return nil, ErrAdjustBody
	}
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		return nil, err
	}
	return sortFields(b, m.ProtoReflect().Descriptor())
}

type wireField struct {
	num protowire.Number
	raw []byte // tag and value
}

// sortFields reorders an encoding's fields by number (stably) and recurses into message fields.
func sortFields(b []byte, md protoreflect.MessageDescriptor) ([]byte, error) {
	var fs []wireField
	for len(b) > 0 {
		n, t, l := protowire.ConsumeTag(b)
		if l < 0 {
			return nil, ErrAdjustBody
		}
		m := protowire.ConsumeFieldValue(n, t, b[l:])
		if m < 0 {
			return nil, ErrAdjustBody
		}
		raw := b[:l+m]
		if fd := md.Fields().ByNumber(n); fd != nil && fd.Message() != nil && t == protowire.BytesType && !fd.IsMap() {
			v, _ := protowire.ConsumeBytes(b[l:])
			inner, err := sortFields(v, fd.Message())
			if err != nil {
				return nil, err
			}
			raw = protowire.AppendBytes(protowire.AppendTag(nil, n, t), inner)
		}
		fs = append(fs, wireField{n, raw})
		b = b[l+m:]
	}
	slices.SortStableFunc(fs, func(x, y wireField) int { return int(x.num) - int(y.num) })
	var out []byte
	for _, f := range fs {
		out = append(out, f.raw...)
	}
	return out, nil
}

// AdjustmentBytes returns the canonical AdjustmentBody an adjustment event signs. Its Prepaid carries only
// announcement, paid_until and next; previous_paid_until is the paid_until the adjustment was computed on and
// seconds the signed change, paid_until − previous_paid_until — negative for a decrease, non-zero for a transfer
// (each side of it) — so the body proves by how much the time moved, not only where it ended (P3R1-AUD-10).
func AdjustmentBytes(b *snp07v1.AdjustmentBody) ([]byte, error) {
	p := b.GetPrepaid()
	if p == nil || p.GetGraceUntil() != 0 || p.GetCreditSeq() != 0 || len(p.GetCredits()) != 0 ||
		len(p.GetHeld()) != 0 || p.GetCarry() != 0 {
		return nil, ErrAdjustBody
	}
	if !deltaFits(p.GetPaidUntil(), b.GetPreviousPaidUntil(), b.GetSeconds(), b.GetReason()) {
		return nil, fmt.Errorf("%w: %w", ErrAdjustBody, ErrAdjustDelta)
	}
	if !counterpartFits(b) {
		return nil, fmt.Errorf("%w: %w", ErrAdjustBody, ErrAdjustCounterpart)
	}
	return Canonical(b)
}

// deltaFits reports whether seconds = until − prev exactly (on integers, no wrap) and its sign fits reason, one of
// the closed set decrease | transfer.
func deltaFits(until, prev uint64, seconds int64, reason string) bool {
	var d int64
	switch {
	case until >= prev && until-prev <= math.MaxInt64:
		d = int64(until - prev)
	case until < prev && prev-until <= 1<<63:
		d = -int64(prev-until-1) - 1
	default:
		return false
	}
	if d != seconds {
		return false
	}
	switch reason {
	case "decrease":
		return seconds < 0
	case "transfer":
		return seconds != 0
	}
	return false // a reason outside the closed set {decrease, transfer} has no canonical form (P3R2-AUD-07)
}

// counterpartFits reports whether b's counterpart fits its reason: a transfer names the other side's key (32 bytes,
// not b's own key), a decrease names none.
func counterpartFits(b *snp07v1.AdjustmentBody) bool {
	c := b.GetCounterpart()
	if b.GetReason() == "transfer" {
		return len(c) == 32 && string(c) != string(b.GetKey())
	}
	return len(c) == 0
}

// NewAdjustmentEvent returns the unsigned kind:27235 event of an adjustment: u = snp07-adjust:<announcer>, method
// POST, payload = SHA-256 of the canonical body. An operator key or the announcer signs it.
func NewAdjustmentEvent(body []byte, announcer string, createdAt time.Time) *nip01.Event {
	return nip98.NewEvent(nip98.Request{URL: AdjustURLPrefix + announcer, Method: "POST", Body: body}, createdAt)
}

// VerifyAdjustment checks an adjustment event over body (SNP-07 §Crediting) and returns the decoded body: a
// kind:27235 signed as SNP-01 reads it (evt.CheckSigned: id, pubkey and sig in lowercase hex — a re-cased sig is no
// adjustment, P3F11-2 —, created_at at most 2^53 − 1) whose u is snp07-adjust:<announcer>, method POST and one payload equal to SHA-256 of body, body its
// canonical encoding, and the signer the announcer or one of operators. Its created_at is not windowed: an
// adjustment is self-contained, not bound to a call.
func VerifyAdjustment(ev *nip01.Event, body []byte, announcer string, operators []string) (*snp07v1.AdjustmentBody, error) {
	if ev.Kind != nip98.KindHTTPAuth || evt.CheckSigned(ev) != nil {
		return nil, ErrAdjustEvent
	}
	var u, method, payload []string
	for _, t := range ev.Tags {
		if len(t) < 2 {
			continue
		}
		switch t[0] {
		case "u":
			u = append(u, t[1])
		case "method":
			method = append(method, t[1])
		case "payload":
			payload = append(payload, t[1])
		}
	}
	sum := sha256.Sum256(body)
	if len(u) != 1 || u[0] != AdjustURLPrefix+announcer || len(method) != 1 || method[0] != "POST" ||
		len(payload) != 1 || payload[0] != hex.EncodeToString(sum[:]) {
		return nil, ErrAdjustEvent
	}
	if ev.PubKey != announcer && !slices.Contains(operators, ev.PubKey) {
		return nil, ErrAdjustSigner
	}
	var b snp07v1.AdjustmentBody
	if err := proto.Unmarshal(body, &b); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAdjustBody, err)
	}
	again, err := AdjustmentBytes(&b)
	if err != nil || string(again) != string(body) {
		return nil, ErrAdjustBody
	}
	return &b, nil
}

// AdjustVerdict is what an NSP does with an adjustment carried in a sync entry.
type AdjustVerdict string

// The adjustment verdicts.
const (
	AdjustApplies  AdjustVerdict = "applies"  // apply the entry, lower values included
	AdjustIgnored  AdjustVerdict = "ignored"  // an older adjustment: ignored silently, never re-checked
	AdjustMismatch AdjustVerdict = "mismatch" // adjustment-mismatch: that entry alone is refused
)

// folded returns the versions of p in folded form at now: a next with from ≤ now + ClockMargin counts as the
// announcement. It returns (announcement, last).
func folded(p *snp07v1.Prepaid, now uint64) (string, string) {
	ann, last := p.GetAnnouncement(), p.GetAnnouncement()
	if n := p.GetNext(); n != nil {
		last = n.GetAnnouncement()
		if n.GetFrom() <= now || n.GetFrom()-now <= ClockMargin {
			ann = last
		}
	}
	return ann, last
}

// CheckAdjustment decides an adjustment (already verified) carried by a sync entry (plan §6.10 step 3): it applies
// only when its credit_seq is above the one the NSP holds for (key, group), else it is ignored; and an entry below
// the body — paid_until lower, a version (folded form) older, or credit_seq not above the body's — is a mismatch.
// order compares version ids (negative when a is older).
func CheckAdjustment(heldCreditSeq uint64, entry *snp07v1.Prepaid, body *snp07v1.AdjustmentBody, now uint64, order func(a, b string) int) AdjustVerdict {
	if body.GetCreditSeq() <= heldCreditSeq {
		return AdjustIgnored
	}
	bp := body.GetPrepaid()
	eAnn, eLast := folded(entry, now)
	bAnn, bLast := folded(bp, now)
	if entry.GetPaidUntil() < bp.GetPaidUntil() || order(eAnn, bAnn) < 0 || order(eLast, bLast) < 0 ||
		entry.GetCreditSeq() <= body.GetCreditSeq() {
		return AdjustMismatch
	}
	return AdjustApplies
}

// AdjustmentCreditSeq is the credit_seq an adjustment body takes: the held value + 2^16.
func AdjustmentCreditSeq(held uint64) (uint64, bool) {
	if held > math.MaxUint64-AdjustmentHeadroom {
		return 0, false
	}
	return held + AdjustmentHeadroom, true
}

// IsFold reports whether entry is the fold of held at now: held's next (from ≤ now + 60 s) became the announcement,
// next cleared, paid_until and credit_seq unchanged — accepted at equal credit_seq (plan §6.10 step 3).
func IsFold(held, entry *snp07v1.Prepaid, now uint64) bool {
	n := held.GetNext()
	return n != nil && (n.GetFrom() <= now || n.GetFrom()-now <= ClockMargin) && entry.GetNext() == nil &&
		entry.GetAnnouncement() == n.GetAnnouncement() && entry.GetPaidUntil() == held.GetPaidUntil() &&
		entry.GetCreditSeq() == held.GetCreditSeq()
}

// ---------------------------------------------------------------------------------------------------- state digest

// EntryTag opens the canonical encoding of a billing entry hashed into the state digest.
const EntryTag = "snp07-entry-v1"

// EntryHash is SHA-256 of a live billing entry's canonical encoding: EntryTag, the 32-byte client key, the group as
// u16 length + bytes, then the entitlement's canonical protobuf (AppendPrepaidCanonical). For many entries use an
// EntryHasher, which reuses its buffer.
func EntryHash(key [32]byte, group string, p *snp07v1.Prepaid) ([32]byte, error) {
	var h EntryHasher
	return h.Hash(key, group, p)
}

// StateDigest is the billing state digest: the sum mod 2^256 of EntryHash over every live entry, big-endian. It is
// incremental and order-independent — Add an entry's hash when it becomes live, Remove it when it changes or goes —
// a corruption check, not a security boundary.
type StateDigest [32]byte

// Add adds h mod 2^256.
func (d *StateDigest) Add(h [32]byte) {
	var c uint16
	for i := 31; i >= 0; i-- {
		s := uint16(d[i]) + uint16(h[i]) + c
		d[i], c = byte(s), s>>8
	}
}

// Remove subtracts h mod 2^256.
func (d *StateDigest) Remove(h [32]byte) {
	var b int16
	for i := 31; i >= 0; i-- {
		s := int16(d[i]) - int16(h[i]) - b
		b = 0
		if s < 0 {
			s += 256
			b = 1
		}
		d[i] = byte(s)
	}
}

// hasUnknown reports whether m or any message inside it carries unknown fields.
func hasUnknown(m protoreflect.Message) bool {
	if len(m.GetUnknown()) > 0 {
		return true
	}
	found := false
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case fd.IsList() && fd.Message() != nil:
			l := v.List()
			for i := 0; i < l.Len() && !found; i++ {
				found = hasUnknown(l.Get(i).Message())
			}
		case fd.IsMap():
			if fd.MapValue().Message() != nil {
				v.Map().Range(func(_ protoreflect.MapKey, mv protoreflect.Value) bool {
					found = hasUnknown(mv.Message())
					return !found
				})
			}
		case fd.Message() != nil:
			found = hasUnknown(v.Message())
		}
		return !found
	})
	return found
}
