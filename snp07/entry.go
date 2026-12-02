package snp07

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
	"sync"

	"github.com/soprinter/go-sharenote/v2/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v2/types/typesv1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// The state digest's hot path (P3R1-LAT-05): Prepaid's canonical protobuf written field by field in number order
// with protowire — no reflection walk, no re-sort — byte for byte what Canonical gives (pinned by the digest vectors
// and by a fuzz test against Canonical). Prepaid is frozen under EntryTag (SNP-07 §State digest): a new field is a
// new tag, so this schema-specific writer never falls behind the message.

var scratch = sync.Pool{New: func() any { b := make([]byte, 0, 512); return &b }}

// AppendPrepaidCanonical appends p's canonical protobuf to dst; ok is false when p (or a message inside it) carries
// an unknown field, which has no canonical form.
func AppendPrepaidCanonical(dst []byte, p *snp07v1.Prepaid) ([]byte, bool) {
	if p == nil {
		return dst, true
	}
	if unknown(p) {
		return dst, false
	}
	dst = appendString(dst, 1, p.GetAnnouncement())
	dst = appendUint(dst, 2, p.GetPaidUntil())
	if n := p.GetNext(); n != nil {
		if unknown(n) {
			return dst, false
		}
		dst = appendMsg(dst, 3, func(b []byte) []byte {
			b = appendString(b, 1, n.GetAnnouncement())
			return appendUint(b, 2, n.GetFrom())
		})
	}
	dst = appendUint(dst, 4, p.GetGraceUntil())
	dst = appendUint(dst, 5, p.GetCreditSeq())
	for _, c := range p.GetCredits() {
		var ok bool
		if dst, ok = appendCredit(dst, c); !ok {
			return dst, false
		}
	}
	for _, h := range p.GetHeld() {
		var ok bool
		if dst, ok = appendHeld(dst, h); !ok {
			return dst, false
		}
	}
	return appendUint(dst, 8, p.GetCarry()), true
}

func appendCredit(dst []byte, c *snp07v1.CreditEntry) ([]byte, bool) {
	if unknown(c) {
		return dst, false
	}
	ok := true
	dst = appendMsg(dst, 6, func(b []byte) []byte {
		b = appendUint(b, 1, c.GetCreditSeq())
		switch s := c.GetSource().(type) {
		case *snp07v1.CreditEntry_Zap:
			if z := s.Zap; z != nil {
				ok = ok && !unknown(z)
				b = appendMsg(b, 2, func(b []byte) []byte { return appendBytes(b, 1, z.GetPaymentHash()) })
			}
		case *snp07v1.CreditEntry_Manual:
			if m := s.Manual; m != nil {
				ok = ok && !unknown(m)
				b = appendMsg(b, 3, func(b []byte) []byte {
					b = appendString(b, 1, m.GetReason())
					return appendBytes(b, 2, m.GetPaymentHash())
				})
			}
		case *snp07v1.CreditEntry_Adjustment:
			if a := s.Adjustment; a != nil {
				ok = ok && !unknown(a)
				b = appendMsg(b, 4, func(b []byte) []byte {
					b = appendString(b, 1, a.GetAdjustId())
					b = appendString(b, 2, a.GetReason())
					b = appendString(b, 3, a.GetEvent())
					return appendBytes(b, 4, a.GetBody())
				})
			}
		}
		b = appendUint(b, 5, c.GetSettledAt())
		if v := c.GetSeconds(); v != 0 {
			b = protowire.AppendTag(b, 6, protowire.VarintType)
			b = protowire.AppendVarint(b, protowire.EncodeZigZag(v))
		}
		return appendUint(b, 7, c.GetUncreditedMsat())
	})
	return dst, ok
}

func appendHeld(dst []byte, h *snp07v1.HeldPayment) ([]byte, bool) {
	if unknown(h) {
		return dst, false
	}
	ok := true
	dst = appendMsg(dst, 7, func(b []byte) []byte {
		b = appendBytes(b, 1, h.GetPaymentHash())
		if a := h.GetAmount(); a != nil {
			ok = ok && !unknown(a)
			b = appendMsg(b, 2, func(b []byte) []byte { return appendAmount(b, a) })
		}
		if r := h.GetReason(); r != 0 {
			b = protowire.AppendTag(b, 3, protowire.VarintType)
			b = protowire.AppendVarint(b, uint64(int64(r)))
		}
		b = appendUint(b, 4, h.GetHeldAt())
		b = appendUint(b, 5, h.GetSettledAt())
		b = appendString(b, 6, h.GetSupersededBy())
		b = appendUint(b, 7, h.GetSupersededEffectiveAt())
		return appendUint(b, 8, h.GetCapSeconds())
	})
	return dst, ok
}

func appendAmount(b []byte, a *typesv1.Amount) []byte {
	if u := a.GetUnit(); u != 0 {
		b = protowire.AppendTag(b, 1, protowire.VarintType)
		b = protowire.AppendVarint(b, uint64(int64(u)))
	}
	b = appendString(b, 2, a.GetChain())
	return appendString(b, 3, a.GetValue())
}

func unknown(m interface{ ProtoReflect() protoreflect.Message }) bool {
	return len(m.ProtoReflect().GetUnknown()) > 0
}

func appendUint(b []byte, n protowire.Number, v uint64) []byte {
	if v == 0 {
		return b
	}
	return protowire.AppendVarint(protowire.AppendTag(b, n, protowire.VarintType), v)
}

func appendString(b []byte, n protowire.Number, s string) []byte {
	if s == "" {
		return b
	}
	return protowire.AppendString(protowire.AppendTag(b, n, protowire.BytesType), s)
}

func appendBytes(b []byte, n protowire.Number, v []byte) []byte {
	if len(v) == 0 {
		return b
	}
	return protowire.AppendBytes(protowire.AppendTag(b, n, protowire.BytesType), v)
}

// appendMsg appends field n holding the message body writes (a set message field is written even when empty, as
// the deterministic encoder does).
func appendMsg(b []byte, n protowire.Number, body func([]byte) []byte) []byte {
	sp := scratch.Get().(*[]byte)
	inner := body((*sp)[:0])
	b = protowire.AppendBytes(protowire.AppendTag(b, n, protowire.BytesType), inner)
	*sp = inner
	scratch.Put(sp)
	return b
}

// EntryHasher computes EntryHashes with one reused buffer: hashing 10⁴ entries of a billing push costs no allocation
// per entry. It is not safe for concurrent use; use one per goroutine.
type EntryHasher struct{ buf []byte }

// Hash is EntryHash(key, group, p).
func (e *EntryHasher) Hash(key [32]byte, group string, p *snp07v1.Prepaid) ([32]byte, error) {
	if len(group) > math.MaxUint16 {
		return [32]byte{}, ErrAdjustBody
	}
	b := append(e.buf[:0], EntryTag...)
	b = append(b, key[:]...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(group)))
	b = append(b, group...)
	b, ok := AppendPrepaidCanonical(b, p)
	e.buf = b
	if !ok {
		return [32]byte{}, ErrAdjustBody
	}
	return sha256.Sum256(b), nil
}
