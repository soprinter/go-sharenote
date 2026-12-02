// Package snp05test builds SNP-05 zap receipts for tests and the vector generator (P3F9-1): a kind:9735 signed by an
// LNURL server key over a real BOLT 11 invoice (nmilat's nip57/bolt11 writer), so ReadZapReceipt reads it end to end.
package snp05test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip57"
	"github.com/ohstr/nmilat/nip57/bolt11"
	"github.com/soprinter/go-sharenote/v2/internal/bech32"
	"github.com/soprinter/go-sharenote/v2/snp05"
)

// NodeKey is the Lightning node key that signs every invoice built here, unless a Receipt names another.
const NodeKey = 0x40de

// InvoiceTime is the timestamp of every invoice built here.
const InvoiceTime = 1700000000

// Receipt describes one zap receipt. Request is the signed zap request it carries; the zero value of every other
// field gives the receipt the payee's server publishes for it: the description the request's canonical
// serialization, an invoice for the request's amount on lnbc over that description's SHA-256, the receipt's p the
// request's p.
type Receipt struct {
	Request     nip01.Event
	ServerKey   uint64   // the secret key that signs the receipt
	PaymentHash [32]byte // the invoice's payment hash
	CreatedAt   uint64   // the receipt's created_at (the invoice's timestamp is InvoiceTime)
	// Edits: each "" or 0 keeps the server's own.
	Description string                      // the description tag ("": the canonical serialization)
	HashOf      string                      // the bytes the invoice's h field hashes ("": the description)
	AmountMsat  int64                       // the invoice's amount (0: the request's)
	NodeKey     uint64                      // the invoice's signer (0: NodeKey)
	Features    []uint16                    // the invoice's 9 field
	Bolt11      string                      // the bolt11 tag ("": the invoice built here)
	Tags        func([][]string) [][]string // a last edit of the receipt's tags, before it is signed
}

// SK is the 64-hex secret key of n.
func SK(n uint64) string { return fmt.Sprintf("%064x", n) }

// Invoice is the bolt11 the receipt carries.
func (r Receipt) Invoice() string {
	if r.Bolt11 != "" {
		return r.Bolt11
	}
	desc := r.description()
	hashed := desc
	if r.HashOf != "" {
		hashed = r.HashOf
	}
	h := sha256.Sum256([]byte(hashed))
	amount := r.AmountMsat
	if amount == 0 {
		z, err := snp05.ParseZapRequest(&r.Request)
		if err != nil || !z.AmountMsat.IsInt64() {
			panic(fmt.Sprintf("snp05test: the zap request does not read: %v", err))
		}
		amount = z.AmountMsat.Int64()
	}
	node := r.NodeKey
	if node == 0 {
		node = NodeKey
	}
	kb, _ := hex.DecodeString(SK(node))
	inv := &bolt11.Invoice{Prefix: "lnbc", AmountMsat: amount, Timestamp: time.Unix(InvoiceTime, 0), PaymentHash: r.PaymentHash,
		PaymentSecret: sha256.Sum256(r.PaymentHash[:]), DescriptionHash: &h, Features: r.Features}
	s, err := bolt11.Encode(inv, secp256k1.PrivKeyFromBytes(kb))
	if err != nil {
		panic(err)
	}
	return s
}

func (r Receipt) description() string {
	if r.Description != "" {
		return r.Description
	}
	b, err := snp05.CanonicalZapRequest(&r.Request)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// Event is the signed kind:9735.
func (r Receipt) Event() nip01.Event {
	p := ""
	for _, t := range r.Request.Tags {
		if len(t) > 1 && t[0] == "p" {
			p = t[1]
		}
	}
	tags := [][]string{{"p", p}}
	// NIP-57 Appendix E: the server copies the request's e into the receipt (P3F11-3: a reader checks the copy).
	for _, t := range r.Request.Tags {
		if len(t) > 1 && t[0] == "e" {
			tags = append(tags, []string{"e", t[1]})
		}
	}
	tags = append(tags, []string{"bolt11", r.Invoice()}, []string{"description", r.description()})
	if r.Tags != nil {
		tags = r.Tags(tags)
	}
	ev := nip01.Event{Kind: nip57.KindZapReceipt, CreatedAt: r.CreatedAt, Tags: tags}
	if err := ev.Sign(SK(r.ServerKey)); err != nil {
		panic(err)
	}
	return ev
}

// Field is one tagged field of a raw bolt11 (Raw): its type word (p = 1, h = 23, x = 6, …) and its data words.
type Field struct {
	Type byte
	Data []byte
}

// Words regroups bytes into 5-bit words, the last one zero-padded.
func Words(b []byte) []byte {
	var out []byte
	acc, bits := 0, 0
	for _, x := range b {
		acc = acc<<8 | int(x)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out = append(out, byte(acc>>bits&31))
		}
		acc &= 1<<bits - 1
	}
	if bits > 0 {
		out = append(out, byte(acc<<(5-bits)&31))
	}
	return out
}

// HashField is a 52-word field of type typ holding h (p: a payment hash, h: a description hash).
func HashField(typ byte, h [32]byte) Field { return Field{Type: typ, Data: Words(h[:])} }

// Timestamp is the 7 words of the timestamp InvoiceTime.
func Timestamp() []byte {
	var w []byte
	for i := 6; i >= 0; i-- {
		w = append(w, byte(uint64(InvoiceTime)>>(5*i)&31))
	}
	return w
}

// FieldWords is the words of fields: each its type, 2 length words and its data.
func FieldWords(fields ...Field) []byte {
	var w []byte
	for _, f := range fields {
		w = append(w, f.Type, byte(len(f.Data)>>5&31), byte(len(f.Data)&31))
		w = append(w, f.Data...)
	}
	return w
}

// Raw writes a bolt11 from its parts for the reader's grammar (SNP-05 §Settling, P3F10-2): hrp, the timestamp, the
// fields, 104 signature words (sig, or zeros when nil — a reader never checks it) and a bech32 checksum, bech32m when
// m. Nothing is validated: a test writes any invoice with it.
func Raw(hrp string, fields []Field, sig []byte, m bool) string {
	if sig == nil {
		sig = make([]byte, 104)
	}
	w := append(append(Timestamp(), FieldWords(fields...)...), sig...)
	return Encode(hrp, w, m)
}

// Encode writes data words under hrp with a bech32 checksum (bech32m when m): any data part, a broken one included.
func Encode(hrp string, words []byte, m bool) string {
	w := append(append([]byte{}, words...), bech32.Checksum(hrp, words, m)...)
	var sb strings.Builder
	sb.WriteString(hrp)
	sb.WriteByte('1')
	for _, v := range w {
		sb.WriteByte(bech32.Charset[v])
	}
	return sb.String()
}
