// Package snp05test builds SNP-05 zap receipts for tests and the vector generator (P3F9-1): a kind:9735 signed by an
// LNURL server key over a real BOLT 11 invoice (nmilat's nip57/bolt11 writer), so ReadZapReceipt reads it end to end.
package snp05test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip57"
	"github.com/ohstr/nmilat/nip57/bolt11"
	"github.com/soprinter/go-sharenote/v3/snp05"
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
	tags := [][]string{{"p", p}, {"bolt11", r.Invoice()}, {"description", r.description()}}
	if r.Tags != nil {
		tags = r.Tags(tags)
	}
	ev := nip01.Event{Kind: nip57.KindZapReceipt, CreatedAt: r.CreatedAt, Tags: tags}
	if err := ev.Sign(SK(r.ServerKey)); err != nil {
		panic(err)
	}
	return ev
}
