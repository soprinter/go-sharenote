// Command genreceipts writes a random differential-fuzz vector file of SNP-05 receipt reading (P3F10-8,
// E-CROSS-31): bolt11 strings read alone by the grammar ("bolt11" cases) and signed zap receipts carrying them
// ("zap_receipt" cases), each expecting what go-sharenote reads. scripts/parity/fuzz-receipts.sh runs the three SDKs'
// vector CLIs over it and diffs them.
//
//	go run ./scripts/parity/genreceipts -n 2000 -seed 1 > /tmp/receipts.json
package main

import (
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"math/rand/v2"
	"os"
	"strings"

	"github.com/ohstr/nmilat/utils"
	"github.com/soprinter/go-sharenote/v2/snp05"
	"github.com/soprinter/go-sharenote/v2/snp05/snp05test"
)

type obj = map[string]any

const issuerSK, payeeSK, serverSK = 0x155e, 0xa11ce, 0xb0b

func pub(n uint64) string {
	p, err := utils.GetPublicKey(snp05test.SK(n))
	if err != nil {
		panic(err)
	}
	return p
}

var offer = fmt.Sprintf("%064x", 0xf00)

// The amounts the generator writes: each multiplier's edges, the grammar's bound, and long digit runs (P3F11-1: 19
// digits at most, no leading zero, refused by length before any SDK converts — 4400 digits is past CPython's int()
// limit).
var digitsPool = []string{"", "0", "1", "10", "001", "1000", "1001", "25", "9223372", "9223373", "92233720368547758", "9223372036854775800",
	"9223372036854775807", "9223372036854775810", "9223372036854775900", "99999999999999999990", "18446744073709551620",
	"1000000000000000000", "9999999999999999999", "10000000000000000000", "01", strings.Repeat("0", 30) + "100",
	"1" + strings.Repeat("0", 4399), strings.Repeat("0", 4400) + "1", strings.Repeat("9", 4400)}

// longPool: decimals past SNP-01's 20-digit bound, written into a zap request's amount or a settles msat.
var longPool = []string{"1" + strings.Repeat("0", 20), "1" + strings.Repeat("0", 4399), strings.Repeat("9", 5000)}

// createdAtPool: a receipt's created_at at SNP-01's bound and past it, in literals of 16 to 20 digits.
var createdAtPool = []uint64{1<<53 - 1, 1 << 53, 1<<53 + 1, 1e16, 1 << 63, 1<<64 - 1}

const multPool = "\x00munpx"

var currencyPool = []string{"bc", "tb", "bcrt", "tbs", "fc", "b-c", "bc_", "", "b.c", "BC", "bc1", "b\u00e9"}

func pick[T any](r *rand.Rand, xs []T) T { return xs[r.IntN(len(xs))] }

// bolt11 is one random invoice: a structured one (hrp, fields, checksum variant) or a good one mutated by a character.
func bolt11(r *rand.Rand) string {
	if r.IntN(2) == 0 { // half read: a good invoice at a random amount, its fields shuffled among p, h and x
		h := sha256.Sum256([]byte("payout 0"))
		fields := []snp05test.Field{snp05test.HashField(1, h)}
		if r.IntN(2) == 0 {
			fields = append(fields, snp05test.HashField(23, h))
		}
		if r.IntN(2) == 0 {
			fields = append([]snp05test.Field{{Type: 6, Data: make([]byte, 1+r.IntN(13))}}, fields...)
		}
		hrp := "ln" + pick(r, currencyPool[:5]) + fmt.Sprint(1+r.IntN(5000))
		if m := "munp"[r.IntN(4)]; m != 'p' {
			hrp += string(m)
		} else {
			hrp += "0p"
		}
		return snp05test.Raw(hrp, fields, nil, false)
	}
	hrp := "ln" + pick(r, currencyPool) + pick(r, digitsPool)
	if m := multPool[r.IntN(len(multPool))]; m != 0 {
		hrp += string(m)
	}
	h := sha256.Sum256([]byte("payout 0"))
	var fields []snp05test.Field
	for n := r.IntN(5); n >= 0; n-- {
		switch r.IntN(8) {
		case 0, 1, 2:
			fields = append(fields, snp05test.HashField(1, h)) // p
		case 3:
			f := snp05test.HashField(1, h)
			f.Data[51] |= byte(r.IntN(16))
			fields = append(fields, f) // p, padding maybe set
		case 4:
			fields = append(fields, snp05test.Field{Type: 1, Data: make([]byte, 50+r.IntN(4))}) // p of 50..53
		case 5:
			fields = append(fields, snp05test.HashField(23, h)) // h
		case 6:
			x := make([]byte, r.IntN(15))
			for i := range x {
				x[i] = byte(r.IntN(32))
			}
			fields = append(fields, snp05test.Field{Type: 6, Data: x}) // x of any size
		default:
			d := make([]byte, r.IntN(40))
			fields = append(fields, snp05test.Field{Type: byte(r.IntN(32)), Data: d})
		}
	}
	if r.IntN(20) == 0 { // near the 7089-character cap
		left := 7089 - 179 - len(hrp) + 6 + r.IntN(5) - 2
		for left > 3 {
			k := min(left-3, 1023)
			fields = append(fields, snp05test.Field{Type: 13, Data: make([]byte, k)})
			left -= 3 + k
		}
	}
	sig := make([]byte, 104)
	for i := range sig {
		sig[i] = byte(r.IntN(32))
	}
	w := append(append(snp05test.Timestamp(), snp05test.FieldWords(fields...)...), sig...)
	switch r.IntN(12) {
	case 0:
		w = append(w[:len(w)-104], append([]byte{byte(r.IntN(32))}, sig...)...) // a word left before the signature
	case 1:
		w = w[:r.IntN(len(w)+1)] // cut short
	}
	s := snp05test.Encode(hrp, w, r.IntN(6) == 0)
	switch r.IntN(10) {
	case 0:
		s = strings.ToUpper(s)
	case 1:
		i := r.IntN(len(s))
		s = s[:i] + string("qpzry9x8gf2tvdw0s3jn54khce6mua7l1A"[r.IntN(34)]) + s[i+1:]
	case 2:
		i := r.IntN(len(s))
		s = s[:i] + s[i+1:]
	}
	return s
}

func main() {
	n := flag.Int("n", 2000, "cases")
	seed := flag.Uint64("seed", 1, "seed")
	flag.Parse()
	r := rand.New(rand.NewPCG(*seed, 0x5a9))
	var cases []any
	for i := range *n {
		s := bolt11(r)
		b, ok := snp05.ReadBolt11(s)
		x := obj{"amount_msat": nil, "payment_hash": nil}
		if ok {
			x["payment_hash"] = b.PaymentHash
			if b.AmountMsat != nil {
				x["amount_msat"] = b.AmountMsat.String()
			}
		}
		cases = append(cases, obj{"case": fmt.Sprintf("bolt11 %d", i), "kind": "bolt11", "bolt11": s, "expect": x})
		if i%4 != 0 {
			continue
		}
		cases = append(cases, receipt(r, i, s, b, ok))
	}
	out, err := json.MarshalIndent(obj{"snp": "SNP-05 (P3F10-8 differential fuzz)", "about": fmt.Sprintf("genreceipts -n %d -seed %d", *n, *seed),
		"cases": cases}, "", " ")
	if err != nil {
		panic(err)
	}
	if _, err := os.Stdout.Write(append(out, '\n')); err != nil {
		panic(err)
	}
}

// receipt is a signed zap receipt carrying s, its request at the amount the grammar read (else 100 msat), with a
// random edit of the request (an lnurl, e or P tag, a sig in upper case, a nonce) or of the receipt (a nonce, its e).
func receipt(r *rand.Rand, i int, s string, b snp05.Bolt11, ok bool) obj {
	amount := "100"
	if ok && b.AmountMsat != nil && b.AmountMsat.Sign() > 0 && r.IntN(8) != 0 {
		amount = b.AmountMsat.String()
	}
	a, _ := new(big.Int).SetString(amount, 10)
	tags := [][]string{{"payee", pub(payeeSK)}, {"e", offer}, {"settles", fmt.Sprintf("%064x", 1), amount}}
	switch r.IntN(10) {
	case 0:
		tags = append(tags, pick(r, [][]string{{"lnurl", "lnurl1dp68gurn8ghj7um9wfmxjcm99e3k7mf0v9cxj0m385ekvcenxc6r2c35xvukxefcv5mkvv34x5ekzd3ev56nyd3hxqurzepexejxxepnxscrvwfnv9nxzcn9xq6xyefhvgcxxcmyxymnserxfq5fns"},
			{"lnurl"}, {"lnurl", "\u0085lnurl1"}, {"lnurl", "\ufefflnurl1"}}))
	case 1:
		tags = append(tags, []string{"e", strings.ToUpper(offer)})
	case 2:
		tags = append(tags, []string{"P", pick(r, []string{pub(issuerSK), strings.ToUpper(pub(issuerSK)), "zz"})})
	case 3:
		tags = append(tags, []string{"nonce", "1", "0"})
	case 4:
		tags[2] = []string{"settles", tags[2][1], pick(r, longPool)}
	}
	z := &snp05.ZapRequest{Payee: pub(payeeSK), AmountMsat: a, Relays: []string{"wss://relay.example.com"}, CreatedAt: 1700000000 + uint64(i), Tags: tags}
	ev := z.Event()
	if r.IntN(16) == 0 { // an amount past the bound: the request does not read (P3F11-1)
		for k, t := range ev.Tags {
			if t[0] == "amount" {
				ev.Tags[k] = []string{"amount", pick(r, longPool)}
			}
		}
	}
	if err := ev.Sign(snp05test.SK(issuerSK)); err != nil {
		panic(err)
	}
	if r.IntN(12) == 0 {
		ev.Sig = strings.ToUpper(ev.Sig)
	}
	desc := ""
	if c, err := snp05.CanonicalZapRequest(&ev); err == nil {
		desc = string(c)
	}
	rc := snp05test.Receipt{Request: ev, ServerKey: serverSK, CreatedAt: 1700000005 + uint64(i), Bolt11: s, Description: desc}
	if r.IntN(12) == 0 { // P3F12-1, P3R12-ATT-03: a receipt created_at at and past 2^53 − 1, read from text by every CLI
		rc.CreatedAt = pick(r, createdAtPool)
	}
	switch r.IntN(10) {
	case 0:
		rc.Tags = func(ts [][]string) [][]string { return append(ts, []string{"nonce", "1", "0"}) }
	case 1:
		// P3F11-3: the receipt's copy of e dropped, changed, re-cased, doubled or given a relay hint.
		edit := r.IntN(5)
		rc.Tags = func(ts [][]string) [][]string {
			var out [][]string
			for _, t := range ts {
				if len(t) > 1 && t[0] == "e" {
					switch edit {
					case 0:
						continue
					case 1:
						t = []string{"e", fmt.Sprintf("%064x", 0xf01)}
					case 2:
						t = []string{"e", strings.ToUpper(t[1])}
					case 3:
						out = append(out, t)
					case 4:
						t = []string{"e", t[1], "wss://relay.example.com"}
					}
				}
				out = append(out, t)
			}
			return out
		}
	}
	re := rc.Event()
	if r.IntN(12) == 0 {
		re.Sig = strings.ToUpper(re.Sig)
	}
	x := obj{"paid": nil, "error": snp05.ErrReceiptInvalid.Reason}
	if pz, err := snp05.ReadZapReceipt(&re); err == nil {
		zt := []any{}
		for _, t := range pz.Zap.Tags {
			zt = append(zt, t)
		}
		x = obj{"paid": obj{"id": pz.Zap.ID, "created_at": pz.Zap.CreatedAt, "signer": pz.Zap.Signer, "p": pz.Zap.Payee,
			"amount": pz.Zap.AmountMsat.String(), "tags": zt, "payment_hash": pz.PaymentHash, "receipt_id": pz.ReceiptID,
			"receipt_pubkey": pz.ReceiptPubkey, "receipt_created_at": pz.ReceiptCreatedAt}, "error": nil}
	}
	return obj{"case": fmt.Sprintf("zap receipt %d", i), "kind": "zap_receipt", "receipt": re, "expect": x}
}
