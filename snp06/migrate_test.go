package snp06

import (
	"encoding/json"
	"math/big"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v2/internal/evt"
)

// The snps vector file's quotes predate SNP-06's zap payment: they carry a BOLT11 invoice where a quote now states
// its amount in msat and the customer pays it by zap (SNP-06 §Test vectors: "until then its quotes carry the invoice
// of an earlier draft"). The tests read the file migrated: each invoice becomes the amount its human-readable part
// states (an invoice without one becomes no amount tag); a quote case whose expected refusal was the invoice itself
// ("invoice": another network, not in form, expiring after its quote) is dropped, as no message carries an invoice.

// legacyMsat reads the amount of a BOLT11 invoice's human-readable part, the way the earlier draft compared it.
func legacyMsat(invoice string) (string, bool) {
	s := strings.ToLower(invoice)
	i := strings.LastIndexByte(s, '1')
	if i < 0 {
		return "", false
	}
	hrp := s[:i]
	for _, n := range []string{"lnbcrt", "lntbs", "lntb", "lnbc"} {
		if rest, ok := strings.CutPrefix(hrp, n); ok {
			if rest == "" {
				return "", false
			}
			num, per := rest, big.NewInt(1_000_000_000_000)
			switch rest[len(rest)-1] {
			case 'm':
				num, per = rest[:len(rest)-1], big.NewInt(1_000_000_000)
			case 'u':
				num, per = rest[:len(rest)-1], big.NewInt(1_000_000)
			case 'n':
				num, per = rest[:len(rest)-1], big.NewInt(1_000)
			case 'p':
				num, per = rest[:len(rest)-1], big.NewInt(1)
			}
			if !evt.IsPositiveDecimal(num) {
				return "", false
			}
			p, _ := new(big.Int).SetString(num, 10)
			p.Mul(p, per)
			q, r := new(big.Int).QuoRem(p, big.NewInt(10), new(big.Int))
			if r.Sign() != 0 {
				return "", false
			}
			return q.String(), true
		}
	}
	return "", false
}

// legacyQuote turns a quote rumor's invoice tags into amount tags.
func legacyQuote(r *nip01.Event) {
	if r == nil || r.Kind != KindQuote {
		return
	}
	var tags [][]string
	for _, tg := range r.Tags {
		if len(tg) >= 2 && tg[0] == "invoice" {
			if m, ok := legacyMsat(tg[1]); ok {
				tags = append(tags, []string{"amount", m})
			}
			continue
		}
		tags = append(tags, tg)
	}
	r.Tags = tags
	r.ID = evt.ID(r)
}

// legacyExpect turns the quote messages of an expected provider step from invoice to amount.
func legacyExpect(t testing.TB, raw json.RawMessage) json.RawMessage {
	var msgs []map[string]any
	if json.Unmarshal(raw, &msgs) != nil {
		return raw
	}
	for _, m := range msgs {
		if inv, ok := m["invoice"].(string); ok {
			delete(m, "invoice")
			a, _ := legacyMsat(inv)
			m["amount"] = a
		}
	}
	b, err := json.Marshal(msgs)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func migrate(t testing.TB, v *vecFile) {
	for i := range v.ProviderScript.Steps {
		s := &v.ProviderScript.Steps[i]
		if s.Input.Invoice != "" {
			s.Input.Amount, _ = legacyMsat(s.Input.Invoice)
			s.Input.Invoice = ""
		}
		s.Expect = legacyExpect(t, s.Expect)
	}
	quotes := v.Quotes[:0]
	for _, c := range v.Quotes {
		if c.Expect.Reason != nil && *c.Expect.Reason == "invoice" {
			continue
		}
		legacyQuote(&c.Quote)
		quotes = append(quotes, c)
	}
	v.Quotes = quotes
	for i := range v.CustomerScript.Steps {
		legacyQuote(v.CustomerScript.Steps[i].Input.Rumor)
	}
}
