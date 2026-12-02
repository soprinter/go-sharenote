// Command p3gen writes the P3 vector files — testdata/vectors-p3/snp03-nsp.json, snp04-pricing.json, snp05-zaps.json,
// snp06-zap.json, snp08-reports.json and snp08-asks.json (the ask side of SNP-08, ported from snps) — for the rules of SNP-03 (NSP terms), SNP-04 (pricing, guests), SNP-05 (parts,
// zaps, settles), SNP-06 (zap payment) and SNP-08 (guest reports, the report tags, found events) that the snps vector
// files do not hold yet. Each case states its expected outcome here, by hand, from the spec; the SDKs compute it (cmd/sharenote-vectors, its JS and Python mirrors). Keys, times and
// nonces are fixed, so a rerun writes the same bytes.
//
//	go run ./internal/vectors/p3gen testdata/vectors-p3
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/flokiorg/go-flokicoin/chainutil/bech32"

	"github.com/flokiorg/go-flokicoin/chainutil/base58"
	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip19"

	lnbech32 "github.com/soprinter/go-sharenote/v2/internal/bech32"

	"github.com/soprinter/go-sharenote/v2/internal/descriptors"
	"github.com/soprinter/go-sharenote/v2/internal/evt"
	"github.com/soprinter/go-sharenote/v2/internal/urlprobes"
	"github.com/soprinter/go-sharenote/v2/snp01"
	"github.com/soprinter/go-sharenote/v2/snp03"
	"github.com/soprinter/go-sharenote/v2/snp03/snp03v1"
	"github.com/soprinter/go-sharenote/v2/snp04"
	"github.com/soprinter/go-sharenote/v2/snp05"
	"github.com/soprinter/go-sharenote/v2/snp06"
	"github.com/soprinter/go-sharenote/v2/types/typesv1"
)

type obj = map[string]any

const (
	nspSK, provSK, aliceSK, bobSK, carolSK, issuerSK, mallorySK, rigSK = 0x5E4, 0x9A0, 0xA11CE, 0xB0B, 0xCA401, 0x155E, 0xBAD, 0x919
	created                                                            = 1731000000
)

func sk(n uint64) string { return fmt.Sprintf("%064x", n) }

// numbered is ln periods [offer, start, end, msat] with start and end as numbers, as the outcomes write them.
func numbered(ps []any) []any {
	out := []any{}
	for _, p := range ps {
		q := p.([]any)
		st, _ := strconv.ParseUint(q[1].(string), 10, 64)
		en, _ := strconv.ParseUint(q[2].(string), 10, 64)
		out = append(out, []any{q[0], st, en, q[3]})
	}
	return out
}

// uint64Of reads a period index written as any Go integer.
func uint64Of(v any) uint64 {
	n, err := strconv.ParseUint(fmt.Sprint(v), 10, 64)
	must(err)
	return n
}

// lnDue is the ln_due of a plan_ln_periods case: each period's [offer, start] (P3R10-MON-02: the msat is the ledger's;
// N2SF-25: so is the end — a due entry is one period).
func lnDue(ps []any) []any {
	out := []any{}
	for _, p := range ps {
		q := p.([]any)
		out = append(out, []any{q[0], q[1]})
	}
	return out
}

func pub(n uint64) string {
	ev := nip01.Event{Kind: 1}
	must(ev.Sign(sk(n)))
	return ev.PubKey
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func sign(ev nip01.Event, key uint64) nip01.Event {
	must(ev.Sign(sk(key)))
	return ev
}

type file struct {
	snp, about string
	cases      []obj
}

func (f *file) add(name, kind string, in obj, expect obj) {
	c := obj{"case": name, "kind": kind, "expect": expect}
	for k, v := range in {
		c[k] = v
	}
	// P3R14-MON-01: every plan names the payee server's maxSendable (one zap carries at most it and MaxZapMsat); a
	// case that does not bound it lower has a server taking MaxZapMsat.
	if _, ok := c["max_sendable"]; !ok && (kind == "plan_settles" || kind == "plan_ln_periods") {
		c["max_sendable"] = strconv.FormatInt(snp05.MaxZapMsat, 10)
	}
	// N2SF-4, N2SF-10: every plan names the periods held at the destination and those carried below the least; none
	// unless the case says so.
	if _, ok := expect["error"]; !ok && (kind == "plan_settles" || kind == "plan_ln_periods") {
		for _, k := range []string{"held", "carried"} {
			if _, ok := expect[k]; !ok {
				expect[k] = []any{}
			}
		}
	}
	f.cases = append(f.cases, c)
}

func (f *file) write(dir, name string) {
	var buf bytes.Buffer
	e := json.NewEncoder(&buf)
	e.SetEscapeHTML(false)
	e.SetIndent("", " ")
	must(e.Encode(obj{"snp": f.snp, "about": f.about, "cases": f.cases}))
	must(os.WriteFile(filepath.Join(dir, name), buf.Bytes(), 0o600))
}

func main() {
	dir := "testdata/vectors-p3"
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}
	writeDescriptors(dir)
	snp01EventsFile().write(dir, "snp01-events.json")
	snp03File().write(dir, "snp03-nsp.json")
	snp04File().write(dir, "snp04-pricing.json")
	snp05File().write(dir, "snp05-zaps.json")
	snp06File().write(dir, "snp06-zap.json")
	snp08File().write(dir, "snp08-reports.json")
	snp08AsksFile().write(dir, "snp08-asks.json")
}

// ------------------------------------------------------------------------------------------------------- SNP-03

func key32(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func p2pkh(h byte) []byte {
	return append(append([]byte{0x76, 0xa9, 0x14}, bytes.Repeat([]byte{h}, 20)...), 0x88, 0xac)
}

func p2wpkh(h byte) []byte { return append([]byte{0x00, 0x14}, bytes.Repeat([]byte{h}, 20)...) }

func baseTerms() *snp03v1.NspTerms {
	return &snp03v1.NspTerms{
		Groups: []*snp03v1.Group{{
			Id: "scrypt-main", Label: "Flokicoin + Dogecoin", Algorithm: "scrypt-aux", Parent: "flokicoin", Aux: []string{"dogecoin"},
			Endpoints: []*snp03v1.Endpoint{
				{Url: "https://nsp1.example.com", Priority: 0, Weight: 1, ReceiptPubkey: key32(1)},
				{Url: "https://nsp2.example.com", Priority: 1, Weight: 1, ReceiptPubkey: key32(2)},
			},
			Model: &snp03v1.Group_Service{Service: &snp03v1.ServiceTerms{
				Fees: []*snp03v1.ChainFee{
					{Chain: "flokicoin", Fee: &snp03v1.ChainFee_PpmFee{PpmFee: &snp03v1.PpmFee{Ppm: 10000, Script: p2wpkh(0xdb)}}},
					{Chain: "dogecoin", Fee: &snp03v1.ChainFee_NoFee{NoFee: &snp03v1.NoFee{}}},
				},
				Pricing: &snp03v1.ServiceTerms_Hourly{Hourly: &snp03v1.Hourly{
					Price: &typesv1.Amount{Unit: typesv1.Unit_UNIT_LIGHTNING_MSAT, Value: "50000"}, MinHours: 24}},
			}},
		}, {
			Id: "other", Algorithm: "scrypt-aux", Parent: "flokicoin",
			Endpoints: []*snp03v1.Endpoint{{Url: "https://nsp1.example.com", ReceiptPubkey: key32(1)}},
			Model: &snp03v1.Group_Service{Service: &snp03v1.ServiceTerms{
				Fees:    []*snp03v1.ChainFee{{Chain: "flokicoin", Fee: &snp03v1.ChainFee_PpmFee{PpmFee: &snp03v1.PpmFee{Ppm: 5000, Script: p2pkh(0x11)}}}},
				Pricing: &snp03v1.ServiceTerms_FeeOnly{FeeOnly: &snp03v1.FeeOnly{}},
			}},
		}},
		Payment: []*snp03v1.PaymentMethod{{Method: &snp03v1.PaymentMethod_Zap{Zap: &snp03v1.Zap{LightningAddress: "billing@nsp.example.com",
			Relays: []string{"wss://relay.example.com"}}}}},
		Info: &snp03v1.Info{Label: "Example NSP", Contact: "ops@nsp.example.com"},
	}
}

type jm = map[string]any

// edited is the base terms' content after f changed its generic JSON form.
func edited(f func(m jm)) string {
	s, err := snp03.MarshalTerms(baseTerms())
	must(err)
	var m jm
	must(json.Unmarshal([]byte(s), &m))
	f(m)
	var buf bytes.Buffer
	e := json.NewEncoder(&buf)
	e.SetEscapeHTML(false)
	must(e.Encode(m))
	return strings.TrimSuffix(buf.String(), "\n")
}

func nspAt(d, content string, at uint64, key uint64) nip01.Event {
	ev, err := snp03.NSPEventContent(d, content, at, 0, false)
	must(err)
	return sign(ev, key)
}

// nspAny is nspAt for any content: content the writer refuses (not protojson an SNP reader takes) replaces the base
// terms' content in their event, re-signed.
func nspAny(d, content string, at uint64, key uint64) nip01.Event {
	if _, err := snp03.NSPEventContent(d, content, at, 0, false); err == nil {
		return nspAt(d, content, at, key)
	}
	ev := nspAt(d, edited(none), at, key)
	ev.Content = content
	return sign(ev, key)
}

func grp(m jm, id string) jm {
	for _, g := range m["groups"].([]any) {
		if g.(jm)["id"] == id {
			return g.(jm)
		}
	}
	panic(id)
}

func svc(m jm, id string) jm        { return grp(m, id)["service"].(jm) }
func fee(m jm, id string, i int) jm { return svc(m, id)["fees"].([]any)[i].(jm) }
func hourly(m jm) jm                { return svc(m, "scrypt-main")["hourly"].(jm) }
func endpoint(m jm, i int) jm       { return grp(m, "scrypt-main")["endpoints"].([]any)[i].(jm) }
func zap(m jm) jm                   { return m["payment"].([]any)[0].(jm)["zap"].(jm) }
func addPay(m jm, e jm)             { m["payment"] = append(m["payment"].([]any), e) }
func none(jm)                       {}

func removeGroup(m jm, id string) {
	var out []any
	for _, g := range m["groups"].([]any) {
		if g.(jm)["id"] != id {
			out = append(out, g)
		}
	}
	m["groups"] = out
}

func snp03File() *file {
	f := &file{snp: "SNP-03 (P3)", about: "NSP terms as NspTerms protojson: tag/content consistency, strict parse by scope, usable groups " +
		"(unset = unknown), versions, group ids per announcer, AutoAcceptable (one pair of versions per row of the spec's table), " +
		"the provider payment tag and the Pay announcement without onchain (G-3, G-4). A v1 reader: the go-sharenote registry, no capability."}
	both := []any{"scrypt-main", "other"}
	// annU: an NSP version's validity, its usable groups and the top-level keys it ignores (P3F-6), by hand.
	annU := func(name string, edit func(m jm), usable, unknowns []any) {
		var u any
		if usable != nil {
			u = unknowns
		}
		f.add(name, "nsp", obj{"event": nspAny("main", edited(edit), created, nspSK)}, obj{"valid": usable != nil, "usable": usable, "unknowns": u})
	}
	ann := func(name string, edit func(m jm), usable []any) { annU(name, edit, usable, []any{}) }
	ann("the base terms: both groups usable", none, both)
	annU("an unknown top-level field in NspTerms: ignored, the version valid (P3F-6)", func(m jm) { m["sla"] = jm{} }, both, []any{"sla"})
	annU("a lowerCamel top-level key: an unknown, ignored", func(m jm) { m["requiredCapabilities"] = []any{"snp07.client-tree"} }, both,
		[]any{"requiredCapabilities"})
	annU("two unknown top-level keys: sorted", func(m jm) { m["zz"] = 1; m["aa"] = "x" }, both, []any{"aa", "zz"})
	ann("a known top-level field of the wrong JSON type: invalid", func(m jm) { m["info"] = 7 }, nil)
	// ATT-01: a 32-bit number written as a JSON string must be exactly one JSON number token; anything around it
	// (a space, a delimiter, a second number, a NUL) makes the field undecodable, so its group is malformed.
	for _, junk := range []string{"12 34", "5000,garbage", "5000]", "5000}", "5000/", "5000:", "5000\x00", " 5000", "5000 "} {
		ann(fmt.Sprintf("ppm the string %q: that group malformed", junk), func(m jm) { fee(m, "other", 0)["ppm_fee"].(jm)["ppm"] = junk },
			[]any{"scrypt-main"})
	}
	ann("ppm the string \"5000\": one number token, read", func(m jm) { fee(m, "other", 0)["ppm_fee"].(jm)["ppm"] = "5000" }, both)
	// P3 R2 PAR-01/ATT-05 (SNP-01 §Reading JSON): every number is an integer literal, anywhere in the content; an
	// integer field written as a string holds exactly its canonical literal; bytes are canonical standard base64.
	for _, lit := range []string{"5000.0", "5e3", "5000e0"} {
		ann("ppm the number "+lit+": not an integer literal, the content unparseable: invalid",
			func(m jm) { fee(m, "other", 0)["ppm_fee"].(jm)["ppm"] = json.Number(lit) }, nil)
	}
	ann("an unknown top-level key holding 1.5: the content unparseable: invalid", func(m jm) { m["sla"] = json.Number("1.5") }, nil)
	for _, lit := range []string{"+5000", "05000", "5000.0", "5e3", "-0", "0x1388"} {
		ann(fmt.Sprintf("ppm the string %q: not the canonical literal, that group malformed", lit),
			func(m jm) { fee(m, "other", 0)["ppm_fee"].(jm)["ppm"] = lit }, []any{"scrypt-main"})
	}
	ann("ppm the number -1 (an unsigned field): that group malformed", func(m jm) { fee(m, "other", 0)["ppm_fee"].(jm)["ppm"] = json.Number("-1") },
		[]any{"scrypt-main"})
	ann("a price unit as the enum number 2 (enums by name): that group malformed", func(m jm) {
		hourly(m)["price"].(jm)["unit"] = json.Number("2")
	}, []any{"other"})
	ann("a price unit as the string \"2\" (no such name): unknown, that group unusable", func(m jm) {
		hourly(m)["price"].(jm)["unit"] = "2"
	}, []any{"other"})
	ann("a receipt_pubkey in base64 without padding: that group malformed", func(m jm) {
		endpoint(m, 0)["receipt_pubkey"] = strings.TrimRight(endpoint(m, 0)["receipt_pubkey"].(string), "=")
	}, []any{"other"})
	ann("a receipt_pubkey in base64 with a line break: that group malformed", func(m jm) {
		k := endpoint(m, 0)["receipt_pubkey"].(string)
		endpoint(m, 0)["receipt_pubkey"] = k[:20] + "\n" + k[20:]
	}, []any{"other"})
	ann("a receipt_pubkey in URL-safe base64: that group malformed", func(m jm) {
		endpoint(m, 0)["receipt_pubkey"] = base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0xfb}, 32))
	}, []any{"other"})
	ann("min_hours the string \"24]\": that group malformed", func(m jm) { hourly(m)["min_hours"] = "24]" }, []any{"other"})
	ann("min_hours the string \"24 1\": that group malformed", func(m jm) { hourly(m)["min_hours"] = "24 1" }, []any{"other"})
	ann("min_hours the string \"24\": read", func(m jm) { hourly(m)["min_hours"] = "24" }, both)
	ann("an endpoint priority the string \"0,\": that group malformed", func(m jm) { endpoint(m, 0)["priority"] = "0," }, []any{"other"})
	ann("an endpoint weight the string \"1}\": that group malformed", func(m jm) { endpoint(m, 1)["weight"] = "1}" }, []any{"other"})
	ann("an endpoint weight the string \"1 \": that group malformed", func(m jm) { endpoint(m, 1)["weight"] = "1 " }, []any{"other"})
	ann("no group: invalid", func(m jm) { m["groups"] = []any{} }, nil)
	ann("an unknown model case: that group unusable", func(m jm) {
		g := grp(m, "scrypt-main")
		g["lease"] = g["service"]
		delete(g, "service")
	}, []any{"other"})
	ann("an unknown pricing case (unset): that group unusable", func(m jm) {
		s := svc(m, "scrypt-main")
		s["per_block"] = s["hourly"]
		delete(s, "hourly")
	}, []any{"other"})
	ann("the parent fee unset: unusable", func(m jm) { delete(fee(m, "other", 0), "ppm_fee") }, []any{"scrypt-main"})
	ann("an aux fee of an unknown case: that aux not offered, the group usable", func(m jm) {
		f := fee(m, "scrypt-main", 1)
		f["share_fee"] = f["no_fee"]
		delete(f, "no_fee")
	}, both)
	ann("a ChainFee missing for the aux: unusable", func(m jm) { svc(m, "scrypt-main")["fees"] = svc(m, "scrypt-main")["fees"].([]any)[:1] }, []any{"other"})
	ann("a fee script P2SH: unusable", func(m jm) {
		fee(m, "other", 0)["ppm_fee"].(jm)["script"] = "qRQAAAAAAAAAAAAAAAAAAAAAAAAAAIc="
	}, []any{"scrypt-main"})
	ann("a P2WPKH fee on dogecoin (no segwit): unusable", func(m jm) {
		f := fee(m, "scrypt-main", 1)
		delete(f, "no_fee")
		f["ppm_fee"] = jm{"ppm": 1, "script": "ABQBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}
	}, []any{"other"})
	ann("ppm 1000000, the most", func(m jm) { fee(m, "other", 0)["ppm_fee"].(jm)["ppm"] = 1000000 }, both)
	ann("ppm 1000001: unusable", func(m jm) { fee(m, "other", 0)["ppm_fee"].(jm)["ppm"] = 1000001 }, []any{"scrypt-main"})
	ann("an unknown parent ChainId: unusable", func(m jm) {
		grp(m, "other")["parent"] = "bitcoin"
		fee(m, "other", 0)["chain"] = "bitcoin"
	}, []any{"scrypt-main"})
	ann("an unknown aux ChainId: not offered, the group usable", func(m jm) {
		g := grp(m, "scrypt-main")
		g["aux"] = []any{"dogecoin", "newcoin"}
		s := svc(m, "scrypt-main")
		s["fees"] = append(s["fees"].([]any), jm{"chain": "newcoin", "no_fee": jm{}})
	}, both)
	ann("an unknown top-level required capability: every group unusable", func(m jm) {
		m["required_capabilities"] = []any{"snp07.client-tree"}
	}, []any{})
	ann("an unknown group required capability: that group unusable", func(m jm) {
		grp(m, "other")["required_capabilities"] = []any{"snp07.client-tree"}
	}, []any{"scrypt-main"})
	ann("a v1 group beside a group with an unknown model and its own required capability: usable", func(m jm) {
		m["groups"] = append(m["groups"].([]any), jm{"id": "lease", "algorithm": "scrypt-aux", "parent": "flokicoin",
			"required_capabilities": []any{"snp03.lease"}, "lease": jm{"term": "30d"}})
	}, both)
	ann("an endpoint's unknown required capability: that endpoint skipped", func(m jm) {
		endpoint(m, 0)["required_capabilities"] = []any{"snp07.client-tree"}
	}, both)
	ann("no endpoint with a receipt_pubkey: unusable", func(m jm) {
		for _, e := range grp(m, "scrypt-main")["endpoints"].([]any) {
			delete(e.(jm), "receipt_pubkey")
		}
	}, []any{"other"})
	ann("hourly without a known payment method: unusable", func(m jm) { m["payment"] = []any{jm{"bolt12": jm{"offer": "lno1"}}} }, []any{"other"})
	// P3F4O-2 (P3R5-COR-07): the zap's lightning_address follows the DNS-name rule — never an IP address or one of its
	// shorthand forms — so an hourly group paid only through such an address is unusable.
	for _, a := range []string{"billing@0x7f.1", "billing@192.0.2.1", "billing@example.123"} {
		ann("hourly paid by a zap to "+a+": unusable", func(m jm) { zap(m)["lightning_address"] = a }, []any{"other"})
	}
	// P3F4-11: the zap's relays follow the endpoint host rule.
	ann("hourly paid by a zap with a relay at wss://0x7f.1: unusable", func(m jm) { zap(m)["relays"] = []any{"wss://0x7f.1"} }, []any{"other"})
	ann("hourly priced in chain msat (zap pays Lightning msat): unusable", func(m jm) {
		hourly(m)["price"] = jm{"unit": "UNIT_CHAIN_MSAT", "chain": "flokicoin", "value": "1"}
	}, []any{"other"})
	ann("price 0: unusable", func(m jm) { hourly(m)["price"].(jm)["value"] = "0" }, []any{"other"})
	ann("min_hours 0: unusable", func(m jm) { delete(hourly(m), "min_hours") }, []any{"other"})
	ann("two oneof cases in one group: that group malformed", func(m jm) { svc(m, "scrypt-main")["fee_only"] = jm{} }, []any{"other"})
	ann("a duplicate group id within the version: neither usable", func(m jm) {
		m["groups"] = append(m["groups"].([]any), grp(m, "other"))
	}, []any{"scrypt-main"})
	// P3F8-5 (P3R8-AUD-02): a version that lists one 32-byte receipt key at two urls, in any groups that decode, or
	// (P3R9-AUD-04) two keys at one url, has no usable group (receipt-key-shared, after no-endpoint). A malformed group
	// lists no endpoint (P3F9-8, P3R9-PAR-02).
	k1 := "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
	ann("one receipt_pubkey at two endpoints of a group: no group usable", func(m jm) { endpoint(m, 1)["receipt_pubkey"] = k1 }, []any{})
	ann("one receipt_pubkey at endpoints of two groups: no group usable", func(m jm) {
		grp(m, "other")["endpoints"].([]any)[0].(jm)["url"] = "https://nsp3.example.com"
	}, []any{})
	ann("one url with two receipt_pubkeys in two groups: no group usable", func(m jm) {
		grp(m, "other")["endpoints"].([]any)[0].(jm)["receipt_pubkey"] = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="
	}, []any{})
	ann("a malformed group (label 5) listing a key at another url: that group skipped, the other usable", func(m jm) {
		o := grp(m, "other")
		o["label"] = 5
		o["endpoints"].([]any)[0].(jm)["url"] = "https://nsp3.example.com"
	}, []any{"scrypt-main"})
	ann("a malformed group (an endpoint weight \"x\") listing a key at another url: that group skipped, the other usable", func(m jm) {
		e := grp(m, "other")["endpoints"].([]any)[0].(jm)
		e["url"], e["weight"] = "https://nsp3.example.com", "x"
	}, []any{"scrypt-main"})
	ann("one url and receipt_pubkey listed by two groups: both usable", none, both)
	ann("one receipt_pubkey at a skipped (http) endpoint too: no group usable", func(m jm) {
		g := grp(m, "scrypt-main")
		g["endpoints"] = append(g["endpoints"].([]any), jm{"url": "http://nsp9.example.com", "receipt_pubkey": k1})
	}, []any{})
	ann("a 16-byte receipt_pubkey at two endpoints: those skipped, not compared", func(m jm) {
		g := grp(m, "scrypt-main")
		short := "AQEBAQEBAQEBAQEBAQEBAQ=="
		g["endpoints"] = append(g["endpoints"].([]any), jm{"url": "https://nsp8.example.com", "receipt_pubkey": short},
			jm{"url": "https://nsp9.example.com", "receipt_pubkey": short})
	}, both)
	// One group as a reader uses it: usable or not, the aux chains offered, the endpoints it may try.
	// grpCase: one group as a reader uses it; reason the stable code of SNP-03 §Usable groups (nil: usable).
	grpCase := func(name string, edit func(m jm), id string, reason any, aux, eps []any) {
		var a, e any
		usable := reason == nil
		if usable {
			a, e = aux, eps
		}
		f.add(name, "nsp_group", obj{"event": nspAt("main", edited(edit), created, nspSK), "group": id},
			obj{"usable": usable, "reason": reason, "aux": a, "endpoints": e})
	}
	both2 := []any{"https://nsp1.example.com", "https://nsp2.example.com"}
	grpCase("group: the base group", none, "scrypt-main", nil, []any{"dogecoin"}, both2)
	grpCase("group: a ChainFee for a chain outside the group: unusable", func(m jm) {
		s := svc(m, "scrypt-main")
		s["fees"] = append(s["fees"].([]any), jm{"chain": "pepecoin", "no_fee": jm{}})
	}, "scrypt-main", "fee-entries", nil, nil)
	for _, c := range []struct{ name, url string }{
		{"a path", "https://nsp2.example.com/v1"}, {"a trailing slash", "https://nsp2.example.com/"}, {"a query", "https://nsp2.example.com?x=1"},
		{"userinfo", "https://user@nsp2.example.com"}, {"a fragment", "https://nsp2.example.com#a"}, {"http", "http://nsp2.example.com"},
	} {
		url := c.url
		grpCase("group: an endpoint url with "+c.name+": that endpoint skipped", func(m jm) { endpoint(m, 1)["url"] = url },
			"scrypt-main", nil, []any{"dogecoin"}, []any{"https://nsp1.example.com"})
		grpCase("group: every endpoint url with "+c.name+": unusable", func(m jm) {
			endpoint(m, 0)["url"], endpoint(m, 1)["url"] = url, url
		}, "scrypt-main", "no-endpoint", nil, nil)
	}
	grpCase("group: an endpoint url with a port: usable", func(m jm) { endpoint(m, 1)["url"] = "https://nsp2.example.com:8443" },
		"scrypt-main", nil, []any{"dogecoin"}, []any{"https://nsp1.example.com", "https://nsp2.example.com:8443"})
	// P3R2-ATT-08: one endpoint-url grammar; each spelling general URL parsers disagree on, as the second endpoint.
	probes := urlprobes.Endpoint()
	for _, u := range slices.Sorted(maps.Keys(probes)) {
		eps := []any{"https://nsp1.example.com"}
		if probes[u] {
			eps = append(eps, u)
		}
		grpCase(fmt.Sprintf("group: endpoint url %+q (ATT-08)", u), func(m jm) {
			endpoint(m, 1)["url"] = u
			if u == endpoint(m, 0)["url"] { // one url, one receipt_pubkey (P3R9-AUD-04): the same server listed twice
				endpoint(m, 1)["receipt_pubkey"] = endpoint(m, 0)["receipt_pubkey"]
			}
		}, "scrypt-main", nil, []any{"dogecoin"}, eps)
	}
	grpCase("group: algorithm sha256d-aux, not flokicoin's scrypt + -aux: unusable", func(m jm) { grp(m, "scrypt-main")["algorithm"] = "sha256d-aux" },
		"scrypt-main", "algorithm", nil, nil)
	grpCase("group: algorithm scrypt, the PoW id without -aux: unusable", func(m jm) { grp(m, "scrypt-main")["algorithm"] = "scrypt" },
		"scrypt-main", "algorithm", nil, nil)
	grpCase("group: a parent without the parent role (dogecoin): unusable", func(m jm) {
		g := grp(m, "scrypt-main")
		g["parent"], g["aux"] = "dogecoin", []any{"flokicoin"}
		fee(m, "scrypt-main", 0)["chain"], fee(m, "scrypt-main", 1)["chain"] = "dogecoin", "flokicoin"
	}, "scrypt-main", "parent", nil, nil)
	addAux := func(id string) func(m jm) {
		return func(m jm) {
			g := grp(m, "scrypt-main")
			g["aux"] = append(g["aux"].([]any), id)
			s := svc(m, "scrypt-main")
			s["fees"] = append(s["fees"].([]any), jm{"chain": id, "no_fee": jm{}})
		}
	}
	grpCase("group: an aux without the aux role (litecoin): not offered", addAux("litecoin"), "scrypt-main", nil, []any{"dogecoin"}, both2)
	grpCase("group: an aux on another network (dogecoin-regtest): not offered", addAux("dogecoin-regtest"), "scrypt-main", nil, []any{"dogecoin"}, both2)
	grpCase("group: an aux of another registry entry (pepecoin): offered", addAux("pepecoin"), "scrypt-main", nil, []any{"dogecoin", "pepecoin"}, both2)
	grpCase("group: an aux the registry does not know: not offered", addAux("newcoin"), "scrypt-main", nil, []any{"dogecoin"}, both2)
	grpCase("group: the id repeated inside the version: unusable", func(m jm) {
		m["groups"] = append(m["groups"].([]any), grp(m, "scrypt-main"))
	}, "scrypt-main", "id-repeated", nil, nil)
	// One case per remaining reason code (UX-01), and the price bound (MON-03): 2^64 - 1 msat the most.
	grpCase("group: one receipt_pubkey at its two endpoints (P3F8-5)", func(m jm) { endpoint(m, 1)["receipt_pubkey"] = k1 },
		"scrypt-main", "receipt-key-shared", nil, nil)
	grpCase("group: no usable endpoint and one receipt_pubkey shared: no-endpoint first", func(m jm) {
		endpoint(m, 0)["url"], endpoint(m, 1)["url"], endpoint(m, 1)["receipt_pubkey"] = "http://nsp1.example.com", "http://nsp2.example.com", k1
	}, "scrypt-main", "no-endpoint", nil, nil)
	grpCase("group: absent", none, "nope", "absent", nil, nil)
	grpCase("group: malformed (two oneof cases)", func(m jm) { svc(m, "scrypt-main")["fee_only"] = jm{} }, "scrypt-main", "malformed", nil, nil)
	grpCase("group: an id outside [a-z0-9._-]", func(m jm) { grp(m, "scrypt-main")["id"] = "Main" }, "Main", "id", nil, nil)
	grpCase("group: an unknown required capability", func(m jm) { grp(m, "scrypt-main")["required_capabilities"] = []any{"snp07.client-tree"} },
		"scrypt-main", "capability", nil, nil)
	grpCase("group: a required capability outside the grammar", func(m jm) { grp(m, "scrypt-main")["required_capabilities"] = []any{"SNP07.x"} },
		"scrypt-main", "capability", nil, nil)
	grpCase("group: model unset", func(m jm) { delete(grp(m, "scrypt-main"), "service") }, "scrypt-main", "model", nil, nil)
	grpCase("group: pricing unset", func(m jm) { delete(svc(m, "scrypt-main"), "hourly") }, "scrypt-main", "pricing", nil, nil)
	grpCase("group: the aux repeats the parent", func(m jm) { grp(m, "scrypt-main")["aux"] = []any{"flokicoin"} }, "scrypt-main", "aux", nil, nil)
	grpCase("group: the parent fee unset", func(m jm) { delete(fee(m, "scrypt-main", 0), "ppm_fee") }, "scrypt-main", "parent-fee", nil, nil)
	grpCase("group: ppm 0", func(m jm) { fee(m, "scrypt-main", 0)["ppm_fee"].(jm)["ppm"] = 0 }, "scrypt-main", "ppm", nil, nil)
	grpCase("group: a P2SH fee script", func(m jm) {
		fee(m, "scrypt-main", 0)["ppm_fee"].(jm)["script"] = "qRQAAAAAAAAAAAAAAAAAAAAAAAAAAIc="
	}, "scrypt-main", "fee-script", nil, nil)
	grpCase("group: price 0", func(m jm) { hourly(m)["price"].(jm)["value"] = "0" }, "scrypt-main", "price", nil, nil)
	grpCase("group: price 2^64 - 1 msat, the most: usable", func(m jm) { hourly(m)["price"].(jm)["value"] = "18446744073709551615" },
		"scrypt-main", nil, []any{"dogecoin"}, both2)
	grpCase("group: price 2^64 msat: unusable (MON-03)", func(m jm) { hourly(m)["price"].(jm)["value"] = "18446744073709551616" },
		"scrypt-main", "price", nil, nil)
	grpCase("group: price of 40 digits: unusable", func(m jm) { hourly(m)["price"].(jm)["value"] = strings.Repeat("9", 40) },
		"scrypt-main", "price", nil, nil)
	// P3R12-PAR-L03: past an Amount's 40 digits, refused by its length (SNP-01 §Decimals).
	grpCase("group: price of 4400 digits: unusable", func(m jm) { hourly(m)["price"].(jm)["value"] = digits(longDigits) },
		"scrypt-main", "price", nil, nil)
	grpCase("group: hourly without a known payment method", func(m jm) { m["payment"] = []any{jm{"bolt12": jm{"offer": "lno1"}}} },
		"scrypt-main", "payment", nil, nil)
	grpCase("group: no usable endpoint", func(m jm) { grp(m, "scrypt-main")["endpoints"] = []any{} }, "scrypt-main", "no-endpoint", nil, nil)
	grpCase("group: 33 required capabilities: unusable", func(m jm) {
		var caps []any
		for i := range 33 {
			caps = append(caps, fmt.Sprintf("snp07.c%d", i))
		}
		grp(m, "scrypt-main")["required_capabilities"] = caps
	}, "scrypt-main", "capability", nil, nil)
	// PY-1: nesting at most snp03.MaxDepth (64) deep, the outermost object at depth 1; an unknown field of a group
	// carries the nesting (the top object, groups and the group are depths 1 to 3).
	deep := func(depth int) string {
		inner := strings.Repeat("[", depth-3) + strings.Repeat("]", depth-3)
		return strings.Replace(edited(none), `"id":"scrypt-main"`, `"id":"scrypt-main","deep":`+inner, 1)
	}
	at64 := nspAt("main", deep(64), created, nspSK)
	f.add("content nested 64 deep, the most: valid", "nsp", obj{"event": at64}, obj{"valid": true, "usable": both, "unknowns": []any{}})
	at65 := at64
	at65.Content = deep(65)
	f.add("content nested 65 deep: invalid", "nsp", obj{"event": sign(at65, nspSK)}, obj{"valid": false, "usable": nil, "unknowns": nil})
	// JS-1: created_at above 2^53 − 1 makes any event invalid.
	f.add("created_at 2^53: invalid (created-at-range)", "nsp", obj{"event": nspAt("main", edited(none), 1<<53, nspSK)}, obj{"valid": false, "usable": nil, "unknowns": nil})
	f.add("created_at 2^53 - 1, the largest: valid", "nsp", obj{"event": nspAt("main", edited(none), 1<<53-1, nspSK)}, obj{"valid": true, "usable": both, "unknowns": []any{}})
	// Tags against content.
	good := nspAt("main", edited(none), created, nspSK)
	retag := func(name string, edit func(t [][]string) [][]string, valid bool) {
		ev := good
		ev.Tags = edit(append([][]string{}, good.Tags...))
		var usable, unknowns any
		if valid {
			usable, unknowns = both, []any{}
		}
		f.add(name, "nsp", obj{"event": sign(ev, nspSK)}, obj{"valid": valid, "usable": usable, "unknowns": unknowns})
	}
	retag("a c tag missing: invalid", func(t [][]string) [][]string { return append(t[:1], t[2:]...) }, false)
	retag("an extra c tag: invalid", func(t [][]string) [][]string { return append(t, []string{"c", "pepecoin"}) }, false)
	retag("a c tag repeated: invalid", func(t [][]string) [][]string { return append(t, t[1]) }, false)
	retag("an m tag missing: invalid", func(t [][]string) [][]string {
		var out [][]string
		for _, x := range t {
			if x[0] != "m" || x[1] != "hourly" {
				out = append(out, x)
			}
		}
		return out
	}, false)
	retag("an m value the reader does not know: not compared", func(t [][]string) [][]string { return append(t, []string{"m", "per-block"}) }, true)

	// AutoAcceptable: one pair per row.
	// auto: why is the stable reason code of SNP-03 §Auto-accept ("" when auto-acceptable).
	auto := func(name string, before, after func(m jm), group, why string) {
		var r any
		if why != "" {
			r = why
		}
		f.add(name, "auto_accept", obj{"old": nspAt("main", edited(before), created, nspSK), "new": nspAt("main", edited(after), created+100, nspSK),
			"group": group}, obj{"auto_acceptable": why == "", "reason": r})
	}
	bolt := jm{"bolt12": jm{"offer": "lno1"}}
	for _, r := range []struct {
		name     string
		old, new func(m jm)
		why      string
	}{
		{"a lower ppm in group", none, func(m jm) { fee(m, "scrypt-main", 0)["ppm_fee"].(jm)["ppm"] = 9999 }, ""},
		{"a lower price", none, func(m jm) { hourly(m)["price"].(jm)["value"] = "49999" }, ""},
		{"a lower min_hours", none, func(m jm) { hourly(m)["min_hours"] = 1 }, ""},
		{"another group's price raised", none, func(m jm) { fee(m, "other", 0)["ppm_fee"].(jm)["ppm"] = 900000 }, ""},
		{"another group's endpoints changed", none, func(m jm) {
			e := grp(m, "other")["endpoints"].([]any)[0].(jm)
			e["url"], e["receipt_pubkey"] = "https://x.example.com", "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=" // its own key (P3F8-5)
		}, ""},
		{"an unknown case in another group", none, func(m jm) {
			g := grp(m, "other")
			g["lease"] = g["service"]
			delete(g, "service")
		}, ""},
		{"a group other than group added", none, func(m jm) {
			m["groups"] = append(m["groups"].([]any), jm{"id": "new", "algorithm": "scrypt-aux", "parent": "flokicoin"})
		}, ""},
		{"a group other than group removed", none, func(m jm) { removeGroup(m, "other") }, ""},
		{"an unknown field in info", none, func(m jm) { m["info"].(jm)["motd"] = "hi" }, ""},
		{"payment entries reordered", func(m jm) { addPay(m, bolt) }, func(m jm) {
			m["payment"] = []any{bolt, m["payment"].([]any)[0]}
		}, ""},
		{"only a receipt_pubkey of group's endpoints (U6-a)", none, func(m jm) {
			endpoint(m, 1)["receipt_pubkey"] = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=" // a key no other endpoint lists (P3F8-5)
		}, ""},
		{"only a weight of group's endpoints", none, func(m jm) { endpoint(m, 1)["weight"] = 7 }, ""},
		{"an unknown payment case already in old identically, another group changed", func(m jm) { addPay(m, bolt) }, func(m jm) {
			addPay(m, bolt)
			fee(m, "other", 0)["ppm_fee"].(jm)["ppm"] = 1
		}, ""},
		{"zap relays, label and offered capabilities changed", none, func(m jm) {
			zap(m)["relays"] = []any{"wss://other.example"}
			grp(m, "scrypt-main")["label"] = "x"
			m["capabilities"] = []any{"snp99.offered"}
		}, ""},
		{"a higher ppm", none, func(m jm) { fee(m, "scrypt-main", 0)["ppm_fee"].(jm)["ppm"] = 10001 }, "higher-fee"},
		{"a higher price", none, func(m jm) { hourly(m)["price"].(jm)["value"] = "50001" }, "higher-price"},
		{"a higher min_hours", none, func(m jm) { hourly(m)["min_hours"] = 25 }, "higher-price"},
		{"a fee added where there was none", none, func(m jm) {
			f := fee(m, "scrypt-main", 1)
			delete(f, "no_fee")
			f["ppm_fee"] = jm{"ppm": 1, "script": "dqkUERERERERERERERERERERERERERGIrA=="}
		}, "higher-fee"},
		{"price in another unit or chain, even lower", none, func(m jm) {
			hourly(m)["price"] = jm{"unit": "UNIT_CHAIN_MSAT", "chain": "flokicoin", "value": "1"}
		}, "unusable"},
		{"group's fee script changed", none, func(m jm) {
			fee(m, "scrypt-main", 0)["ppm_fee"].(jm)["script"] = "ABQREREREREREREREREREREREREREQ=="
		}, "script"},
		{"an endpoint's url changed", none, func(m jm) { endpoint(m, 1)["url"] = "https://nsp9.example.com" }, "endpoints"},
		{"an endpoint's priority changed", none, func(m jm) { endpoint(m, 0)["priority"] = 5 }, "endpoints"},
		{"the aux set changed", none, func(m jm) {
			grp(m, "scrypt-main")["aux"] = []any{}
			svc(m, "scrypt-main")["fees"] = svc(m, "scrypt-main")["fees"].([]any)[:1]
		}, "changed"},
		{"group removed", none, func(m jm) { removeGroup(m, "scrypt-main") }, "removed"},
		{"an unknown field in group", none, func(m jm) { grp(m, "scrypt-main")["sla"] = "99.9" }, "unknown"},
		{"an unknown field in group already in old identically", func(m jm) { grp(m, "scrypt-main")["sla"] = "99.9" },
			func(m jm) { grp(m, "scrypt-main")["sla"] = "99.9" }, ""},
		{"an unknown payment case added, a known zap kept", none, func(m jm) { addPay(m, bolt) }, "unknown"},
		{"a second zap entry", none, func(m jm) { addPay(m, jm{"zap": jm{"lightning_address": "billing@nsp.example.com"}}) }, "payment"},
		{"a changed lightning_address", none, func(m jm) { zap(m)["lightning_address"] = "evil@attacker.example" }, "payment"},
		{"an unknown top-level required capability", none, func(m jm) { m["required_capabilities"] = []any{"snp07.client-tree"} }, "unusable"},
		{"the pricing case changed", none, func(m jm) {
			s := svc(m, "scrypt-main")
			delete(s, "hourly")
			s["fee_only"] = jm{}
		}, "pricing"},
	} {
		auto(r.name, r.old, r.new, "scrypt-main", r.why)
	}
	auto("another group's client: unaffected by an unknown field in scrypt-main", none, func(m jm) { grp(m, "scrypt-main")["sla"] = "x" }, "other", "")
	auto("an unknown top-level field added: not compared (P3F-6)", none, func(m jm) { m["sla"] = jm{"uptime": "99.9"} }, "scrypt-main", "")
	auto("the old version's group unusable", func(m jm) { delete(grp(m, "scrypt-main"), "service") }, none, "scrypt-main", "old-unusable")

	// Versions and group ids.
	v1, v2 := nspAt("main", edited(none), 100, nspSK), nspAt("main", edited(func(m jm) { removeGroup(m, "other") }), 200, nspSK)
	tie1, tie2 := nspAt("main", edited(func(m jm) { grp(m, "other")["label"] = "a" }), 300, nspSK), nspAt("main", edited(func(m jm) { grp(m, "other")["label"] = "b" }), 300, nspSK)
	lower := tie1.ID
	if tie2.ID < lower {
		lower = tie2.ID
	}
	f.add("the group's newest version: the newest that contains it", "group_newest", obj{"versions": []any{v2, v1}, "group": "other"}, obj{"newest": v1.ID})
	f.add("equal created_at: the lower event id", "group_newest", obj{"versions": []any{tie1, tie2, v1}, "group": "other"}, obj{"newest": lower})
	f.add("a group no version contains", "group_newest", obj{"versions": []any{v1}, "group": "absent"}, obj{"newest": nil})
	second := nspAt("second", edited(none), 200, nspSK)
	foreign := nspAt("main", edited(none), 50, mallorySK)
	all := []any{v1, second, foreign}
	f.add("a group id reused by a second address of the announcer: taken (group-id-taken)", "group_id", obj{"versions": all, "index": 1, "group": "other"}, obj{"taken": true})
	f.add("the address holding the id", "group_id", obj{"versions": all, "index": 0, "group": "other"}, obj{"taken": false})
	f.add("another announcer's group of the same id: its own", "group_id", obj{"versions": all, "index": 2, "group": "other"}, obj{"taken": false})

	// Provider payment tag (G-3) and Pay without onchain (G-4).
	prov := func(extra ...[]string) nip01.Event {
		return sign(nip01.Event{Kind: snp03.KindProvider, CreatedAt: created, Tags: append([][]string{{"d", "main"}, {"g", "sha256d", "24z00"}, {"max", "100"}}, extra...)}, provSK)
	}
	for _, c := range []struct {
		name  string
		tags  [][]string
		valid bool
		zap   any
	}{
		{"no payment tag", nil, true, nil},
		{"a zap with relays", [][]string{{"payment", "zap", "orders@prov.example.com", "wss://r1.example", "wss://r2.example"}}, true, "orders@prov.example.com"},
		{"an unknown case first: skipped", [][]string{{"payment", "bolt12", "lno1"}, {"payment", "zap", "a@b.example"}}, true, "a@b.example"},
		{"only an unknown case", [][]string{{"payment", "bolt12", "lno1"}}, true, nil},
		{"a zap without an address", [][]string{{"payment", "zap"}}, false, nil},
		{"a zap to an address in upper case", [][]string{{"payment", "zap", "Orders@prov.example.com"}}, false, nil},
		{"a zap with 9 relays", [][]string{append([]string{"payment", "zap", "a@b.example"}, strings.Split(strings.Repeat("wss://r.example ", 9), " ")[:9]...)}, false, nil},
		{"a zap with a ws relay", [][]string{{"payment", "zap", "a@b.example", "ws://r.example"}}, false, nil},
		// P3F4O-2 (P3R5-COR-07): the address's domain is a DNS name, never an IP address or a shorthand of one.
		{"a zap to orders@0x7f.1", [][]string{{"payment", "zap", "orders@0x7f.1"}}, false, nil},
		{"a zap to orders@192.0.2.1", [][]string{{"payment", "zap", "orders@192.0.2.1"}}, false, nil},
		{"a zap to orders@example.123", [][]string{{"payment", "zap", "orders@example.123"}}, false, nil},
		// P3F4-11: relay hosts follow the endpoint host rule.
		{"a zap with a relay at a dotted quad", [][]string{{"payment", "zap", "a@b.example", "wss://192.0.2.1"}}, true, "a@b.example"},
		{"a zap with a relay at a canonical IPv6 and a path", [][]string{{"payment", "zap", "a@b.example", "wss://[2001:db8::1]:443/nostr"}}, true, "a@b.example"},
		{"a zap with a relay with a trailing slash", [][]string{{"payment", "zap", "a@b.example", "wss://r.example/"}}, true, "a@b.example"},
		{"a zap with a relay at an IPv4 shorthand (0x7f.1)", [][]string{{"payment", "zap", "a@b.example", "wss://0x7f.1"}}, false, nil},
		{"a zap with a relay at 2130706433", [][]string{{"payment", "zap", "a@b.example", "wss://2130706433"}}, false, nil},
		{"a zap with a relay in upper case", [][]string{{"payment", "zap", "a@b.example", "wss://R.example"}}, false, nil},
		{"a zap with a relay with user info", [][]string{{"payment", "zap", "a@b.example", "wss://u@r.example"}}, false, nil},
		{"a zap with a relay with a query", [][]string{{"payment", "zap", "a@b.example", "wss://r.example?x=1"}}, false, nil},
		{"a zap with a relay at a non-canonical IPv6", [][]string{{"payment", "zap", "a@b.example", "wss://[0:0::1]"}}, false, nil},
	} {
		f.add("provider: "+c.name, "provider_payment", obj{"event": prov(c.tags...)}, obj{"valid": c.valid, "zap": c.zap})
	}
	pay := func(d string, tags ...[]string) nip01.Event {
		return sign(nip01.Event{Kind: snp03.KindPay, CreatedAt: created, Tags: append([][]string{{"d", d}}, tags...)}, aliceSK)
	}
	// P3F6-2 (P3R6-ATT-02): an LNURL's host follows the Lightning address's rule — a DNS name, never an IP literal
	// or a single label — so no payer's lookup is aimed at an address written as an internal one. P3R6-PAR-04: an
	// LNURL's data is ASCII. P3R6-COR-08: a Lightning address is at most 320 bytes.
	long := strings.Repeat("a", 320-len("@ln.example")+1) + "@ln.example"
	for _, d := range []string{"alice@127.0.0.1", "alice@0x7f.1", "alice@1.2.3", "alice@4294967295", "alice@[::1]", "alice@localhost",
		"alice@example.123", "alice@-a.com", "@example.com", "a b@example.com", "a@b@example.com", "alice@EXAMPLE.com", "Alice@example.com",
		"alice@169.254.169.254", "https://ln.example/lnurlp/alice", "lightning:alice@ln.example", long,
		lnurlOf("https://192.0.2.1/lnurlp/alice"), lnurlOf("https://127.0.0.1/p"), lnurlOf("https://localhost/p"), lnurlOf("https://[::1]/p"),
		lnurlOf("https://[::]/p"), lnurlOf("https://169.254.169.254/latest"), lnurlOf("https://10.0.0.1:8080/a"), lnurlOf("https://a.0x/p"),
		strings.ToUpper(lnbech32.Encode("lnurl", []byte("https://a.example/\xc3\xa9"))), strings.ToUpper(lnbech32.Encode("lnurl", []byte("https://a.example/\xff")))} {
		f.add("pay: the lightning destination "+d+": invalid", "pay", obj{"event": pay("lightning", []string{"pay", "lightning", d})},
			obj{"valid": false, "lightning": nil})
	}
	for _, c := range []struct {
		name  string
		ev    nip01.Event
		valid bool
		ln    any
	}{
		{"lightning first", pay("lightning", []string{"pay", "lightning", "alice@ln.example"}), true, "alice@ln.example"},
		{"an onchain destination is skipped", pay("lightning", []string{"pay", "onchain", "x"}, []string{"pay", "lightning", "alice@ln.example"}), true, "alice@ln.example"},
		{"only onchain: valid, pays nothing", pay("lightning", []string{"pay", "onchain", "x"}), true, nil},
		// P3F13-3: d is lightning only; a chain's genesis id (once a per-chain Pay) makes the announcement not valid
		{"a d of a chain's genesis id: invalid (P3F13-3)", pay(strings.Repeat("ab", 32), []string{"pay", "lightning", "alice@ln.example"}), false, nil},
		{"a d of Lightning: invalid (P3F13-3)", pay("Lightning", []string{"pay", "lightning", "alice@ln.example"}), false, nil},
		{"a wallet connection: invalid", pay("lightning", []string{"pay", "lightning", "nostr+walletconnect://x?secret=1"}), false, nil},
		{"a wallet connection in upper case: invalid", pay("lightning", []string{"pay", "lightning", "NOSTR+WALLETCONNECT://x"}), false, nil},
		{"a secret under another method: invalid (an announcement is public)", pay("lightning", []string{"pay", "lightning", "alice@ln.example"},
			[]string{"pay", "nwc", "nostr+walletconnect://x"}), false, nil},
		{"a secret= parameter under onchain: invalid", pay("lightning", []string{"pay", "lightning", "alice@ln.example"},
			[]string{"pay", "onchain", "x?secret=00"}), false, nil},
		{"no pay tag: invalid", pay("lightning"), false, nil},
		// P3F5-10 (P3R5-PAR-01): a lightning destination is a Lightning address (its domain a DNS name, never an IP
		// address) or an LNURL whose https URL follows the endpoint host rule; anything else makes the announcement
		// not valid, so no payer's LNURL lookup reaches a host another reader reads apart.
		{"an LNURL (LUD-01's example)", pay("lightning", []string{"pay", "lightning", lud01}), true, lud01},
		{"an LNURL in lower case", pay("lightning", []string{"pay", "lightning", strings.ToLower(lud01)}), true, strings.ToLower(lud01)},
		{"an LNURL with a port", pay("lightning", []string{"pay", "lightning", lnurlOf("https://ln.example:8443/lnurlp/alice")}), true, lnurlOf("https://ln.example:8443/lnurlp/alice")},
		{"an LNURL to 0x7f.1: invalid", pay("lightning", []string{"pay", "lightning", lnurlOf("https://0x7f.1/lnurlp/alice")}), false, nil},
		{"an LNURL to http: invalid", pay("lightning", []string{"pay", "lightning", lnurlOf("http://ln.example/lnurlp/alice")}), false, nil},
		{"an LNURL with user info: invalid", pay("lightning", []string{"pay", "lightning", lnurlOf("https://u@ln.example/p")}), false, nil},
		{"an LNURL with a fragment: invalid", pay("lightning", []string{"pay", "lightning", lnurlOf("https://ln.example/p#x")}), false, nil},
		{"an LNURL carrying secret=: invalid", pay("lightning", []string{"pay", "lightning", lnurlOf("https://ln.example/p?secret=00")}), false, nil},
		// P3R6-ATT-04: secret= is found once %HH escapes are decoded, as a server decodes them (once, P3F7-1).
		{"an LNURL carrying %73ecret=: invalid", pay("lightning", []string{"pay", "lightning", lnurlOf("https://ln.example/?%73ecret=1")}), false, nil},
		{"an LNURL carrying secret%3D: invalid", pay("lightning", []string{"pay", "lightning", lnurlOf("https://ln.example/p?secret%3D1")}), false, nil},
		{"an LNURL carrying %2573ecret=: invalid", pay("lightning", []string{"pay", "lightning", lnurlOf("https://ln.example/p?%2573ecret=1")}), false, nil},
		{"an LNURL with another escape", pay("lightning", []string{"pay", "lightning", lnurlOf("https://ln.example/p?%41=1")}), true, lnurlOf("https://ln.example/p?%41=1")},
		// P3R6-COR-09: secret= anywhere, in any case — a path segment too.
		{"an LNURL with secret= in its path: invalid", pay("lightning", []string{"pay", "lightning", lnurlOf("https://ln.example/SECRET=x")}), false, nil},
		{"an LNURL in mixed case: invalid", pay("lightning", []string{"pay", "lightning", "LNURL1" + strings.ToLower(lud01[6:])}), false, nil},
		{"an LNURL with a wrong checksum: invalid", pay("lightning", []string{"pay", "lightning", lud01[:len(lud01)-1] + "T"}), false, nil},
		{"a bech32 string of another hrp: invalid", pay("lightning", []string{"pay", "lightning", lnbech32.Encode("lnbc", []byte("https://ln.example/p"))}), false, nil},
		{"a relay at a dotted quad", pay("lightning", []string{"pay", "lightning", "alice@ln.example"}, []string{"relay", "wss://192.0.2.1"}), true, "alice@ln.example"},
		// P3R6-PAR-05: a last label of 0x alone is numeric too.
		{"a relay at a.0x: invalid", pay("lightning", []string{"pay", "lightning", "alice@ln.example"}, []string{"relay", "wss://a.0x"}), false, nil},
		// P3F6-2 (P3R6-EXT-03): lightning is closed to the two forms; a new destination form comes under a new method
		// name, which a v1 payer skips — the announcement stays valid and pays the Lightning address.
		{"a bolt12 offer under its own method, then a Lightning address", pay("lightning", []string{"pay", "bolt12", "lno1qcp4256ypq"},
			[]string{"pay", "lightning", "alice@ln.example"}), true, "alice@ln.example"},
		{"a bolt12 offer under lightning: invalid", pay("lightning", []string{"pay", "lightning", "lno1qcp4256ypq"},
			[]string{"pay", "lightning", "alice@ln.example"}), false, nil},
		{"an LUD-17 lnurlp:// URL under lightning: invalid", pay("lightning", []string{"pay", "lightning", "lnurlp://ln.example/p"}), false, nil},
		// P3R6-PAR-06: a method is compared byte for byte: LIGHTNING is another method, skipped, its destination never
		// checked or resolved.
		{"LIGHTNING in upper case is another method: skipped", pay("lightning", []string{"pay", "LIGHTNING", "alice@127.0.0.1"}), true, nil},
		{"Lightning is another method: skipped", pay("lightning", []string{"pay", "Lightning", "alice@ln.example"}), true, nil},
		{"a relay at an IPv4 shorthand: invalid", pay("lightning", []string{"pay", "lightning", "alice@ln.example"}, []string{"relay", "wss://0x7f.1"}), false, nil},
		// P3F7-1 (P3R7-ATT-01): escapes are decoded once; a %HH escape left after that (a double escape) is refused.
		{"an LNURL carrying %2541 (an escape left after one decoding): invalid", pay("lightning", []string{"pay", "lightning", lnurlOf("https://ln.example/p?%2541=1")}), false, nil},
		{"a double escape under another method: invalid", pay("lightning", []string{"pay", "bolt12", "lno1%2541"}, []string{"pay", "lightning", "alice@ln.example"}), false, nil},
		{"an escape under another method, decoded once: valid", pay("lightning", []string{"pay", "bolt12", "lno1%41"}, []string{"pay", "lightning", "alice@ln.example"}), true, "alice@ln.example"},
		{"a 2048-byte destination under another method: valid", pay("lightning", []string{"pay", "bolt12", strings.Repeat("q", 2048)}, []string{"pay", "lightning", "alice@ln.example"}), true, "alice@ln.example"},
		{"a 2049-byte destination under another method: invalid", pay("lightning", []string{"pay", "bolt12", strings.Repeat("q", 2049)}, []string{"pay", "lightning", "alice@ln.example"}), false, nil},
		{"a 64 KiB %2525…41 destination under another method: invalid (past 2048 bytes, never decoded)", pay("lightning",
			[]string{"pay", "bolt12", "%" + strings.Repeat("25", 32766) + "41"}, []string{"pay", "lightning", "alice@ln.example"}), false, nil},
		{"a 2047-byte %2525…41 destination under another method: invalid (an escape left)", pay("lightning",
			[]string{"pay", "bolt12", "%" + strings.Repeat("25", 1022) + "41"}, []string{"pay", "lightning", "alice@ln.example"}), false, nil},
		// P3R7-EXT-01: a pay tag of another method is skipped whatever its other elements; only the bound and the
		// secret rule read them.
		{"a short tag of another method, then a Lightning address", pay("lightning", []string{"pay", "keysend"}, []string{"pay", "lightning", "alice@ln.example"}), true, "alice@ln.example"},
		{"another method with an empty destination, then a Lightning address", pay("lightning", []string{"pay", "onchain", ""}, []string{"pay", "lightning", "alice@ln.example"}), true, "alice@ln.example"},
		{"another method with a 4th element carrying secret=: invalid", pay("lightning", []string{"pay", "onchain", "x", "y?secret=1"}, []string{"pay", "lightning", "alice@ln.example"}), false, nil},
		{"a lightning tag without a destination: invalid", pay("lightning", []string{"pay", "lightning"}), false, nil},
	} {
		f.add("pay: "+c.name, "pay", obj{"event": c.ev}, obj{"valid": c.valid, "lightning": c.ln})
	}
	// P3R6-COR-08: the longest Lightning address, 320 bytes.
	at320 := strings.Repeat("a", 320-len("@ln.example")) + "@ln.example"
	f.add("pay: a Lightning address of 320 bytes", "pay", obj{"event": pay("lightning", []string{"pay", "lightning", at320})}, obj{"valid": true, "lightning": at320})
	// P3F6-2 (P3R6-ATT-02): the addresses a payer dials (snp03.PublicAddr), as the resolver gives them: never an
	// internal one, in any IPv6 spelling of it.
	for _, c := range []struct {
		ip     string
		public bool
	}{
		{"127.0.0.1", false}, {"::1", false}, {"0.0.0.0", false}, {"::", false}, {"10.0.0.1", false}, {"172.16.0.1", false},
		{"192.168.1.1", false}, {"169.254.169.254", false}, {"fe80::1", false}, {"fc00::1", false}, {"fd12:3456::1", false},
		{"100.64.0.1", false}, {"224.0.0.1", false}, {"ff02::1", false}, {"255.255.255.255", false}, {"240.0.0.1", false},
		{"0.1.2.3", false}, {"192.0.0.8", false}, {"198.18.0.1", false}, {"::ffff:127.0.0.1", false}, {"::127.0.0.1", false},
		{"64:ff9b::7f00:1", false}, {"64:ff9b:1::1", false}, {"2002:7f00:1::", false}, {"2001:0:4136:e378:8000:63bf:3fff:fdd2", false},
		{"fec0::1", false},
		{"1.1.1.1", true}, {"93.184.216.34", true}, {"100.63.255.255", true}, {"100.128.0.0", true}, {"172.32.0.0", true},
		{"192.0.2.1", true}, {"2606:4700:4700::1111", true}, {"::ffff:8.8.8.8", true}, {"64:ff9b::808:808", true},
		// P3R7-COR-04, PAR-03: the deprecated IPv4-compatible ::/96 is never public, whatever it embeds.
		{"::8.8.8.8", false},
	} {
		f.add("public address: "+c.ip, "public_addr", obj{"ip": c.ip}, obj{"public": c.public})
	}
	return f
}

// ------------------------------------------------------------------------------------------------------- SNP-04

func offerEv(tags ...[]string) nip01.Event {
	return sign(nip01.Event{Kind: snp04.KindOffer, CreatedAt: created, Tags: tags, Content: ""}, issuerSK)
}

func snp04File() *file {
	f := &file{snp: "SNP-04 (P3)", about: "Offers with pricing (pot, per_note, an unknown case) and stratum tags; per_note periods; " +
		"the cap in list order in units of 1/W (msat × W(z) for lightning) and each identity's amount per part; an ln: guest's pay with " +
		"its carried remainder; usernames and options."}
	g, z, rl := []string{"g", "sha256d"}, []string{"z", "20z00"}, []string{"relay", "wss://relay.example"}
	pot, rw, ln := []string{"pricing", "pot"}, []string{"reward", "1000", "sat"}, []string{"method", "lightning"}
	st := []string{"stratum", "stratum+tcp://pool.example.com:3333", pub(rigSK)}
	pn := []string{"pricing", "per_note", "1000", "10000", "86400"}
	for _, c := range []struct {
		name          string
		tags          [][]string
		rule          any
		pays, perNote bool
	}{
		{"pot with a reward and lightning", [][]string{g, z, pot, rw, ln, rl}, nil, true, false},
		// MON-02: over Lightning a pot's reward is in sat or msat; any other unit pays nothing (still valid).
		{"pot with a reward in msat and lightning", [][]string{g, z, pot, {"reward", "1000", "msat"}, ln, rl}, nil, true, false},
		{"pot with a reward in USD and lightning: pays nothing", [][]string{g, z, pot, {"reward", "1000", "USD"}, ln, rl}, nil, false, false},
		{"pot with a reward in SAT (not sat) and lightning: pays nothing", [][]string{g, z, pot, {"reward", "1000", "SAT"}, ln, rl}, nil, false, false},
		{"per_note with a stratum", [][]string{g, z, pn, ln, st, rl}, nil, true, true},
		{"no pricing: promises no pay", [][]string{g, z, rl}, nil, false, false},
		{"an unknown pricing case: valid, pays nothing", [][]string{g, z, {"pricing", "auction", "x"}, ln, rl}, nil, false, false},
		{"per_note with an unknown method: pays nothing", [][]string{g, z, pn, {"method", "bolt12"}, st, rl}, nil, false, false},
		{"a reward without pricing", [][]string{g, z, rw, rl}, string(snp04.RuleReward), false, false},
		{"pot without a reward", [][]string{g, z, pot, ln, rl}, string(snp04.RuleReward), false, false},
		{"per_note with a reward", [][]string{g, z, pn, rw, ln, st, rl}, string(snp04.RuleReward), false, false},
		{"a method without pricing", [][]string{g, z, ln, rl}, string(snp04.RuleMethod), false, false},
		{"pricing without a method", [][]string{g, z, pot, rw, rl}, string(snp04.RuleMethod), false, false},
		{"per_note without a stratum", [][]string{g, z, pn, ln, rl}, string(snp04.RulePerNote), false, false},
		{"per_note with two methods", [][]string{g, z, pn, ln, {"method", "bolt12"}, st, rl}, string(snp04.RulePerNote), false, false},
		{"per_note period 3599", [][]string{g, z, {"pricing", "per_note", "1", "1", "3599"}, ln, st, rl}, string(snp04.RuleWellFormed), false, false},
		{"per_note period 3600, the shortest", [][]string{g, z, {"pricing", "per_note", "1", "1", "3600"}, ln, st, rl}, nil, true, true},
		{"per_note period 2^53", [][]string{g, z, {"pricing", "per_note", "1", "1", "9007199254740992"}, ln, st, rl}, string(snp04.RuleWellFormed), false, false},
		{"per_note rate 0", [][]string{g, z, {"pricing", "per_note", "0", "1", "3600"}, ln, st, rl}, string(snp04.RuleWellFormed), false, false},
		// P3F11-1: rate, cap and reward at most 20 digits (SNP-01 §Decimals), closes a time.
		{"per_note cap of 20 digits, the most", [][]string{g, z, {"pricing", "per_note", "1", nines(20), "3600"}, ln, st, rl}, nil, true, true},
		{"per_note cap of 21 digits", [][]string{g, z, {"pricing", "per_note", "1", digits(21), "3600"}, ln, st, rl}, string(snp04.RuleWellFormed), false, false},
		{"per_note cap of 4400 digits", [][]string{g, z, {"pricing", "per_note", "1", digits(longDigits), "3600"}, ln, st, rl}, string(snp04.RuleWellFormed), false, false},
		{"per_note rate of 21 digits", [][]string{g, z, {"pricing", "per_note", digits(21), "1", "3600"}, ln, st, rl}, string(snp04.RuleWellFormed), false, false},
		{"per_note rate of 4400 digits", [][]string{g, z, {"pricing", "per_note", digits(longDigits), "1", "3600"}, ln, st, rl}, string(snp04.RuleWellFormed), false, false},
		{"per_note period of 4400 digits", [][]string{g, z, {"pricing", "per_note", "1", "1", digits(longDigits)}, ln, st, rl}, string(snp04.RuleWellFormed), false, false},
		{"reward of 20 digits, the most", [][]string{g, z, pot, {"reward", nines(20), "sat"}, ln, rl}, nil, true, false},
		{"reward of 21 digits", [][]string{g, z, pot, {"reward", digits(21), "sat"}, ln, rl}, string(snp04.RuleWellFormed), false, false},
		{"reward of 4400 digits", [][]string{g, z, pot, {"reward", digits(longDigits), "sat"}, ln, rl}, string(snp04.RuleWellFormed), false, false},
		{"closes of 21 digits", [][]string{g, z, pot, rw, ln, rl, {"closes", digits(21)}}, string(snp04.RuleWellFormed), false, false},
		{"closes of 4400 digits", [][]string{g, z, pot, rw, ln, rl, {"closes", digits(longDigits)}}, string(snp04.RuleWellFormed), false, false},
		{"via of 4400 digits", [][]string{g, z, pot, rw, ln, rl, {"target", strings.Repeat("ab", 32)}, {"via", digits(longDigits)}}, string(snp04.RuleWellFormed), false, false},
		{"two pricing tags", [][]string{g, z, pot, pot, rw, ln, rl}, string(snp04.RuleOnePricing), false, false},
		{"a stratum with a target", [][]string{g, z, {"target", strings.Repeat("ab", 32)}, st, rl}, string(snp04.RuleStratumMode), false, false},
		{"a stratum ws:// url", [][]string{g, z, {"stratum", "ws://pool.example.com:3333", pub(rigSK)}, rl}, string(snp04.RuleWellFormed), false, false},
		{"a stratum without a port", [][]string{g, z, {"stratum", "stratum+tcp://pool.example.com", pub(rigSK)}, rl}, string(snp04.RuleWellFormed), false, false},
		// P3F4-11: a stratum host follows SNP-03's endpoint host rule.
		{"a stratum at a dotted quad", [][]string{g, z, pn, ln, {"stratum", "stratum+tcp://192.0.2.1:3333", pub(rigSK)}, rl}, nil, true, true},
		{"a stratum at a canonical IPv6", [][]string{g, z, pn, ln, {"stratum", "stratum+ssl://[2001:db8::1]:443", pub(rigSK)}, rl}, nil, true, true},
		{"a stratum at an IPv4 shorthand (0x7f.1)", [][]string{g, z, {"stratum", "stratum+tcp://0x7f.1:3333", pub(rigSK)}, rl}, string(snp04.RuleWellFormed), false, false},
		{"a stratum at 2130706433", [][]string{g, z, {"stratum", "stratum+tcp://2130706433:3333", pub(rigSK)}, rl}, string(snp04.RuleWellFormed), false, false},
		{"a stratum at example.123", [][]string{g, z, {"stratum", "stratum+tcp://example.123:3333", pub(rigSK)}, rl}, string(snp04.RuleWellFormed), false, false},
		{"a stratum host in upper case", [][]string{g, z, {"stratum", "stratum+tcp://Pool.example.com:3333", pub(rigSK)}, rl}, string(snp04.RuleWellFormed), false, false},
		{"a stratum at a non-canonical IPv6", [][]string{g, z, {"stratum", "stratum+tcp://[0:0::1]:3333", pub(rigSK)}, rl}, string(snp04.RuleWellFormed), false, false},
		{"a stratum port with a leading zero", [][]string{g, z, {"stratum", "stratum+tcp://pool.example.com:03333", pub(rigSK)}, rl}, string(snp04.RuleWellFormed), false, false},
		{"a stratum with user info", [][]string{g, z, {"stratum", "stratum+tcp://u@pool.example.com:3333", pub(rigSK)}, rl}, string(snp04.RuleWellFormed), false, false},
		{"a relay at an IPv4 shorthand", [][]string{g, z, pot, rw, ln, {"relay", "wss://0x7f.1"}}, string(snp04.RuleWellFormed), false, false},
		{"a stratum rig key off the curve", [][]string{g, z, {"stratum", "stratum+ssl://pool.example.com:443", strings.Repeat("f", 64)}, rl}, string(snp04.RuleWellFormed), false, false},
		{"9 stratum tags", append([][]string{g, z, rl}, st, st, st, st, st, st, st, st, st), string(snp04.RuleMaxStratum), false, false},
	} {
		f.add("offer: "+c.name, "offer", obj{"event": offerEv(c.tags...)}, obj{"valid": c.rule == nil, "rule": c.rule, "pays": c.pays, "per_note": c.perNote})
	}
	closes := []string{"closes", fmt.Sprint(created + 3*3600 + 1800)}
	hourlyOffer := offerEv(g, z, []string{"pricing", "per_note", "1000", "10000", "3600"}, ln, st, closes, rl)
	for _, c := range []struct {
		name    string
		at      uint64
		k, s, e any
	}{
		{"before created_at", created - 1, nil, nil, nil},
		{"at created_at: period 0", created, 0, created, created + 3600},
		{"the last second of period 0", created + 3599, 0, created, created + 3600},
		{"period 1", created + 3600, 1, created + 3600, created + 7200},
		{"the last period, cut at closes", created + 3*3600, 3, created + 3*3600, created + 3*3600 + 1800},
		{"at closes: no period", created + 3*3600 + 1800, nil, nil, nil},
	} {
		f.add("period: "+c.name, "period_of", obj{"offer": hourlyOffer, "at": c.at}, obj{"period": c.k, "start": c.s, "end": c.e})
	}
	// PY-3: created_at past 2^53 − 1 has no period (MaxNumber − created_at must not wrap); at 2^53 − 1, period 0.
	const max53 = uint64(1<<53 - 1)
	offerAt := func(at uint64) nip01.Event {
		return sign(nip01.Event{Kind: snp04.KindOffer, CreatedAt: at, Tags: [][]string{g, z, {"pricing", "per_note", "1000", "10000", "3600"}, ln, st, rl}}, issuerSK)
	}
	// JS-1: every SDK refuses an event whose created_at is above 2^53 − 1.
	f.add("offer: created_at 2^53: invalid (created-at-range)", "offer", obj{"event": offerAt(max53 + 1)},
		obj{"valid": false, "rule": "created-at-range", "pays": false, "per_note": false})
	f.add("offer: created_at 2^53 - 1, the largest: valid", "offer", obj{"event": offerAt(max53)},
		obj{"valid": true, "rule": nil, "pays": true, "per_note": true})
	// PY-3b: no period starts or ends past 2^53 − 1.
	f.add("period: an offer created at 2^53 - 1: period 0 would end past it, no period", "period_of", obj{"offer": offerAt(max53), "at": max53},
		obj{"period": nil, "start": nil, "end": nil})
	f.add("period: the last period ends exactly at 2^53 - 1", "period_of", obj{"offer": offerAt(max53 - 3600), "at": max53 - 1},
		obj{"period": 0, "start": max53 - 3600, "end": max53})
	f.add("period: after the last period that ends by 2^53 - 1: none", "period_of", obj{"offer": offerAt(max53 - 3600), "at": max53},
		obj{"period": nil, "start": nil, "end": nil})
	alice, bob, carol := pub(aliceSK), pub(bobSK), pub(carolSK)
	w := snp01.MustParseZBit("20z00").Weight()
	units := func(n int64) string { return new(big.Int).Mul(big.NewInt(n), w).String() }
	note := func(id, zb string) obj { return obj{"identity": id, "zbit": zb} }
	example := []any{note(alice, "20z00"), note(bob, "22z00"), note(alice, "21z00"), note(carol, "22z00")}
	f.add("SNP-04's example: rate 1000, cap 10000, z 20z00", "part_amounts",
		obj{"rate": "1000", "cap": "10000", "z": "20z00", "cap_applied": "0", "notes": example},
		obj{"paid": []any{units(1000), units(4000), units(2000), units(3000)}, "spent": units(10000),
			"amounts": []any{[]any{alice, "3000"}, []any{bob, "4000"}, []any{carol, "3000"}}})
	f.add("a later part once the cap is spent: every note 0", "part_amounts",
		obj{"rate": "1000", "cap": "10000", "z": "20z00", "cap_applied": units(10000), "notes": []any{note(alice, "20z00")}},
		obj{"paid": []any{"0"}, "spent": "0", "amounts": []any{[]any{alice, "0"}}})
	f.add("a note at z + 2 is due 4 · rate", "part_amounts",
		obj{"rate": "1000", "cap": "100000", "z": "20z00", "cap_applied": "0", "notes": []any{note(bob, "22z00")}},
		obj{"paid": []any{units(4000)}, "spent": units(4000), "amounts": []any{[]any{bob, "4000"}}})
	f.add("the cap crossed mid-note from a cap_applied: what is left", "part_amounts",
		obj{"rate": "1000", "cap": "10000", "z": "20z00", "cap_applied": units(9500), "notes": []any{note(carol, "22z00"), note(alice, "20z00")}},
		obj{"paid": []any{units(500), "0"}, "spent": units(500), "amounts": []any{[]any{carol, "500"}, []any{alice, "0"}}})
	// A note of 20z50: its weight is not a multiple of W/1000, so the floor drops a remainder.
	w50 := snp01.MustParseZBit("20z50").Weight()
	paid50 := new(big.Int).Mul(w50, big.NewInt(3))
	f.add("a fractional weight: the remainder below one msat dropped", "part_amounts",
		obj{"rate": "3", "cap": "1000000", "z": "20z00", "cap_applied": "0", "notes": []any{note(alice, "20z50")}},
		obj{"paid": []any{paid50.String()}, "spent": paid50.String(), "amounts": []any{[]any{alice, new(big.Int).Quo(paid50, w).String()}}})
	f.add("ln: guest: 3 shares at z and one at z - 1", "ln_guest", obj{"rate": "1000", "z": "20z00", "carry": "0", "shares": []any{"20z00", "20z00", "20z00", "19z00"}},
		obj{"pay": "3500", "rest": "0"})
	sub := snp01.MustParseZBit("10z00").Weight()
	due := new(big.Int).Mul(sub, big.NewInt(1000))
	q, r := new(big.Int).QuoRem(due, w, new(big.Int))
	f.add("ln: guest: a share worth less than a msat, carried", "ln_guest", obj{"rate": "1000", "z": "20z00", "carry": "0", "shares": []any{"10z00"}},
		obj{"pay": q.String(), "rest": r.String()})
	f.add("ln: guest: the carry completes a msat", "ln_guest", obj{"rate": "1000", "z": "20z00", "carry": new(big.Int).Sub(w, big.NewInt(1)).String(), "shares": []any{"1z00"}},
		obj{"pay": new(big.Int).Quo(new(big.Int).Add(new(big.Int).Sub(w, big.NewInt(1)), new(big.Int).Mul(snp01.MustParseZBit("1z00").Weight(), big.NewInt(1000))), w).String(),
			"rest": new(big.Int).Rem(new(big.Int).Add(new(big.Int).Sub(w, big.NewInt(1)), new(big.Int).Mul(snp01.MustParseZBit("1z00").Weight(), big.NewInt(1000))), w).String()})
	npub, err := nip19.EncodePublicKey(alice)
	must(err)
	user := func(in string, expect obj) {
		if expect["error"] == nil {
			expect["error"] = nil
		}
		if _, ok := expect["why"]; !ok {
			expect["why"] = nil
		}
		f.add("username: "+in, "username", obj{"input": in}, expect)
	}
	// badW: refused with bad-username and its why (UX-04, UX-09), the first rule of SNP-04 §Username broken.
	badW := func(why string) obj {
		return obj{"error": snp04.CodeBadUsername, "why": why, "identity": nil, "key": nil, "name": nil, "worker": nil}
	}
	user(alice+"/asic1", obj{"identity": "key", "key": alice, "name": nil, "worker": "asic1"})
	user(npub, obj{"identity": "key", "key": alice, "name": nil, "worker": ""})
	user("Alice@Example.com/asic1", obj{"identity": "nip05", "key": nil, "name": "alice@example.com", "worker": "asic1"})
	user("ln:alice+tips@example.com/asic1", obj{"identity": "ln", "key": nil, "name": "alice+tips@example.com", "worker": "asic1"})
	user("rig-7", obj{"identity": "rig", "key": nil, "name": "rig-7", "worker": ""})
	user(strings.ToUpper(alice), badW(snp04.WhyKey))                                                   // looks like a key: never a rig name
	user("K@EXAMPLE.COM", obj{"identity": "nip05", "key": nil, "name": "k@example.com", "worker": ""}) // ASCII lowering
	// PY-2: no Unicode case folding — the Kelvin sign U+212A is not "k", a non-ASCII local part is not a NIP-05 name.
	user("\u212Aelvin@example.com", badW(snp04.WhyNIP05Local))
	user("alice@example.co\u212A", badW(snp04.WhyNIP05Domain))
	user("\u00c9mile@example.com", badW(snp04.WhyNIP05Local))
	user("\u212Aelvin", badW(snp04.WhyRigName))                                                                // row 4 is ASCII only
	user("ln:Alice@Example.com", obj{"identity": "ln", "key": nil, "name": "alice@example.com", "worker": ""}) // UX-10: ASCII-lowercased
	user("Rig_7b/a.1", obj{"identity": "rig", "key": nil, "name": "Rig_7b", "worker": "a.1"})                  // "." stays allowed in <worker>
	// P3R3-UX-04 (P3F3-8): a pool's username — <user>.<worker> (a "." in row 4), or a coin address of any chain
	// (base58check of 25 bytes; bech32 or bech32m with a valid checksum) — is pool-username, never a rig name.
	h20 := bytes.Repeat([]byte{0x5a}, 20)
	prog, err := bech32.ConvertBits(append(append([]byte{}, h20...), h20[:12]...), 8, 5, true)
	must(err)
	b32m, err := bech32.EncodeM("bc", append([]byte{1}, prog...))
	must(err)
	b32fc, err := bech32.Encode("fc", append([]byte{0}, prog[:32]...))
	must(err)
	for _, in := range []string{"Rig_7.b/a1", "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
		"BC1QAR0SRRR7XFKVY5L643LYDNW9RE59GTZZWF5MDQ", b32m, b32fc, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
		base58.CheckEncode(h20, 30), base58.CheckEncode(h20, 35) + "/s19", "bob.rig 1",
		// P3F4-6: not a DNS name (a numeric last label, an empty label), or a <user> that is a coin address.
		"1.2.3.4", "example.123", "0x7f.1", "rig.", "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq.rig1",
		"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa.s19/w1"} {
		user(in, badW(snp04.WhyPoolUsername))
	}
	// P3F4-6 (P3R4-UX-01): a bare domain — a NIP-05 root name as Nostr clients show `_@example.com` — is nip05-root,
	// checked before pool-username: a pool's user.worker that is a DNS name gets it too (its text names both).
	for _, in := range []string{"example.com", "example.com/asic1", "Example.COM", "bob.rig1", "bob.rig1/asic1", "xn--bcher-kva.example"} {
		user(in, badW(snp04.WhyNIP05Root))
	}
	// P3R5-COR-08/UX-L03: the coin-address test reads <user> as written (a mixed-case bech32 has no checksum, so this
	// is a bare domain); a trailing dot is no DNS name, so a pool username.
	user("Bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq.rig1", badW(snp04.WhyNIP05Root))
	user("example.com.", badW(snp04.WhyPoolUsername))
	user("example.0x", badW(snp04.WhyPoolUsername))
	user("_@example.com/asic1", obj{"identity": "nip05", "key": nil, "name": "_@example.com", "worker": "asic1"})
	// P3F4-6 (P3R4-COR-02): a NIP-05 or Lightning-address domain is a name, never an IP address — SNP-03's host
	// rule: no dotted quad, no shorthand a WHATWG URL parser or inet_aton reads as one.
	for _, in := range []string{"alice@0x7f.1", "alice@example.123", "alice@1.2.3.4", "alice@169.254.169.254", "alice@0x7f.0.0.1",
		"alice@example.0xab", "alice@2130706433.x.0", "alice@example.0x"} {
		user(in, badW(snp04.WhyNIP05Domain))
	}
	for _, in := range []string{"ln:a@0x7f.0.0.1", "ln:a@127.0.0.1", "ln:a@example.99", "ln:a@example.0x"} {
		user(in, badW(snp04.WhyLnAddress))
	}
	user("alice@0xab.example.com", obj{"identity": "nip05", "key": nil, "name": "alice@0xab.example.com", "worker": ""})
	user("ln:a@123.example.com", obj{"identity": "ln", "key": nil, "name": "a@123.example.com", "worker": ""})
	// P3R4-UX-L02: the BIP173 example upper-cased, its K written as U+212A KELVIN SIGN: no address (ASCII only, before
	// any case mapping), so row 4's characters.
	user("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", badW(snp04.WhyRigName))
	// One character off: no checksum, so an ordinary rig name.
	user("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb", obj{"identity": "rig", "key": nil, "name": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb", "worker": ""})
	user("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdz", obj{"identity": "rig", "key": nil, "name": "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdz", "worker": ""})
	user(strings.Repeat("r", 64), obj{"identity": "rig", "key": nil, "name": strings.Repeat("r", 64), "worker": ""})
	for _, c := range []struct{ in, why string }{
		{"", snp04.WhyLength}, {"alice@example.com/a/b", snp04.WhyWorker}, {"alice@example.com/", snp04.WhyWorker},
		{"alice@example.com/" + strings.Repeat("w", 65), snp04.WhyWorker}, {"alice@localhost", snp04.WhyNIP05Domain},
		{"ln:alice", snp04.WhyLnAddress}, {"btc:bc1q", snp04.WhyScheme}, {"rig:7", snp04.WhyScheme}, {"LN:alice@example.com", snp04.WhyScheme},
		{"a@b@c.com", snp04.WhyNIP05Domain}, {"rig\u202e7", snp04.WhyForbiddenChar}, {"rig\x007", snp04.WhyForbiddenChar},
		{strings.Repeat("a", 321), snp04.WhyLength}, {"alice@example.com ", snp04.WhyWhitespace}, {" " + alice, snp04.WhyWhitespace},
		{"alice@example.com\u00a0", snp04.WhyWhitespace}, {"npub1notakey", snp04.WhyKey}, {strings.ToUpper(npub), snp04.WhyKey},
		{npub[:len(npub)-1] + "q", snp04.WhyKey}, {strings.Repeat("0", 64), snp04.WhyKey}, {"my rig 1", snp04.WhyRigName},
		{"rig\u200b7", snp04.WhyRigName}, {strings.Repeat("r", 65), snp04.WhyRigName}, {"\ufb01", snp04.WhyRigName},
		// P3R2-UX-L01: leading or trailing White_Space — a pasted newline or tab — is whitespace, before forbidden-char;
		// a control character inside, or one that is not White_Space (U+001F), stays forbidden-char.
		{"alice@example.com\n", snp04.WhyWhitespace}, {"\talice@example.com", snp04.WhyWhitespace},
		{"alice@example.com\r\n", snp04.WhyWhitespace}, {"alice@example.com\u0085", snp04.WhyWhitespace},
		{"alice\n@example.com", snp04.WhyForbiddenChar}, {"\u001falice@example.com", snp04.WhyForbiddenChar},
		{"alice@example.com\u202e ", snp04.WhyWhitespace},
	} {
		user(c.in, badW(c.why))
	}
	// P3R2-UX-L02: the rig secret on a server that takes rig names: the mining.authorize error message.
	rig := func(name, pw, secret string, msg any) {
		f.add("rig auth: "+name, "rig_auth", obj{"password": pw, "rig_secret": secret}, obj{"error": msg})
	}
	rig("the secret, critical", "!rig=s3cret", "s3cret", nil)
	rig("the secret beside other options", "x,d=1,!rig=s3cret", "s3cret", nil)
	rig("a wrong secret", "!rig=s3cre7", "s3cret", "rig-auth")
	rig("an empty secret", "!rig=", "s3cret", "rig-auth")
	rig("no rig option", "x", "s3cret", "rig-auth")
	rig("the secret without !: not-critical", "rig=s3cret", "s3cret", "rig-auth: not-critical")
	rig("a wrong secret without !: not-critical (the value is never compared)", "rig=nope", "s3cret", "rig-auth: not-critical")
	rig("a server with no secret set", "!rig=s3cret", "", "rig-auth")
	rig("an unknown critical option", "!rig=s3cret,!mode=solo", "s3cret", "bad-option")
	opt := func(name, pw string, known []string, expect obj) {
		f.add("options: "+name, "options", obj{"password": pw, "known": known}, expect)
	}
	opt("x and unknown keys ignored", "x,d=512,foo=1", []string{"d"}, obj{"error": nil, "options": []any{[]any{"d", "512", false}}})
	opt("a known critical key", "!d=1", []string{"d"}, obj{"error": nil, "options": []any{[]any{"d", "1", true}}})
	opt("an unknown critical key: bad-option", "d=1,!mode=solo", []string{"d"}, obj{"error": snp04.CodeBadOption, "options": nil})
	opt("v1 knows no key: any critical key refused", "!d=1", nil, obj{"error": snp04.CodeBadOption, "options": nil})
	opt("split at the first =", "d=a=b", []string{"d"}, obj{"error": nil, "options": []any{[]any{"d", "a=b", false}}})
	opt("the rig secret, critical, on a server taking rig names", "x,!rig=s3cret", []string{snp04.OptionRig},
		obj{"error": nil, "options": []any{[]any{"rig", "s3cret", true}}})
	opt("the rig secret on a server taking no rig names: bad-option", "!rig=s3cret", nil, obj{"error": snp04.CodeBadOption, "options": nil})
	legacySNP04(f)
	return f
}

// ------------------------------------------------------------------------------------------------------- SNP-05

// paidMsat: what an accepted payout adds to the guest's SNP-08 <paid> — the zap's amount, its tags each once
// (P3F4-7); a refused one adds nothing.
// payoutExpect is one verdict of a judge_payouts / judge_ln_payouts expectation (P3F5-4): ok the zap-level verdict; spans (or periods) what
// the good tags settle; refused [index, reason] per refused tag, the index counting the zap's name tags from 0;
// paid_msat the good tags' msat (the zap's amount less the refused tags' msat; "0" for a zap refused whole).
// lud01 is LUD-01's example LNURL (https://service.com/api?q=3fc3…).
const lud01 = "LNURL1DP68GURN8GHJ7UM9WFMXJCM99E3K7MF0V9CXJ0M385EKVCENXC6R2C35XVUKXEFCV5MKVV34X5EKZD3EV56NYD3HXQURZEPEXEJXXEPNXSCRVWFNV9NXZCN9XQ6XYEFHVGCXXCMYXYMNSERXFQ5FNS"

// lnurlOf is the LNURL of u (LUD-01: bech32, hrp lnurl, upper case as LNURLs are shown).
func lnurlOf(u string) string { return strings.ToUpper(lnbech32.Encode("lnurl", []byte(u))) }

// P3F10-5: the offers of the payout vectors, 64 lowercase hex — a payout zap's e tag names one.
var (
	offerO = fmt.Sprintf("%064x", 0xf00)
	offerP = fmt.Sprintf("%064x", 0xf01)
)

// withOffer returns tags with ["e", offer] after a leading payee tag (first when there is none), unless the zap
// already carries an e tag; for an ln: payout the offer is its first period tag's (P3F10-5).
func withOffer(tags [][]string, offer string) [][]string {
	for _, t := range tags {
		if len(t) > 0 && t[0] == "e" {
			return tags
		}
	}
	for _, t := range tags {
		if len(t) > 1 && t[0] == "period" {
			offer = t[1]
			break
		}
	}
	at := 0
	if len(tags) > 0 && len(tags[0]) > 0 && tags[0][0] == "payee" {
		at = 1
	}
	out := append(append([][]string{}, tags[:at]...), []string{"e", offer})
	return append(out, tags[at:]...)
}

func payoutExpect(ok bool, spans any, amount string, tags [][]string, name string, msatAt int, refused [][]any) obj {
	if !ok {
		return obj{"ok": false, "spans": nil, "refused": nil, "paid_msat": "0"}
	}
	var named [][]string
	for _, t := range tags {
		if len(t) > 0 && t[0] == name {
			named = append(named, t)
		}
	}
	paid, _ := new(big.Int).SetString(amount, 10)
	out := []any{}
	for _, r := range refused {
		m, _ := new(big.Int).SetString(named[r[0].(int)][msatAt], 10)
		paid.Sub(paid, m)
		out = append(out, r)
	}
	return obj{"ok": true, "spans": spans, "refused": out, "paid_msat": paid.String()}
}

func zapReq(tags [][]string, content string, amount string) nip01.Event {
	ev := nip01.Event{Kind: snp05.KindZapRequest, CreatedAt: 1700000000, Content: content,
		Tags: append([][]string{{"p", pub(bobSK)}, {"amount", amount}, {"relays", "wss://relay.example.com"}}, tags...)}
	return sign(ev, aliceSK)
}

func mineNote(o string, who uint64, zb string, start uint64) snp01.Note {
	b, _ := hex.DecodeString(o)
	k, _ := hex.DecodeString(pub(who))
	var id [32]byte
	copy(id[:], k)
	raw, err := snp01.Mine(context.Background(), snp01.Record{Algorithm: "sha256d", Identity: id, ZBit: snp01.MustParseZBit(zb), Binding: b}, start)
	must(err)
	n, err := snp01.Verify(raw)
	must(err)
	return n
}

func snp05File() *file {
	f := &file{snp: "SNP-05 (P3)", about: "The canonical zap-request serialization and its description hash; zap requests as a payee counts " +
		"them; the payer's invoice check (a payout's: its request one a reader reads, P3F11-4); the payout's one destination (P3F11-5); per_note parts (malformed rules, equivocation, the period audit with every finding); settles " +
		"tags planned for a payout from the issuer's own wallet payments (72 hourly periods ⇒ 24 tags, one a range; settled, pending, failed; P3F8-1) and " +
		"payout histories judged in the payment order (each payment's one counting zap receipt: created_at, then id; P3F7-4, P3F8-2)."}
	zr := zapReq(nil, "", "21000")
	canon, _ := snp05.CanonicalZapRequest(&zr)
	h, _ := snp05.DescriptionHash(&zr)
	f.add("the spec's example form", "canonical", obj{"event": zr}, obj{"serialization": string(canon), "description_hash": hex.EncodeToString(h[:])})
	esc := zapReq([][]string{{"e", "x"}}, "a\nb\"c\\d\re\tf\bg\fh é ☃ </script>", "21000")
	ce, _ := snp05.CanonicalZapRequest(&esc)
	he, _ := snp05.DescriptionHash(&esc)
	f.add("NIP-01's escapes; every other character as itself", "canonical", obj{"event": esc}, obj{"serialization": string(ce), "description_hash": hex.EncodeToString(he[:])})
	for _, c := range []string{"\x00", "\x0b", "\x1f"} {
		bad := zr
		bad.Content = "x" + c
		f.add(fmt.Sprintf("a control character U+%04X: no canonical serialization", c[0]), "canonical", obj{"event": bad}, obj{"serialization": nil, "description_hash": nil})
	}
	for _, c := range []struct {
		name   string
		ev     nip01.Event
		valid  bool
		reason any
	}{
		{"in form", zr, true, nil},
		{"a forged signature", func() nip01.Event { e := zr; e.Sig = strings.Repeat("0", 128); return e }(), false, snp05.ErrZapRequest.Reason},
		{"its sig in upper case (P3F10-3: still a valid BIP-340 signature, not SNP-01's form)", func() nip01.Event { e := zr; e.Sig = strings.ToUpper(e.Sig); return e }(), false, snp05.ErrZapRequest.Reason},
		{"two amount tags", zapReq([][]string{{"amount", "1"}}, "", "21000"), false, snp05.ErrZapAmount.Reason},
		{"amount 0", zapReq(nil, "", "0"), false, snp05.ErrZapAmount.Reason},
		{"amount with a leading zero", zapReq(nil, "", "021000"), false, snp05.ErrZapAmount.Reason},
		// P3F13-1: an amount is at most MaxZapMsat, the most a bolt11 a reader reads carries; P3F11-1: past 20 digits
		// it is refused by its length.
		{"amount 922337203685477580 (MaxZapMsat), the most (P3F13-1)", zapReq(nil, "", "922337203685477580"), true, nil},
		{"amount 922337203685477581, one past MaxZapMsat (P3F13-1)", zapReq(nil, "", "922337203685477581"), false, snp05.ErrZapAmount.Reason},
		{"amount 2^63 (P3F13-1)", zapReq(nil, "", "9223372036854775808"), false, snp05.ErrZapAmount.Reason},
		{"amount of 20 digits (P3F13-1: past MaxZapMsat)", zapReq(nil, "", nines(20)), false, snp05.ErrZapAmount.Reason},
		{"amount of 21 digits", zapReq(nil, "", digits(21)), false, snp05.ErrZapAmount.Reason},
		{"amount of 4400 digits", zapReq(nil, "", digits(longDigits)), false, snp05.ErrZapAmount.Reason},
		{"two p tags", zapReq([][]string{{"p", pub(carolSK)}}, "", "21000"), false, snp05.ErrZapPayee.Reason},
		{"created_at 2^53", func() nip01.Event { e := zr; e.CreatedAt = 1 << 53; return sign(e, aliceSK) }(), false, snp05.ErrZapCreatedAt.Reason},
		{"created_at 2^53 - 1", func() nip01.Event { e := zr; e.CreatedAt = 1<<53 - 1; return sign(e, aliceSK) }(), true, nil},
		// P3R6-PAR-02 (P3F4-11): a zap request's relays follow the host rule too.
		{"a relay at an IPv4 shorthand (0x7f.1)", func() nip01.Event {
			e := zr
			e.Tags = [][]string{{"p", pub(bobSK)}, {"amount", "21000"}, {"relays", "wss://0x7f.1"}}
			return sign(e, aliceSK)
		}(), false, snp05.ErrZapRelaysTag.Reason},
		{"a relay at a dotted quad", func() nip01.Event {
			e := zr
			e.Tags = [][]string{{"p", pub(bobSK)}, {"amount", "21000"}, {"relays", "wss://192.0.2.1"}}
			return sign(e, aliceSK)
		}(), true, nil},
	} {
		f.add("zap request: "+c.name, "zap_request", obj{"event": c.ev}, obj{"valid": c.valid, "error": c.reason})
	}
	hh := hex.EncodeToString(h[:])
	// P3F9-2: the server's nostrPubkey is the zap request's p (bob); the invoice carries its payment hash, and tried
	// lists the hashes the payer already paid or tried.
	srv := func(lo, hi string, allows bool) obj {
		return obj{"min_sendable": lo, "max_sendable": hi, "allows_nostr": allows, "nostr_pubkey": pub(bobSK)}
	}
	newHash, triedHash := strings.Repeat("cd", 32), strings.Repeat("ab", 32)
	inv := func(amount any, hash, network string) obj {
		return obj{"amount": amount, "description_hash": hash, "network": network, "payment_hash": newHash}
	}
	otherHash := strings.Repeat("00", 32)
	withHash := func(o obj, h string) obj { o["payment_hash"] = h; return o }
	otherKey := srv("1000", "1000000000", true)
	otherKey["nostr_pubkey"] = pub(0x5E)
	for _, c := range []struct {
		name   string
		server obj
		inv    obj
		pay    bool
		reason any
	}{
		{"every check holds", srv("1000", "1000000000", true), inv("21000", hh, "lnbc"), true, nil},
		{"at minSendable and maxSendable exactly", srv("21000", "21000", true), inv("21000", hh, "lnbc"), true, nil},
		// P3R14-PAR-L03: a server's bounds are no SNP field: read at any length in every harness (a maxSendable past 2^64).
		{"a maxSendable of 21 digits", srv("1000", "100000000000000000000", true), inv("21000", hh, "lnbc"), true, nil},
		{"the server does not allow Nostr", srv("1000", "1000000000", false), inv("21000", hh, "lnbc"), false, snp05.ErrServerNostr.Reason},
		{"an invoice of 21001 msat", srv("1000", "1000000000", true), inv("21001", hh, "lnbc"), false, snp05.ErrInvoiceAmount.Reason},
		{"an invoice without an amount", srv("1000", "1000000000", true), inv(nil, hh, "lnbc"), false, snp05.ErrInvoiceAmount.Reason},
		{"below minSendable", srv("21001", "1000000000", true), inv("21000", hh, "lnbc"), false, snp05.ErrInvoiceRange.Reason},
		{"another description hash", srv("1000", "1000000000", true), inv("21000", otherHash, "lnbc"), false, snp05.ErrInvoiceHash.Reason},
		{"another network", srv("1000", "1000000000", true), inv("21000", hh, "lntb"), false, snp05.ErrInvoiceNetwork.Reason},
		// P3F9-2 (P3R9-ATT-01): a payment hash already paid or tried, for any zap request, is never paid again.
		{"a payment hash already tried", srv("1000", "1000000000", true), withHash(inv("21000", hh, "lnbc"), triedHash), false, snp05.ErrInvoicePaymentHash.Reason},
		{"no payment hash", srv("1000", "1000000000", true), withHash(inv("21000", hh, "lnbc"), ""), false, snp05.ErrInvoicePaymentHash.Reason},
		{"an upper-case payment hash", srv("1000", "1000000000", true), withHash(inv("21000", hh, "lnbc"), strings.ToUpper(newHash)), false, snp05.ErrInvoicePaymentHash.Reason},
	} {
		f.add("invoice: "+c.name, "check_invoice", obj{"zap_request": zr, "server": c.server, "invoice": c.inv, "network": "lnbc", "tried": []any{triedHash}},
			obj{"pay": c.pay, "error": c.reason})
	}
	payoutRequestCases(f, srv, inv)
	zapReceiptCases(f)
	// P3F7-2 (P3R7-ATT-02): the LNURL-pay callback a payer calls is an https URL (snp05.CheckCallback); every
	// connection to it and every redirect also passes the dial guard (public addresses only, snp03.PayerClient), so a
	// callback at a public-looking name or literal that resolves inward is refused at dialling, not here.
	for _, c := range []struct {
		cb     string
		usable bool
	}{
		{"https://ln.example/lnurlp/alice/callback", true}, {"https://ln.example/cb?tag=pay", true}, {"https://ln.example:8443/cb", true},
		{"https://169.254.169.254/latest/meta-data/iam?", true}, {"https://[2606:4700::1]/cb", true},
		{"http://ln.example/cb", false}, {"http://10.0.0.5:8080/admin", false}, {"HTTPS://ln.example/cb", false}, {"//ln.example/cb", false},
		{"https:///cb", false}, {"https://u:p@ln.example/cb", false}, {"https://ln.example/a b", false}, {"https://ln.example\\@evil.example/", false},
		{"lnurlp://ln.example/cb", false}, {"", false}, {"https://ln.example/\u00e9", false}, {"https://:443/cb", false},
		{"https://ln.example:/cb", false}, {"https://ln.example:123456/cb", false}, {"https://[::1/cb", false}, {"https://[]/cb", false},
		{"https://ln.example/cb#x", false}, {"https://a_b.example/cb", false}, {"https://ln.example?cb=1", true}, {"https://ln.example", true},
	} {
		f.add("callback: "+c.cb, "lnurl_callback", obj{"callback": c.cb}, obj{"usable": c.usable})
	}

	// Parts of a per_note offer: 8z00 notes, rate 1000, cap 10000 per hourly period.
	offer := sign(nip01.Event{Kind: snp04.KindOffer, CreatedAt: created, Tags: [][]string{{"g", "sha256d"}, {"z", "8z00"},
		{"pricing", "per_note", "1000", "10000", "3600"}, {"method", "lightning"}, {"stratum", "stratum+tcp://pool.example.com:3333", pub(rigSK)},
		{"relay", "wss://relay.example"}}}, issuerSK)
	o, err := snp04.ParseOffer(&offer)
	must(err)
	spec := []struct {
		who uint64
		z   string
	}{{aliceSK, "8z00"}, {bobSK, "10z00"}, {aliceSK, "9z00"}, {carolSK, "10z00"}, {aliceSK, "8z00"}, {aliceSK, "8z00"}}
	var notes []snp05.Listed
	for i, s := range spec {
		notes = append(notes, snp05.Listed{Note: mineNote(o.ID, s.who, s.z, uint64(i)<<32), CreatedAt: created + 10 + uint64(i)})
	}
	part := func(k, i uint64, final bool, ca *big.Int, ns []snp05.Listed) (nip01.Event, *big.Int) {
		r, spent, err := snp05.NewPart(o, k, i, final, ca, ns, created+5000)
		must(err)
		ev, _, err := r.Build(sk(issuerSK), o)
		must(err)
		return ev, spent
	}
	p1, spent := part(0, 1, false, new(big.Int), notes[:4])
	p2, _ := part(0, 2, true, spent, notes[4:])
	found := func(ns []snp05.Listed, minted ...bool) []any {
		var out []any
		for i, n := range ns {
			m := len(minted) > i && minted[i]
			out = append(out, obj{"record": hex.EncodeToString(n.Note.Raw), "created_at": n.CreatedAt, "minted": m})
		}
		return out
	}
	retagged := func(ev nip01.Event, f func(t [][]string) [][]string, key uint64) nip01.Event {
		ev.Tags = f(append([][]string{}, ev.Tags...))
		return sign(ev, key)
	}
	replace := func(ev nip01.Event, name string, tag []string) nip01.Event {
		return retagged(ev, func(t [][]string) [][]string {
			for i, x := range t {
				if x[0] == name {
					t[i] = tag
				}
			}
			return t
		}, issuerSK)
	}
	// payEdited: ev with element i of its first pay tag set to v.
	payEdited := func(ev nip01.Event, i int, v string) nip01.Event {
		return retagged(ev, func(t [][]string) [][]string {
			for k, x := range t {
				if x[0] == "pay" {
					t[k] = append([]string{}, x...)
					t[k][i] = v
					break
				}
			}
			return t
		}, issuerSK)
	}
	u := func(v uint64) string { return fmt.Sprint(v) }
	for _, c := range []struct {
		name      string
		ev        nip01.Event
		malformed bool
	}{
		{"part 1 as built", p1, false},
		{"the final part as built", p2, false},
		{"signed by another key", sign(p1, mallorySK), true},
		{"a period not of the offer", replace(p1, "period", []string{"period", u(created + 1), u(created + 3601)}), true},
		{"part 0", replace(p1, "part", []string{"part", "0"}), true},
		{"cap_applied missing", retagged(p1, func(t [][]string) [][]string {
			var out [][]string
			for _, x := range t {
				if x[0] != "cap_applied" {
					out = append(out, x)
				}
			}
			return out
		}, issuerSK), true},
		{"a reward tag: the other case", retagged(p1, func(t [][]string) [][]string { return append(t, []string{"reward", "1", "sat"}) }, issuerSK), true},
		{"two final tags", retagged(p2, func(t [][]string) [][]string { return append(t, []string{"final"}) }, issuerSK), true},
		{"a cap_applied of 60 digits", replace(p1, "cap_applied", []string{"cap_applied", strings.Repeat("9", 60)}), false},
		// P3F11-1: cap_applied and a pay weight at most 160 digits, a pay amount at most 20 (SNP-05, SNP-01 §Decimals).
		{"a cap_applied of 160 digits, the most", replace(p1, "cap_applied", []string{"cap_applied", nines(160)}), false},
		{"a cap_applied of 161 digits", replace(p1, "cap_applied", []string{"cap_applied", digits(161)}), true},
		{"a cap_applied of 4400 digits", replace(p1, "cap_applied", []string{"cap_applied", digits(longDigits)}), true},
		{"a pay weight of 161 digits", payEdited(p1, 3, digits(161)), true},
		{"a pay weight of 4400 digits", payEdited(p1, 3, digits(longDigits)), true},
		{"a pay amount of 21 digits", payEdited(p1, 2, digits(21)), true},
		{"a pay amount of 4400 digits", payEdited(p1, 2, digits(longDigits)), true},
	} {
		f.add("part: "+c.name, "part", obj{"offer": offer, "receipt": c.ev}, obj{"malformed": c.malformed})
	}
	f.add("audit: the period's two parts, consistent", "audit_period", obj{"offer": offer, "parts": []any{p1, p2}, "found": found(notes)},
		obj{"findings": []any{[]any{"consistent"}, []any{"consistent"}}})
	// Part 1 rebuilt with its n tags reversed: out of order.
	rev := retagged(p1, func(t [][]string) [][]string {
		var head, ns [][]string
		for _, x := range t {
			if x[0] == "n" {
				ns = append([][]string{x}, ns...)
			} else {
				head = append(head, x)
			}
		}
		return append(head, ns...)
	}, issuerSK)
	f.add("audit: part 1's notes out of (created_at, H) order", "audit_period", obj{"offer": offer, "parts": []any{rev}, "found": found(notes)},
		obj{"findings": []any{[]any{string(snp05.FalseAmounts), string(snp05.FalseOrder)}}}) // in that order the cap goes elsewhere
	wrongCap := replace(p2, "cap_applied", []string{"cap_applied", "0"})
	f.add("audit: part 2's cap_applied not part 1's plus what it spent", "audit_period", obj{"offer": offer, "parts": []any{p1, wrongCap}, "found": found(notes)},
		obj{"findings": []any{[]any{"consistent"}, []any{string(snp05.FalseAmounts), string(snp05.FalseCap)}}})
	greedy := retagged(p1, func(t [][]string) [][]string {
		for i, x := range t {
			if x[0] == "pay" && x[1] == pub(aliceSK) {
				t[i] = []string{"pay", x[1], "3001", x[3], x[4]}
			}
		}
		return t
	}, issuerSK)
	f.add("audit: amounts not following the notes in list order", "audit_period", obj{"offer": offer, "parts": []any{greedy}, "found": found(notes)},
		obj{"findings": []any{[]any{string(snp05.FalseAmounts)}}})
	f.add("audit: a listed note found nowhere", "audit_period", obj{"offer": offer, "parts": []any{p1}, "found": found(notes[1:])},
		obj{"findings": []any{[]any{string(snp05.Unverified)}}})
	extra := snp05.Listed{Note: mineNote(o.ID, carolSK, "8z00", 99<<32), CreatedAt: created + 100}
	withExtra := append(found(notes), obj{"record": hex.EncodeToString(extra.Note.Raw), "created_at": extra.CreatedAt, "minted": true})
	f.add("audit: a note its minter mined on the stratum, left out of a final period: omission", "audit_period",
		obj{"offer": offer, "parts": []any{p1, p2}, "found": withExtra}, obj{"findings": []any{[]any{"consistent"}, []any{string(snp05.Omission)}}})
	f.add("audit: the same, without the final part: no omission yet", "audit_period",
		obj{"offer": offer, "parts": []any{p1}, "found": withExtra}, obj{"findings": []any{[]any{"consistent"}}})
	p1b, _ := part(0, 1, false, new(big.Int), notes[:3])
	f3, _ := part(0, 3, true, spent, notes[5:])
	f.add("equivocation: one index, other tags", "equivocation", obj{"offer": offer, "pair": []any{p1, p1b}}, obj{"equivocates": true})
	f.add("equivocation: two final parts", "equivocation", obj{"offer": offer, "pair": []any{p2, f3}}, obj{"equivocates": true})
	f.add("equivocation: the same event twice", "equivocation", obj{"offer": offer, "pair": []any{p1, p1}}, obj{"equivocates": false})
	f.add("equivocation: consecutive parts", "equivocation", obj{"offer": offer, "pair": []any{p1, p2}}, obj{"equivocates": false})

	// Settles.
	rid := func(k uint64) string { return fmt.Sprintf("%064x", k+1) }
	// P3F8-1: a plan_settles case is the issuer's next payout: owed (the payee's due periods, ascending), sent (every
	// payout payment to the payee its own wallet made: the zap request, payment_hash, state settled / pending / failed),
	// and the ledger the receipt ids resolve against (N2SF-29: the issuer never judges its own payments).
	// P3F9-4: a due period is its receipt and index; the msat it pays is the ledger's period_owed.
	// planIn is a plan_settles case over the periods owed, nothing sent. A period between two of them that is not
	// listed has no final part yet (not_final), so no run spans it (N2SF-27 folds only across final periods owing
	// nothing); finalGaps sets not_final to [] for the cases where the gap is final and owes nothing.
	planIn := func(owed []any) obj {
		rs, po := obj{}, obj{}
		due, notFinal, listed := []any{}, []any{}, map[uint64]bool{}
		for _, d := range owed {
			d := d.(obj)
			rs[d["receipt"].(string)] = obj{"offer": offerO, "pot": false, "period": d["period"], "final": true}
			po[fmt.Sprint(d["period"])] = d["msat"]
			due = append(due, obj{"receipt": d["receipt"], "period": d["period"]})
			listed[uint64Of(d["period"])] = true
		}
		if len(owed) > 0 {
			for k := uint64Of(owed[0].(obj)["period"]); k < uint64Of(owed[len(owed)-1].(obj)["period"]); k++ {
				if !listed[k] {
					notFinal = append(notFinal, k)
				}
			}
		}
		return obj{"owed": due, "sent": []any{}, "receipts": rs, "period_owed": po, "payee": pub(aliceSK), "not_final": notFinal,
			"pot_owed": "0", "issuer": pub(issuerSK)}
	}
	finalGaps := func(c obj) obj { c["not_final"] = []any{}; return c }
	// P3F9-5: nothing owed is no error; a refused input is {"error": "settles" | "sent"}.
	nothing := obj{"tags": []any{}, "rest": []any{}}
	var owed72 []any
	for k := uint64(0); k < 72; k++ {
		owed72 = append(owed72, obj{"receipt": rid(k), "period": k, "msat": "100"})
	}
	// P3R2-COR-01: past 24 periods owed, one range folds the run with the most periods (the oldest on a tie), the
	// other periods follow one tag each, oldest first. 72 contiguous hourly periods: one range tag over all of them.
	f.add("72 hourly periods: one range tag over all of them", "plan_settles", planIn(owed72),
		obj{"tags": []any{[]any{"settles", rid(0), "7200", rid(71)}}, "rest": []any{}})
	// The range folds only a contiguous run. Owed {3, 31…60} (4…30 paid): the run 31…60 folds, 3 one tag: never a
	// range over the paid periods, and nothing left.
	owedGap := []any{obj{"receipt": rid(3), "period": 3, "msat": "100"}}
	for k := uint64(31); k <= 60; k++ {
		owedGap = append(owedGap, obj{"receipt": rid(k), "period": k, "msat": "100"})
	}
	f.add("a gap after the oldest period: the run behind it folds, the oldest one tag", "plan_settles", planIn(owedGap),
		obj{"tags": []any{[]any{"settles", rid(31), "3000", rid(60)}, []any{"settles", rid(3), "100"}}, "rest": []any{}})
	// COR-01's stall: owed {3, 31…102}, 1 msat each — 24 singles would carry 24 msat for ever; one zap carries all 73.
	owedStall := []any{obj{"receipt": rid(3), "period": 3, "msat": "1"}}
	for k := uint64(31); k <= 102; k++ {
		owedStall = append(owedStall, obj{"receipt": rid(k), "period": k, "msat": "1"})
	}
	f.add("an isolated oldest period before a run of 72 at 1 msat: one zap carries all 73", "plan_settles", planIn(owedStall),
		obj{"tags": []any{[]any{"settles", rid(31), "72", rid(102)}, []any{"settles", rid(3), "1"}}, "rest": []any{}})
	// N2SF-27 (SNPS-0056): the same with 4…30 final and owing nothing, not listed: the run spans them, one range.
	f.add("an isolated oldest period before a run of 72, the gap final and owing nothing: one range of 73", "plan_settles", finalGaps(planIn(owedStall)),
		obj{"tags": []any{[]any{"settles", rid(3), "73", rid(102)}}, "rest": []any{}})
	// A run of 30 (0…29), a gap (30…39 not owed: paid, or the final part not published), then a run of 32
	// (40…71): the longer run folds, the 23 oldest of the other run one each, the 7 newest of it left.
	var owedMix, tagsMix, restMix []any
	tagsMix = append(tagsMix, []any{"settles", rid(40), "3200", rid(71)})
	for k := uint64(0); k < 72; k++ {
		if k >= 30 && k < 40 {
			continue
		}
		owedMix = append(owedMix, obj{"receipt": rid(k), "period": k, "msat": "100"})
		switch {
		case k < 23:
			tagsMix = append(tagsMix, []any{"settles", rid(k), "100"})
		case k < 30:
			restMix = append(restMix, k)
		}
	}
	f.add("two runs and a gap: the longer run folds, the gap is never spanned", "plan_settles", planIn(owedMix),
		obj{"tags": tagsMix, "rest": restMix})
	// Two runs of 30: the oldest folds.
	var owedTie, tagsTie, restTie []any
	tagsTie = append(tagsTie, []any{"settles", rid(0), "3000", rid(29)})
	for k := uint64(0); k < 70; k++ {
		if k >= 30 && k < 40 {
			continue
		}
		owedTie = append(owedTie, obj{"receipt": rid(k), "period": k, "msat": "100"})
		switch {
		case k >= 40 && k < 63:
			tagsTie = append(tagsTie, []any{"settles", rid(k), "100"})
		case k >= 63:
			restTie = append(restTie, k)
		}
	}
	f.add("two runs of equal length: the oldest folds", "plan_settles", planIn(owedTie), obj{"tags": tagsTie, "rest": restTie})
	// P3R2-COR-03: periods owing the payee nothing join a run only inside the range: never a single tag, never a
	// range end, never left over.
	var owedZ []any
	for k := uint64(0); k < 40; k++ {
		m := "10"
		if k%5 == 0 || k == 39 {
			m = "0"
		}
		owedZ = append(owedZ, obj{"receipt": rid(k), "period": k, "msat": m})
	}
	f.add("periods owing nothing inside a run: inside the range only, never its ends", "plan_settles", planIn(owedZ),
		obj{"tags": []any{[]any{"settles", rid(1), "310", rid(38)}}, "rest": []any{}})
	var tagsZ []any
	for k := uint64(1); k < 10; k++ {
		if k != 5 {
			tagsZ = append(tagsZ, []any{"settles", rid(k), "10"})
		}
	}
	f.add("24 or fewer owed something: one tag each, periods owing nothing dropped", "plan_settles", planIn(owedZ[:10]),
		obj{"tags": tagsZ, "rest": []any{}})
	f.add("only periods owing nothing: nothing to pay, no error", "plan_settles", planIn(owedZ[:1]), nothing)
	var owed3 []any
	var tags3 []any
	for k := uint64(0); k < 3; k++ {
		owed3 = append(owed3, obj{"receipt": rid(k), "period": k, "msat": "250"})
		tags3 = append(tags3, []any{"settles", rid(k), "250"})
	}
	f.add("3 periods: one tag each", "plan_settles", planIn(owed3), obj{"tags": tags3, "rest": []any{}})
	// P3R4-COR-10: the run with the most periods owed something folds, not the longest: run A = 0…40 owes only at 0,
	// 20 and 40 (41 periods, 3 owing), run B = 50…54 owes at each (5), and 22 isolated periods 60, 62, …, 102 follow.
	// B folds; 0, 20 and 40 are singles, then the 20 oldest isolated ones; 100 and 102 wait.
	var owedMost, tagsMost, restMost []any
	tagsMost = append(tagsMost, []any{"settles", rid(50), "500", rid(54)})
	for k := uint64(0); k <= 40; k++ {
		m := "0"
		if k%20 == 0 {
			m = "100"
			tagsMost = append(tagsMost, []any{"settles", rid(k), "100"})
		}
		owedMost = append(owedMost, obj{"receipt": rid(k), "period": k, "msat": m})
	}
	for k := uint64(50); k <= 54; k++ {
		owedMost = append(owedMost, obj{"receipt": rid(k), "period": k, "msat": "100"})
	}
	for k := uint64(60); k <= 102; k += 2 {
		owedMost = append(owedMost, obj{"receipt": rid(k), "period": k, "msat": "100"})
		if k < 100 {
			tagsMost = append(tagsMost, []any{"settles", rid(k), "100"})
		} else {
			restMost = append(restMost, k)
		}
	}
	f.add("a long run owing little and a short run owing more: the run with the most periods owed folds", "plan_settles",
		planIn(owedMost), obj{"tags": tagsMost, "rest": restMost})
	f.add("nothing owed: no tag, no error", "plan_settles", planIn([]any{}), nothing)
	// P3F9-4 (P3R9-MON-01, AUD-01): the tag carries the ledger's msat, whatever else the caller holds.
	f.add("the tag's msat is the ledger's", "plan_settles", planIn([]any{obj{"receipt": rid(3), "period": uint64(3), "msat": "250"}}),
		obj{"tags": []any{[]any{"settles", rid(3), "250"}}, "rest": []any{}})
	notAsc := planIn([]any{obj{"receipt": rid(3), "period": uint64(3), "msat": "100"}, obj{"receipt": rid(2), "period": uint64(2), "msat": "100"}})
	notAsc["owed"] = []any{obj{"receipt": rid(3), "period": uint64(3)}, obj{"receipt": rid(2), "period": uint64(2)}}
	f.add("due periods not ascending: refused", "plan_settles", notAsc, obj{"error": "settles"})
	// P3R14-MON-01: one zap carries at most the payee server's maxSendable and MaxZapMsat: the range is cut at its
	// last period within it, the other periods join only while the sum stays within it, the rest wait; a period past
	// it on its own waits and never blocks the others.
	capped := func(name string, owed []any, maxSendable string, x obj) {
		c := planIn(owed)
		c["max_sendable"] = maxSendable
		f.add(name, "plan_settles", c, x)
	}
	periods := func(n uint64, msat string) []any {
		var out []any
		for k := uint64(0); k < n; k++ {
			out = append(out, obj{"receipt": rid(k), "period": k, "msat": msat})
		}
		return out
	}
	ks := func(a, b uint64) []any {
		out := []any{}
		for k := a; k < b; k++ {
			out = append(out, k)
		}
		return out
	}
	singles := func(a, b uint64, msat string) []any {
		out := []any{}
		for k := a; k < b; k++ {
			out = append(out, []any{"settles", rid(k), msat})
		}
		return out
	}
	capped("two periods of 5·10^17 at MaxZapMsat: one planned, one waits", periods(2, "500000000000000000"), "922337203685477580",
		obj{"tags": singles(0, 1, "500000000000000000"), "rest": ks(1, 2)})
	capped("a maxSendable past MaxZapMsat is capped at it", periods(2, "500000000000000000"), "100000000000000000000",
		obj{"tags": singles(0, 1, "500000000000000000"), "rest": ks(1, 2)})
	capped("24 periods of 5000000 at a maxSendable of 100000000: 20 planned, 4 wait", periods(24, "5000000"), "100000000",
		obj{"tags": singles(0, 20, "5000000"), "rest": ks(20, 24)})
	capped("24 periods of 5000000 at a maxSendable of 99999999: 19 planned, 5 wait", periods(24, "5000000"), "99999999",
		obj{"tags": singles(0, 19, "5000000"), "rest": ks(19, 24)})
	capped("72 periods of 2·10^16: the range cut at 46 (within MaxZapMsat), 26 wait", periods(72, "20000000000000000"), "922337203685477580",
		obj{"tags": []any{[]any{"settles", rid(0), "920000000000000000", rid(45)}}, "rest": ks(46, 72)})
	capped("72 periods at a maxSendable below two of them: no range, one single, 71 wait", periods(72, "20000000000000000"), "30000000000000000",
		obj{"tags": singles(0, 1, "20000000000000000"), "rest": ks(1, 72)})
	bigFirst := append([]any{obj{"receipt": rid(0), "period": uint64(0), "msat": "1000"}}, periods(4, "10")[1:]...)
	capped("the oldest period past maxSendable on its own is held; the others are planned", bigFirst, "500",
		obj{"tags": singles(1, 4, "10"), "rest": []any{}, "held": ks(0, 1)})
	// N2SF-4 (SNPS-0041): a maxSendable of 0 (or none) is bound 0: every open period held at the destination, no error.
	badCap := planIn(periods(2, "100"))
	badCap["max_sendable"] = "0"
	f.add("a maxSendable of 0: every period held (no-pay-address), no error", "plan_settles", badCap, obj{"tags": []any{}, "rest": []any{}, "held": ks(0, 2)})
	// N2SF-1, N2SF-10, N2SF-14 (SNPS-0038, SNPS-0043, SNPS-0046): one zap carries at least the server's minSendable, in
	// one linear pass: all owed below it is carried (below-min); a plan below it is planned again, without a range, from
	// the oldest period owing it alone, the periods before held; with none, every period is held (no-pay-address).
	bounded := func(name string, owed []any, minSendable, maxSendable string, x obj) {
		c := planIn(owed)
		c["min_sendable"], c["max_sendable"] = minSendable, maxSendable
		f.add(name, "plan_settles", c, x)
	}
	pair := []any{obj{"receipt": rid(0), "period": uint64(0), "msat": "600000"}, obj{"receipt": rid(1), "period": uint64(1), "msat": "1200000"}}
	// N2SF-21 (SNPS-0052): a period below the least is carried whatever else is owed — held is only a period over the
	// most, or every period at a server taking no zap — so its flag never flips between runs.
	bounded("minSendable 1000000, maxSendable 1500000, owed 600000 and 1200000: period 1 paid alone, period 0 carried", pair, "1000000", "1500000",
		obj{"tags": singles(1, 2, "1200000"), "rest": []any{}, "carried": ks(0, 1)})
	ux01 := append(slices.Clone(pair), obj{"receipt": rid(2), "period": uint64(2), "msat": "1200000"}, obj{"receipt": rid(3), "period": uint64(3), "msat": "1200000"})
	bounded("minSendable 1000000, maxSendable 1500000, owed 600000 then three of 1200000: one 1200000 paid, two wait, period 0 carried", ux01, "1000000", "1500000",
		obj{"tags": singles(1, 2, "1200000"), "rest": ks(2, 4), "carried": ks(0, 1)})
	trio := append(slices.Clone(pair), obj{"receipt": rid(2), "period": uint64(2), "msat": "400000"})
	bounded("minSendable 1000000, maxSendable 1500000, owed 600000, 1200000 and 400000: 600000 and 400000 paid, 1200000 waits", trio, "1000000", "1500000",
		obj{"tags": []any{[]any{"settles", rid(0), "600000"}, []any{"settles", rid(2), "400000"}}, "rest": ks(1, 2)})
	stall := append([]any{obj{"receipt": rid(0), "period": uint64(0), "msat": "90000"}}, periods(6, "20000")[1:]...)
	bounded("minSendable 95000, maxSendable 100000, 90000 then five of 20000: no zap planned, every period carried", stall, "95000", "100000",
		obj{"tags": []any{}, "rest": []any{}, "carried": ks(0, 6)})
	bounded("everything owed below minSendable: nothing planned, every period carried", periods(3, "10"), "31", "1000",
		obj{"tags": []any{}, "rest": []any{}, "carried": ks(0, 3)})
	// N2SDKR2-ATT-01 (SNPS-0043): min = max, 999 msat in each of 100 periods: one linear plan, every period carried.
	bounded("minSendable = maxSendable = 1000, 100 periods of 999: every period carried", periods(100, "999"), "1000", "1000",
		obj{"tags": []any{}, "rest": []any{}, "carried": ks(0, 100)})
	// N2SF-27 (SNPS-0050, SNPS-0056): a payee owed 40 msat in the odd periods 1..59 is one range of 1200 at [1000, 10^8],
	// the even ones listed at 0 or not listed but final and owing nothing; not final, no run folds and all 30 are
	// carried.
	var alt, odd []any
	for k := uint64(1); k <= 59; k++ {
		d := obj{"receipt": rid(k), "period": k, "msat": fmt.Sprint(40 * (k % 2))}
		alt = append(alt, d)
		if k%2 == 1 {
			odd = append(odd, d)
		}
	}
	bounded("40 msat in the odd periods 1..59, the even ones due at 0: one range of 1200", alt, "1000", "100000000",
		obj{"tags": []any{[]any{"settles", rid(1), "1200", rid(59)}}, "rest": []any{}})
	oddCarried := []any{}
	for k := uint64(1); k <= 59; k += 2 {
		oddCarried = append(oddCarried, k)
	}
	// N2SF-27 (SNPS-0056): the even ones not due, final and owing nothing: the planner folds across them all the same.
	f.add("40 msat in the odd periods 1..59, the even ones not due: one range of 1200", "plan_settles",
		func() obj {
			c := finalGaps(planIn(odd))
			c["min_sendable"], c["max_sendable"] = "1000", "100000000"
			return c
		}(), obj{"tags": []any{[]any{"settles", rid(1), "1200", rid(59)}}, "rest": []any{}})
	bounded("40 msat in the odd periods 1..59, the even ones not due and not final: no run, all 30 carried", odd, "1000", "100000000",
		obj{"tags": []any{}, "rest": []any{}, "carried": oddCarried})
	bounded("minSendable = maxSendable = 1998, 100 periods of 999: a range of two, 98 wait", periods(100, "999"), "1998", "1998",
		obj{"tags": []any{[]any{"settles", rid(0), "1998", rid(1)}}, "rest": ks(2, 100)})
	bounded("minSendable = maxSendable = 30, three of 10: one zap of exactly 30", periods(3, "10"), "30", "30",
		obj{"tags": singles(0, 3, "10"), "rest": []any{}})
	// N2SDKR2-ATT-02 (SNPS-0044): past 24 periods the range is planned first and pushes out period 1, which fits the
	// bounds alone; planned again without a range from it: [950, 10 × 5] = 1000.
	att02 := []any{obj{"receipt": rid(1), "period": uint64(1), "msat": "950"}}
	for k := uint64(3); k <= 32; k++ {
		att02 = append(att02, obj{"receipt": rid(k), "period": k, "msat": "10"})
	}
	bounded("[900, 1000], 950 in period 1 and 10 in periods 3..32: the range is below the least, planned again from period 1 without a range", att02, "900", "1000",
		obj{"tags": append([]any{[]any{"settles", rid(1), "950"}}, singles(3, 8, "10")...), "rest": ks(8, 33)})
	bounded("the sum at minSendable exactly: planned", periods(3, "10"), "30", "1000", obj{"tags": singles(0, 3, "10"), "rest": []any{}})
	bounded("a minSendable above maxSendable: no zap reaches the server, every period held", periods(3, "10"), "2000", "1000",
		obj{"tags": []any{}, "rest": []any{}, "held": ks(0, 3)})
	// N2SF-3 (SNPS-0040): a period past the bound on its own is held and splits its run like a paid period, so the run
	// behind it still folds: zapMax 100, period 0 owes 200, periods 1..48 owe 1 — one range over 1..48.
	gapRun := append([]any{obj{"receipt": rid(0), "period": uint64(0), "msat": "200"}}, periods(49, "1")[1:]...)
	capped("a held first period splits the run: one range over the 48 behind it", gapRun, "100",
		obj{"tags": []any{[]any{"settles", rid(1), "48", rid(48)}}, "rest": []any{}, "held": ks(0, 1)})
	review := []any{obj{"receipt": rid(1), "period": uint64(1), "msat": "1000000000"}}
	for k := uint64(2); k <= 100; k++ {
		review = append(review, obj{"receipt": rid(k), "period": k, "msat": "30"})
	}
	bounded("period 1 owes 10^9 at maxSendable 10^8, periods 2..100 owe 30: one range of 2970, period 1 held", review, "1000", "100000000",
		obj{"tags": []any{[]any{"settles", rid(2), "2970", rid(100)}}, "rest": []any{}, "held": []any{uint64(1)}})
	receipts := obj{}
	periodOwed := obj{}
	for k := uint64(0); k < 10; k++ {
		receipts[rid(k)] = obj{"offer": offerO, "pot": false, "period": k, "final": true}
		periodOwed[fmt.Sprint(k)] = "100"
	}
	// P3R2-COR-03: periods 10 and 12 owe the payee 100, 11 nothing.
	for k, m := range map[uint64]string{10: "100", 11: "0", 12: "100"} {
		receipts[rid(k)] = obj{"offer": offerO, "pot": false, "period": k, "final": true}
		periodOwed[fmt.Sprint(k)] = m
	}
	receipts[rid(50)] = obj{"offer": offerO, "pot": true, "period": 0, "final": false}
	// Non-final parts: 60 and 61 of period 9, 62 of period 2, 63 of period 4. Re-signed final parts: 70 of period 1,
	// 71 of period 3. 90 a final part of another offer.
	receipts[rid(60)] = obj{"offer": offerO, "pot": false, "period": 9, "final": false}
	receipts[rid(61)] = obj{"offer": offerO, "pot": false, "period": 9, "final": false}
	receipts[rid(62)] = obj{"offer": offerO, "pot": false, "period": 2, "final": false}
	receipts[rid(63)] = obj{"offer": offerO, "pot": false, "period": 4, "final": false}
	receipts[rid(64)] = obj{"offer": offerO, "pot": false, "period": 5, "final": false}
	receipts[rid(70)] = obj{"offer": offerO, "pot": false, "period": 1, "final": true}
	receipts[rid(71)] = obj{"offer": offerO, "pot": false, "period": 3, "final": true}
	receipts[rid(90)] = obj{"offer": offerP, "pot": false, "period": 0, "final": true}
	payee := pub(aliceSK)
	payeeTag := []string{"payee", payee}
	issuer := pub(issuerSK)
	// P3F6-4, P3F7-4: a judge_payouts case is a history: the payments of the issuer's (and others') zaps to alice as a
	// reader holds them, each {id, created_at, signer, amount, tags} of its zap request and {receipt_id,
	// receipt_created_at} of its zap receipt, judged in the payment order (receipt_created_at, then receipt_id)
	// whatever order the file lists them; expect.verdicts one per payment in that order ({id, receipt_id, receipt, ok,
	// spans, refused, paid_msat}, P3F5-4's form), expect.paid_msat their sum — alice's SNP-08 <paid>. A case of two or
	// more payments is written twice: in the judging order and reversed. Unless a case says otherwise, a zap's receipt
	// is published 5 s after its request, under the id rcptOf(the request's id), signed by the LNURL server (bob, the
	// zap request's p), its bolt11's payment hash hashOf(the receipt id). P3F8-2: a payment counts only through its one
	// zap receipt — signed by the zap request's p, with a payment hash, the first of its
	// hash in (created_at, id); "receipt" is null for a counting receipt, else why not (receipt-signer,
	// receipt-duplicate), the payment then not judged. A receipt past 2^53 − 1 never reads (P3F12-1), so no case holds
	// one.
	zapID := func(n int) string { return fmt.Sprintf("%064x", 0xa000+n) }
	rcptOf := func(zid string) string { return zid[:60] + "b" + zid[61:] }
	hashOf := func(rid string) string { return "c" + rid[1:] }
	server := pub(bobSK)
	type vz struct {
		id      string
		at      uint64
		signer  string
		amount  string
		tags    [][]string
		ok      bool
		spans   any
		refused [][]any
		rcpt    string // the receipt id ("": rcptOf(id))
		paid    uint64 // the receipt's created_at (0: at + 5)
		hash    string // the payment hash ("": hashOf(the receipt id))
		rpub    string // the receipt's signer ("": the server)
		why     string // the expected receipt outcome ("": it counts)
		p       string // the zap request's p ("": the payee's key; for an ln: guest the server's)
		noE     bool   // P3F10-5: no e tag is added (else ["e", <offer>] follows the payee tag when the zap has none)
	}
	payment := func(z vz) (string, uint64) {
		r, p := z.rcpt, z.paid
		if r == "" {
			r = rcptOf(z.id)
		}
		if p == 0 {
			p = z.at + 5
		}
		return r, p
	}
	zapOf := func(z vz) obj {
		r, p := payment(z)
		h, rp, zp := z.hash, z.rpub, z.p
		if h == "" {
			h = hashOf(r)
		}
		if rp == "" {
			rp = server
		}
		if zp == "" {
			zp = payee
		}
		return obj{"id": z.id, "created_at": z.at, "signer": z.signer, "p": zp, "amount": z.amount, "tags": z.tags,
			"payment_hash": h, "receipt_id": r, "receipt_pubkey": rp, "receipt_created_at": p}
	}
	history := func(name, kind string, in obj, zaps []vz, name2 string, msatAt int, spansKey string) {
		zaps = slices.Clone(zaps)
		for i := range zaps {
			if kind == "judge_ln_payouts" && zaps[i].p == "" {
				zaps[i].p = server
			}
			if !zaps[i].noE {
				zaps[i].tags = withOffer(zaps[i].tags, offerO)
			}
		}
		var verdicts, listed []any
		total := new(big.Int)
		for _, z := range zaps {
			e := payoutExpect(z.ok && z.why == "", z.spans, z.amount, z.tags, name2, msatAt, z.refused)
			e["receipt"] = nil
			if z.why != "" {
				e["receipt"] = z.why
			}
			if spansKey != "spans" {
				delete(e, "spans")
				e[spansKey] = z.spans
				if !z.ok || z.why != "" {
					e[spansKey] = nil
				}
			}
			e["id"] = z.id
			e["receipt_id"], _ = payment(z)
			m, _ := new(big.Int).SetString(e["paid_msat"].(string), 10)
			total.Add(total, m)
			verdicts = append(verdicts, e)
			listed = append(listed, zapOf(z))
		}
		expect := obj{"verdicts": verdicts, "paid_msat": total.String()}
		with := func(zs []any) obj {
			c := obj{"zaps": zs}
			for k, v := range in {
				c[k] = v
			}
			return c
		}
		f.add(name, kind, with(listed), expect)
		if len(zaps) > 1 {
			rev := make([]any, len(listed))
			for i := range listed {
				rev[i] = listed[len(listed)-1-i]
			}
			f.add(name+" (met in reverse)", kind, with(rev), expect)
		}
	}
	ledgerIn := func(notFinal []uint64) obj {
		if notFinal == nil {
			notFinal = []uint64{}
		}
		return obj{"receipts": receipts, "period_owed": periodOwed, "payee": payee, "not_final": notFinal, "pot_owed": "445000", "issuer": issuer,
			"server_keys": []any{server}}
	}
	// paidBefore: one earlier issuer zap per period (its final part, 100 msat), each settling it — the history that
	// makes those periods paid when a later zap names them.
	paidBefore := func(periods []uint64) []vz {
		var out []vz
		for i, k := range periods {
			out = append(out, vz{id: zapID(i + 1), at: 1700000000 + uint64(i), signer: issuer, amount: "100",
				tags: [][]string{payeeTag, {"settles", rid(k), "100"}}, ok: true, spans: []any{[]any{false, k, k}}})
		}
		return out
	}
	// payoutS: the zap judged (signed by signer, created after every zap of paid), after the issuer's zaps settling
	// paid; notFinal are periods whose final part is not published. ok is its zap-level verdict; refused lists
	// [index, reason] of its tags that settle nothing (the index counts the zap's settles tags from 0).
	payoutS := func(name, signer string, amount string, tags [][]string, paid, notFinal []uint64, ok bool, spans any, refused ...[]any) {
		zaps := append(paidBefore(paid), vz{id: zapID(0), at: 1700001000, signer: signer, amount: amount, tags: tags, ok: ok,
			spans: spans, refused: refused})
		history("payout: "+name, "judge_payouts", ledgerIn(notFinal), zaps, "settles", 2, "spans")
	}
	payoutF := func(name string, amount string, tags [][]string, paid, notFinal []uint64, ok bool, spans any, refused ...[]any) {
		payoutS(name, issuer, amount, tags, paid, notFinal, ok, spans, refused...)
	}
	payout := func(name string, amount string, tags [][]string, paid []uint64, ok bool, spans any, refused ...[]any) {
		payoutF(name, amount, append([][]string{payeeTag}, tags...), paid, nil, ok, spans, refused...)
	}
	// hist: a history of issuer zaps to alice, given in the judging order (the payment order: receipt_created_at, then
	// receipt_id).
	hist := func(name string, zaps ...vz) {
		for i := range zaps {
			if zaps[i].signer == "" {
				zaps[i].signer = issuer
			}
			zaps[i].tags = append([][]string{payeeTag}, zaps[i].tags...)
		}
		history("payouts: "+name, "judge_payouts", ledgerIn(nil), zaps, "settles", 2, "spans")
	}
	payout("one period, its amount", "100", [][]string{{"settles", rid(0), "100"}}, nil, true, []any{[]any{false, 0, 0}})
	payout("one period, a msat short: the tag settles nothing", "99", [][]string{{"settles", rid(0), "99"}}, nil, true, []any{}, []any{0, "amount"})
	// P3F5-4 (P3R5-COR-02, MON-01, AUD-02): tags are judged one by one; a refused tag blocks nothing.
	payout("one good tag and one short tag: the good one settles, the short one settles nothing", "199",
		[][]string{{"settles", rid(0), "100"}, {"settles", rid(1), "99"}}, nil, true, []any{[]any{false, 0, 0}}, []any{1, "amount"})
	hist("the short period repaid by a later correct zap: a refused tag blocked nothing",
		vz{id: zapID(1), at: 1700000000, amount: "199", tags: [][]string{{"settles", rid(0), "100"}, {"settles", rid(1), "99"}}, ok: true,
			spans: []any{[]any{false, 0, 0}}, refused: [][]any{{1, "amount"}}},
		vz{id: zapID(2), at: 1700000100, amount: "100", tags: [][]string{{"settles", rid(1), "100"}}, ok: true, spans: []any{[]any{false, 1, 1}}})
	payout("a crash retry naming a period paid before and a new one: the new one settles", "200",
		[][]string{{"settles", rid(0), "100"}, {"settles", rid(1), "100"}}, []uint64{1}, true, []any{[]any{false, 0, 0}}, []any{1, "already-paid"})
	payout("an unknown receipt beside a good tag: the good one settles", "105",
		[][]string{{"settles", rid(0), "100"}, {"settles", rid(300), "5"}}, nil, true, []any{[]any{false, 0, 0}}, []any{1, "unknown"})
	payout("a range with a single inside it, cut out", "500", [][]string{{"settles", rid(0), "400", rid(4)}, {"settles", rid(2), "100"}}, nil, true,
		[]any{[]any{false, 2, 2}, []any{false, 0, 1}, []any{false, 3, 4}})
	payout("a range counting the single inside it twice: the range settles nothing, the single settles", "600",
		[][]string{{"settles", rid(0), "500", rid(4)}, {"settles", rid(2), "100"}}, nil, true, []any{[]any{false, 2, 2}}, []any{0, "amount"})
	payout("a period already paid", "100", [][]string{{"settles", rid(1), "100"}}, []uint64{1}, true, []any{}, []any{0, "already-paid"})
	payout("a range over a period already paid", "500", [][]string{{"settles", rid(0), "500", rid(4)}}, []uint64{3}, true, []any{}, []any{0, "already-paid"})
	payout("a part that is not final", "100", [][]string{{"settles", rid(60), "100"}}, nil, true, []any{}, []any{0, "not-final"})
	payout("a pot receipt", "445000", [][]string{{"settles", rid(50), "445000"}}, nil, true, []any{[]any{true, 0, 0}})
	payout("settles not adding up to the amount", "101", [][]string{{"settles", rid(0), "100"}}, nil, false, nil)
	payout("two range tags", "300", [][]string{{"settles", rid(0), "200", rid(1)}, {"settles", rid(2), "100", rid(3)}}, nil, false, nil)
	// P3 R1 EXT-12: a 4th element always makes a range; elements after it are ignored (room to grow)
	payout("a range with a 5th element: ignored", "200", [][]string{{"settles", rid(0), "200", rid(1), "later"}}, nil, true, []any{[]any{false, 0, 1}})
	payout("a 4th element that is not a receipt id: not in form", "100", [][]string{{"settles", rid(0), "100", "later"}}, nil, false, nil)
	// P3F11-1: a settles <msat> is at most 20 digits (SNP-01 §Decimals), refused by its length: the zap settles nothing.
	payout("a settles msat of 21 digits: not in form", "100", [][]string{{"settles", rid(0), digits(21)}}, nil, false, nil)
	payout("a settles msat of 4400 digits: not in form", "100", [][]string{{"settles", rid(0), digits(longDigits)}}, nil, false, nil)
	// AUD-07: the payee is named, and is the ledger's.
	payoutF("no payee tag", "100", [][]string{{"settles", rid(0), "100"}}, nil, nil, false, nil)
	payoutF("another payee's tag", "100", [][]string{{"payee", pub(bobSK)}, {"settles", rid(0), "100"}}, nil, nil, false, nil)
	payoutF("two payee tags", "100", [][]string{payeeTag, payeeTag, {"settles", rid(0), "100"}}, nil, nil, false, nil)
	// COR-03: a range never spans a period without its final part.
	payoutF("a range over a non-final middle period", "500", [][]string{payeeTag, {"settles", rid(0), "500", rid(4)}}, nil, []uint64{2}, true, []any{}, []any{0, "not-final"})
	payoutF("a range whose periods are all final", "500", [][]string{payeeTag, {"settles", rid(0), "500", rid(4)}}, nil, []uint64{7}, true,
		[]any{[]any{false, 0, 4}})
	// P3R6-COR-05: a range spanning a non-final period whose end owes nothing: not-final comes first.
	payoutF("a range ending on a period owing nothing over a non-final period: not-final first", "300",
		[][]string{payeeTag, {"settles", rid(8), "300", rid(11)}}, nil, []uint64{9}, true, []any{}, []any{0, "not-final"})
	// AUD-08: two ids of one re-signed final part are one period: naming both, or the other id of a paid one, pays twice.
	payout("two ids of one final part in one zap", "200", [][]string{{"settles", rid(1), "100"}, {"settles", rid(70), "100"}}, nil, false, nil)
	payout("the other id of a period already paid", "100", [][]string{{"settles", rid(70), "100"}}, []uint64{1}, true, []any{}, []any{0, "already-paid"})
	// P3R2-AUD-04: a zap request a stranger signed is a gift: it settles nothing and blocks nothing.
	payoutS("signed by a stranger: settles nothing", pub(mallorySK), "100", [][]string{payeeTag, {"settles", rid(0), "100"}}, nil, nil, false, nil)
	hist("the issuer's zap after a stranger's for the same period",
		vz{id: zapID(1), at: 1700000000, signer: pub(mallorySK), amount: "100", tags: [][]string{{"settles", rid(0), "100"}}},
		vz{id: zapID(2), at: 1700000100, amount: "100", tags: [][]string{{"settles", rid(0), "100"}}, ok: true, spans: []any{[]any{false, 0, 0}}})
	// P3R2-COR-03: a single tag never names a period owing the payee nothing; a range never ends on one, but may hold one.
	payout("a single tag of 0 msat", "100", [][]string{{"settles", rid(11), "0"}, {"settles", rid(10), "100"}}, nil, false, nil)
	payout("a range holding a period owing nothing", "200", [][]string{{"settles", rid(10), "200", rid(12)}}, nil, true, []any{[]any{false, 10, 12}})
	payout("a range ending on a period owing nothing", "100", [][]string{{"settles", rid(10), "100", rid(11)}}, nil, true, []any{}, []any{0, "range-end"})
	payout("a range starting on a period owing nothing", "100", [][]string{{"settles", rid(11), "100", rid(12)}}, nil, true, []any{}, []any{0, "range-end"})
	// P3F4-7 (P3R4-COR-03, AUD-04): a range adds its msat to <paid> once — 300 for three periods of 100, never 900.
	payout("a 3-period range: <paid> adds its msat once", "300", [][]string{{"settles", rid(0), "300", rid(2)}}, nil, true,
		[]any{[]any{false, 0, 2}})
	payout("a range whose sum is a period's amount short: settles none of its periods", "200",
		[][]string{{"settles", rid(0), "200", rid(2)}}, nil, true, []any{}, []any{0, "amount"})
	// P3R2-COR-06: a range's last period is later than its first.
	payout("a range with equal ends", "100", [][]string{{"settles", rid(3), "100", rid(3)}}, nil, false, nil)
	payout("a range with reversed ends", "500", [][]string{{"settles", rid(4), "500", rid(0)}}, nil, false, nil)
	// P3F6-4 (P3R6-COR-03, MON-03): a single tag names a period only through its final part. A non-final part is
	// refused not-final; it never names its period twice and is never cut out of a range.
	payout("a non-final part and the final part of one period: the final part settles", "200",
		[][]string{{"settles", rid(60), "100"}, {"settles", rid(9), "100"}}, nil, true, []any{[]any{false, 9, 9}}, []any{0, "not-final"})
	payout("two non-final parts of one period beside a good tag: the good tag settles", "300",
		[][]string{{"settles", rid(0), "100"}, {"settles", rid(60), "100"}, {"settles", rid(61), "100"}}, nil, true,
		[]any{[]any{false, 0, 0}}, []any{1, "not-final"}, []any{2, "not-final"})
	payout("a range over a period a non-final single names, its msat counting that period: settles", "600",
		[][]string{{"settles", rid(0), "500", rid(4)}, {"settles", rid(62), "100"}}, nil, true, []any{[]any{false, 0, 4}}, []any{1, "not-final"})
	payout("a range over a period a non-final single names, its msat leaving it out: amount", "500",
		[][]string{{"settles", rid(0), "400", rid(4)}, {"settles", rid(62), "100"}}, nil, true, []any{}, []any{1, "not-final"}, []any{0, "amount"})
	// P3F6-4 (P3R6-AUD-03): a range end named by a single tag of the zap (another id of its final part) makes the zap
	// not in form; a non-final part of an end's period names nothing.
	payout("a single naming the range's first end: not in form", "300", [][]string{{"settles", rid(1), "200", rid(3)}, {"settles", rid(70), "100"}}, nil, false, nil)
	payout("a single naming the range's last end: not in form", "300", [][]string{{"settles", rid(1), "200", rid(3)}, {"settles", rid(71), "100"}}, nil, false, nil)
	payout("a non-final single on a range end's period: the range settles", "600",
		[][]string{{"settles", rid(0), "500", rid(4)}, {"settles", rid(63), "100"}}, nil, true, []any{[]any{false, 0, 4}}, []any{1, "not-final"})
	// P3F7-5 (P3R7-COR-01): a range end through a part that is not final, whose period a single tag names through its
	// final part, is no zap-level conflict: the range is refused not-final, the single settles; the same with the ends
	// swapped.
	payout("a range's first end through a non-final part of a period a single names: the range refused not-final", "500",
		[][]string{{"settles", rid(2), "100"}, {"settles", rid(62), "400", rid(5)}}, nil, true, []any{[]any{false, 2, 2}}, []any{1, "not-final"})
	payout("a range's last end through a non-final part of a period a single names: the range refused not-final", "500",
		[][]string{{"settles", rid(5), "100"}, {"settles", rid(1), "400", rid(64)}}, nil, true, []any{[]any{false, 5, 5}}, []any{1, "not-final"})
	// P3R7-COR-03: a range with one end a pot and the other not held is judged at tag level: unknown.
	payout("a range from the pot to a receipt not held: the range refused unknown", "200",
		[][]string{{"settles", rid(0), "100"}, {"settles", rid(50), "100", rid(300)}}, nil, true, []any{[]any{false, 0, 0}}, []any{1, "unknown"})
	payout("receipts of two offers: not in form", "200", [][]string{{"settles", rid(0), "100"}, {"settles", rid(90), "100"}}, nil, false, nil)
	payout("a range end that is the pot: not in form", "500", [][]string{{"settles", rid(50), "500", rid(4)}}, nil, false, nil)
	// P3F10-5 (P3R10-LAT-01): a payout zap carries exactly one ["e", <offer id>], the offer of every receipt it names
	// that the reader holds; readers find its receipts by it. Without it, or naming another offer, it settles nothing.
	eCase := func(name string, ok bool, spans any, tags [][]string, refused ...[]any) {
		history("payout: "+name, "judge_payouts", ledgerIn(nil), []vz{{id: zapID(0), at: 1700001000, signer: issuer, amount: "100",
			tags: append([][]string{payeeTag}, tags...), ok: ok, spans: spans, refused: refused, noE: true}}, "settles", 2, "spans")
	}
	one := []string{"settles", rid(0), "100"}
	eCase("no e tag: settles nothing", false, nil, [][]string{one})
	eCase("two e tags: settles nothing", false, nil, [][]string{{"e", offerO}, {"e", offerO}, one})
	eCase("an e tag of another offer than its receipt: settles nothing", false, nil, [][]string{{"e", offerP}, one})
	eCase("an e tag in upper case: settles nothing", false, nil, [][]string{{"e", strings.ToUpper(offerO)}, one})
	eCase("an e tag without its value: settles nothing", false, nil, [][]string{{"e"}, one})
	eCase("an e tag with a 3rd element: ignored, settles", true, []any{[]any{false, 0, 0}}, [][]string{{"e", offerO, "wss://relay.example.com"}, one})
	eCase("an e tag of an offer none of whose receipts the reader holds: the tag unknown", true, []any{},
		[][]string{{"e", offerP}, {"settles", rid(300), "100"}}, []any{0, "unknown"})
	// P3F6-4, P3F7-4 (P3R6-COR-02, MON-02, AUD-02; P3R7-MON-01): payments are judged in the payment order
	// (receipt_created_at, receipt_id), never in the order a reader met them, so every reader gives one <paid>.
	hist("a crash retry replanned as a longer range: the earlier zap settles, the retry is refused already-paid",
		vz{id: zapID(1), at: 1700000000, amount: "300", tags: [][]string{{"settles", rid(5), "300", rid(7)}}, ok: true, spans: []any{[]any{false, 5, 7}}},
		vz{id: zapID(2), at: 1700003600, amount: "400", tags: [][]string{{"settles", rid(5), "400", rid(8)}}, ok: true, spans: []any{}, refused: [][]any{{0, "already-paid"}}})
	hist("a single, then a range over its period: the range is refused already-paid",
		vz{id: zapID(1), at: 1700000000, amount: "100", tags: [][]string{{"settles", rid(1), "100"}}, ok: true, spans: []any{[]any{false, 1, 1}}},
		vz{id: zapID(2), at: 1700000100, amount: "300", tags: [][]string{{"settles", rid(0), "300", rid(2)}}, ok: true, spans: []any{}, refused: [][]any{{0, "already-paid"}}})
	hist("a range, then a single inside it: the single is refused already-paid",
		vz{id: zapID(1), at: 1700000000, amount: "300", tags: [][]string{{"settles", rid(0), "300", rid(2)}}, ok: true, spans: []any{[]any{false, 0, 2}}},
		vz{id: zapID(2), at: 1700000100, amount: "100", tags: [][]string{{"settles", rid(1), "100"}}, ok: true, spans: []any{}, refused: [][]any{{0, "already-paid"}}})
	hist("one receipt created_at: the lower receipt id first",
		vz{id: zapID(1), at: 1700000000, amount: "100", tags: [][]string{{"settles", rid(1), "100"}}, ok: true, spans: []any{[]any{false, 1, 1}}},
		vz{id: zapID(2), at: 1700000000, amount: "300", tags: [][]string{{"settles", rid(0), "300", rid(2)}}, ok: true, spans: []any{}, refused: [][]any{{0, "already-paid"}}})
	hist("one zap request paid twice (two payment hashes, two receipts): the second settles nothing the first settled",
		vz{id: zapID(1), at: 1700000000, amount: "100", tags: [][]string{{"settles", rid(1), "100"}}, ok: true, spans: []any{[]any{false, 1, 1}}},
		vz{id: zapID(1), at: 1700000000, amount: "100", tags: [][]string{{"settles", rid(1), "100"}}, ok: true, spans: []any{}, refused: [][]any{{0, "already-paid"}},
			rcpt: fmt.Sprintf("%064x", 0xc001), paid: 1700000600})
	// P3R7-MON-03, COR-07: the second payment of one zap request gets the verdicts the first would get with the
	// first's good tags settled: a tag the first refused for its amount is refused amount again, not already-paid.
	hist("one zap request paid twice, one tag short: the short tag refused amount both times",
		vz{id: zapID(1), at: 1700000000, amount: "199", tags: [][]string{{"settles", rid(1), "100"}, {"settles", rid(2), "99"}}, ok: true,
			spans: []any{[]any{false, 1, 1}}, refused: [][]any{{1, "amount"}}},
		vz{id: zapID(1), at: 1700000000, amount: "199", tags: [][]string{{"settles", rid(1), "100"}, {"settles", rid(2), "99"}}, ok: true,
			spans: []any{}, refused: [][]any{{0, "already-paid"}, {1, "amount"}}, rcpt: fmt.Sprintf("%064x", 0xc001), paid: 1700000600})
	// P3F7-4 (P3R7-MON-01): a zap request whose invoice failed, retried by a zap whose range folds its period, then paid
	// late (a fresh invoice for the old request): its receipt comes after the retry's, so the retry's range settles
	// and the late single is refused already-paid (a gift) — never the whole range taken out of <paid>.
	hist("a failed zap request paid after its retry: the retry's range settles, the late single is refused",
		vz{id: zapID(2), at: 1700003600, amount: "500", tags: [][]string{{"settles", rid(1), "500", rid(5)}}, ok: true, spans: []any{[]any{false, 1, 5}}},
		vz{id: zapID(1), at: 1700000000, amount: "100", tags: [][]string{{"settles", rid(3), "100"}}, ok: true, spans: []any{}, refused: [][]any{{0, "already-paid"}},
			paid: 1700007200})
	hist("a failed zap request never paid: the retry's range alone",
		vz{id: zapID(2), at: 1700003600, amount: "500", tags: [][]string{{"settles", rid(1), "500", rid(5)}}, ok: true, spans: []any{[]any{false, 1, 5}}})
	// P3F7-4 (P3R7-MON-02, AUD-02): once a zap is judged, its refused tags' periods are open again: the issuer repays a
	// range refused for its amount, in full, by a later zap.
	hist("a range refused amount, its periods repaid by a later zap",
		vz{id: zapID(1), at: 1700000000, amount: "250", tags: [][]string{{"settles", rid(0), "250", rid(2)}}, ok: true, spans: []any{}, refused: [][]any{{0, "amount"}}},
		vz{id: zapID(2), at: 1700003600, amount: "300", tags: [][]string{{"settles", rid(0), "300", rid(2)}}, ok: true, spans: []any{[]any{false, 0, 2}}})
	// P3F7-10 (P3R7-PAR-01): paid-ness is per (offer, period): period 0 of offer o and period 0 of offer p are two
	// periods, each paid once.
	hist("two offers' period 0, one zap each: both settle",
		vz{id: zapID(1), at: 1700000000, amount: "100", tags: [][]string{{"settles", rid(0), "100"}}, ok: true, spans: []any{[]any{false, 0, 0}}},
		vz{id: zapID(2), at: 1700000100, amount: "100", tags: [][]string{{"e", offerP}, {"settles", rid(90), "100"}}, ok: true, spans: []any{[]any{false, 0, 0}}})
	// P3R6-MON-01: an issuer that replans from the settled periods only, after a crash, folds a period it already paid
	// into its retry's range: the whole range is refused already-paid (its msat a gift). The issuer keeps every period a
	// pending payment names out of its plan (P3F8-1), so it never sends this.
	hist("a retry folding a period paid before into its range: the whole range refused already-paid",
		vz{id: zapID(1), at: 1700000000, amount: "100", tags: [][]string{{"settles", rid(3), "100"}}, ok: true, spans: []any{[]any{false, 3, 3}}},
		vz{id: zapID(2), at: 1700003600, amount: "500", tags: [][]string{{"settles", rid(0), "500", rid(4)}}, ok: true, spans: []any{}, refused: [][]any{{0, "already-paid"}}})
	// P3F8-2 (P3R8-AUD-01, ATT-03, PAR-01, MON-04, COR-03): a payment counts only through its one zap receipt. The
	// history "a crash retry replanned as a longer range" with one more receipt each time.
	z57 := vz{id: zapID(1), at: 1700000000, amount: "300", tags: [][]string{{"settles", rid(5), "300", rid(7)}}, ok: true, spans: []any{[]any{false, 5, 7}}}
	z58 := vz{id: zapID(2), at: 1700003600, amount: "400", tags: [][]string{{"settles", rid(5), "400", rid(8)}}, ok: true, spans: []any{}, refused: [][]any{{0, "already-paid"}}}
	h58 := hashOf(rcptOf(zapID(2)))
	other := func(z vz, receipt int, paid uint64, rpub, why string) vz {
		z.rcpt, z.paid, z.hash, z.rpub, z.why = fmt.Sprintf("%064x", 0xc000+receipt), paid, h58, rpub, why
		return z
	}
	hist("a stranger's earlier receipt of the retry's payment hash: not counted (receipt-signer)",
		other(z58, 3, 1700000001, pub(mallorySK), "receipt-signer"), z57, z58)
	hist("the server's second, later receipt of one payment hash: not counted (receipt-duplicate)",
		z57, z58, other(z58, 4, 1700009000, "", "receipt-duplicate"))
	early := other(z58, 5, 1700000001, "", "")
	early.spans, early.refused = []any{[]any{false, 5, 8}}, nil
	late57 := z57
	late57.spans, late57.refused = []any{}, [][]any{{0, "already-paid"}}
	dup58 := z58
	dup58.why = "receipt-duplicate"
	hist("the server's earlier second receipt of the retry's hash: it counts, so only the payee's LNURL key can reorder",
		early, late57, dup58)
	edge := vz{id: zapID(5), at: 1700000000, amount: "100", tags: [][]string{{"settles", rid(2), "100"}}, ok: true, spans: []any{[]any{false, 2, 2}},
		paid: 1<<53 - 1}
	// P3F12-1: a receipt past 2^53 − 1 is no receipt (zap_receipt: receipt-invalid), so no payment carries one.
	hist("a receipt created at 2^53 − 1: judged in its place, last", z57, edge)
	// P3F8-3 (P3R8-UX-01, MON-03): one zap request paid twice with a retry between: the second payment is judged in
	// its own place — already-paid, never "the first's reason again".
	short1 := vz{id: zapID(1), at: 1700000000, amount: "99", tags: [][]string{{"settles", rid(1), "99"}}, ok: true, spans: []any{}, refused: [][]any{{0, "amount"}}}
	again1 := short1
	again1.rcpt, again1.paid, again1.refused = fmt.Sprintf("%064x", 0xc001), 1700000600, [][]any{{0, "already-paid"}}
	hist("one zap request paid twice, a retry between: refused amount, the retry settles, the second payment refused already-paid",
		short1, vz{id: zapID(2), at: 1700000100, amount: "100", tags: [][]string{{"settles", rid(1), "100"}}, ok: true, spans: []any{[]any{false, 1, 1}}, paid: 1700000200},
		again1)
	// P3F8-1 (P3R8-ATT-01, MON-01): the payee's LNURL server back-dates the receipt of the zap request whose invoice
	// the issuer saw fail (or pays it to itself), one second before the paid retry's. Every reader judges it first:
	// <paid> 100. The issuer's books are its wallet, so it never pays 1..5 again (the plan_settles cases below).
	backDated := vz{id: zapID(1), at: 1700000000, amount: "100", tags: [][]string{{"settles", rid(3), "100"}}, ok: true, spans: []any{[]any{false, 3, 3}},
		paid: 1700003604}
	retry15 := vz{id: zapID(2), at: 1700003600, amount: "500", tags: [][]string{{"settles", rid(1), "500", rid(5)}}, ok: true, spans: []any{}, refused: [][]any{{0, "already-paid"}}}
	hist("a back-dated receipt of a failed zap request: every reader judges it first, <paid> 100", backDated, retry15)
	// P3F9-1 (P3R9-COR-01, ATT-03): the issuer writes its own key as p and signs the receipt itself: no key of the
	// ledger's server_keys, so receipt-signer, <paid> 0.
	selfSigned := vz{id: zapID(1), at: 1700000000, amount: "100", tags: [][]string{{"settles", rid(0), "100"}}, p: issuer, rpub: issuer, why: "receipt-signer",
		hash: strings.Repeat("ab", 32)}
	hist("the issuer's own key as p and receipt signer, for a payout never made: not counted (receipt-signer)", selfSigned)
	pPayee := selfSigned
	pPayee.p = ""
	hist("p the payee's key, the receipt signed by the issuer: not counted (receipt-signer)", pPayee)
	// P3F10-4 (P3R10-UX-01): p is the payee's key (NIP-57's recipient) and no reader judges it: only the receipt's
	// signer, a key of the ledger's server_keys, counts.
	pOther := vz{id: zapID(1), at: 1700000000, amount: "100", tags: [][]string{{"settles", rid(0), "100"}}, ok: true, spans: []any{[]any{false, 0, 0}},
		p: pub(mallorySK)}
	hist("p a key that is neither the payee's nor the server's, the receipt the server's: counts (p is not judged)", pOther)
	// P3F9-1 (P3R9-PAR-01): a stranger copies the real payment's hash into its own zap request and receipt, one second
	// earlier: it never takes the hash's one receipt; the real payment is judged, <paid> 100.
	realPay := vz{id: zapID(1), at: 1700000000, amount: "100", tags: [][]string{{"settles", rid(0), "100"}}, ok: true, spans: []any{[]any{false, 0, 0}}}
	realHash := hashOf(rcptOf(zapID(1)))
	steal := vz{id: zapID(9), at: 1, signer: pub(mallorySK), amount: "100", tags: [][]string{{"settles", rid(0), "100"}}, rcpt: fmt.Sprintf("%064x", 0xc0f0),
		paid: 1700000004, hash: realHash, p: pub(mallorySK), rpub: pub(mallorySK), why: "receipt-signer"}
	hist("a stranger's own zap request and receipt carrying the payout's payment hash, earlier: not counted (receipt-signer)", steal, realPay)
	stealSrv := steal
	stealSrv.p, stealSrv.rpub, stealSrv.why = "", "", ""
	hist("a stranger's zap request with the payout's payment hash, its receipt signed by the server, earlier: refused (not the issuer's), never takes the hash",
		stealSrv, realPay)
	tied := steal
	tied.paid, tied.rcpt = 1700000005, strings.Repeat("0", 64)
	hist("a stranger's receipt of the payout's payment hash at the same created_at, the lowest receipt id: not counted", tied, realPay)
	// P3F9-1: a payee that moved its Lightning address: a receipt of the old server counts while server_keys holds
	// its key, never once it does not.
	moved := vz{id: zapID(2), at: 1700000100, amount: "100", tags: [][]string{{"settles", rid(1), "100"}}, ok: true, spans: []any{[]any{false, 1, 1}},
		rpub: pub(0xb0c)}
	both2 := ledgerIn(nil)
	both2["server_keys"] = []any{server, pub(0xb0c)}
	history("payouts: two server keys (an address change): receipts of both count", "judge_payouts", both2, []vz{
		func() vz { z := realPay; z.tags = append([][]string{payeeTag}, z.tags...); z.signer = issuer; return z }(),
		func() vz { z := moved; z.tags = append([][]string{payeeTag}, z.tags...); z.signer = issuer; return z }()}, "settles", 2, "spans")
	movedOut := moved
	movedOut.why, movedOut.ok = "receipt-signer", false
	hist("a receipt of a server key the ledger does not hold: not counted (receipt-signer)", realPay, movedOut)

	// P3F8-1: the issuer's own books. due: periods 0..9 of offer o at 100 msat; sent: its wallet's payments to alice.
	var due10 []any
	for k := uint64(0); k < 10; k++ {
		due10 = append(due10, obj{"receipt": rid(k), "period": k})
	}
	sentOf := func(z vz, state string) obj {
		if z.signer == "" {
			z.signer = issuer
		}
		h := z.hash
		if h == "" {
			h = hashOf(rcptOf(z.id))
		}
		tags := append([][]string{payeeTag}, z.tags...)
		if !z.noE {
			tags = withOffer(tags, offerO)
		}
		return obj{"id": z.id, "created_at": z.at, "signer": z.signer, "p": payee, "amount": z.amount, "tags": tags,
			"payment_hash": h, "state": state}
	}
	books := func(name string, sent []any, periods ...uint64) {
		c := ledgerIn(nil)
		c["owed"], c["sent"] = due10, sent
		var tags []any
		for _, k := range periods {
			tags = append(tags, []any{"settles", rid(k), "100"})
		}
		x := obj{"tags": tags, "rest": []any{}}
		if tags == nil {
			x["tags"] = []any{}
		}
		f.add("issuer books: "+name, "plan_settles", c, x)
	}
	// badBooks: books that are not a wallet's, or a due list that is not the ledger's (P3F9-5).
	badBooks := func(name string, sent []any, why string) {
		c := ledgerIn(nil)
		c["owed"], c["sent"] = due10, sent
		f.add("issuer books: "+name, "plan_settles", c, obj{"error": why})
	}
	single3 := vz{id: zapID(1), at: 1700000000, amount: "100", tags: [][]string{{"settles", rid(3), "100"}}}
	range15 := vz{id: zapID(2), at: 1700003600, amount: "500", tags: [][]string{{"settles", rid(1), "500", rid(5)}}}
	books("the single failed, its receipt back-dated: the retry's range stays paid, 1..5 never paid again",
		[]any{sentOf(single3, "failed"), sentOf(range15, "settled")}, 0, 6, 7, 8, 9)
	books("a zap request the payee paid itself is not in the wallet: 1..5 never paid again",
		[]any{sentOf(range15, "settled")}, 0, 6, 7, 8, 9)
	// N2SF-29 (SNPS-0057): the issuer never judges its own payments: every period a settled or pending payment names
	// stays paid, whatever a judge answers for its tag now (already-paid, amount, not-final, unknown, range-end).
	r57 := vz{id: zapID(1), at: 1700000000, amount: "300", tags: [][]string{{"settles", rid(5), "300", rid(7)}}}
	r58 := vz{id: zapID(2), at: 1700003600, amount: "400", tags: [][]string{{"settles", rid(5), "400", rid(8)}}}
	books("a crash retry's longer range beside the shorter, both settled: 5..8 stay paid",
		[]any{sentOf(r57, "settled"), sentOf(r58, "settled")}, 0, 1, 2, 3, 4, 9)
	books("a range of its own a judge refuses for its amount: 0..2 stay paid (never judged)",
		[]any{sentOf(vz{id: zapID(1), at: 1700000000, amount: "250", tags: [][]string{{"settles", rid(0), "250", rid(2)}}}, "settled")},
		3, 4, 5, 6, 7, 8, 9)
	books("a single through a part that is not final: its period stays paid",
		[]any{sentOf(vz{id: zapID(1), at: 1700000000, amount: "200", tags: [][]string{{"settles", rid(4), "100"}, {"settles", rid(62), "100"}}}, "settled")},
		0, 1, 3, 5, 6, 7, 8, 9)
	// N2SF-32 (SNPS-0062): books the ledger cannot read refuse the plan, naming the receipt ids the ledger lacks and
	// the payments (hashes) whose tags in form do not add up to their amount: a ledger behind the issuer's own
	// receipts (a replica, a restore), whatever the zap's e tag, or a zap of a later version.
	behindBooks := func(name string, sent []any, receipts, payments []string) {
		c := ledgerIn(nil)
		c["owed"], c["sent"] = due10, sent
		f.add("issuer books: "+name, "plan_settles", c, obj{"error": "books-behind", "receipts": strs(receipts), "payments": strs(payments)})
	}
	payOf := func(id int) string { return hashOf(rcptOf(zapID(id))) }
	behindBooks("a tag naming a receipt the ledger does not hold (a ledger behind its receipts): refused, naming it",
		[]any{sentOf(vz{id: zapID(1), at: 1700000000, amount: "105", tags: [][]string{{"settles", rid(4), "100"}, {"settles", rid(300), "5"}}}, "settled")},
		[]string{rid(300)}, nil)
	behindBooks("a range whose last receipt the ledger does not hold yet: refused, naming it",
		[]any{sentOf(vz{id: zapID(1), at: 1700000000, amount: "4000", tags: [][]string{{"settles", rid(0), "4000", rid(39)}}}, "pending")},
		[]string{rid(39)}, nil)
	behindBooks("a settled zap without its e tag naming a receipt the ledger does not hold: refused (no offer needed)",
		[]any{sentOf(vz{id: zapID(1), at: 1700000000, amount: "200", noE: true, tags: [][]string{{"settles", rid(2), "100"}, {"settles", rid(1000), "100"}}}, "settled")},
		[]string{rid(1000)}, nil)
	behindBooks("two payments naming unheld receipts and one read short: each named once, ascending",
		[]any{sentOf(vz{id: zapID(1), at: 1700000000, amount: "100", tags: [][]string{{"settles", rid(1000), "100"}}}, "settled"),
			sentOf(vz{id: zapID(2), at: 1700000000, amount: "200", tags: [][]string{{"settles", rid(300), "100"}, {"settles", rid(1000), "100"}}}, "pending"),
			sentOf(vz{id: zapID(3), at: 1700000000, amount: "300", tags: [][]string{{"settles", rid(0), "100"}, {"settles2", rid(1), "200", rid(2)}}}, "settled")},
		func() []string { r := []string{rid(300), rid(1000)}; slices.Sort(r); return r }(),
		[]string{payOf(3)})
	behindBooks("a due list not the ledger's beside books the ledger cannot read: books-behind first",
		[]any{sentOf(vz{id: zapID(1), at: 1700000000, amount: "100", tags: [][]string{{"settles", rid(300), "100"}}}, "settled")},
		[]string{rid(300)}, nil)
	f.cases[len(f.cases)-1]["owed"] = []any{obj{"receipt": rid(500), "period": 9}}
	books("a failed payment naming a receipt the ledger does not hold names nothing",
		[]any{sentOf(vz{id: zapID(1), at: 1700000000, amount: "100", tags: [][]string{{"settles", rid(300), "100"}}}, "failed")}, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9)
	books("pending payments: every period they name stays out until the wallet shows the outcome",
		[]any{sentOf(single3, "pending"), sentOf(vz{id: zapID(3), at: 1700000000, amount: "200", tags: [][]string{{"settles", rid(8), "200", rid(9)}}}, "pending")},
		0, 1, 2, 4, 5, 6, 7)
	books("a failed payment names nothing", []any{sentOf(single3, "failed")}, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9)
	books("a zap to another payee names nothing",
		[]any{func() obj {
			o := sentOf(single3, "settled")
			o["tags"] = [][]string{{"payee", pub(bobSK)}, {"settles", rid(3), "100"}}
			return o
		}()}, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9)
	books("a zap another key signed names nothing",
		[]any{func() obj { z := single3; z.signer = pub(mallorySK); return sentOf(z, "settled") }()}, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9)
	// N2SF-34 (SNPS-0065): an own payment whose payee tag the books cannot read (none, two, renamed, mis-cased) may
	// have paid this payee: refused, naming the payment — never "another payee's", never paid again. A payment without
	// its signer is no wallet's.
	payeeAs := func(state string, payees ...[]string) obj {
		o := sentOf(single3, state)
		o["tags"] = append(slices.Clone(payees), o["tags"].([][]string)[1:]...)
		return o
	}
	for _, c := range []struct {
		name   string
		payees [][]string
	}{
		{"no payee tag", nil},
		{"two payee tags", [][]string{payeeTag, payeeTag}},
		{"the payee tag renamed payee2 (a later version)", [][]string{{"payee2", payee}}},
		{"an upper-case payee", [][]string{{"payee", strings.ToUpper(payee)}}},
	} {
		behindBooks("a settled zap of its own with "+c.name+": refused, naming the payment", []any{payeeAs("settled", c.payees...)}, nil, []string{payOf(1)})
	}
	behindBooks("a pending zap of its own with two payee tags beside a good payment: refused, naming it",
		[]any{sentOf(vz{id: zapID(2), at: 1700000000, amount: "100", tags: [][]string{{"settles", rid(5), "100"}}}, "settled"), payeeAs("pending", payeeTag, payeeTag)},
		nil, []string{payOf(1)})
	books("a failed zap of its own with no payee tag names nothing", []any{payeeAs("failed")}, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9)
	badBooks("a payment whose zap request has no signer: not a wallet's books",
		[]any{func() obj { o := sentOf(single3, "settled"); o["signer"] = ""; return o }()}, "sent")
	// N2SF-38 (SNPS-0069): a signer present but not 64 lowercase hex (upper case, an npub) is no wallet's; so is an
	// issuer key in another form.
	for _, c := range []struct{ name, signer string }{
		{"in upper case", strings.ToUpper(issuer)}, {"written as an npub", "npub1" + strings.Repeat("q", 58)},
	} {
		badBooks("a payment whose zap request's signer is "+c.name+": not a wallet's books",
			[]any{func() obj { o := sentOf(single3, "settled"); o["signer"] = c.signer; return o }()}, "sent")
	}
	upIssuer := ledgerIn(nil)
	upIssuer["owed"], upIssuer["sent"], upIssuer["issuer"] = due10, []any{}, strings.ToUpper(issuer)
	f.add("issuer books: an issuer key in upper case: not a wallet's books", "plan_settles", upIssuer, obj{"error": "sent"})
	upPayee := ledgerIn(nil)
	upPayee["owed"], upPayee["sent"], upPayee["payee"] = due10, []any{}, strings.ToUpper(payee)
	f.add("issuer books: a ledger payee in upper case (N2SF-39: ReadPayee does not read it): refused", "plan_settles", upPayee, obj{"error": "settles"})
	// N2SF-44 (SNPS-0074): the payee form is checked before the books (sent → settles → books-behind → settles): a
	// ledger payee ln:alice@… with a good ln: payout of its own, or in upper case beside an unreadable own payment, is
	// settles, never books-behind; books that are not a wallet's still come first.
	lnLedgerPayee := ledgerIn(nil)
	lnLedgerPayee["owed"], lnLedgerPayee["payee"] = due10, "ln:alice@ln.example"
	lnLedgerPayee["sent"] = []any{func() obj {
		o := sentOf(single3, "settled")
		o["tags"] = [][]string{{"payee", "ln:alice@ln.example"}, {"e", offerO}, {"period", offerO, "1731000000", "1731003600", "100"}}
		return o
	}()}
	f.add("issuer books: a ledger payee ln:alice@ln.example with a good ln: payout of its own: settles, never books-behind (N2SF-44)", "plan_settles", lnLedgerPayee, obj{"error": "settles"})
	upPayeeBehind := ledgerIn(nil)
	upPayeeBehind["owed"], upPayeeBehind["payee"], upPayeeBehind["sent"] = due10, strings.ToUpper(payee), []any{payeeAs("settled")}
	f.add("issuer books: a ledger payee in upper case beside an own payment with no payee tag: settles first (N2SF-44)", "plan_settles", upPayeeBehind, obj{"error": "settles"})
	upPayeeSent := ledgerIn(nil)
	upPayeeSent["owed"], upPayeeSent["payee"] = due10, strings.ToUpper(payee)
	upPayeeSent["sent"] = []any{payeeAs("settled"), func() obj { o := sentOf(range15, "settled"); o["signer"] = strings.ToUpper(issuer); return o }()}
	f.add("issuer books: a ledger payee in upper case beside a payment whose signer is in upper case: sent first (N2SF-44)", "plan_settles", upPayeeSent, obj{"error": "sent"})
	// N2SF-37 (SNPS-0068): sent is the whole wallet, never filtered by payee: other payees' good payments and other
	// keys' change nothing, and one own payment to any payee whose payee tag cannot be read refuses every payee's plan.
	toOther := func(id int, v string, state string) obj {
		o := sentOf(vz{id: zapID(id), at: 1700000000, amount: "100", tags: [][]string{{"settles", rid(4), "100"}}}, state)
		o["tags"] = append([][]string{{"payee", v}}, o["tags"].([][]string)[1:]...)
		return o
	}
	books("the whole wallet: its own single beside other payees' and an ln: guest's good payments (sent never filtered)",
		[]any{toOther(2, pub(carolSK), "settled"), sentOf(single3, "settled"), toOther(4, "ln:bob@ln.example", "pending")}, 0, 1, 2, 4, 5, 6, 7, 8, 9)
	behindBooks("the whole wallet: an own payment to an ln: guest whose payee starts with the Kelvin sign U+212A: refused for this payee too",
		[]any{sentOf(single3, "settled"), toOther(2, "ln:\u212Aim@ln.example", "settled")}, nil, []string{payOf(2)})
	books("everything paid: nothing owed",
		[]any{sentOf(vz{id: zapID(1), at: 1700000000, amount: "1000", tags: [][]string{{"settles", rid(0), "1000", rid(9)}}}, "settled")})
	badBooks("one payment hash listed twice: not a wallet's books",
		[]any{sentOf(single3, "settled"), sentOf(single3, "failed")}, "sent")
	badBooks("a payment hash not 64 lowercase hex: not a wallet's books",
		[]any{func() obj {
			o := sentOf(single3, "settled")
			o["payment_hash"] = "C" + hashOf(rcptOf(zapID(1)))[1:]
			return o
		}()}, "sent")
	badBooks("an unknown state: not a wallet's books", []any{sentOf(single3, "sent")}, "sent")
	nf := ledgerIn(nil)
	nf["owed"], nf["sent"] = []any{obj{"receipt": rid(60), "period": 9}}, []any{}
	f.add("issuer books: a due receipt that is not its period's final part: refused", "plan_settles", nf, obj{"error": "settles"})
	// N2SF-29: a range of its own over a period it paid before keeps every period it names paid, short or full.
	single6 := vz{id: zapID(1), at: 1700000000, amount: "100", tags: [][]string{{"settles", rid(6), "100"}}}
	short57 := vz{id: zapID(2), at: 1700000100, amount: "1", tags: [][]string{{"settles", rid(5), "1", rid(7)}}}
	full57 := vz{id: zapID(3), at: 1700000100, amount: "300", tags: [][]string{{"settles", rid(5), "300", rid(7)}}}
	books("a short range over a paid period: 5..7 stay paid",
		[]any{sentOf(single6, "settled"), sentOf(short57, "settled")}, 0, 1, 2, 3, 4, 8, 9)
	books("a full range over a paid period: 5..7 stay paid",
		[]any{sentOf(single6, "settled"), sentOf(full57, "settled")}, 0, 1, 2, 3, 4, 8, 9)
	// P3F9-3 (P3R9-ATT-02): a pay call that timed out is pending until the wallet shows the outcome: a held HTLC
	// settled after the timeout never has its periods paid again.
	all10 := vz{id: zapID(4), at: 1700000000, amount: "1000", tags: [][]string{{"settles", rid(0), "1000", rid(9)}}}
	books("a pay call that timed out (pending): its periods stay out", []any{sentOf(all10, "pending")})
	books("the timed-out payment settled after the timeout: nothing paid twice", []any{sentOf(all10, "settled")})
	// N2SF-29 (SNPS-0058, N2SDKR5-EXT-01): the issuer's own zap names each settles tag on its own, whatever its zap
	// level: without its e tag, pending or settled, it keeps its periods out (a reader settles nothing of it).
	all10NoE := all10
	all10NoE.noE = true
	books("a pending zap without its e tag: its periods stay out", []any{sentOf(all10NoE, "pending")})
	books("a settled zap without its e tag: its periods stay out", []any{sentOf(all10NoE, "settled")})
	// N2SF-32 (SNPS-0063): an own zap whose tags in form do not add up to its amount — a later version's tag carrying
	// msat (settles2, bonus), a range end not 64-hex (not in form) — cannot be read: refused, naming the payment.
	behindBooks("a settled zap with a later version's tag and an amount past its tags' sum: refused, naming the payment",
		[]any{sentOf(vz{id: zapID(1), at: 1700000000, amount: "350", tags: [][]string{{"settles", rid(0), "300", rid(2)}, {"bonus", "50"}}}, "settled")},
		nil, []string{payOf(1)})
	behindBooks("a settled zap paying through settles2 alone: refused, naming the payment",
		[]any{sentOf(vz{id: zapID(1), at: 1700000000, amount: "300", tags: [][]string{{"settles2", rid(0), "300", rid(2)}}}, "settled")},
		nil, []string{payOf(1)})
	behindBooks("a pending range whose last receipt id is not 64 lowercase hex: refused, naming the payment",
		[]any{sentOf(vz{id: zapID(1), at: 1700000000, amount: "1000", tags: [][]string{{"settles", rid(0), "1000", strings.ToUpper(rid(9))}}}, "pending")},
		nil, []string{payOf(1)})
	// P3F9-4: a pot due pays the ledger's pot_owed; a pot in a unit not settled by zap (pot_owed 0) is refused.
	potIn := ledgerIn(nil)
	potIn["owed"], potIn["sent"] = []any{obj{"receipt": rid(50), "period": 0}}, []any{}
	f.add("issuer books: a pot due pays the ledger's pot amount", "plan_settles", potIn, obj{"tags": []any{[]any{"settles", rid(50), "445000"}}, "rest": []any{}})
	potZero := ledgerIn(nil)
	potZero["owed"], potZero["sent"], potZero["pot_owed"] = []any{obj{"receipt": rid(50), "period": 0}}, []any{}, "0"
	f.add("issuer books: a pot owing no msat (a unit not settled by zap): refused", "plan_settles", potZero, obj{"error": "settles"})
	// N2SF-29 (SNPS-0061, N2SDKR5-PAR-01): a pot is planned alone: a due list holding the pot and periods is refused,
	// in either order (no range ever ends at a pot receipt).
	potFirst := ledgerIn(nil)
	potFirst["owed"], potFirst["sent"] = []any{obj{"receipt": rid(50), "period": 0}, obj{"receipt": rid(1), "period": 1}, obj{"receipt": rid(2), "period": 2}}, []any{}
	f.add("issuer books: the pot due beside periods: refused", "plan_settles", potFirst, obj{"error": "settles"})
	potLast := ledgerIn(nil)
	potLast["owed"], potLast["sent"] = []any{obj{"receipt": rid(8), "period": 8}, obj{"receipt": rid(9), "period": 9}, obj{"receipt": rid(50), "period": 10}}, []any{}
	f.add("issuer books: periods due, then the pot: refused", "plan_settles", potLast, obj{"error": "settles"})
	// MON-04: an ln: guest's payout names each period; a period paid before is never paid again.
	off := rid(400)
	// P3R2-MON-06, AUD-04: ln_owed lists the issuer's periods [offer, start, end, msat] the guest is owed; a period
	// tag pays one of them exactly; signer is the zap request's key (the issuer's pays).
	lnOwed := []any{[]any{off, "1731000000", "1731003600", "1200"}, []any{off, "1731003600", "1731007200", "800"}}
	lnIn := obj{"guest": "alice@ln.example", "ln_owed": lnOwed, "issuer": issuer, "server_keys": []any{server}}
	lnTag := []string{"payee", "ln:alice@ln.example"}
	two := [][]string{lnTag, {"period", off, "1731000000", "1731003600", "1200"}, {"period", off, "1731003600", "1731007200", "800"}}
	// lnpS: the zap judged after, when paidSecond, the issuer's earlier zap paying the second period alone.
	lnpS := func(name, signer string, amount string, tags [][]string, paidSecond bool, ok bool, periods any, refused ...[]any) {
		var zaps []vz
		if paidSecond {
			zaps = append(zaps, vz{id: zapID(1), at: 1700000000, signer: issuer, amount: "800", tags: [][]string{lnTag, two[2]}, ok: true,
				spans: []any{[]any{off, 1731003600, 1731007200, "800"}}})
		}
		zaps = append(zaps, vz{id: zapID(0), at: 1700001000, signer: signer, amount: amount, tags: tags, ok: ok, spans: periods, refused: refused})
		history("ln payout: "+name, "judge_ln_payouts", lnIn, zaps, "period", 4, "periods")
	}
	lnp := func(name string, amount string, tags [][]string, paidSecond bool, ok bool, periods any, refused ...[]any) {
		lnpS(name, issuer, amount, tags, paidSecond, ok, periods, refused...)
	}
	lnp("two periods", "2000", two, false, true, []any{[]any{off, 1731000000, 1731003600, "1200"}, []any{off, 1731003600, 1731007200, "800"}})
	// P3F5-4: a crash retry pays the new period; the one paid before settles nothing (and is not settled twice).
	lnp("a period paid before (a retry after a crash): the other period settles", "2000", two, true, true,
		[]any{[]any{off, 1731000000, 1731003600, "1200"}}, []any{1, "already-paid"})
	lnp("the period paid before, repaid alone: settles nothing", "800", [][]string{lnTag, two[2]}, true, true, []any{}, []any{0, "already-paid"})
	lnp("periods not adding up to the amount", "2001", two, false, false, nil)
	lnp("another guest's payee tag", "2000", append([][]string{{"payee", "ln:bob@ln.example"}}, two[1:]...), false, false, nil)
	lnp("no payee tag", "2000", two[1:], false, false, nil)
	lnp("a period named twice", "2400", [][]string{lnTag, two[1], two[1]}, false, false, nil)
	lnp("a settles tag beside the periods", "1201", [][]string{lnTag, two[1], {"settles", rid(0), "1"}}, false, false, nil)
	lnp("a period ending at its start", "5", [][]string{lnTag, {"period", off, "1731000000", "1731000000", "5"}}, false, false, nil)
	lnpS("signed by a stranger: pays nothing", pub(mallorySK), "2000", two, false, false, nil)
	// N2SF-39 (SNPS-0070): the judges read the payee with ReadPayee: a guest written Alice@ln.example and a zap whose
	// payee is ln:Alice@ln.example settle nothing (no reader reads that payee).
	misCased := obj{"guest": "Alice@ln.example", "ln_owed": lnOwed, "issuer": issuer, "server_keys": []any{server}}
	history("ln payout: the guest and the payee written Alice@ln.example: pays nothing", "judge_ln_payouts", misCased,
		[]vz{{id: zapID(0), at: 1700001000, signer: issuer, amount: "2000", tags: append([][]string{{"payee", "ln:Alice@ln.example"}}, two[1:]...)}},
		"period", 4, "periods")
	// P3F9-1 (P3R9-PAR-01): a stranger's own zap request and receipt carrying the guest payout's payment hash, earlier.
	history("ln payout: a stranger's own receipt of the payout's payment hash, earlier: not counted, the payout judged", "judge_ln_payouts", lnIn, []vz{
		{id: zapID(9), at: 1, signer: pub(mallorySK), amount: "2000", tags: two, rcpt: fmt.Sprintf("%064x", 0xc0f1), paid: 1700000004,
			hash: hashOf(rcptOf(zapID(0))), p: pub(mallorySK), rpub: pub(mallorySK), why: "receipt-signer"},
		{id: zapID(0), at: 1700000000, signer: issuer, amount: "2000", tags: two, ok: true,
			spans: []any{[]any{off, 1731000000, 1731003600, "1200"}, []any{off, 1731003600, 1731007200, "800"}}},
	}, "period", 4, "periods")
	lnp("a period paid 1 msat short: the other period settles", "1999", [][]string{lnTag, {"period", off, "1731000000", "1731003600", "1199"}, two[2]}, false, true,
		[]any{[]any{off, 1731003600, 1731007200, "800"}}, []any{0, "amount"})
	lnp("a period paid 1 msat over: the other period settles", "2001", [][]string{lnTag, {"period", off, "1731000000", "1731003600", "1201"}, two[2]}, false, true,
		[]any{[]any{off, 1731003600, 1731007200, "800"}}, []any{0, "amount"})
	lnp("a period with a wrong end: the other period settles", "2000", [][]string{lnTag, {"period", off, "1731000000", "1731003599", "1200"}, two[2]}, false, true,
		[]any{[]any{off, 1731003600, 1731007200, "800"}}, []any{0, "unknown"})
	// N2SF-11: two period tags sharing a second name one period twice: the zap is not in form.
	lnp("a period ending one second into the next one's tag: not in form", "2000", [][]string{lnTag, {"period", off, "1731000000", "1731003601", "1200"}, two[2]}, false, false, nil)
	lnp("not one of the offer's periods", "1200", [][]string{lnTag, {"period", off, "1731000001", "1731003601", "1200"}}, false, true, []any{}, []any{0, "unknown"})
	lnp("another offer's period", "1200", [][]string{lnTag, {"period", rid(401), "1731000000", "1731003600", "1200"}}, false, true, []any{}, []any{0, "unknown"})
	// P3F5-5 (P3R5-AUD-03): an ln: zap's period tags name one offer, so <paid> is per offer.
	lnp("periods of two offers: not in form", "2000", [][]string{lnTag, two[1], {"period", rid(401), "1731003600", "1731007200", "800"}}, false, false, nil)
	lnp("a period of 0 msat", "800", [][]string{lnTag, {"period", off, "1731000000", "1731003600", "0"}, two[2]}, false, false, nil)
	// P3F11-1: a period <msat> is at most 20 digits and its times are times, each refused by its length.
	lnp("a period msat of 4400 digits: not in form", "800", [][]string{lnTag, {"period", off, "1731000000", "1731003600", digits(longDigits)}, two[2]}, false, false, nil)
	lnp("a period start of 4400 digits: not in form", "800", [][]string{lnTag, {"period", off, digits(longDigits), "1731003600", "800"}}, false, false, nil)
	lnp("one of the two periods", "800", [][]string{lnTag, two[2]}, false, true, []any{[]any{off, 1731003600, 1731007200, "800"}})
	// N2SF-11 (SNPS-0045): a period tag may name a range of consecutive periods, the first's start to the last's end,
	// its msat their sum — all of it settles, or none of it.
	lnRange := []string{"period", off, "1731000000", "1731007200", "2000"}
	lnp("a range over both periods", "2000", [][]string{lnTag, lnRange}, false, true, []any{[]any{off, 1731000000, 1731007200, "2000"}})
	lnp("a range over a period paid before: settles nothing", "2000", [][]string{lnTag, lnRange}, true, true, []any{}, []any{0, "already-paid"})
	lnp("a range 1 msat short: settles nothing", "1999", [][]string{lnTag, {"period", off, "1731000000", "1731007200", "1999"}}, false, true, []any{}, []any{0, "amount"})
	lnp("a range ending inside a period: unknown", "2000", [][]string{lnTag, {"period", off, "1731000000", "1731005000", "2000"}}, false, true, []any{}, []any{0, "unknown"})
	lnp("a range ending past the last period: unknown", "2000", [][]string{lnTag, {"period", off, "1731000000", "1731010800", "2000"}}, false, true, []any{}, []any{0, "unknown"})
	// N2SF-17 (SNPS-0048): a reader's ledger answers only ended periods, in one step: a range of 2^40 periods ending past
	// the last ended one is unknown, never walked.
	lnp("a range of 2^40 periods past the last ended period: unknown", "2000",
		[][]string{lnTag, {"period", off, "1731000000", fmt.Sprint(uint64(1731000000) + 3600<<40), "2000"}}, false, true, []any{}, []any{0, "unknown"})
	lnp("a range and a period tag overlapping: not in form", "2800", [][]string{lnTag, lnRange, two[2]}, false, false, nil)
	// P3F10-5: an ln: payout carries one e tag, its periods' offer.
	lnE := func(name string, tags [][]string) {
		history("ln payout: "+name, "judge_ln_payouts", lnIn, []vz{{id: zapID(0), at: 1700001000, signer: issuer, amount: "2000", tags: tags, noE: true}},
			"period", 4, "periods")
	}
	lnE("no e tag: pays nothing", two)
	lnE("an e tag of another offer than its periods: pays nothing", append([][]string{lnTag, {"e", rid(401)}}, two[1:]...))
	lnE("two e tags: pays nothing", append([][]string{{"e", off}}, withOffer(two, off)...))
	// P3F6-4: the short period repaid by a later zap; and a retry met before the zap it retries — judged in the order
	// (created_at, id), so the earlier zap settles both periods' first payment in every reader.
	history("ln payout: the short period repaid by a later correct zap: a refused tag blocked nothing", "judge_ln_payouts", lnIn, []vz{
		{id: zapID(1), at: 1700000000, signer: issuer, amount: "1999", tags: [][]string{lnTag, {"period", off, "1731000000", "1731003600", "1199"}, two[2]},
			ok: true, spans: []any{[]any{off, 1731003600, 1731007200, "800"}}, refused: [][]any{{0, "amount"}}},
		{id: zapID(2), at: 1700000100, signer: issuer, amount: "1200", tags: [][]string{lnTag, two[1]}, ok: true,
			spans: []any{[]any{off, 1731000000, 1731003600, "1200"}}},
	}, "period", 4, "periods")
	// P3F8-1: an ln: guest's plan from the issuer's own wallet (plan_ln_periods): ln_due the periods owed
	// [offer, start] ascending (P3R10-MON-02: end and msat are the ledger's ln_owed), sent its wallet's payments;
	// expect the periods of the next zap (the oldest open, at most 24 and max_sendable, P3R14-MON-01) and the rest.
	lp1, lp2 := []any{off, "1731000000", "1731003600", "1200"}, []any{off, "1731003600", "1731007200", "800"}
	lnBooks := func(name string, owedList, due, sent []any, periods, rest []any, held ...any) {
		c := obj{"guest": "alice@ln.example", "ln_owed": owedList, "issuer": issuer, "ln_due": lnDue(due), "sent": sent, "server_keys": []any{server}}
		nums := func(ps []any) any { // the outcome writes start and end as numbers, as judge_ln_payouts does
			if ps == nil {
				return nil
			}
			out := []any{}
			for _, p := range ps {
				q := p.([]any)
				st, _ := strconv.ParseUint(q[1].(string), 10, 64)
				en, _ := strconv.ParseUint(q[2].(string), 10, 64)
				out = append(out, []any{q[0], st, en, q[3]})
			}
			return out
		}
		x := obj{"periods": nums(periods), "rest": nums(rest)}
		if held != nil {
			x["held"] = nums(held)
		}
		if periods == nil {
			x = obj{"error": "settles"}
		}
		f.add("ln issuer books: "+name, "plan_ln_periods", c, x)
	}
	lnSent := func(id int, tags [][]string, amount, state string) obj {
		return obj{"id": zapID(id), "created_at": 1700000000, "signer": issuer, "p": server, "amount": amount,
			"tags": withOffer(append([][]string{lnTag}, tags...), off), "payment_hash": hashOf(rcptOf(zapID(id))), "state": state}
	}
	both := []any{lp1, lp2}
	lnBooks("nothing sent: both periods", lnOwed, both, []any{}, both, []any{})
	lnBooks("the first period settled: the second", lnOwed, both, []any{lnSent(1, [][]string{two[1]}, "1200", "settled")}, []any{lp2}, []any{})
	// N2SF-24 (SNPS-0053): the issuer never re-judges its own settled payment — a period it paid stays paid, whatever
	// a judge answers for the tag now.
	lnBooks("the first period settled 1 msat short: stays paid (never re-judged)", lnOwed, both,
		[]any{lnSent(1, [][]string{{"period", off, "1731000000", "1731003600", "1199"}}, "1199", "settled")}, []any{lp2}, []any{})
	lnBooks("the first period pending: stays out", lnOwed, both, []any{lnSent(1, [][]string{two[1]}, "1200", "pending")}, []any{lp2}, []any{})
	lnBooks("the first period's payment failed: names nothing", lnOwed, both, []any{lnSent(1, [][]string{two[1]}, "1200", "failed")}, both, []any{})
	lnBooks("both paid: nothing owed, no error", lnOwed, both, []any{lnSent(1, two[1:], "2000", "settled")}, []any{}, []any{})
	lnBooks("a due period the ledger does not hold: refused", lnOwed, []any{[]any{off, "1731000001", "1731003600", "1200"}}, []any{}, nil, nil)
	// N2SF-24, N2SF-29: the second period paid alone, then a range over both settled: whatever a judge answers for the
	// range (already-paid), both periods stay paid, at its full pay or short.
	lnBooks("a range over a period paid alone, at its full pay: nothing owed", lnOwed, both,
		[]any{lnSent(1, [][]string{two[2]}, "800", "settled"), lnSent(2, [][]string{lnRange}, "2000", "settled")}, []any{}, []any{})
	lnBooks("a range over a period paid alone, 1 msat short: settled, so both stay paid (N2SF-24)", lnOwed, both,
		[]any{lnSent(1, [][]string{two[2]}, "800", "settled"), lnSent(2, [][]string{{"period", off, "1731000000", "1731007200", "1999"}}, "1999", "settled")},
		[]any{}, []any{})
	// P3R10-MON-02: a period the ledger owes the guest nothing for is dropped, as plan_settles drops it.
	lp0 := []any{off, "1731007200", "1731010800", "0"}
	lnBooks("a period owing nothing: dropped, no error", append(append([]any{}, lnOwed...), lp0), []any{lp1, lp2, lp0}, []any{}, both, []any{})
	f.add("ln issuer books: one payment hash listed twice: not a wallet's books", "plan_ln_periods",
		obj{"guest": "alice@ln.example", "ln_owed": lnOwed, "issuer": issuer, "ln_due": lnDue(both), "server_keys": []any{server},
			"sent": []any{lnSent(1, [][]string{two[1]}, "1200", "settled"), lnSent(1, [][]string{two[1]}, "1200", "failed")}},
		obj{"error": "sent"})
	var owed26, open24, rest2 []any
	for k := uint64(0); k < 26; k++ {
		p := []any{off, fmt.Sprint(1731000000 + 3600*k), fmt.Sprint(1731003600 + 3600*k), "100"}
		owed26 = append(owed26, p)
		if k < 24 {
			open24 = append(open24, p)
		} else {
			rest2 = append(rest2, p)
		}
	}
	// N2SF-11: past 24 periods owing something, an ln: guest's contiguous run folds into one range tag.
	lnBooks("26 open periods: one range tag over all of them", owed26, owed26, []any{}, []any{[]any{off, "1731000000", fmt.Sprint(1731003600 + 3600*25), "2600"}}, []any{})
	_, _ = open24, rest2
	// P3R14-MON-01: one zap carries at most the guest server's maxSendable (and MaxZapMsat); the rest wait.
	var owed24, fit20, wait4 []any
	for k := uint64(0); k < 24; k++ {
		p := []any{off, fmt.Sprint(1731000000 + 3600*k), fmt.Sprint(1731003600 + 3600*k), "5000000"}
		owed24 = append(owed24, p)
		if k < 20 {
			fit20 = append(fit20, p)
		} else {
			wait4 = append(wait4, p)
		}
	}
	lnCap := func(name string, owedList []any, maxSendable string, periods, rest []any, held ...any) {
		n := len(f.cases)
		lnBooks(name, owedList, owedList, []any{}, periods, rest, held...)
		f.cases[n]["max_sendable"] = maxSendable
	}
	lnCap("24 periods of 5000000 at a maxSendable of 100000000: 20 in one zap, 4 wait", owed24, "100000000", fit20, wait4)
	big2 := []any{[]any{off, "1731000000", "1731003600", "500000000000000000"}, []any{off, "1731003600", "1731007200", "500000000000000000"}}
	lnCap("two periods of 5·10^17: past MaxZapMsat together, one in the zap, one waits", big2, "922337203685477580", big2[:1], big2[1:])
	lnCap("a maxSendable past MaxZapMsat is capped at it", big2, "100000000000000000000", big2[:1], big2[1:])
	lnCap("the oldest period past maxSendable on its own is held; the others go", append([]any{[]any{off, "1730996400", "1731000000", "200000000"}}, owed24[:3]...),
		"100000000", owed24[:3], []any{}, []any{off, "1730996400", "1731000000", "200000000"})
	lnCap("a maxSendable of 0: every period held, no error", owed24[:3], "0", []any{}, []any{}, owed24[:3]...)
	// N2SF-1: the guest server's minSendable — 90000 then five of 20000 at [95000, 100000]: the five go, the first waits.
	stallLn := []any{[]any{off, "1731000000", "1731003600", "90000"}}
	for k := uint64(1); k <= 5; k++ {
		stallLn = append(stallLn, []any{off, fmt.Sprint(1731000000 + 3600*k), fmt.Sprint(1731003600 + 3600*k), "20000"})
	}
	// N2SF-21: [95000, 100000], 90000 then five of 20000: no period owes the least alone, the oldest-first plan is
	// below it — nothing planned, every period carried, as 90000 alone is.
	lnCap("minSendable 95000: no zap planned, every period carried", stallLn, "100000", []any{}, []any{})
	f.cases[len(f.cases)-1]["min_sendable"] = "95000"
	f.cases[len(f.cases)-1]["expect"].(obj)["carried"] = numbered(stallLn)
	lnCap("everything owed below minSendable: nothing planned, every period carried", stallLn[:1], "100000", []any{}, []any{})
	f.cases[len(f.cases)-1]["min_sendable"] = "95000"
	f.cases[len(f.cases)-1]["expect"].(obj)["carried"] = []any{[]any{off, uint64(1731000000), uint64(1731003600), "90000"}}
	// N2SF-11 (SNPS-0045): an ln: guest owed 30 msat a period at minSendable 1000 — 40 consecutive periods fold into
	// one range of 1200; 24 of them (720) are all carried.
	var tiny []any
	for k := uint64(0); k < 40; k++ {
		tiny = append(tiny, []any{off, fmt.Sprint(1731000000 + 3600*k), fmt.Sprint(1731003600 + 3600*k), "30"})
	}
	lnCap("40 periods of 30 msat at minSendable 1000: one range of 1200", tiny, "100000", []any{[]any{off, "1731000000", fmt.Sprint(1731003600 + 3600*39), "1200"}}, []any{})
	f.cases[len(f.cases)-1]["min_sendable"] = "1000"
	lnCap("24 periods of 30 msat at minSendable 1000: all carried", tiny[:24], "100000", []any{}, []any{})
	f.cases[len(f.cases)-1]["min_sendable"] = "1000"
	carried24 := []any{}
	for k := uint64(0); k < 24; k++ {
		carried24 = append(carried24, []any{off, 1731000000 + 3600*k, 1731003600 + 3600*k, "30"})
	}
	f.cases[len(f.cases)-1]["expect"].(obj)["carried"] = carried24
	// N2SF-27: 40 msat in the odd hours 1..59, the even ones listed at 0: one range of 1200.
	var altLn []any
	for k := uint64(1); k <= 59; k++ {
		altLn = append(altLn, []any{off, fmt.Sprint(1731000000 + 3600*k), fmt.Sprint(1731003600 + 3600*k), fmt.Sprint(40 * (k % 2))})
	}
	lnCap("40 msat in the odd periods 1..59, the even ones due at 0: one range of 1200", altLn, "100000000",
		[]any{[]any{off, fmt.Sprint(1731000000 + 3600), fmt.Sprint(1731003600 + 3600*59), "1200"}}, []any{})
	f.cases[len(f.cases)-1]["min_sendable"] = "1000"
	// N2SF-27 (SNPS-0056): the even ones not due: the ledger answers each gap as owing nothing, the run folds the same.
	var oddLn []any
	for _, p := range altLn {
		if p.([]any)[3] != "0" {
			oddLn = append(oddLn, p)
		}
	}
	lnBooks("40 msat in the odd periods 1..59, the even ones not due: one range of 1200", altLn, oddLn, []any{},
		[]any{[]any{off, fmt.Sprint(1731000000 + 3600), fmt.Sprint(1731003600 + 3600*59), "1200"}}, []any{})
	f.cases[len(f.cases)-1]["min_sendable"], f.cases[len(f.cases)-1]["max_sendable"] = "1000", "100000000"
	// N2SF-24 (SNPS-0053), attack: 24 hourly periods of 30 paid by one settled range of 720; the ledger then raises
	// period 23 to 31 (a ledger breaking SNP-04's fixed pay: a share recorded after the period ended), or the ledger has ended only 4 periods (a replica or a
	// restore behind the clock): the issuer's books keep all of them paid — nothing planned again.
	var day []any
	for k := uint64(0); k < 24; k++ {
		day = append(day, []any{off, fmt.Sprint(1731000000 + 3600*k), fmt.Sprint(1731003600 + 3600*k), "30"})
	}
	dayPaid := []any{lnSent(1, [][]string{{"period", off, "1731000000", fmt.Sprint(1731000000 + 3600*24), "720"}}, "720", "settled")}
	late := slices.Clone(day)
	late[23] = []any{off, fmt.Sprint(1731000000 + 3600*23), fmt.Sprint(1731000000 + 3600*24), "31"}
	lnBooks("a settled range of 24, then a ledger answering more for its last period: nothing paid again", late, late, dayPaid, []any{}, []any{})
	// N2SF-32 (SNPS-0063): a settled issuer zap with a later version's tag beside its period tag and an amount past
	// the tag's msat, or paying through period2 alone: a reader settles nothing of it, and the issuer's books cannot
	// know what it paid — refused, naming the payment.
	lnBehind := func(name string, sent []any, payments ...string) {
		c := obj{"guest": "alice@ln.example", "ln_owed": lnOwed, "issuer": issuer, "ln_due": lnDue(both), "sent": sent, "server_keys": []any{server}}
		f.add("ln issuer books: "+name, "plan_ln_periods", c, obj{"error": "books-behind", "receipts": []any{}, "payments": strs(payments)})
	}
	lnBehind("a settled zap with a later version's tag and an amount past its tags' sum: refused, naming the payment",
		[]any{lnSent(1, [][]string{two[1], {"bonus", "50"}}, "1250", "settled")}, payOf(1))
	lnBehind("a pending zap paying through period2 alone: refused, naming the payment",
		[]any{lnSent(1, [][]string{{"period2", off, "1731000000", "1731003600", "1200"}}, "1200", "pending")}, payOf(1))
	lnBooks("a pending zap without its e tag: its period stays out", lnOwed, both,
		[]any{func() obj {
			o := lnSent(1, [][]string{two[1]}, "1200", "pending")
			o["tags"] = [][]string{lnTag, two[1]}
			return o
		}()}, []any{lp2}, []any{})
	// N2SF-34 (SNPS-0065): an own ln: payment whose payee tag the books cannot read (two, LN: upper-case, a mis-cased
	// address, none): refused, naming the payment; one naming another guest names nothing; no signer is no wallet's.
	lnPayee := func(state string, payees ...[]string) obj {
		o := lnSent(1, [][]string{two[1]}, "1200", state)
		o["tags"] = append(slices.Clone(payees), o["tags"].([][]string)[1:]...)
		return o
	}
	for _, c := range []struct {
		name   string
		payees [][]string
	}{
		{"two payee tags", [][]string{lnTag, lnTag}},
		{"payee LN:ALICE@LN.EXAMPLE", [][]string{{"payee", "LN:ALICE@LN.EXAMPLE"}}},
		{"payee ln:Alice@ln.example", [][]string{{"payee", "ln:Alice@ln.example"}}},
		{"no payee tag", nil},
	} {
		lnBehind("a settled zap of its own with "+c.name+": refused, naming the payment", []any{lnPayee("settled", c.payees...)}, payOf(1))
	}
	lnBooks("a settled zap to another guest names nothing", lnOwed, both, []any{lnPayee("settled", []string{"payee", "ln:bob@ln.example"})}, both, []any{})
	f.add("ln issuer books: a payment whose zap request has no signer: not a wallet's books", "plan_ln_periods",
		obj{"guest": "alice@ln.example", "ln_owed": lnOwed, "issuer": issuer, "ln_due": lnDue(both), "server_keys": []any{server},
			"sent": []any{func() obj { o := lnSent(1, [][]string{two[1]}, "1200", "settled"); o["signer"] = ""; return o }()}},
		obj{"error": "sent"})
	// N2SF-36 (SNPS-0067): an ln: payee is SNP-04 row 3's ASCII address, never a runtime's Unicode lowering: a capital
	// of Unicode 16 (U+A7CB), the Kelvin sign, no @, a space — an own payment carrying one is unreadable: refused.
	for _, c := range []struct{ name, v string }{
		{"U+A7CB (a capital since Unicode 16)", "ln:\uA7CB@x.example"}, {"the Kelvin sign U+212A", "ln:\u212Aim@ln.example"},
		{"no @ (ln:alice)", "ln:alice"}, {"a space (ln:al ice@x.example)", "ln:al ice@x.example"},
	} {
		lnBehind("a settled zap of its own whose payee has "+c.name+": refused, naming the payment",
			[]any{lnPayee("settled", []string{"payee", c.v})}, payOf(1))
	}
	// N2SF-37 (SNPS-0068): the whole wallet, never filtered by payee: a key payee's and another guest's good payments
	// change nothing; one own payment to a key payee whose payee is in upper case refuses this guest's plan too.
	keyPay := func(id int, v, state string) obj {
		o := lnSent(id, [][]string{{"settles", rid(1), "1200"}}, "1200", state)
		o["tags"] = append([][]string{{"payee", v}}, o["tags"].([][]string)[1:]...)
		return o
	}
	lnBooks("the whole wallet: its own first period beside a key payee's and another guest's good payments", lnOwed, both,
		[]any{keyPay(2, payee, "settled"), lnSent(1, [][]string{two[1]}, "1200", "settled"), keyPay(3, "ln:bob@ln.example", "pending")}, []any{lp2}, []any{})
	lnBehind("the whole wallet: an own payment to a key payee in upper case: refused for this guest too",
		[]any{lnSent(1, [][]string{two[1]}, "1200", "settled"), keyPay(2, strings.ToUpper(payee), "settled")}, payOf(2))
	// N2SF-38 (SNPS-0069): a signer not 64 lowercase hex is no wallet's.
	f.add("ln issuer books: a payment whose zap request's signer is in upper case: not a wallet's books", "plan_ln_periods",
		obj{"guest": "alice@ln.example", "ln_owed": lnOwed, "issuer": issuer, "ln_due": lnDue(both), "server_keys": []any{server},
			"sent": []any{func() obj {
				o := lnSent(1, [][]string{two[1]}, "1200", "settled")
				o["signer"] = strings.ToUpper(issuer)
				return o
			}()}},
		obj{"error": "sent"})
	// N2SF-39 (SNPS-0070): a guest ReadPayee does not read is refused (its own payments would name nothing).
	for _, g := range []string{"Alice@ln.example", "alice"} {
		f.add("ln issuer books: the guest "+g+" (not SNP-04 row 3's address): refused", "plan_ln_periods",
			obj{"guest": g, "ln_owed": lnOwed, "issuer": issuer, "ln_due": lnDue(both), "server_keys": []any{server},
				"sent": []any{lnSent(1, [][]string{two[1]}, "1200", "settled")}},
			obj{"error": "settles"})
	}
	// N2SF-44 (SNPS-0074): the guest form before the books: a guest ReadPayee does not read beside an own payment whose
	// payee cannot be read is settles, never books-behind.
	f.add("ln issuer books: the guest Alice@ln.example beside an own payment whose payee is ln:Alice@ln.example: settles first (N2SF-44)", "plan_ln_periods",
		obj{"guest": "Alice@ln.example", "ln_owed": lnOwed, "issuer": issuer, "ln_due": lnDue(both), "server_keys": []any{server},
			"sent": []any{lnPayee("settled", []string{"payee", "ln:Alice@ln.example"})}},
		obj{"error": "settles"})
	lnBooks("a settled range of 24, the ledger behind it (4 periods ended): nothing paid again", day[:4], day[:4], dayPaid, []any{}, []any{})
	// N2SF-25 (SNPS-0054): a due entry is one period: A, B, C at 100, B paid alone — A and C are planned.
	abc := []any{[]any{off, "1731000000", "1731003600", "100"}, []any{off, "1731003600", "1731007200", "100"}, []any{off, "1731007200", "1731010800", "100"}}
	lnBooks("A, B, C at 100, B paid alone: A and C planned", abc, abc, []any{lnSent(1, [][]string{{"period", off, "1731003600", "1731007200", "100"}}, "100", "settled")},
		[]any{abc[0], abc[2]}, []any{})
	lnBooks("a due start inside a period: refused", abc, []any{[]any{off, "1731001800", "1731003600", "0"}}, []any{}, nil, nil)
	legacySNP05(f)
	return f
}

// ------------------------------------------------------------------------------------------------------- SNP-06

func snp06File() *file {
	f := &file{snp: "SNP-06 (P3)", about: "Quotes stating an amount in msat (no invoice), the customer's check against the cap; where a " +
		"quote is paid (the announcement's payment entry, else the provider's lightning Pay announcement); payments the provider's " +
		"wallet confirms, matched to the order by its zap request: taken, held late, held as a second payment or of another amount."}
	ann := sign(nip01.Event{Kind: snp03.KindProvider, CreatedAt: created - 100, Tags: [][]string{{"d", "main"}, {"g", "sha256d", "24z00"},
		{"max", "100"}, {"price", "1", "sat", "sha256d", "16z00"}, {"payment", "zap", "orders@prov.example.com", "wss://r.example"}}}, provSK)
	pa, err := snp03.ParseProvider(&ann)
	must(err)
	order := snp06.Order{Customer: pub(aliceSK), CreatedAt: created, Service: pa.Address().String(), Version: ann.ID, G: "sha256d", Z: "12z00",
		Identity: pub(aliceSK), Binding: strings.Repeat("ab", 32), Count: 3, Expiration: created + 3600}
	orderRumor := order.Rumor()
	quote := func(amount string, exp int64) nip01.Event {
		r := nip01.Event{PubKey: pa.PubKey, CreatedAt: created, Kind: snp06.KindQuote, Content: "", Tags: [][]string{{"e", orderRumor.ID},
			{"amount", amount}, {"expiration", fmt.Sprint(exp)}}}
		r.ID = evt.ID(&r)
		return r
	}
	for _, c := range []struct {
		name       string
		q          nip01.Event
		paidBefore bool
		pay        bool
		reason     any
	}{
		{"1000 msat, the cap (1 sat): paid", quote("1000", created+600), false, true, nil},
		{"1001 msat: over the cap", quote("1001", created+600), false, false, "over-cap"},
		{"an amount 0: not a quote", quote("0", created+600), false, false, "invalid"},
		{"an amount with a leading zero", quote("01000", created+600), false, false, "invalid"},
		// P3F11-1: an amount at most 20 digits (SNP-01 §Decimals), refused by its length.
		{"an amount of 21 digits: not a quote", quote(digits(21), created+600), false, false, "invalid"},
		{"an amount of 4400 digits: not a quote", quote(digits(longDigits), created+600), false, false, "invalid"},
		{"30 s left, margin 60: expiring", quote("1000", created+30), false, false, "expiring"},
		{"a quote already paid for the order", quote("1000", created+600), true, false, "paid-before"},
		{"an invoice tag instead of an amount", func() nip01.Event {
			r := quote("1000", created+600)
			r.Tags[1] = []string{"invoice", "lnbc10n1x"}
			r.ID = evt.ID(&r)
			return r
		}(), false, false, "invalid"},
	} {
		f.add("quote: "+c.name, "quote", obj{"order": orderRumor, "quote": c.q, "announcement": ann, "now": created, "margin": 60,
			"paid_before": c.paidBefore}, obj{"pay": c.pay, "reason": c.reason})
	}
	// ATT-03: the customer's own limit. Under a price, the limit binds too; without a price (an announcement pricing
	// nothing for the algorithm), a quote is paid only under a limit set before ordering.
	unpricedAnn := sign(nip01.Event{Kind: snp03.KindProvider, CreatedAt: created - 100, Tags: [][]string{{"d", "main"}, {"g", "sha256d", "24z00"},
		{"max", "100"}, {"payment", "zap", "orders@prov.example.com", "wss://r.example"}}}, provSK)
	uOrder := order
	uOrder.Version = unpricedAnn.ID
	uRumor := uOrder.Rumor()
	uQuote := func(amount string) nip01.Event {
		r := nip01.Event{PubKey: pa.PubKey, CreatedAt: created, Kind: snp06.KindQuote, Content: "", Tags: [][]string{{"e", uRumor.ID},
			{"amount", amount}, {"expiration", fmt.Sprint(created + 600)}}}
		r.ID = evt.ID(&r)
		return r
	}
	for _, c := range []struct {
		name, max string
		a         *nip01.Event
		q         nip01.Event
		o         nip01.Event
		pay       bool
		reason    any
	}{
		{"priced: 1000 msat at a limit of 1000", "1000", &ann, quote("1000", created+600), orderRumor, true, nil},
		{"priced: 1000 msat over a limit of 999", "999", &ann, quote("1000", created+600), orderRumor, false, "over-own-limit"},
		{"priced: over the cap and the limit, the cap first", "5000", &ann, quote("1001", created+600), orderRumor, false, "over-cap"},
		{"unpriced, no limit: never auto-paid", "", &unpricedAnn, uQuote("1000000000"), uRumor, false, "unpriced"},
		{"unpriced, a limit of 0: no quote is paid automatically", "0", &unpricedAnn, uQuote("1"), uRumor, false, "over-own-limit"},
		{"priced, a limit of 0: no quote is paid automatically", "0", &ann, quote("1", created+600), orderRumor, false, "over-own-limit"},
		{"unpriced, at the limit", "50000", &unpricedAnn, uQuote("50000"), uRumor, true, nil},
		{"unpriced, 1 msat over the limit", "50000", &unpricedAnn, uQuote("50001"), uRumor, false, "over-own-limit"},
		// P3R14-COR-01: a quote's amount is at most MaxZapMsat, the most one zap carries: past it no zap can pay it, so it
		// is not a quote, whatever the customer's limit.
		{"unpriced, 922337203685477580 (MaxZapMsat) at that limit: paid", "922337203685477580", &unpricedAnn, uQuote("922337203685477580"), uRumor, true, nil},
		{"922337203685477581, one past MaxZapMsat: not a quote", "99999999999999999999", &unpricedAnn, uQuote("922337203685477581"), uRumor, false, "invalid"},
		{"2^64 msat: not a quote", "99999999999999999999", &unpricedAnn, uQuote("18446744073709551616"), uRumor, false, "invalid"},
		{"20 nines: not a quote", "99999999999999999999", &unpricedAnn, uQuote(nines(20)), uRumor, false, "invalid"},
	} {
		in := obj{"order": c.o, "quote": c.q, "announcement": *c.a, "now": created, "margin": 60, "paid_before": false}
		if c.max != "" {
			in["max_msat"] = c.max
		}
		f.add("quote: "+c.name, "quote", in, obj{"pay": c.pay, "reason": c.reason})
	}
	bare := sign(nip01.Event{Kind: snp03.KindProvider, CreatedAt: created - 100, Tags: [][]string{{"d", "main"}, {"g", "sha256d", "24z00"}, {"max", "100"}}}, provSK)
	lnPay := sign(nip01.Event{Kind: snp03.KindPay, CreatedAt: created, Tags: [][]string{{"d", "lightning"}, {"pay", "onchain", "x"},
		{"pay", "lightning", "prov@ln.example.com"}, {"relay", "wss://p.example"}}}, provSK)
	foreignPay := sign(nip01.Event{Kind: snp03.KindPay, CreatedAt: created, Tags: [][]string{{"d", "lightning"}, {"pay", "lightning", "evil@attacker.example"}}}, mallorySK)
	f.add("pay to: the announcement's zap entry first", "where_to_pay", obj{"announcement": ann, "pay": lnPay},
		obj{"address": "orders@prov.example.com", "relays": []any{"wss://r.example"}})
	f.add("pay to: no entry, the provider's lightning Pay announcement", "where_to_pay", obj{"announcement": bare, "pay": lnPay},
		obj{"address": "prov@ln.example.com", "relays": []any{"wss://p.example"}})
	f.add("pay to: a Pay announcement of another key is ignored", "where_to_pay", obj{"announcement": bare, "pay": foreignPay},
		obj{"address": nil, "relays": nil})
	f.add("pay to: nowhere", "where_to_pay", obj{"announcement": bare, "pay": nil}, obj{"address": nil, "relays": nil})
	// P3R14-PAR-L04: a Pay announcement that is not valid is none (never a CLI failure): nowhere to pay.
	twoD := sign(nip01.Event{Kind: snp03.KindPay, CreatedAt: created, Tags: [][]string{{"d", "lightning"}, {"d", "lightning"},
		{"pay", "lightning", "prov@ln.example.com"}}}, provSK)
	f.add("pay to: no entry, a Pay announcement that is not valid (two d): nowhere", "where_to_pay", obj{"announcement": bare, "pay": twoD},
		obj{"address": nil, "relays": nil})
	upper := sign(nip01.Event{Kind: snp03.KindPay, CreatedAt: created, Tags: [][]string{{"d", "lightning"},
		{"pay", "lightning", "Prov@ln.example.com"}}}, provSK)
	f.add("pay to: no entry, a Pay announcement that is not valid (an upper-case address): nowhere", "where_to_pay",
		obj{"announcement": bare, "pay": upper}, obj{"address": nil, "relays": nil})

	zapFor := func(amount int64, key uint64, tags [][]string) nip01.Event {
		z := &snp05.ZapRequest{Payee: pa.PubKey, AmountMsat: big.NewInt(amount), Relays: []string{"wss://r.example"}, Tags: tags, CreatedAt: created + 10}
		ev, err := z.Sign(sk(key))
		must(err)
		return ev
	}
	e := [][]string{{"e", orderRumor.ID}}
	// step: a payment the wallet confirms, by its payment hash (P3F-4): hashOf(n) is payment n.
	hashOf := func(n byte) string { return strings.Repeat(fmt.Sprintf("%02x", n), 32) }
	stepH := func(zr nip01.Event, amount string, settled uint64, now int64, hash string) obj {
		return obj{"zap_request": zr, "amount": amount, "settled_at": settled, "now": now, "payment_hash": hash}
	}
	nextHash := byte(0)
	step := func(zr nip01.Event, amount string, settled uint64, now int64) obj {
		nextHash++
		return stepH(zr, amount, settled, now, hashOf(nextHash))
	}
	withReceivedP := func(st obj, received string) obj { st["received"] = received; return st }
	good := zapFor(1000, aliceSK, e)
	// MON-01: the same payment hash again is the same payment: the outcome it had, nothing new; another hash for the
	// same zap request is a second payment, held once however often it is replayed.
	f.add("payments: settled at the quote's expiration and matched later, then replayed by hash", "payment_script",
		obj{"announcement": ann, "order": orderRumor, "price": "1000", "now": created, "steps": []any{
			stepH(zapFor(1, aliceSK, e), "1", created+5, created+5, hashOf(0xa1)),
			stepH(good, "1000", created+600, created+900, hashOf(0xa2)),
			stepH(good, "1000", created+600, created+901, hashOf(0xa2)),
			stepH(zapFor(1, aliceSK, e), "1", created+5, created+902, hashOf(0xa1)),
			stepH(good, "1000", created+600, created+903, hashOf(0xa3)),
			stepH(good, "1000", created+600, created+904, hashOf(0xa3)),
		}}, obj{"outcomes": []any{[]any{"amount", nil}, []any{"taken", "queued"}, []any{"taken", nil}, []any{"amount", nil},
			[]any{"second", nil}, []any{"second", nil}}, "held": 2, "held_msat": []any{[]any{hashOf(0xa1), "1"}, []any{hashOf(0xa3), "1000"}}, "paid": true})
	// N2SF-2 (SNPS-0039): a price past MaxZapMsat (no zap can pay that quote) is refused like one over the announced
	// cap — no quote sent, the order not held; at MaxZapMsat the order is quoted.
	f.add("payments: an unpriced service's price one past MaxZapMsat: refused, not held", "payment_script",
		obj{"announcement": bare, "order": orderRumor, "price": "922337203685477581", "now": created, "steps": []any{}},
		obj{"refused": "ask", "kept": false})
	f.add("payments: an unpriced service's price at MaxZapMsat: quoted", "payment_script",
		obj{"announcement": bare, "order": orderRumor, "price": "922337203685477580", "now": created, "steps": []any{}},
		obj{"outcomes": []any{}, "held": 0, "held_msat": []any{}, "paid": false})
	f.add("payments: a payment without its hash never counts", "payment_script",
		obj{"announcement": ann, "order": orderRumor, "price": "1000", "now": created, "steps": []any{
			stepH(good, "1000", created+5, created+5, strings.Repeat("00", 32)),
		}}, obj{"outcomes": []any{[]any{"none", nil}}, "held": 0, "held_msat": []any{}, "paid": false})
	f.add("payments: settled a second after the quote's expiration: held", "payment_script",
		obj{"announcement": ann, "order": orderRumor, "price": "1000", "now": created, "steps": []any{
			step(good, "1000", created+601, created+602),
		}}, obj{"outcomes": []any{[]any{"late", nil}}, "held": 1, "held_msat": []any{[]any{hashOf(nextHash), "1000"}}, "paid": false})
	forged := good
	forged.Sig = strings.Repeat("0", 128)
	f.add("payments: not counted — a forged request, a wallet amount other than the request's; then any key's zap", "payment_script",
		obj{"announcement": ann, "order": orderRumor, "price": "1000", "now": created, "steps": []any{
			step(forged, "1000", created+5, created+5),
			step(good, "999", created+5, created+5),
			step(zapFor(1000, 0x1234, e), "1000", created+6, created+6),
		}}, obj{"outcomes": []any{[]any{"none", nil}, []any{"none", nil}, []any{"taken", "queued"}}, "held": 0, "held_msat": []any{}, "paid": true})
	// P3R3-MON-04 (P3F3-6): received, but naming no single order — no e, an empty e, two e: held whole for refund
	// (no-order), never kept silently; the order is not taken, and the same hash again changes nothing.
	f.add("payments: naming no single order (no e, an empty e, two e): held whole, no-order", "payment_script",
		obj{"announcement": ann, "order": orderRumor, "price": "1000", "now": created, "steps": []any{
			withReceivedP(stepH(zapFor(1000, aliceSK, nil), "1000", created+5, created+5, hashOf(0xf1)), "1300"),
			stepH(zapFor(1000, aliceSK, [][]string{{"e", ""}}), "1000", created+5, created+5, hashOf(0xf2)),
			stepH(zapFor(1000, aliceSK, [][]string{{"e", orderRumor.ID}, {"e", strings.Repeat("cd", 32)}}), "1000", created+5, created+5, hashOf(0xf3)),
			stepH(zapFor(1000, aliceSK, nil), "1000", created+5, created+6, hashOf(0xf1)),
		}}, obj{"outcomes": []any{[]any{"no-order", nil}, []any{"no-order", nil}, []any{"no-order", nil}, []any{"no-order", nil}}, "held": 0,
			"held_msat": []any{[]any{hashOf(0xf1), "1300"}, []any{hashOf(0xf2), "1000"}, []any{hashOf(0xf3), "1000"}}, "paid": false})
	// P3R2-MON-05 (P3F2-5): what the wallet received above the invoice is held, under the payment's own hash; the
	// order is taken at the quote's amount. Received below the invoice never counts.
	withReceived := withReceivedP
	f.add("payments: an overpaid invoice takes the order, the excess held under its hash; one received short never counts", "payment_script",
		obj{"announcement": ann, "order": orderRumor, "price": "1000", "now": created, "steps": []any{
			withReceived(stepH(good, "1000", created+5, created+5, hashOf(0xb0)), "999"),
			withReceived(stepH(good, "1000", created+6, created+6, hashOf(0xb1)), "1500"),
			withReceived(stepH(good, "1000", created+6, created+7, hashOf(0xb1)), "1500"),
		}}, obj{"outcomes": []any{[]any{"none", nil}, []any{"taken", "queued"}, []any{"taken", nil}}, "held": 1,
			"held_msat": []any{[]any{hashOf(0xb1), "500"}}, "paid": true})
	refund := func(hash string, now int64) obj { return obj{"op": "refund", "payment_hash": hash, "now": now} }
	// P3R2-MON-01 (P3F2-5): a refund is per payment hash: A listed and refunded, B held meanwhile stays held; A
	// replayed after its refund is the outcome it had and is not held again; a hash nothing is held for is not-held.
	f.add("payments: refunds per payment hash; a refunded payment replayed is not held again", "payment_script",
		obj{"announcement": ann, "order": orderRumor, "price": "1000", "now": created, "steps": []any{
			stepH(good, "1000", created+601, created+602, hashOf(0xc1)),
			stepH(zapFor(1000, bobSK, e), "1000", created+650, created+651, hashOf(0xc2)),
			refund(hashOf(0xc1), created+700),
			refund(hashOf(0xc1), created+701),
			stepH(good, "1000", created+601, created+800, hashOf(0xc1)),
			refund(hashOf(0xc9), created+801),
		}}, obj{"outcomes": []any{[]any{"late", nil}, []any{"late", nil}, []any{"refunded", nil}, []any{"refunded", nil},
			[]any{"late", nil}, []any{"not-held", nil}}, "held": 1, "held_msat": []any{[]any{hashOf(0xc2), "1000"}}, "paid": false})
	// P3R2-MON-01: the order ends unpaid, its held payment refunded, the order forgotten (Keep after it ended): the
	// payment hash is kept, so the payment reported again is the outcome it had, not an unknown order held anew.
	far := int64(created + 700 + 30*86400 + 1)
	f.add("payments: refunded, then the order forgotten: the payment replayed changes nothing", "payment_script",
		obj{"announcement": ann, "order": orderRumor, "price": "1000", "now": created, "steps": []any{
			stepH(good, "1000", created+601, created+602, hashOf(0xd1)),
			obj{"op": "unpaid", "now": created + 700},
			obj{"op": "forget", "now": far},
			refund(hashOf(0xd1), far),
			obj{"op": "forget", "now": far + 1},
			stepH(good, "1000", created+601, far+2, hashOf(0xd1)),
		}}, obj{"outcomes": []any{[]any{"late", nil}, []any{"unpaid", "failed"}, []any{"forget", true}, []any{"refunded", nil},
			[]any{"forget", false}, []any{"late", nil}}, "held": 0, "held_msat": []any{}, "paid": false})
	f.add("payments: naming an order the provider does not hold: held by the provider, whole", "payment_script",
		obj{"announcement": ann, "order": orderRumor, "price": "1000", "now": created, "steps": []any{
			withReceived(stepH(zapFor(1000, aliceSK, [][]string{{"e", strings.Repeat("cd", 32)}}), "1000", created+5, created+5, hashOf(0xe1)), "1200"),
		}}, obj{"outcomes": []any{[]any{"unknown", nil}}, "held": 0, "held_msat": []any{[]any{hashOf(0xe1), "1200"}}, "paid": false})
	legacySNP06(f)
	return f
}

// writeDescriptors writes descriptors.json: the shared protos' descriptors (internal/descriptors), which SDKs with
// hand-written message tables must equal exactly (P3 R1 EXT-04).
func writeDescriptors(dir string) {
	var buf bytes.Buffer
	e := json.NewEncoder(&buf)
	e.SetEscapeHTML(false)
	e.SetIndent("", " ")
	d := descriptors.All()
	must(e.Encode(obj{"about": "the descriptors of sharenote.types.v1, sharenote.snp03.v1 and sharenote.snp07.v1 as the " +
		"reference SDK compiles them: per file its messages (fields: name, number, label, type, oneof), enums (values) " +
		"and services (methods). An SDK with hand-written message tables equals it exactly; snps check.py compares it " +
		"with the .proto text.", "files": d["files"]}))
	must(os.WriteFile(filepath.Join(dir, "descriptors.json"), buf.Bytes(), 0o600))
}
