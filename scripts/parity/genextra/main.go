// Command genextra writes scripts/parity/extra.json: the cross-SDK cases beyond the snps vectors, where the SDKs
// once read the spec differently. Keys, times and nonces are fixed, so a rerun gives the same file.
//
//	go run ./scripts/parity/genextra > scripts/parity/extra.json
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"os"
	"strconv"
	"strings"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/utils"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/snp01"
)

type obj = map[string]any

func sk(n uint64) string { return fmt.Sprintf("%064x", n) }

func pub(n uint64) string {
	p, err := utils.GetPublicKey(sk(n))
	if err != nil {
		panic(err)
	}
	return p
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// bolt11 is an invoice in BOLT11 form for hrp, timestamped 1731000000 with an x of 600 (expiring at 1731000600).
func bolt11(hrp string) string { return bolt11At(hrp, 1731000000, 600) }

// bolt11At is an invoice in BOLT11 form for hrp: the timestamp ts, a payment hash and secret, an x field of x
// seconds (none when x < 0), a 104-word signature (not a real one: SNP-06 reads only the amount and the expiry) and a
// valid bech32 checksum.
func bolt11At(hrp string, ts int64, x int) string {
	const charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	words := func(n uint64, k int) []int {
		out := make([]int, k)
		for i := range out {
			out[i] = int(n>>(5*uint(k-1-i))) & 31
		}
		return out
	}
	data := words(uint64(ts), 7)
	data = append(append(append(data, 1), words(52, 2)...), make([]int, 52)...)
	data = append(append(append(data, 16), words(52, 2)...), make([]int, 52)...)
	if x >= 0 {
		k := 1
		for x>>(5*k) > 0 {
			k++
		}
		data = append(append(append(data, 6), words(uint64(k), 2)...), words(uint64(x), k)...)
	}
	data = append(data, make([]int, 104)...)
	values := []int{}
	for _, c := range hrp {
		values = append(values, int(c)>>5)
	}
	values = append(values, 0)
	for _, c := range hrp {
		values = append(values, int(c)&31)
	}
	values = append(append(values, data...), 0, 0, 0, 0, 0, 0)
	chk := 1
	for _, v := range values {
		b := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ v
		for i, g := range []int{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3} {
			if b>>i&1 == 1 {
				chk ^= g
			}
		}
	}
	chk ^= 1
	out := hrp + "1"
	for _, d := range data {
		out += string(charset[d])
	}
	for i := 0; i < 6; i++ {
		out += string(charset[chk>>(5*(5-i))&31])
	}
	return out
}

// rawRecord lays out an SN4U record byte by byte, valid or not.
func rawRecord(version byte, alg string, id [32]byte, z, cc byte, binding, nonce []byte) string {
	b := append([]byte("SN4U"), version)
	b = binary.BigEndian.AppendUint16(b, uint16(len(alg)))
	b = append(b, alg...)
	b = append(b, id[:]...)
	b = append(b, z, cc)
	b = binary.BigEndian.AppendUint16(b, uint16(len(binding)))
	b = append(b, binding...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(nonce)))
	return hex.EncodeToString(append(b, nonce...))
}

func identity(n uint64) [32]byte {
	var id [32]byte
	copy(id[:], must(hex.DecodeString(pub(n))))
	return id
}

func mine(id [32]byte, z string, binding []byte) []byte {
	r := snp01.Record{Algorithm: "sha256d", Identity: id, ZBit: snp01.MustParseZBit(z), Binding: binding}
	return must(snp01.Mine(context.Background(), r, 0))
}

func signed(kind int, secret uint64, tags [][]string, content string) nip01.Event {
	ev := nip01.Event{Kind: kind, CreatedAt: 1731000000, Tags: tags, Content: content}
	if err := ev.Sign(sk(secret)); err != nil {
		panic(err)
	}
	return ev
}

const genesis = "12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2"

func main() {
	if err := generate(os.Stdout); err != nil {
		panic(err)
	}
}

// generate writes extra.json to w.
func generate(w io.Writer) error {
	var cases []obj
	add := func(name, kind string, fields obj) {
		c := obj{"case": name, "kind": kind}
		for k, v := range fields {
			c[k] = v
		}
		cases = append(cases, c)
	}
	alice := identity(0xA11CE)

	// SNP-01 record checks: the version byte belongs to check 1; "lowercase ASCII" is 0x21–0x7E without A–Z.
	add("SN4U without a version byte", "record", obj{"hex": hex.EncodeToString([]byte("SN4U"))})
	add("SN4U and a version byte only", "record", obj{"hex": hex.EncodeToString([]byte("SN4U\x01"))})
	add("a 3-byte tag", "record", obj{"hex": hex.EncodeToString([]byte("SN4"))})
	add("version 2, otherwise empty", "record", obj{"hex": hex.EncodeToString([]byte("SN4U\x02"))})
	for _, a := range []struct{ name, alg string }{
		{"algorithm with DEL (0x7F)", "sha256d\x7f"},
		{"algorithm with a space (0x20)", "sha 256d"},
		{"algorithm with a control byte", "sha256d\x09"},
		{"algorithm with an uppercase letter", "Sha256d"},
		{"algorithm with a non-ASCII byte", "sha256d\xc3\xa9"},
		{"algorithm with ~ (0x7E): lowercase, unknown", "sha256d~"},
		{"algorithm with ! (0x21): lowercase, unknown", "!sha256d"},
	} {
		add(a.name, "record", obj{"hex": rawRecord(1, a.alg, alice, 1, 0, nil, []byte{0})})
	}

	// SNP-01 read-back: exact for 1 ≤ z ≤ 247, out of range above.
	for _, z := range []snp01.ZBit{{Z: 1}, {Z: 20}, {Z: 247}, {Z: 247, CC: 99}, {Z: 248}, {Z: 255, CC: 99}} {
		add("read back the target of "+z.String(), "readback", obj{"target": fmt.Sprintf("%064x", z.Target())})
	}
	for _, t := range []string{"8000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000000"} {
		add("read back target "+t, "readback", obj{"target": t})
	}

	// SNP-01 check 6: the NIP-01 id is required, a sig is ignored.
	note := must(snp01.Verify(mine(alice, "1z00", []byte{0xab, 0xcd})))
	ev := note.Event(1731000000)
	add("note event", "note_event", obj{"event": ev})
	noID := ev
	noID.ID = ""
	add("note event without an id", "note_event", obj{"event": noID})
	wrongID := ev
	wrongID.ID = strings.Repeat("0", 64)
	add("note event with a wrong id", "note_event", obj{"event": wrongID})
	withSig := ev
	withSig.Sig = strings.Repeat("ab", 64)
	add("note event with a garbage sig (ignored)", "note_event", obj{"event": withSig})

	// SNP-09 origin: IDNA A-labels under UTS #46 (non-transitional), lowercase, default port dropped.
	for _, u := range []string{
		"https://api.example/v1", "HTTPS://API.Example:443/x?y", "http://api.example:80", "https://api.example:8443/",
		"https://bücher.example/", "https://BÜCHER.Example", "https://faß.de", "https://例え.テスト",
		"https://ПРИМЕР.рф:8443", "https://a．example", "https://ﬁ.example", "https://xn--bcher-kva.example",
		"https://xn--zz.example", "https://a\u200db.example", "ftp://x.example", "/relative",
	} {
		add("origin of "+u, "origin", obj{"url": u})
	}
	// SNP-09 origin: the pinned UTS #46 options (CheckHyphens, CheckBidi, CheckJoiners, UseSTD3ASCIIRules,
	// VerifyDnsLength) and IDNA2008 validity (NV8/XV8 refused).
	l63 := strings.Repeat("a", 63)
	for _, h := range []string{
		"under_score.example", "-lead.example", "trail-.example", "ab--cd.example", "☃.example", "xn--n3h.example",
		"᧚.example", "a..b", "api.example.", "a.example..", l63 + ".example", l63 + "a.example",
		strings.Join([]string{l63, l63, l63, strings.Repeat("a", 61)}, "."),
		strings.Join([]string{l63, l63, l63, strings.Repeat("a", 62)}, "."),
		"bücher.example", "xn--bcher-kva.example", "XN--BCHER-KVA.example", "xn--abc-.example", "xn--wca.example",
		"xn--jm6c.example", "xn--.example", "0a.א", "אב.example", "a·b.example", "\u0301a.example",
	} {
		add("origin of https://"+h, "origin", obj{"url": "https://" + h + "/"})
	}
	// SNP-09 payable URLs: RFC 3986, https with a domain-name host — IP literals in every form, user information,
	// percent-encoding in the host, whitespace and backslashes refused; the Unicode 15.0 tables (U+1E9E maps to "ss";
	// code points assigned in 15.1 and 16.0 refused, as U-labels and as A-labels); ordinary IDNs accepted.
	for _, u := range []string{
		"https://0x7f.1/", "https://127.1/", "https://2130706433/", "https://127.0.0.1/", "https://１２７.０.０.１/",
		"https://a.0x7f/", "https://example.0x7g/", "https://1.example/", "https://[::1]/", "https://[2001:db8::1]:8443/",
		"https://user@api.example/", "https://user:pw@api.example/", "https://b%C3%BCcher.example/",
		"https://api.example\tx/", "https://api.example\\x/", "https://api .example/", "https://api.example/a b",
		"https://api.example\u00a0/", "http://api.example/", "httpſ://api.example/", "https:api.example", "https://api.example:0443/",
		"https://api.example:/", "https://api.example:65536/", "https://api.example:+443/", "https://a:b:443/",
		"https://aẞb.example/", "https://\U0002EBF0.example/", "https://xn--8g0n.example/",
		"https://\U000105C0.example/", "https://xn--4u8c.example/", "https://bücher.example:8443/x",
		"https://мойсайт.рф/", "https://日本語.jp/", "https://παράδειγμα.δοκιμή/", "https://ドメイン.テスト/",
	} {
		add("payable "+strconv.QuoteToASCII(u), "origin", obj{"url": u})
	}

	// SNP-09 price headers: optional fields absent and present, defaults compared after resolving.
	base := "g=sha256d;z=12z00;epoch=7;until=1731003600;period=3600;max=16"
	for _, h := range []struct {
		name  string
		lines []string
	}{
		{"required fields only", []string{base}},
		{"size 256 sent explicitly", []string{base + ";size=256"}},
		{"size 4096", []string{base + ";size=4096"}},
		{"size 255", []string{base + ";size=255"}},
		{"keyed=1", []string{base + ";keyed=1"}},
		{"keyed=0", []string{base + ";keyed=0"}},
		{"keyed=2", []string{base + ";keyed=2"}},
		{"session 60", []string{base + ";session=60"}},
		{"two prices, size absent and 256: equal after defaults", []string{base + "," + strings.Replace(base, "g=sha256d;z=12z00", "g=scrypt;z=8z00", 1) + ";size=256"}},
		{"two prices, size 256 and 512", []string{base + ";size=256," + strings.Replace(base, "g=sha256d;z=12z00", "g=scrypt;z=8z00", 1) + ";size=512"}},
		{"two prices, session absent and 60", []string{base + "," + strings.Replace(base, "g=sha256d;z=12z00", "g=scrypt;z=8z00", 1) + ";session=60"}},
		{"two header lines combined", []string{base, " g=scrypt;z=8z00;until=1731003600;epoch=7;max=16;period=3600 "}},
		{"unknown key ignored", []string{base + ";colour=blue"}},
		{"unknown key repeated, ignored", []string{base + ";colour=blue;colour=red"}},
		{"empty parameters skipped", []string{strings.Replace(base, ";z=12z00", ";;z=12z00; ;", 1) + ";"}},
		{"session 0", []string{base + ";session=0"}},
		{"-aux with size 2048", []string{"g=sha256d-aux;z=12z00;epoch=7;until=1731003600;period=3600;max=16;size=2048"}},
		{"-aux with size 1024", []string{"g=sha256d-aux;z=12z00;epoch=7;until=1731003600;period=3600;max=16;size=1024"}},
		{"-aux without size", []string{"g=sha256d-aux;z=12z00;epoch=7;until=1731003600;period=3600;max=16"}},
		{"max 15", []string{strings.Replace(base, "max=16", "max=15", 1)}},
		{"no period", []string{strings.Replace(base, ";period=3600", "", 1)}},
		{"leading zero", []string{strings.Replace(base, "epoch=7", "epoch=07", 1)}},
		// Number bounds: session below 2^32, every other number at most 2^53 − 1.
		{"session 2^32 - 1, the largest", []string{base + ";session=4294967295"}},
		{"session 2^32", []string{base + ";session=4294967296"}},
		{"session 2^63", []string{base + ";session=9223372036854775808"}},
		{"session 2^64", []string{base + ";session=18446744073709551616"}},
		{"session with a leading zero", []string{base + ";session=0600"}},
		{"session of 400 digits", []string{base + ";session=" + strings.Repeat("9", 400)}},
		{"two prices, session 2^32 - 1 in both", []string{base + ";session=4294967295," + strings.Replace(base, "g=sha256d;z=12z00", "g=scrypt;z=8z00", 1) + ";session=4294967295"}},
		{"every number at its largest", []string{strings.NewReplacer("epoch=7", "epoch=4294967295", "until=1731003600", "until=9007199254740991", "period=3600", "period=9007199254740991", "max=16", "max=9007199254740991").Replace(base) + ";size=9007199254740991;session=4294967295"}},
		{"until 2^53", []string{strings.Replace(base, "until=1731003600", "until=9007199254740992", 1)}},
		{"period 2^53", []string{strings.Replace(base, "period=3600", "period=9007199254740992", 1)}},
		{"max 2^53", []string{strings.Replace(base, "max=16", "max=9007199254740992", 1)}},
		{"size 2^53", []string{base + ";size=9007199254740992"}},
		{"max 2^64", []string{strings.Replace(base, "max=16", "max=18446744073709551616", 1)}},
		// g is an algorithm id (lowercase visible ASCII) the header can carry: not empty, without '='.
		{"g empty", []string{strings.Replace(base, "g=sha256d", "g=", 1)}},
		{"g uppercase", []string{strings.Replace(base, "g=sha256d", "g=SHA256D", 1)}},
		{"g with '='", []string{strings.Replace(base, "g=sha256d", "g=sha=256d", 1)}},
		{"g with '-' and digits", []string{strings.Replace(base, "g=sha256d", "g=x-11", 1)}},
		// Numbers are decimal without sign, fraction or exponent.
		{"epoch 7.0", []string{strings.Replace(base, "epoch=7", "epoch=7.0", 1)}},
		{"epoch 7e0", []string{strings.Replace(base, "epoch=7", "epoch=7e0", 1)}},
		{"epoch -0", []string{strings.Replace(base, "epoch=7", "epoch=-0", 1)}},
		{"epoch +7", []string{strings.Replace(base, "epoch=7", "epoch=+7", 1)}},
	} {
		add("price: "+h.name, "price", obj{"header": h.lines})
	}

	// SNP-03 announcements.
	const provSK, nspSK = 0x9A0, 0x5E4
	prov := func(extra ...[]string) nip01.Event {
		tags := [][]string{{"d", "main"}, {"g", "sha256d", "24z00"}}
		return signed(31724, provSK, append(tags, extra...), "")
	}
	add("provider with a url (SNP-06 has no HTTP transport)", "provider", obj{"event": prov([]string{"max", "1"}, []string{"url", "https://prov.example"})})
	add("provider with a URL tag (another tag name)", "provider", obj{"event": prov([]string{"max", "1"}, []string{"URL", "https://prov.example"})})
	add("provider with max 1 and a listed price", "provider", obj{"event": prov([]string{"max", "1"}, []string{"price", "1", "sat", "sha256d", "16z00"})})
	add("provider with max 0", "provider", obj{"event": prov([]string{"max", "0"})})
	add("provider pricing an algorithm not in g", "provider", obj{"event": prov([]string{"max", "10"}, []string{"price", "1", "sat", "scrypt", "16z00"})})
	nsp := func(fee string) nip01.Event {
		return signed(31725, nspSK, [][]string{{"d", "main"}, {"c", genesis}, {"g", "scrypt-aux"}, {"url", "https://nsp.example"}, {"fee", fee}}, "")
	}
	add("NSP fee 1000000", "nsp", obj{"event": nsp("1000000")})
	add("NSP fee 1000001", "nsp", obj{"event": nsp("1000001")})
	add("Pay announcement with a description", "pay", obj{"event": signed(31726, 0xA11CE, [][]string{{"d", "lightning"}, {"pay", "lightning", "alice@ln.example"}}, "Alice's tips")})

	// SNP-03 withdrawal: a kind:5 deletion of the author, naming the address in an a tag, at or after the version.
	at := func(ev nip01.Event, t uint64, secret uint64) nip01.Event {
		ev.CreatedAt = t
		if err := ev.Sign(sk(secret)); err != nil {
			panic(err)
		}
		return ev
	}
	nspAnn := nsp("10000")
	nspAddr := "31725:" + pub(nspSK) + ":main"
	del := func(secret uint64, t uint64, tags ...[]string) nip01.Event {
		return at(nip01.Event{Kind: 5, Tags: tags}, t, secret)
	}
	tampered := del(nspSK, 1731000010, []string{"a", nspAddr})
	tampered.Sig = "00" + tampered.Sig[2:]
	withExp := func(exp string) nip01.Event {
		return signed(31725, nspSK, [][]string{{"d", "main"}, {"c", genesis}, {"g", "scrypt-aux"}, {"url", "https://nsp.example"}, {"expiration", exp}}, "")
	}
	for _, c := range []struct {
		name string
		ann  nip01.Event
		dels []nip01.Event
		now  uint64
	}{
		{"deletion with a bad signature", nspAnn, []nip01.Event{tampered}, 1731000500},
		{"kind 1 naming the address", nspAnn, []nip01.Event{at(nip01.Event{Kind: 1, Tags: [][]string{{"a", nspAddr}}}, 1731000010, nspSK)}, 1731000500},
		{"a tag with a relay hint", nspAnn, []nip01.Event{del(nspSK, 1731000010, []string{"a", nspAddr, "wss://relay.example"})}, 1731000500},
		{"a tag with the pubkey in uppercase", nspAnn, []nip01.Event{del(nspSK, 1731000010, []string{"a", "31725:" + strings.ToUpper(pub(nspSK)) + ":main"})}, 1731000500},
		{"a tag with the kind written 031725", nspAnn, []nip01.Event{del(nspSK, 1731000010, []string{"a", "0" + nspAddr})}, 1731000500},
		{"a tag without a value", nspAnn, []nip01.Event{del(nspSK, 1731000010, []string{"a"})}, 1731000500},
		{"A tag (uppercase name)", nspAnn, []nip01.Event{del(nspSK, 1731000010, []string{"A", nspAddr})}, 1731000500},
		{"deletion far in the future", nspAnn, []nip01.Event{del(nspSK, 1<<40, []string{"a", nspAddr})}, 1731000500},
		{"deletion one second before the version", nspAnn, []nip01.Event{del(nspSK, 1731000000-1, []string{"a", nspAddr})}, 1731000500},
		{"another key's deletion, then the author's", nspAnn, []nip01.Event{del(0xBAD, 1731000010, []string{"a", nspAddr}), del(nspSK, 1731000010, []string{"a", nspAddr})}, 1731000500},
		{"a d with colons", signed(31724, provSK, [][]string{{"d", "main:2"}, {"g", "sha256d", "24z00"}, {"max", "1"}}, ""),
			[]nip01.Event{del(provSK, 1731000010, []string{"a", "31724:" + pub(provSK) + ":main:2"})}, 1731000500},
		{"expiration 0", withExp("0"), nil, 0},
		{"expiration 2^53 - 1, now 2^53 - 2", withExp("9007199254740991"), nil, 9007199254740990},
		{"expiration with a leading zero: broken, not live", withExp("01731000100"), nil, 1731000000},
		{"expiration 2^53: broken, not live", withExp("9007199254740992"), nil, 1731000000},
	} {
		add("withdrawal: "+c.name, "withdrawal", obj{"announcement": c.ann, "deletions": c.dels, "now": c.now})
	}
	for _, c := range []struct {
		name string
		ev   nip01.Event
	}{
		{"by the author, with k", del(nspSK, 1731000010, []string{"a", nspAddr}, []string{"k", "31725"})},
		{"another key's address, another kind, a malformed one and an e tag", del(nspSK, 1731000010,
			[]string{"a", "31724:" + pub(provSK) + ":main"}, []string{"a", "30023:" + pub(nspSK) + ":main"},
			[]string{"a", "31725:" + pub(nspSK)}, []string{"e", nspAnn.ID}, []string{"a", nspAddr}, []string{"a", nspAddr})},
		{"no tags", del(nspSK, 1731000010)},
		{"bad signature", tampered},
		{"not kind 5", at(nip01.Event{Kind: 1, Tags: [][]string{{"a", nspAddr}}}, 1731000010, nspSK)},
	} {
		add("deletion: "+c.name, "deletion", obj{"event": c.ev})
	}

	// SNP-04: a note first seen at or after the offer's publication counts, strictly before closes.
	closes := uint64(200)
	for _, c := range []struct {
		closes          *uint64
		seen, published uint64
	}{{&closes, 99, 100}, {&closes, 100, 100}, {&closes, 199, 100}, {&closes, 200, 100}, {nil, 100, 100}, {nil, 99, 100}} {
		cl := any(nil)
		if c.closes != nil {
			cl = *c.closes
		}
		name := "no closes"
		if c.closes != nil {
			name = fmt.Sprintf("closes %d", *c.closes)
		}
		add(fmt.Sprintf("first seen %d, published %d, %s", c.seen, c.published, name), "counts_for_reward",
			obj{"closes": cl, "first_seen": c.seen, "published": c.published})
	}

	// SNP-06: a note is received once it passes check 1, whether or not it counts.
	b1, b2 := bytes.Repeat([]byte{0xb1}, 32), bytes.Repeat([]byte{0xb2}, 32)
	order := func(binding []byte, z string) nip01.Event {
		r := nip01.Event{PubKey: pub(0xA11CE), CreatedAt: 1731000000, Kind: 1724, Content: "", Tags: [][]string{
			{"a", "31724:" + pub(provSK) + ":main"}, {"e", strings.Repeat("e", 64)}, {"g", "sha256d"}, {"z", z},
			{"identity", pub(0xA11CE)}, {"b", hex.EncodeToString(binding)}, {"count", "3"}, {"expiration", "1731003600"}}}
		r.ID = evt.ID(&r)
		return r
	}
	n1, n2 := hex.EncodeToString(mine(alice, "1z00", b1)), hex.EncodeToString(mine(alice, "1z00", b2))
	n3 := hex.EncodeToString(mine(alice, "1z00", b1[:31]))
	forged := must(hex.DecodeString(n2))
	forged[4+1+2+len("sha256d")+32] = 30 // claims 30z00: check 5 fails
	if _, err := snp01.Verify(forged); err == nil {
		panic("forged note verifies")
	}
	add("received once it passes check 1", "delivery", obj{
		"orders": []nip01.Event{order(b1, "1z00"), order(b2, "1z00"), order(b2, "2z00"), order(b1[:31], "1z00")},
		"deliveries": []obj{
			{"order": 0, "record": n1},                         // passes
			{"order": 0, "record": n2},                         // check 2, but received
			{"order": 1, "record": n2},                         // received before: check 4
			{"order": 1, "record": hex.EncodeToString(forged)}, // check 1: not received
			{"order": 1, "record": n1},                         // check 2 before 4
			{"order": 2, "record": n2},                         // check 3 before 4
			{"order": 2, "record": n3},                         // check 2: binding
			{"order": 3, "record": n3},                         // received before: check 4
		},
	})

	// SNP-06 orders, quotes and statuses at the edges of their rules.
	provAnn := prov([]string{"max", "100"}, []string{"price", "1", "sat", "sha256d", "16z00"})
	orderOf := func(edit func(t [][]string) [][]string) nip01.Event {
		t := [][]string{{"a", "31724:" + pub(provSK) + ":main"}, {"e", provAnn.ID}, {"g", "sha256d"}, {"z", "12z00"},
			{"identity", pub(0xA11CE)}, {"b", strings.Repeat("ab", 32)}, {"count", "3"}, {"expiration", "1731003600"}}
		r := nip01.Event{PubKey: pub(0xA11CE), CreatedAt: 1731000000, Kind: 1724, Content: "", Tags: edit(t)}
		r.ID = evt.ID(&r)
		return r
	}
	set := func(name string, value ...string) func(t [][]string) [][]string {
		return func(t [][]string) [][]string {
			out := [][]string{}
			done := false
			for _, x := range t {
				if x[0] == name && !done {
					x, done = append([]string{name}, value...), true
				}
				out = append(out, x)
			}
			if !done {
				out = append(out, append([]string{name}, value...))
			}
			return out
		}
	}
	for _, c := range []struct {
		name string
		edit func(t [][]string) [][]string
	}{
		{"as built", func(t [][]string) [][]string { return t }},
		{"count 2^53 - 1: a number, out of range", set("count", "9007199254740991")},
		{"count with a plus sign", set("count", "+3")},
		{"count with spaces", set("count", " 3")},
		{"count empty", set("count", "")},
		{"z 256z00: not a Z-bit", set("z", "256z00")},
		{"z 0z00: not a Z-bit", set("z", "0z00")},
		{"z 12z5: not a Z-bit", set("z", "12z5")},
		{"z 24z00 exactly the largest", set("z", "24z00")},
		{"z 23z99, below the largest", set("z", "23z99")},
		{"e of 63 hex", set("e", strings.Repeat("e", 63))},
		{"a with the kind 031724", set("a", "031724:"+pub(provSK)+":main")},
		{"a with the pubkey in upper case", set("a", "31724:"+strings.ToUpper(pub(provSK))+":main")},
		{"a with a d of another case", set("a", "31724:"+pub(provSK)+":Main")},
		{"a without a d", set("a", "31724:"+pub(provSK))},
		{"identity of 63 hex", set("identity", pub(0xA11CE)[:63])},
		{"binding of one byte", set("b", "00")},
		{"binding of 1024 bytes", set("b", strings.Repeat("00", 1024))},
		{"a relay wss:// with a path", set("relay", "wss://relay.example/inbox")},
		{"a relay ws://", set("relay", "ws://relay.example")},
		{"a relay WSS://", set("relay", "WSS://relay.example")},
		{"a relay wss:// without a host", set("relay", "wss://")},
		{"an expiration of 2^53 - 1", set("expiration", "9007199254740991")},
		{"an expiration of 1731000001, a second ahead", set("expiration", "1731000001")},
		{"an expiration of 1731000000, now", set("expiration", "1731000000")},
		{"an expiration tag without a value", set("expiration")},
		{"received expired and without count: dropped, not refused", func(t [][]string) [][]string {
			return set("expiration", "1731000000")(set("count", "")(t))
		}},
	} {
		add("order: "+c.name, "order_decision", obj{"rumor": orderOf(c.edit), "announcement": provAnn, "now": 1731000000})
	}
	baseOrder := orderOf(func(t [][]string) [][]string { return t })
	quoteOf := func(inv, exp string) nip01.Event {
		r := nip01.Event{PubKey: pub(provSK), CreatedAt: 1731000000, Kind: 1725, Content: "", Tags: [][]string{
			{"e", baseOrder.ID}, {"invoice", inv}, {"expiration", exp}}}
		r.ID = evt.ID(&r)
		return r
	}
	for _, c := range []struct{ name, inv, network string }{
		{"LNBC10N1 in upper case", strings.ToUpper(bolt11("lnbc10n")), "lnbc"},
		{"lnbc10n1, 1 sat", bolt11("lnbc10n"), "lnbc"},
		{"lnbc1u1, 100 sat: over the cap", bolt11("lnbc1u"), "lnbc"},
		{"lnbc10000p1, 1000 msat", bolt11("lnbc10000p"), "lnbc"},
		{"lnbc10001p1, not a whole msat", bolt11("lnbc10001p"), "lnbc"},
		{"lnbc0n1, a zero amount", bolt11("lnbc0n"), "lnbc"},
		{"lnbc1x1, an unknown multiplier", bolt11("lnbc1x"), "lnbc"},
		{"lntbs10n1 on signet", bolt11("lntbs10n"), "lntbs"},
		{"lntbs10n1 under lntb", bolt11("lntbs10n"), "lntb"},
	} {
		add("quote: "+c.name, "order_quote", obj{"quote": quoteOf(c.inv, "1731000600"), "order": baseOrder, "announcement": provAnn,
			"now": 1731000000, "network": c.network, "margin": 60, "paid_before": false})
	}
	for _, c := range []struct {
		name string
		inv  string
	}{
		{"an invoice expiring with the quote", bolt11At("lnbc10n", 1731000000, 600)},
		{"an invoice expiring a second after the quote", bolt11At("lnbc10n", 1731000000, 601)},
		{"an invoice without x: 3600 s, after the quote", bolt11At("lnbc10n", 1731000000, -1)},
		{"an invoice without x, timestamped 3000 s earlier", bolt11At("lnbc10n", 1730997000, -1)},
		{"an invoice with x 0, expiring at its timestamp", bolt11At("lnbc10n", 1731000000, 0)},
		{"an invoice with a 35-bit timestamp past 2^32", bolt11At("lnbc10n", 1<<33, 600)},
		{"an invoice cut before its signature", bolt11At("lnbc10n", 1731000000, 600)[:200]},
		{"a lightning: URI, not a BOLT11 invoice", "lightning:" + bolt11At("lnbc10n", 1731000000, 600)},
	} {
		add("quote: "+c.name, "order_quote", obj{"quote": quoteOf(c.inv, "1731000600"), "order": baseOrder, "announcement": provAnn,
			"now": 1731000000, "network": "lnbc", "margin": 60, "paid_before": false})
	}
	add("quote: expiration with a leading zero", "order_quote", obj{"quote": quoteOf(bolt11("lnbc10n"), "01731000600"), "order": baseOrder,
		"announcement": provAnn, "now": 1731000000, "network": "lnbc", "margin": 60, "paid_before": false})
	ostatus := func(tags ...[]string) obj {
		r := nip01.Event{PubKey: pub(provSK), CreatedAt: 1731000000, Kind: 1731, Content: "", Tags: append([][]string{{"e", baseOrder.ID}}, tags...)}
		r.ID = evt.ID(&r)
		return obj{"rumor": r}
	}
	add("order status: a reason without a value", "order_status", ostatus([]string{"state", "failed"}, []string{"reason"}))
	add("order status: a state without a value", "order_status", ostatus([]string{"state"}))
	add("order status: a note without a value", "order_status", ostatus([]string{"state", "mining"}, []string{"note"}))
	add("order status: part 1 of 1", "order_status", ostatus([]string{"state", "queued"}, []string{"part", "1", "1"}))
	add("order status: part 2^53 of 2^53", "order_status", ostatus([]string{"state", "queued"}, []string{"part", "9007199254740992", "9007199254740992"}))
	add("order status: queued with a note", "order_status", ostatus([]string{"state", "queued"}, []string{"note", "ab"}))
	add("order status: an unknown tag", "order_status", ostatus([]string{"state", "done"}, []string{"x", "y"}))

	// SNP-08 status shape.
	e := strings.Repeat("e", 64)
	d := strings.Repeat("a", 64)
	status := func(tags ...[]string) obj {
		return obj{"rumor": nip01.Event{Kind: 1729, PubKey: pub(0x9A1), CreatedAt: 1731000000, Tags: append([][]string{{"d", d}, {"e", e}}, tags...)}}
	}
	for _, s := range []struct {
		name string
		tags [][]string
	}{
		{"queued", [][]string{{"state", "queued"}, {"g", "scrypt-aux"}, {"z", "12z00"}, {"queue", "2"}}},
		{"queued without queue", [][]string{{"state", "queued"}, {"g", "scrypt-aux"}, {"z", "12z00"}}},
		{"queued with queue 0", [][]string{{"state", "queued"}, {"g", "scrypt-aux"}, {"z", "12z00"}, {"queue", "0"}}},
		{"running", [][]string{{"state", "running"}, {"g", "scrypt-aux"}, {"z", "12z00"}}},
		{"running with progress and rate", [][]string{{"state", "running"}, {"g", "scrypt-aux"}, {"z", "12z00"}, {"progress", "2", "13z00"}, {"rate", "1000"}}},
		{"running without g", [][]string{{"state", "running"}, {"z", "12z00"}}},
		{"running with a queue", [][]string{{"state", "running"}, {"g", "scrypt-aux"}, {"z", "12z00"}, {"queue", "1"}}},
		{"queued with a rate", [][]string{{"state", "queued"}, {"g", "scrypt-aux"}, {"z", "12z00"}, {"queue", "1"}, {"rate", "5"}}},
		{"done", [][]string{{"state", "done"}}},
		{"done with progress", [][]string{{"state", "done"}, {"progress", "1", "12z00"}}},
		{"done with progress of 0 notes", [][]string{{"state", "done"}, {"progress", "0", "12z00"}}},
		{"done with progress of an empty Z-bit", [][]string{{"state", "done"}, {"progress", "1", ""}}},
		{"done with progress of 0z00", [][]string{{"state", "done"}, {"progress", "1", "0z00"}}},
		{"done with progress of 1z00", [][]string{{"state", "done"}, {"progress", "1", "1z00"}}},
		{"queued with progress", [][]string{{"state", "queued"}, {"g", "scrypt-aux"}, {"z", "12z00"}, {"queue", "2"}, {"progress", "3", "14z00"}}},
		{"refused with progress", [][]string{{"state", "refused"}, {"progress", "1", "12z00"}, {"reason", "immutable"}}},
		{"done with g and z", [][]string{{"state", "done"}, {"g", "scrypt-aux"}, {"z", "12z00"}}},
		{"expired with a reason", [][]string{{"state", "expired"}, {"reason", "stopped"}}},
		{"failed, stopped", [][]string{{"state", "failed"}, {"reason", "stopped"}}},
		{"failed with a refusal code", [][]string{{"state", "failed"}, {"reason", "queue-full"}}},
		{"refused, queue-full", [][]string{{"state", "refused"}, {"reason", "queue-full"}}},
		{"refused with g", [][]string{{"state", "refused"}, {"g", "scrypt-aux"}, {"reason", "invalid-tag"}}},
		{"refused without a reason", [][]string{{"state", "refused"}}},
	} {
		add("status: "+s.name, "status", status(s.tags...))
	}

	// SNP-08 rig: queue-full is not kept, expired asks end before any message, progress once there are notes.
	owner := pub(0xA11CE)
	ask := func(dd string, created, exp int64, extra ...[]string) nip01.Event {
		tags := [][]string{{"d", dd}, {"expiration", fmt.Sprint(exp)}, {"b", strings.Repeat("cd", 32)}}
		return nip01.Event{Kind: 1728, PubKey: owner, CreatedAt: uint64(created), Tags: append(tags, extra...)}
	}
	dA, dB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	w12 := snp01.MustParseZBit("12z00").Weight().String()
	step := func(name string, in obj) obj { return obj{"case": name, "input": in} }
	add("rig with a queue of one", "rig", obj{
		"rig": obj{"owners": obj{owner: 1}, "algorithms": []string{"scrypt-aux"}, "default_z": "12z00", "max_queue": 1},
		"steps": []obj{
			step("A runs", obj{"kind": "ask", "now": 1000, "rumor": ask(dA, 1000, 2000)}),
			step("progress before any note: no progress tag", obj{"kind": "progress", "now": 1001}),
			step("B: queue-full", obj{"kind": "ask", "now": 1002, "rumor": ask(dB, 1002, 5000)}),
			step("B again, newer: queue-full again, not final", obj{"kind": "ask", "now": 1003, "rumor": ask(dB, 1003, 5000)}),
			step("A mines a note", obj{"kind": "mined", "now": 1004, "weight": w12}),
			step("progress with one note", obj{"kind": "progress", "now": 1005}),
			step("B again once A's expiration passed: A ends first, B runs", obj{"kind": "ask", "now": 2000, "rumor": ask(dB, 2000, 5000)}),
			step("A again: done again", obj{"kind": "ask", "now": 2001, "rumor": ask(dA, 2001, 6000)}),
			step("the operator stops B", obj{"kind": "stop", "now": 2002, "owner": owner, "d": dB}),
			step("B again: failed again, with its reason", obj{"kind": "ask", "now": 2003, "rumor": ask(dB, 2003, 7000)}),
			step("nothing runs: no progress", obj{"kind": "progress", "now": 2004}),
		},
	})

	d1, d2 := strings.Repeat("1", 64), strings.Repeat("2", 64)
	add("rig: two asks expire at once, neither is started", "rig", obj{
		"rig": obj{"owners": obj{owner: 1}, "algorithms": []string{"scrypt-aux"}, "default_z": "12z00", "max_queue": 8},
		"steps": []obj{
			step("A wants 20z00 until 1010", obj{"kind": "ask", "now": 1000, "rumor": ask(d1, 1000, 1010, []string{"want", "20z00"})}),
			step("B queued behind A until 1005", obj{"kind": "ask", "now": 1000, "rumor": ask(d2, 1000, 1005)}),
			step("at 1010 both end: A expired, B done, B never runs", obj{"kind": "tick", "now": 1010}),
		},
	})

	add("rig: asks without a valid d are dropped without any status", "rig", obj{
		"rig": obj{"owners": obj{owner: 1}, "algorithms": []string{"scrypt-aux"}, "default_z": "12z00", "max_queue": 8},
		"steps": []obj{
			step("no d", obj{"kind": "ask", "now": 1000, "rumor": nip01.Event{Kind: 1728, PubKey: owner, CreatedAt: 1000,
				Tags: [][]string{{"expiration", "2000"}, {"b", strings.Repeat("cd", 32)}}}}),
			step("d of 63 hex", obj{"kind": "ask", "now": 1000, "rumor": ask(strings.Repeat("a", 63), 1000, 2000)}),
			step("d in uppercase", obj{"kind": "ask", "now": 1000, "rumor": ask(strings.Repeat("A", 64), 1000, 2000)}),
			step("d without a value", obj{"kind": "ask", "now": 1000, "rumor": nip01.Event{Kind: 1728, PubKey: owner, CreatedAt: 1000,
				Tags: [][]string{{"d"}, {"expiration", "2000"}, {"b", strings.Repeat("cd", 32)}}}}),
			step("invalid d and no b: still no status", obj{"kind": "ask", "now": 1000, "rumor": nip01.Event{Kind: 1728, PubKey: owner,
				CreatedAt: 1000, Tags: [][]string{{"d", "xyz"}, {"expiration", "2000"}}}}),
			step("a valid ask then runs alone", obj{"kind": "ask", "now": 1001, "rumor": ask(dA, 1001, 2000)}),
		},
	})

	d3 := strings.Repeat("3", 64)
	add("rig: two asks end at once, then the third runs", "rig", obj{
		"rig": obj{"owners": obj{owner: 1}, "algorithms": []string{"scrypt-aux"}, "default_z": "12z00", "max_queue": 8},
		"steps": []obj{
			step("A until 1010", obj{"kind": "ask", "now": 1000, "rumor": ask(d1, 1000, 1010)}),
			step("B until 1010, queued", obj{"kind": "ask", "now": 1001, "rumor": ask(d2, 1001, 1010)}),
			step("C until 2000, queued", obj{"kind": "ask", "now": 1002, "rumor": ask(d3, 1002, 2000)}),
			step("at 1010 A and B end, B never runs; C runs", obj{"kind": "tick", "now": 1010}),
			step("C mines a note", obj{"kind": "mined", "now": 1011, "weight": w12}),
		},
	})

	w1 := snp01.MustParseZBit("1z00").Weight()
	add("rig: progress on every status once an ask has notes; a weight below 1z00 is no note", "rig", obj{
		"rig": obj{"owners": obj{owner: 1}, "algorithms": []string{"scrypt-aux"}, "default_z": "12z00", "max_queue": 8},
		"steps": []obj{
			step("A wants 14z00", obj{"kind": "ask", "now": 1000, "rumor": ask(d1, 1000, 5000, []string{"want", "14z00"})}),
			step("a weight of 1: no note", obj{"kind": "mined", "now": 1001, "weight": "1"}),
			step("a weight just below 1z00: no note", obj{"kind": "mined", "now": 1001, "weight": new(big.Int).Sub(w1, big.NewInt(1)).String()}),
			step("progress: none yet", obj{"kind": "progress", "now": 1002}),
			step("A mines a 1z00 note", obj{"kind": "mined", "now": 1003, "weight": w1.String()}),
			step("A mines a 12z00 note", obj{"kind": "mined", "now": 1004, "weight": w12}),
			step("progress: two notes", obj{"kind": "progress", "now": 1005}),
			step("B with priority 1 preempts A: A queued with its progress", obj{"kind": "ask", "now": 1006, "rumor": ask(d2, 1006, 5000, []string{"priority", "1"})}),
			step("A, newer, changing the binding: refused with A's progress", obj{"kind": "ask", "now": 1007, "rumor": nip01.Event{Kind: 1728, PubKey: owner,
				CreatedAt: 1007, Tags: [][]string{{"d", d1}, {"expiration", "5000"}, {"b", "00"}, {"want", "14z00"}}}}),
			step("A, newer, extending its expiration: queued with its progress", obj{"kind": "ask", "now": 1008, "rumor": ask(d1, 1008, 5500, []string{"want", "14z00"})}),
			step("the operator stops B: A runs with its progress", obj{"kind": "stop", "now": 1009, "owner": owner, "d": d2}),
			step("A mines a 14z50 note: done with its progress", obj{"kind": "mined", "now": 1010, "weight": snp01.MustParseZBit("14z50").Weight().String()}),
			step("A again: done again, with its progress", obj{"kind": "ask", "now": 1011, "rumor": ask(d1, 1011, 6000)}),
		},
	})

	expTag := func(dd string, created int64, exp string, extra ...[]string) nip01.Event {
		return nip01.Event{Kind: 1728, PubKey: owner, CreatedAt: uint64(created),
			Tags: append([][]string{{"d", dd}, {"expiration", exp}, {"b", strings.Repeat("cd", 32)}}, extra...)}
	}
	add("rig: an ask without a valid expiration is dropped; a refused first version stays final", "rig", obj{
		"rig": obj{"owners": obj{owner: 1}, "algorithms": []string{"scrypt-aux"}, "default_z": "12z00", "max_queue": 8},
		"steps": []obj{
			step("no expiration", obj{"kind": "ask", "now": 1000, "rumor": nip01.Event{Kind: 1728, PubKey: owner, CreatedAt: 1000,
				Tags: [][]string{{"d", d1}, {"b", strings.Repeat("cd", 32)}}}}),
			step("expiration soon", obj{"kind": "ask", "now": 1000, "rumor": expTag(d1, 1000, "soon")}),
			step("expiration +5000", obj{"kind": "ask", "now": 1000, "rumor": expTag(d1, 1000, "+5000")}),
			step("expiration 05000", obj{"kind": "ask", "now": 1000, "rumor": expTag(d1, 1000, "05000")}),
			step("expiration -1", obj{"kind": "ask", "now": 1000, "rumor": expTag(d1, 1000, "-1")}),
			step("expiration empty", obj{"kind": "ask", "now": 1000, "rumor": expTag(d1, 1000, "")}),
			step("expiration 1.5e3", obj{"kind": "ask", "now": 1000, "rumor": expTag(d1, 1000, "1.5e3")}),
			step("no invalid version was kept: A is a first version and runs", obj{"kind": "ask", "now": 1001, "rumor": ask(d1, 1001, 1100)}),
			step("A, newer, without a valid expiration: dropped, A as it was", obj{"kind": "ask", "now": 1002, "rumor": expTag(d1, 1002, "later", []string{"b", "00"})}),
			step("B with an invalid tag before its expiration: refused", obj{"kind": "ask", "now": 1003, "rumor": nip01.Event{Kind: 1728, PubKey: owner, CreatedAt: 1003,
				Tags: [][]string{{"d", d2}, {"want", "x"}, {"expiration", "5000"}, {"b", strings.Repeat("cd", 32)}}}}),
			step("B again, valid: the refusal is final", obj{"kind": "ask", "now": 1004, "rumor": ask(d2, 1004, 5000)}),
			step("A ends at 1100; B again: still refused", obj{"kind": "ask", "now": 1100, "rumor": ask(d2, 1100, 5000)}),
			step("A again, newer, without a valid expiration: dropped, even though final", obj{"kind": "ask", "now": 1101, "rumor": expTag(d1, 1101, "x")}),
		},
	})

	add("rig: the largest valid expiration is 2^53 - 1", "rig", obj{
		"rig": obj{"owners": obj{owner: 1}, "algorithms": []string{"scrypt-aux"}, "default_z": "12z00", "max_queue": 8},
		"steps": []obj{
			step("expiration 2^64: dropped", obj{"kind": "ask", "now": 1000, "rumor": expTag(d1, 1000, "18446744073709551616")}),
			step("expiration 2^63: dropped", obj{"kind": "ask", "now": 1000, "rumor": expTag(d1, 1000, "9223372036854775808")}),
			step("expiration 2^62: dropped", obj{"kind": "ask", "now": 1000, "rumor": expTag(d1, 1000, "4611686018427387904")}),
			step("expiration 2^53: dropped", obj{"kind": "ask", "now": 1000, "rumor": expTag(d1, 1000, "9007199254740992")}),
			step("expiration 2^53 - 1: A runs", obj{"kind": "ask", "now": 1001, "rumor": expTag(d1, 1001, "9007199254740991")}),
			step("A, newer, expiring at 2^53: dropped, A as it was", obj{"kind": "ask", "now": 1002, "rumor": expTag(d1, 1002, "9007199254740992", []string{"b", "00"})}),
			step("B refused, kept until 2^53 - 1", obj{"kind": "ask", "now": 1003, "rumor": expTag(d2, 1003, "9007199254740991", []string{"g", "sha256d-aux"})}),
			step("B again: the refusal is final", obj{"kind": "ask", "now": 1004, "rumor": ask(d2, 1004, 5000)}),
			step("A cancelled", obj{"kind": "ask", "now": 1005, "rumor": ask(d1, 1005, 1005)}),
		},
	})

	add("rig: an ended ask is kept until its expiration and may be forgotten at it", "rig", obj{
		"rig": obj{"owners": obj{owner: 1}, "algorithms": []string{"scrypt-aux"}, "default_z": "12z00", "max_queue": 8},
		"steps": []obj{
			step("A wants 12z00 until 1100", obj{"kind": "ask", "now": 1000, "rumor": ask(d1, 1000, 1100, []string{"want", "12z00"})}),
			step("A mines a 12z00 note: done", obj{"kind": "mined", "now": 1001, "weight": w12}),
			step("B refused until 1200", obj{"kind": "ask", "now": 1002, "rumor": ask(d2, 1002, 1200, []string{"g", "sha256d-aux"})}),
			step("forget at 1099: A kept", obj{"kind": "forget", "now": 1099}),
			step("A again: done again", obj{"kind": "ask", "now": 1099, "rumor": ask(d1, 1099, 1100, []string{"want", "12z00"})}),
			step("forget at 1100: A forgotten", obj{"kind": "forget", "now": 1100}),
			step("A again, expiring at 1100: received expired, not held, dropped", obj{"kind": "ask", "now": 1100, "rumor": ask(d1, 1100, 1100, []string{"want", "12z00"})}),
			step("A again until 1300: a first version, runs", obj{"kind": "ask", "now": 1101, "rumor": ask(d1, 1101, 1300)}),
			step("forget at 1199: B kept", obj{"kind": "forget", "now": 1199}),
			step("B again: still refused", obj{"kind": "ask", "now": 1199, "rumor": ask(d2, 1199, 1200)}),
			step("forget at 1200: B forgotten, the running A kept", obj{"kind": "forget", "now": 1200}),
			step("B again until 1300: a first version, queued", obj{"kind": "ask", "now": 1200, "rumor": ask(d2, 1200, 1300)}),
			step("forget at 1300: live asks are not forgotten", obj{"kind": "forget", "now": 1300}),
			step("at 1300 A and B are done", obj{"kind": "tick", "now": 1300}),
		},
	})

	// SNP-08: a report request's expiration has the ask's bound.
	for _, exp := range []string{"1", "9007199254740991", "9007199254740992", "4611686018427387904", "18446744073709551616", "0100"} {
		add("report request expiring at "+exp, "report_request", obj{"rumor": nip01.Event{Kind: 1730, PubKey: owner, CreatedAt: 1000,
			Tags: [][]string{{"expiration", exp}}}})
	}

	// SNP-05: an invoice on the issuer's network for exactly the amount owed.
	for _, i := range []struct {
		hrp, network string
	}{{"lnbc2220n", "lnbc"}, {"lntb2220n", "lntb"}, {"lntb2220n", "lnbc"}, {"lnbcrt2220n", "lnbc"}, {"lnbcrt2220n", "lnbcrt"}, {"lnbc2221n", "lnbc"}, {"lnbc", "lnbc"}, {"lnbc22200000001p", "lnbc"}} {
		add(fmt.Sprintf("invoice %s on %s", i.hrp, i.network), "invoice", obj{"hrp": i.hrp, "network": i.network, "owed_msat": 222000})
	}

	// SNP-07 §Blocks: the largest Z-bit whose target is at least the parent target, and a wanted Z-bit clamped to it.
	for _, c := range []struct {
		bits uint32
		zbit string
	}{
		{0x207fffff, "20z00"}, {0x207fffff, "1z00"}, {0x1d00ffff, "33z00"}, {0x1d00ffff, "32z00"},
		{0x1d00ffff, "31z50"}, {0x17034219, "20z00"}, {0x17034219, "100z00"}, {0x1903a30c, "60z00"},
		{0x20008000, "9z01"}, {0x21008000, "2z00"}, {0x01010000, "255z99"}, {0x2100ffff, "1z00"},
		{0x1d80ffff, "1z00"}, {0, "1z00"},
	} {
		add(fmt.Sprintf("block Z-bit for bits %08x, wanted %s", c.bits, c.zbit), "block_zbit", obj{"bits": c.bits, "zbit": c.zbit})
	}
	// SNP-07 time rolling: the header time from the template's time up to time + 600 s.
	for _, c := range []struct{ tpl, time uint32 }{
		{1731000000, 1730999999}, {1731000000, 1731000000}, {1731000000, 1731000001}, {1731000000, 1731000600},
		{1731000000, 1731000601}, {0, 0}, {0xffffff00, 0xffffffff}, {0xfffffda7, 0xffffffff}, {0xfffffda6, 0xffffffff},
	} {
		add(fmt.Sprintf("time %d on a template at %d", c.time, c.tpl), "time_roll", obj{"template_time": c.tpl, "time": c.time})
	}

	// SNP-09: a call without notes is unpaid, not refused.
	add("a call without notes", "unpaid", obj{"price_header": base, "origin": "https://api.example"})

	// SNP-09 §Epochs: one epoch state fed steps in order — the clock (now) or a recovery from h. A refused window or
	// recovery changes nothing; the epoch never decreases.
	now := func(t int64) obj { return obj{"now": t} }
	rec := func(h uint32) obj { return obj{"recover": h} }
	const e0, max53 = 1731003600 - 8*3600, 1<<53 - 1
	for _, c := range []struct {
		name       string
		e0, period int64
		steps      []obj
	}{
		{"the clock steps back: the epoch holds", e0, 3600, []obj{now(1731003600), now(1731000000), now(1731007200)}},
		{"the clock reaches epoch 2^32: refused, the highest kept", 0, 1, []obj{now(1<<32 - 2), now(1 << 32), now(1<<32 - 1), now(1 << 40)}},
		{"the clock reaches an until of 2^53: refused, the highest kept", 1 << 52, 1 << 20, []obj{now(max53 - 1<<20), now(max53 + 1 - 1<<20), now(max53)}},
		{"recovering: a refused floor leaves the floor", 0, 1, []obj{rec(5), now(0), rec(1<<32 - 2), now(6), now(7), rec(1<<32 - 1)}},
		{"recovering twice: the floor never decreases", e0, 3600, []obj{rec(9), rec(3), now(1731000000)}},
		{"recovering to an until past 2^53: refused", 1 << 52, 1 << 20, []obj{rec(1<<32 - 4), rec(1<<32 - 3), now(1 << 52)}},
		{"a 30-day period near its last epoch", e0, 30 * 86400, []obj{now(e0 + 3474999044*30*86400 - 1), now(e0 + 3474999044*30*86400), rec(3474999041), rec(3474999042)}},
		{"the largest schedule: epoch 0 only", max53 - 3600, 3600, []obj{now(0), now(max53 - 1), now(max53), rec(0)}},
		{"E0 + period = 2^53: invalid", max53 + 1 - 3600, 3600, []obj{now(0)}},
		{"E0 -1: invalid", -1, 3600, []obj{now(0)}},
		{"period 0: invalid", e0, 0, []obj{now(0)}},
	} {
		add("epochs: "+c.name, "epochs", obj{"e0": c.e0, "period": c.period, "steps": c.steps})
	}

	// SNP-09 §Epochs, §MCP: a client reads a JSON-RPC error as sent — the 503 of a service with no price (by its
	// code), or a 402 with a usable price. Numbers, code included, count only as JSON integers in digits.
	const mcpPrice = `{"g": "sha256d", "z": "12z00", "epoch": 7, "until": 1731003600, "period": 3600, "max": 16}`
	price402 := func(code, price, extra string) string {
		return `{"code": ` + code + `, "message": "Payment Required", "data": {"origin": "https://api.example", "prices": [` + price + `]` + extra + `}}`
	}
	for _, c := range []struct{ name, json string }{
		{"the 503 of a service with no price", `{"code": 503, "message": "Service Unavailable"}`},
		{"503 with another message", `{"code": 503, "message": "unavailable"}`},
		{"503 with data: still no price", `{"code": 503, "message": "Service Unavailable", "data": {"origin": "https://api.example", "prices": [` + mcpPrice + `]}}`},
		{"503 with a newline before it", "{\"code\":\n503}"},
		{"503.0", `{"code": 503.0, "message": "Service Unavailable"}`},
		{"5.03e2", `{"code": 5.03e2, "message": "Service Unavailable"}`},
		{"5.03E+2", `{"code": 5.03E+2, "message": "Service Unavailable"}`},
		{"-503", `{"code": -503, "message": "Service Unavailable"}`},
		{"code 503 as a string", `{"code": "503", "message": "Service Unavailable"}`},
		{"code 503 and a space, as a string", `{"code": "503 ", "message": "Service Unavailable"}`},
		{"code 503, then code 500: the last wins", `{"code": 503, "code": 500}`},
		{"code 500, then code 503: the last wins", `{"code": 500, "code": 503}`},
		{"code 500", `{"code": 500, "message": "Service Unavailable"}`},
		{"no code", `{"message": "Service Unavailable"}`},
		{"null", `null`},
		{"503 alone, not an object", `503`},
		{"a 402 with a price", price402("402", mcpPrice, "")},
		{"a 402 without data", `{"code": 402, "message": "Payment Required"}`},
		{"402.0", price402("402.0", mcpPrice, "")},
		{"4.02e2", price402("4.02e2", mcpPrice, "")},
		{"a 402 whose epoch is 7.0", price402("402", strings.Replace(mcpPrice, `"epoch": 7`, `"epoch": 7.0`, 1), "")},
		{"a 402 whose epoch is -0", price402("402", strings.Replace(mcpPrice, `"epoch": 7`, `"epoch": -0`, 1), "")},
		{"a 402 whose until is 1.7310036E9", price402("402", strings.Replace(mcpPrice, `"until": 1731003600`, `"until": 1.7310036E9`, 1), "")},
		{"a 402 whose max is 16.00", price402("402", strings.Replace(mcpPrice, `"max": 16`, `"max": 16.00`, 1), "")},
		{"a 402 whose size is 0", price402("402", strings.Replace(mcpPrice, `"max": 16`, `"max": 16, "size": 0`, 1), "")},
		{"a 402 whose size is 4096e0", price402("402", strings.Replace(mcpPrice, `"max": 16`, `"max": 16, "size": 4096e0`, 1), "")},
		{"a 402 with keyed and session, ignored", price402("402", strings.Replace(mcpPrice, `"max": 16`, `"max": 16, "keyed": 1, "session": 60.5`, 1), "")},
		{"a 402 with two prices", price402("402", mcpPrice+`, `+strings.Replace(mcpPrice, `"sha256d"`, `"scrypt"`, 1), "")},
		{"a 402 with two prices, one epoch written 7.0", price402("402", mcpPrice+`, `+strings.Replace(strings.Replace(mcpPrice, `"sha256d"`, `"scrypt"`, 1), `"epoch": 7`, `"epoch": 7.0`, 1), "")},
		{"a 402 refusing with spent", price402("402", mcpPrice, `, "error": "spent"`)},
		{"a 402 refusing with 7", price402("402", mcpPrice, `, "error": 7`)},
	} {
		add("mcp error: "+c.name, "mcp_error", obj{"json": c.json})
	}

	r1a(add, prov, nsp, provAnn, orderOf, set, owner, alice)
	r2a(add, step, owner)

	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	return enc.Encode(obj{"about": "cross-SDK cases beyond the snps vectors (scripts/parity/README.md); generated by scripts/parity/genextra", "cases": wire(cases)})
}

// wireEvent is an event as extra.json writes it: kind first, and id, pubkey and sig left out when empty (a rumor has
// no sig; a case may lack an id or a pubkey). Readers parse it as any event; the form only keeps the file stable.
type wireEvent struct {
	Kind      int        `json:"kind"`
	ID        string     `json:"id,omitempty"`
	PubKey    string     `json:"pubkey,omitempty"`
	CreatedAt uint64     `json:"created_at"`
	Tags      [][]string `json:"tags"`
	Content   string     `json:"content"`
	Sig       string     `json:"sig,omitempty"`
}

// wire returns v with every event in it in its wireEvent form.
func wire(v any) any {
	switch v := v.(type) {
	case nip01.Event:
		tags := v.Tags
		if tags == nil {
			tags = [][]string{}
		}
		return wireEvent{v.Kind, v.ID, v.PubKey, v.CreatedAt, tags, v.Content, v.Sig}
	case *nip01.Event:
		return wire(*v)
	case []nip01.Event:
		if v == nil {
			return v // null, as written
		}
		out := make([]any, len(v))
		for i, e := range v {
			out[i] = wire(e)
		}
		return out
	case obj:
		out := make(obj, len(v))
		for k, e := range v {
			out[k] = wire(e)
		}
		return out
	case []obj:
		out := make([]any, len(v))
		for i, e := range v {
			out[i] = wire(e)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, e := range v {
			out[i] = wire(e)
		}
		return out
	}
	return v
}
