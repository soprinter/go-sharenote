package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/snp01"
)

// signedAt is signed at created_at at.
func signedAt(kind int, secret uint64, at uint64, tags [][]string, content string) nip01.Event {
	ev := nip01.Event{Kind: kind, CreatedAt: at, Tags: tags, Content: content}
	if err := ev.Sign(sk(secret)); err != nil {
		panic(err)
	}
	return ev
}

// snp07Vectors reads the template and the merged note of testdata/vectors/snp07.json, which the submissions build on.
func snp07Vectors() (template json.RawMessage, record []byte) {
	_, file, _, _ := runtime.Caller(0)
	b, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "..", "testdata", "vectors", "snp07.json"))
	if err != nil {
		panic(err)
	}
	var v struct {
		Template json.RawMessage `json:"template"`
		Note     struct {
			Record string `json:"record"`
		} `json:"note"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		panic(err)
	}
	if record, err = hex.DecodeString(v.Note.Record); err != nil {
		panic(err)
	}
	return v.Template, record
}

// r2a adds the cases of review round R2 part A: the newest version of an address (R2-A-06), min against a payment
// (R2-A-08), a version lowering want to or below the progress (R2-A-05), and an NSP's answers to block submissions
// (R2-A-01, -02, -03).
func r2a(add func(string, string, obj), step func(string, obj) obj, owner string) {
	const alice, mallory, service, provider = 0xA11CE, 0xBAD, 0x5E4, 0x9A0
	const at = 1731000000
	ln := [][]string{{"d", "lightning"}, {"pay", "lightning", "alice@ln.example"}}
	with := func(base [][]string, extra ...[]string) [][]string {
		return append(append([][]string{}, base...), extra...)
	}
	payAt := func(t uint64, tags [][]string, content string) nip01.Event {
		return signedAt(31726, alice, t, tags, content)
	}
	lnAddr := fmt.Sprintf("31726:%s:lightning", pub(alice))
	v1 := payAt(at, ln, "")
	// SNP-03 versions: the newest of the author's signed events of the address is the announcement.
	versions := func(name, address string, evs ...nip01.Event) {
		if evs == nil {
			evs = []nip01.Event{} // [], not null
		}
		add("versions: "+name, "versions", obj{"address": address, "events": evs})
	}
	versions("one version", lnAddr, v1)
	versions("none", lnAddr)
	versions("a newer valid version", lnAddr, v1, payAt(at+1, ln, "new"))
	versions("a newer version with an onchain destination under lightning", lnAddr, v1,
		payAt(at+1, with(ln, []string{"pay", "onchain", "fc1qexample"}), ""))
	versions("a newer version with a min of -0", lnAddr, v1, payAt(at+1, with(ln, []string{"min", "-0", "sat"}), ""))
	versions("a newer version with a relay not wss", lnAddr, v1, payAt(at+1, with(ln, []string{"relay", "https://r.example"}), ""))
	versions("a newer version with an expiration of 2^53", lnAddr, v1, payAt(at+1, with(ln, []string{"expiration", two53}), ""))
	versions("three at one created_at", lnAddr, payAt(at, ln, "x"), payAt(at, ln, "y"), payAt(at, ln, "z"))
	versions("three at one created_at, two invalid", lnAddr, payAt(at, with(ln, []string{"min", "01", "sat"}), "x"),
		payAt(at, ln, "y"), payAt(at, with(ln, []string{"min", "", "sat"}), "z"))
	forged := payAt(at+1, ln, "forged")
	forged.Sig = strings.Repeat("00", 64)
	versions("a newer event with a forged signature", lnAddr, v1, forged)
	noID := payAt(at+1, ln, "no id")
	noID.ID = ""
	versions("a newer event without its id", lnAddr, v1, noID)
	versions("a newer event of Mallory's under Alice's d", lnAddr, v1, signedAt(31726, mallory, at+1, ln, ""))
	versions("a newer event whose first d is another", lnAddr, v1, payAt(at+1, with([][]string{{"d", "other"}}, ln...), ""))
	versions("a newer event without d", lnAddr, v1, payAt(at+1, ln[1:], ""))
	nspTags := [][]string{{"d", "main"}, {"c", genesis}, {"g", "scrypt-aux"}, {"url", "https://nsp.example"}}
	nspAddr := fmt.Sprintf("31725:%s:main", pub(service))
	versions("an NSP whose newer version charges a fee above 1000000", nspAddr, signedAt(31725, service, at, nspTags, ""),
		signedAt(31725, service, at+1, with(nspTags, []string{"fee", "1000001"}), ""))
	versions("an NSP whose older version was invalid", nspAddr, signedAt(31725, service, at, with(nspTags, []string{"fee", "x"}), ""),
		signedAt(31725, service, at+1, nspTags, ""))
	provTags := [][]string{{"d", "main"}, {"g", "sha256d", "24z00"}, {"max", "100"}}
	provAddr := fmt.Sprintf("31724:%s:main", pub(provider))
	versions("a provider whose newer version has a url", provAddr, signedAt(31724, provider, at, provTags, ""),
		signedAt(31724, provider, at+1, with(provTags, []string{"url", "https://p.example"}), ""))
	versions("a d with colons", fmt.Sprintf("31724:%s:a:b", pub(provider)),
		signedAt(31724, provider, at, with([][]string{{"d", "a:b"}}, provTags[1:]...), ""))
	// SNP-03 min against a payment.
	minDue := func(name string, minTag []string, amount, unit string) {
		tags := ln
		if minTag != nil {
			tags = with(ln, append([]string{"min"}, minTag...))
		}
		add("min: "+name, "min_due", obj{"announcement": payAt(at, tags, ""), "payment": []string{amount, unit}})
	}
	minDue("none, 0 msat", nil, "0", "msat")
	minDue("1 msat, 0 msat", []string{"1", "msat"}, "0", "msat")
	minDue("1 sat, 999 msat", []string{"1", "sat"}, "999", "msat")
	minDue("1 sat, 1000 msat", []string{"1", "sat"}, "1000", "msat")
	minDue("1001 msat, 1 sat", []string{"1001", "msat"}, "1", "sat")
	minDue("30 digits of sat, the same in msat", []string{digit, "sat"}, digit+"000", "msat")
	minDue("30 digits of sat, one msat less", []string{digit, "sat"}, digit[:len(digit)-1]+"8999", "msat")
	minDue("2^64 msat, 2^64 msat", []string{two64, "msat"}, two64, "msat")
	minDue("1 sat, 1 MSAT", []string{"1", "sat"}, "1", "MSAT")
	minDue("1 msat, 1 btc", []string{"1", "msat"}, "1", "btc")
	minDue("1 eur, 1 usd", []string{"1", "eur"}, "1", "usd")
	minDue("1 eur, 1 eur", []string{"1", "eur"}, "1", "eur")
	// SNP-08: a version lowering want to or below the progress ends the ask done at once.
	ask := func(dd string, created, exp int64, extra ...[]string) nip01.Event {
		tags := [][]string{{"d", dd}, {"expiration", fmt.Sprint(exp)}, {"b", strings.Repeat("cd", 32)}}
		return nip01.Event{Kind: 1728, PubKey: owner, CreatedAt: uint64(created), Tags: append(tags, extra...)}
	}
	dA, dB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	w12 := snp01.MustParseZBit("12z00").Weight().String()
	rig := obj{"owners": obj{owner: 1}, "algorithms": []string{"scrypt-aux"}, "default_z": "12z00", "max_queue": 8}
	add("rig: want lowered to or below the progress", "rig", obj{"rig": rig, "steps": []obj{
		step("A wants 20z00", obj{"kind": "ask", "now": 1000, "rumor": ask(dA, 1000, 5000, []string{"want", "20z00"})}),
		step("A mines 12z00", obj{"kind": "mined", "now": 1001, "weight": w12}),
		step("A wants 14z00, above its progress: runs on", obj{"kind": "ask", "now": 1002, "rumor": ask(dA, 1002, 5000, []string{"want", "14z00"})}),
		step("A, newer, without want: mines until expiration", obj{"kind": "ask", "now": 1003, "rumor": ask(dA, 1003, 5000)}),
		step("A wants 12z00, its progress: done", obj{"kind": "ask", "now": 1004, "rumor": ask(dA, 1004, 5000, []string{"want", "12z00"})}),
		step("A again: answered done", obj{"kind": "ask", "now": 1005, "rumor": ask(dA, 1005, 5000, []string{"want", "30z00"})}),
		step("B wants 1z00", obj{"kind": "ask", "now": 1006, "rumor": ask(dB, 1006, 5000, []string{"want", "1z00"})}),
		step("B, newer, wants 1z00: no notes yet, runs on", obj{"kind": "ask", "now": 1007, "rumor": ask(dB, 1007, 5000, []string{"want", "1z00"})}),
		step("B mines 12z00: done", obj{"kind": "mined", "now": 1008, "weight": w12}),
	}})
	dC, dD := strings.Repeat("c", 64), strings.Repeat("d", 64)
	add("rig: want lowered on a queued ask with a priority", "rig", obj{"rig": rig, "steps": []obj{
		step("C wants 20z00", obj{"kind": "ask", "now": 1000, "rumor": ask(dC, 1000, 5000, []string{"want", "20z00"})}),
		step("C mines 12z00", obj{"kind": "mined", "now": 1001, "weight": w12}),
		step("D with priority 3 preempts C", obj{"kind": "ask", "now": 1002, "rumor": ask(dD, 1002, 5000, []string{"priority", "3"})}),
		step("C, newer, wants 11z00 with priority 9: done, D runs on", obj{"kind": "ask", "now": 1003,
			"rumor": ask(dC, 1003, 5000, []string{"want", "11z00"}, []string{"priority", "9"})}),
		step("time passes to C's expiration: nothing more", obj{"kind": "tick", "now": 5000}),
	}})
	// SNP-07: an NSP's answers to submissions, on the vectors' template and note.
	tpl, rec := snp07Vectors()
	var hard map[string]any
	if err := json.Unmarshal(tpl, &hard); err != nil {
		panic(err)
	}
	hard["id"], hard["bits"] = "hard", 0x1d00ffff
	var huge map[string]any
	if err := json.Unmarshal(tpl, &huge); err != nil {
		panic(err)
	}
	huge["id"], huge["bits"] = "huge", 0x2200ffff // a target above 256 bits: no hash clears it
	zAt := 4 + 1 + 2 + len("sha256d-aux") + 32    // the record's z byte
	otherZ := append([]byte(nil), rec...)
	otherZ[zAt]++
	sub := func(name, id string, r []byte, served ...string) obj {
		if served == nil {
			served = []string{}
		}
		return obj{"case": name, "template_id": id, "record": hex.EncodeToString(r), "served": served}
	}
	add("submissions: bits, repeats and broken records", "submissions", obj{
		"templates": obj{"t1": tpl, "hard": hard, "huge": huge},
		"submissions": []obj{
			sub("the block on a template of harder bits", "hard", rec, "t1", "hard"),
			sub("the block on a template whose bits overflow", "huge", rec, "huge"),
			sub("its Z-bit raised: the commitment no longer matches", "t1", otherZ, "t1", "hard"),
			sub("truncated", "t1", rec[:len(rec)-1], "t1", "hard"),
			sub("empty", "t1", nil, "t1", "hard"),
			sub("the block on t1", "t1", rec, "t1", "hard"),
			sub("again, nothing served", "t9", rec),
			sub("again on the harder template", "hard", rec, "hard"),
		},
	})
}
