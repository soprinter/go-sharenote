package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip57"
	"github.com/ohstr/nmilat/nip57/bolt11"
	"github.com/soprinter/go-sharenote/v3/internal/vectors"
)

// outcomes runs the CLI over a file and decodes its canonical output.
func outcomes(t *testing.T, path string) map[string]any {
	t.Helper()
	o, err := run(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := canonical(o)
	if err != nil {
		t.Fatal(err)
	}
	if b[len(b)-1] != '\n' {
		t.Fatal("no trailing newline")
	}
	again, _ := canonical(o)
	if string(again) != string(b) {
		t.Fatal("not deterministic")
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func expected(t *testing.T, name string) map[string]any {
	var m map[string]any
	vectors.Load(t, name, &m)
	return m
}

func list(m map[string]any, k string) []any { l, _ := m[k].([]any); return l }

// TestVectorOutcomes: the CLI's outcomes agree with what each vector file states.
func TestVectorOutcomes(t *testing.T) {
	dir := vectors.Dir()
	t.Run("snp01", func(t *testing.T) {
		got, want := outcomes(t, filepath.Join(dir, "snp01.json")), expected(t, "snp01.json")
		for i, r := range list(want, "records") {
			if g := list(got, "records")[i].(map[string]any); g["verdict"] != r.(map[string]any)["verdict"] {
				t.Errorf("record %d: %v", i, g)
			}
		}
		for i, r := range list(want, "events") {
			if g := list(got, "events")[i].(map[string]any); g["verdict"] != r.(map[string]any)["verdict"] {
				t.Errorf("event %d: %v", i, g)
			}
		}
		for i, r := range list(want, "split") {
			if g := list(got, "split")[i].(map[string]any); !reflect.DeepEqual(g["shares"], r.(map[string]any)["shares"]) {
				t.Errorf("split %d: %v", i, g)
			}
		}
	})
	t.Run("snp02", func(t *testing.T) {
		got, want := outcomes(t, filepath.Join(dir, "snp02-merged.json")), expected(t, "snp02-merged.json")
		for i, v := range list(want, "vectors") {
			g, w := list(got, "vectors")[i].(map[string]any), v.(map[string]any)
			if g["H"] != w["H"] || g["aux_root"] != w["aux_root"] {
				t.Errorf("vector %d", i)
			}
			for j, r := range list(w, "rejects") {
				if gr := list(g, "rejects")[j].(map[string]any); gr["check"] != r.(map[string]any)["check"] {
					t.Errorf("reject %v: %v", r.(map[string]any)["case"], gr)
				}
			}
		}
	})
	t.Run("snp03", func(t *testing.T) {
		got, want := outcomes(t, filepath.Join(dir, "snp03.json")), expected(t, "snp03.json")
		for i, r := range list(want, "withdrawal") {
			g, w := list(got, "withdrawal")[i].(map[string]any), r.(map[string]any)
			if g["withdrawn"] != w["withdrawn"] || g["expired"] != w["expired"] || g["live"] != (!w["withdrawn"].(bool) && !w["expired"].(bool)) {
				t.Errorf("%v: %v", w["case"], g)
			}
		}
		for _, k := range []string{"expiration_edges", "provider_url"} {
			if len(list(want, k)) == 0 {
				t.Fatal("no", k)
			}
			for i, r := range list(want, k) {
				g, w := list(got, k)[i].(map[string]any), r.(map[string]any)
				if legacyNSP(w) {
					// An NSP announcement of the file predates NspTerms content: not valid now.
					if g["valid"] != false {
						t.Errorf("legacy NSP %v", g)
					}
					continue
				}
				if g["valid"] != w["valid"] {
					t.Errorf("%v", g)
				}
			}
		}
	})
	// The files' offers predate the pricing tag: the CLI reports them not valid and computes nothing over them (the
	// packages' tests read the files migrated; the P3 vector files cover the current rules).
	t.Run("snp04", func(t *testing.T) {
		if p3Layout(t, filepath.Join(dir, "snp04.json")) {
			return
		}
		got := outcomes(t, filepath.Join(dir, "snp04.json"))
		if o := got["offer"].(map[string]any); o["valid"] != false || o["rule"] != "method with pricing only, one or more" {
			t.Fatal(o)
		}
	})
	t.Run("snp05", func(t *testing.T) {
		if p3Layout(t, filepath.Join(dir, "snp05.json")) {
			return
		}
		got := outcomes(t, filepath.Join(dir, "snp05.json"))
		if got["offer_valid"] != false || got["receipts"] != nil {
			t.Fatal(got)
		}
	})
	t.Run("snp06", func(t *testing.T) {
		if p3Layout(t, filepath.Join(dir, "snp06.json")) {
			return
		}
		got, want := outcomes(t, filepath.Join(dir, "snp06.json")), expected(t, "snp06.json")
		for i, r := range list(want, "rejected") {
			if g := list(got, "rejected")[i].(map[string]any); g["check"] != r.(map[string]any)["check"] {
				t.Errorf("%v", g)
			}
		}
		if got["order"].(map[string]any)["cost"] != want["cost"].(map[string]any)["amount"] {
			t.Error("cost")
		}
		same := func(k string, wantOf func(w map[string]any) any, gotKey string) {
			t.Helper()
			if len(list(want, k)) == 0 || len(list(got, k)) != len(list(want, k)) {
				t.Fatal(k)
			}
			for i, w := range list(want, k) {
				g := list(got, k)[i].(map[string]any)
				if !reflect.DeepEqual(g[gotKey], wantOf(w.(map[string]any))) {
					t.Errorf("%s %v: %v", k, w.(map[string]any)["case"], g)
				}
			}
		}
		same("decisions", func(w map[string]any) any { return w["expect"].(map[string]any)["action"] }, "action")
		same("decisions", func(w map[string]any) any { return w["expect"].(map[string]any)["reason"] }, "reason")
		same("statuses", func(w map[string]any) any { return w["valid"] }, "valid")
		same("status_merge", func(w map[string]any) any { return w["expect"] }, "merged") // R5-D-11
		same("status_split", func(w map[string]any) any { return w["expect"] }, "parts")  // R5-D-11
		// The file's quotes predate SNP-06's zap payment (they carry an invoice): those sections are null.
		for _, k := range []string{"quotes", "provider_script", "customer_script"} {
			if got[k] != nil {
				t.Errorf("%s: %v", k, got[k])
			}
		}
	})
	t.Run("snp07", func(t *testing.T) {
		got, want := outcomes(t, filepath.Join(dir, "snp07.json")), expected(t, "snp07.json")
		n := 0
		for sec, cases := range want {
			l, ok := cases.([]any)
			if !ok {
				continue
			}
			for i, c := range l {
				g := list(got, sec)[i].(map[string]any)
				if w := c.(map[string]any); g["case"] != w["case"] || !reflect.DeepEqual(g["outcome"], w["expect"]) {
					t.Errorf("%s %v: %v", sec, w["case"], g["outcome"])
				}
				n++
			}
		}
		if n < 200 {
			t.Fatalf("only %d SNP-07 cases", n)
		}
	})
	t.Run("snp08", func(t *testing.T) {
		if p3Layout(t, filepath.Join(dir, "snp08.json")) {
			return // the ask side is snp08-asks.json, compared with the P3 files
		}
		got, want := outcomes(t, filepath.Join(dir, "snp08.json")), expected(t, "snp08.json")
		for i, s := range list(want, "steps") {
			g := list(got, "steps")[i].(map[string]any)
			if exp := list(s.(map[string]any), "expect"); !reflect.DeepEqual(list(g, "statuses"), append([]any{}, exp...)) {
				t.Errorf("%v: %v", g["case"], g["statuses"])
			}
		}
	})
	t.Run("snp09", func(t *testing.T) {
		got, want := outcomes(t, filepath.Join(dir, "snp09.json")), expected(t, "snp09.json")
		for i, p := range list(want, "payments") {
			g, w := list(got, "payments")[i].(map[string]any), p.(map[string]any)
			if g["status"] != w["status"] || g["error"] != w["error"] || g["check"] != w["check"] {
				t.Errorf("%v: %v", w["case"], g)
			}
		}
		if got["price"].(map[string]any)["header"] != want["price_header"] {
			t.Error("header")
		}
		edges := list(want, "price_edges")
		if len(edges) == 0 || len(list(got, "price_edges")) != len(edges) {
			t.Fatal("price_edges")
		}
		for i, e := range edges {
			g, w := list(got, "price_edges")[i].(map[string]any), e.(map[string]any)
			if g["case"] != w["case"] || g["valid"] != w["valid"] {
				t.Errorf("%v: %v", w["case"], g)
			}
		}
		sched := list(want, "schedule_edges")
		if len(sched) == 0 || len(list(got, "schedule_edges")) != len(sched) {
			t.Fatal("schedule_edges")
		}
		for i, e := range sched {
			g, w := list(got, "schedule_edges")[i].(map[string]any), e.(map[string]any)
			key := "until"
			if _, ok := w["advertised"]; ok {
				key = "advertised"
			}
			if g["case"] != w["case"] || g["valid"] != w["valid"] || !reflect.DeepEqual(g[key], w[key]) {
				t.Errorf("%v: %v", w["case"], g)
			}
		}
		gnp, wnp := got["no_price"].(map[string]any), want["no_price"].(map[string]any)
		if gnp["status"] != wnp["status"] || !reflect.DeepEqual(gnp["mcp"], wnp["mcp"]) || len(list(wnp, "calls")) == 0 {
			t.Errorf("no_price: %v", gnp)
		}
		for i, c := range list(wnp, "calls") {
			g, w := list(gnp, "calls")[i].(map[string]any), c.(map[string]any)
			if g["case"] != w["case"] || g["status"] != w["status"] || g["price_header"] != w["price_header"] {
				t.Errorf("%v: %v", w["case"], g)
			}
		}
		mcp := list(want, "mcp_errors")
		if len(mcp) == 0 || len(list(got, "mcp_errors")) != len(mcp) {
			t.Fatal("mcp_errors")
		}
		for i, c := range mcp {
			g, w := list(got, "mcp_errors")[i].(map[string]any), c.(map[string]any)
			if g["case"] != w["case"] || g["no_price"] != w["no_price"] || g["price_header"] != w["price_header"] || g["error"] != w["error"] {
				t.Errorf("%v: %v", w["case"], g)
			}
		}
	})
	t.Run("extra", func(t *testing.T) {
		got := outcomes(t, filepath.Join("..", "..", "scripts", "parity", "extra.json"))
		if len(list(got, "cases")) < 50 {
			t.Fatal("extra cases")
		}
		// The re-serialized header carries size exactly when it is not 256.
		headers := map[string]any{}
		for _, c := range list(got, "cases") {
			c := c.(map[string]any)
			headers[c["case"].(string)] = c["header"]
		}
		base := "g=sha256d;z=12z00;epoch=7;until=1731003600;period=3600;max=16"
		if headers["price: size 256 sent explicitly"] != base || headers["price: size 4096"] != base+";size=4096" {
			t.Fatal(headers["price: size 256 sent explicitly"], headers["price: size 4096"])
		}
	})
	// The R1-A sections: each CLI outcome agrees with the vector's expectation.
	t.Run("r1a sections", func(t *testing.T) {
		type sec struct {
			file, key   string
			sub         string // the cases' list inside want[key], when key is an object
			got, wanted []string
		}
		for _, c := range []sec{
			{"snp03.json", "tag_edges", "", []string{"valid"}, []string{"valid"}},
			{"snp08.json", "ask_edges", "", []string{"valid"}, []string{"valid"}},
			{"snp08.json", "report_requests", "", []string{"answer"}, []string{"expect"}},
			{"snp08.json", "reports", "", []string{"valid"}, []string{"valid"}},
			{"snp09.json", "keyed", "calls", []string{"status", "error", "check"}, []string{"status", "error", "check"}},
			{"snp09.json", "sessions", "calls", []string{"status", "error", "issued", "covered"}, []string{"status", "error", "issued", "covered"}},
		} {
			if b, err := os.ReadFile(filepath.Join(dir, c.file)); err == nil && isP3(b) {
				continue // a file snps now ships in the P3 layout: compared case by case above
			}
			got, want := outcomes(t, filepath.Join(dir, c.file)), expected(t, c.file)
			ws := list(want, c.key)
			if c.sub != "" {
				ws = list(want[c.key].(map[string]any), c.sub)
			}
			gs := list(got, c.key)
			if len(ws) == 0 || len(gs) != len(ws) {
				t.Fatalf("%s %s: %d outcomes for %d cases", c.file, c.key, len(gs), len(ws))
			}
			for i := range ws {
				g, w := gs[i].(map[string]any), ws[i].(map[string]any)
				if legacyNSP(w) || legacyReport(w) {
					if g["valid"] != false {
						t.Errorf("legacy NSP or report %v", g)
					}
					continue
				}
				for j := range c.got {
					if !reflect.DeepEqual(g[c.got[j]], w[c.wanted[j]]) || g["case"] != w["case"] {
						t.Errorf("%s %s %v: %s %v, want %v", c.file, c.key, w["case"], c.got[j], g[c.got[j]], w[c.wanted[j]])
					}
				}
			}
		}
	})
	// The P3 files: every case's outcome is exactly its expect.
	for _, name := range []string{"snp01-events", "snp03-nsp", "snp04-pricing", "snp05-zaps", "snp06-zap", "snp08-reports", "snp08-asks"} {
		t.Run(name, func(t *testing.T) { p3Compare(t, filepath.Join(vectors.P3Dir(), name+".json")) })
	}
	t.Run("unknown file", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "other.json")
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := run(p); err == nil {
			t.Fatal("unknown file accepted")
		}
	})
}

// legacyNSP reports an NSP announcement case of the snps file written before NSP terms became NspTerms protojson.
func legacyNSP(w map[string]any) bool {
	a, _ := w["announcement"].(map[string]any)
	c, _ := a["content"].(string)
	return a["kind"] == float64(31725) && !strings.HasPrefix(strings.TrimSpace(c), "{")
}

// legacyReport reports an SNP-08 report case of the snps file written before the state and work tags replaced
// mining: not valid now (snp08-reports.json ports them).
func legacyReport(w map[string]any) bool {
	r, _ := w["rumor"].(map[string]any)
	tags, _ := r["tags"].([]any)
	for _, t := range tags {
		if t, _ := t.([]any); len(t) > 0 && t[0] == "mining" {
			return true
		}
	}
	return false
}

// p3Layout compares a snps file already in the P3 layout (snps ships the P3 files as its vectors) case by case and
// reports true; false for a file in its older layout.
func p3Layout(t *testing.T, path string) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !isP3(b) {
		return false
	}
	p3Compare(t, path)
	return true
}

// p3Compare checks every case's outcome against its expect.
func p3Compare(t *testing.T, path string) {
	t.Helper()
	var want map[string]any
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// UseNumber: a case's input may hold a literal no float64 holds (P3R13-ATT-01: a 4400-digit receipt created_at).
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&want); err != nil {
		t.Fatal(err)
	}
	got := outcomes(t, path)
	ws, gs := list(want, "cases"), list(got, "cases")
	if len(ws) < 10 || len(gs) != len(ws) {
		t.Fatalf("%d outcomes for %d cases", len(gs), len(ws))
	}
	for i, w := range ws {
		g, w := gs[i].(map[string]any), w.(map[string]any)
		out := map[string]any{}
		for k, v := range g {
			if k != "case" && k != "kind" {
				out[k] = v
			}
		}
		// Numbers decode as json.Number from the CLI and float64 from the file: compare their JSON.
		a, _ := json.Marshal(out)
		e, _ := json.Marshal(w["expect"])
		var x, y any
		_ = json.Unmarshal(a, &x)
		_ = json.Unmarshal(e, &y)
		if g["case"] != w["case"] || !reflect.DeepEqual(x, y) {
			t.Errorf("%v:\n got %s\nwant %s", w["case"], a, e)
		}
	}
}

// TestTypesOutcomes: the CLI's types.json outcomes are the file's expectations (an absent key is null), and its
// registry section is the SDK's registry exactly.
func TestTypesOutcomes(t *testing.T) {
	got, want := outcomes(t, filepath.Join(vectors.Dir(), "types.json")), expected(t, "types.json")
	keys := map[string][]string{
		"chain_ids": {"id", "valid"}, "addresses": {"chain", "address", "script", "error"},
		"payout_scripts": {"chain", "script", "address", "error"}, "amounts": {"error"},
		"amount_ops": {"op", "result", "remainder", "cmp", "error"}, "groups": {"aux_height", "version_mask", "error"},
	}
	for sec, ks := range keys {
		w, g := list(want, sec), list(got, sec)
		if len(w) == 0 || len(w) != len(g) {
			t.Fatalf("%s: %d cases, %d outcomes", sec, len(w), len(g))
		}
		for i := range w {
			wc, gc := w[i].(map[string]any), g[i].(map[string]any)
			for _, k := range ks {
				wv, ok := wc[k]
				if !ok {
					wv = nil
				}
				if !reflect.DeepEqual(wv, gc[k]) {
					t.Errorf("%s %d %s: want %v, got %v", sec, i, k, wv, gc[k])
				}
			}
		}
	}
	if !reflect.DeepEqual(want["registry"], got["registry"]) || len(list(got, "registry")) != 13 {
		t.Error("registry section differs from the SDK's registry")
	}
}

// TestDescriptorsOutcome: the CLI prints the SDK's own descriptors, equal to the generated file; a field added to a
// shared proto without regenerating the file fails here.
func TestDescriptorsOutcome(t *testing.T) {
	got, want := outcomes(t, filepath.Join(vectors.Dir(), "descriptors.json")), expected(t, "descriptors.json")
	if !reflect.DeepEqual(got["files"], want["files"]) || len(list(got, "files")) != 3 {
		t.Fatal("descriptors differ from descriptors.json")
	}
}

// TestReceiptsIgnoreNmilatDecoder (P3F11-6, P3R11-EXT-01): nmilat's nip57.DecodeBolt11 is a process-wide var any
// linked package may swap; no zap receipt reading goes through it, so with a decoder that always fails — or with
// nmilat's own strict nip57/bolt11 reader — every snp05.json case (each zap_receipt among them) still gives its
// expected outcome.
func TestReceiptsIgnoreNmilatDecoder(t *testing.T) {
	was := nip57.DecodeBolt11
	t.Cleanup(func() { nip57.DecodeBolt11 = was })
	path := filepath.Join(vectors.Dir(), "snp05.json")
	nip57.DecodeBolt11 = func(string) (*nip57.Invoice, error) { return nil, errors.New("no decoder") }
	t.Run("failing", func(t *testing.T) { p3Compare(t, path) })
	nip57.DecodeBolt11 = func(s string) (*nip57.Invoice, error) {
		inv, err := bolt11.Decode(s)
		if err != nil {
			return nil, err
		}
		return &nip57.Invoice{Currency: inv.Prefix, AmountMloki: inv.AmountMsat, PaymentHash: hex.EncodeToString(inv.PaymentHash[:])}, nil
	}
	t.Run("strict", func(t *testing.T) { p3Compare(t, path) })
}
