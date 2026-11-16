package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"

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
				if g := list(got, k)[i].(map[string]any); g["valid"] != r.(map[string]any)["valid"] {
					t.Errorf("%v", g)
				}
			}
		}
	})
	t.Run("snp04", func(t *testing.T) {
		got, want := outcomes(t, filepath.Join(dir, "snp04.json")), expected(t, "snp04.json")
		for i, r := range list(want, "invalid_offers") {
			if g := list(got, "invalid_offers")[i].(map[string]any); g["rule"] != r.(map[string]any)["rule"] {
				t.Errorf("%v", g)
			}
		}
		for i, r := range list(want, "not_answering") {
			if g := list(got, "not_answering")[i].(map[string]any); g["fails"] != r.(map[string]any)["fails_check"] {
				t.Errorf("%v", g)
			}
		}
		amounts := want["split"].(map[string]any)["amounts"].(map[string]any)
		for name, c := range want["contributions"].(map[string]any) {
			id := c.(map[string]any)["identity"].(string)
			if got["split"].(map[string]any)[id] != amounts[name] {
				t.Errorf("%s: %v", name, got["split"])
			}
		}
	})
	t.Run("snp05", func(t *testing.T) {
		got, want := outcomes(t, filepath.Join(dir, "snp05.json")), expected(t, "snp05.json")
		for i, r := range list(want, "receipts") {
			exp := []string{}
			for _, e := range list(r.(map[string]any), "expect") {
				exp = append(exp, e.(string))
			}
			sort.Strings(exp)
			g := list(got, "receipts")[i].(map[string]any)
			gs := []string{}
			for _, e := range list(g, "findings") {
				gs = append(gs, e.(string))
			}
			if !reflect.DeepEqual(gs, exp) {
				t.Errorf("%v: %v", g["case"], gs)
			}
		}
		dr := want["destination_request"].(map[string]any)
		for i, inv := range list(dr, "invoices") {
			if g := list(got["destination_request"].(map[string]any), "invoices")[i].(map[string]any); g["pay"] != inv.(map[string]any)["pay"] {
				t.Errorf("%v", g)
			}
		}
	})
	t.Run("snp06", func(t *testing.T) {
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
		same("quotes", func(w map[string]any) any { return w["expect"].(map[string]any)["pay"] }, "pay")
		same("quotes", func(w map[string]any) any { return w["expect"].(map[string]any)["reason"] }, "reason")
		same("statuses", func(w map[string]any) any { return w["valid"] }, "valid")
		same("status_merge", func(w map[string]any) any { return w["expect"] }, "merged") // R5-D-11
		same("status_split", func(w map[string]any) any { return w["expect"] }, "parts")  // R5-D-11
		for _, sc := range []struct{ key, field string }{{"provider_script", "messages"}, {"customer_script", "result"}} {
			steps := list(want[sc.key].(map[string]any), "steps")
			if len(steps) == 0 || len(list(got, sc.key)) != len(steps) {
				t.Fatal(sc.key)
			}
			for i, w := range steps {
				g := list(got, sc.key)[i].(map[string]any)
				if !reflect.DeepEqual(g[sc.field], w.(map[string]any)["expect"]) {
					t.Errorf("%s %v: %v", sc.key, w.(map[string]any)["case"], g[sc.field])
				}
			}
		}
	})
	t.Run("snp07", func(t *testing.T) {
		got, want := outcomes(t, filepath.Join(dir, "snp07.json")), expected(t, "snp07.json")
		for i, r := range list(want, "dropped") {
			if g := list(got, "dropped")[i].(map[string]any); g["check"] != r.(map[string]any)["check"] {
				t.Errorf("%v", g)
			}
		}
		j, wj := got["job"].(map[string]any), want["job"].(map[string]any)
		for _, k := range []string{"coinbase", "header", "merkle_root", "commitment"} {
			if j[k] != wj[k] {
				t.Errorf("job %s", k)
			}
		}
		if j["note"] != want["note"].(map[string]any)["record"] || got["template"].(map[string]any)["check"] != nil {
			t.Error("note or template")
		}
	})
	t.Run("snp08", func(t *testing.T) {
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
			{"snp04.json", "offer_edges", "", []string{"valid"}, []string{"valid"}},
			{"snp05.json", "equivocation_pairs", "", []string{"equivocation", "cutoff"}, []string{"equivocation", "cutoff"}},
			{"snp06.json", "provider_invoices", "", []string{"expiry", "ok"}, []string{"expiry", "ok"}},
			{"snp08.json", "ask_edges", "", []string{"valid"}, []string{"valid"}},
			{"snp08.json", "report_requests", "", []string{"answer"}, []string{"expect"}},
			{"snp08.json", "reports", "", []string{"valid"}, []string{"valid"}},
			{"snp09.json", "keyed", "calls", []string{"status", "error", "check"}, []string{"status", "error", "check"}},
			{"snp09.json", "sessions", "calls", []string{"status", "error", "issued", "covered"}, []string{"status", "error", "issued", "covered"}},
		} {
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
				for j := range c.got {
					if !reflect.DeepEqual(g[c.got[j]], w[c.wanted[j]]) || g["case"] != w["case"] {
						t.Errorf("%s %s %v: %s %v, want %v", c.file, c.key, w["case"], c.got[j], g[c.got[j]], w[c.wanted[j]])
					}
				}
			}
		}
		// equivocation_pairs: each receipt's findings at the latest cutoff.
		got, want := outcomes(t, filepath.Join(dir, "snp05.json")), expected(t, "snp05.json")
		for i, w := range list(want, "equivocation_pairs") {
			g := list(got, "equivocation_pairs")[i].(map[string]any)
			for j, exp := range list(w.(map[string]any), "expect") {
				e := []string{}
				for _, k := range exp.([]any) {
					e = append(e, k.(string))
				}
				sort.Strings(e)
				gk := []string{}
				for _, k := range list(g, "findings")[j].([]any) {
					gk = append(gk, k.(string))
				}
				if !reflect.DeepEqual(gk, e) {
					t.Errorf("%v %d: %v, want %v", g["case"], j, gk, e)
				}
			}
		}
	})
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
