package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v2/internal/evt"
	"github.com/soprinter/go-sharenote/v2/internal/vectors"
	"github.com/soprinter/go-sharenote/v2/snp08"
)

// snp08AsksFile ports the ask side of the snps SNP-08 vectors (decision INT-2): a rig's statuses over a scripted
// sequence of asks, ticks, mined work, an operator stop and forgetting; the queue and expiration bounds; asks at the
// edges of the number and b rules; report requests as a rig receives them. snps held these sections in its
// snp08-asks.json, a layout no SDK CLI read. Their inputs and expected outcomes are those of the frozen pre-P3 file
// (internal/vectors/legacy/snp08.json, the same cases as snps' snp08-asks.json), never re-derived here: the SDKs
// compute them.
func snp08AsksFile() *file {
	var v struct {
		Rig            any `json:"rig"`
		Steps          []rigStep
		QueueBounds    []rigCase `json:"queue_bounds"`
		AheadBounds    []rigCase `json:"ahead_bounds"`
		AskEdges       []edge    `json:"ask_edges"`
		ReportRequests []struct {
			Case   string `json:"case"`
			Rumor  any    `json:"rumor"`
			Now    any    `json:"now"`
			Expect string `json:"expect"`
		} `json:"report_requests"`
	}
	b, err := os.ReadFile(filepath.Join(vectors.LegacyDir(), "snp08.json"))
	must(err)
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	must(d.Decode(&v))

	f := &file{snp: "SNP-08 (P3)", about: "Asks (kind 1728) and the statuses a rig sends (kind 1729): a scripted sequence of " +
		"asks, time, mined work, an operator stop and forgetting; rigs with and without a queue bound and an expiration " +
		"bound; asks at the edges of the priority and b rules; report requests (kind 1730) as a rig receives them at now. " +
		"Ported from the snps SNP-08 vectors (ask side), their expected outcomes unchanged. ask_status: kind:1729 rumors as an " +
		"owner's client reads them, each valid with the status read (d, e, state, g, z, queue, progress, rate, reason) or not " +
		"valid; a status tag without its value is malformed."}
	f.add("ask script: two owners (ranks 2 and 1), max_queue 8", "rig",
		obj{"rig": v.Rig, "steps": inputs(v.Steps)}, obj{"steps": statuses(v.Steps)})
	for _, c := range v.QueueBounds {
		f.add("queue bound: "+c.Case, "rig", obj{"rig": c.Rig, "steps": inputs(c.Steps)}, obj{"steps": statuses(c.Steps)})
	}
	for _, c := range v.AheadBounds {
		f.add("expiration bound: "+c.Case, "rig", obj{"rig": c.Rig, "steps": inputs(c.Steps)}, obj{"steps": statuses(c.Steps)})
	}
	createdAtBound(f)
	for _, c := range v.AskEdges {
		f.add("ask: "+c.Case, "ask", obj{"rumor": c.Rumor}, obj{"valid": c.Valid})
	}
	for _, c := range v.ReportRequests {
		f.add("report request: "+c.Case, "report_request", obj{"rumor": c.Rumor, "now": c.Now}, obj{"answer": c.Expect})
	}
	statusCases(f)
	return f
}

type rigStep struct {
	Case   string `json:"case"`
	Input  any    `json:"input"`
	Expect []any  `json:"expect"`
}

type rigCase struct {
	Case  string    `json:"case"`
	Rig   any       `json:"rig"`
	Steps []rigStep `json:"steps"`
}

type edge struct {
	Case  string `json:"case"`
	Rumor any    `json:"rumor"`
	Valid bool   `json:"valid"`
}

// inputs is a script's steps without their expected statuses.
func inputs(steps []rigStep) []any {
	out := make([]any, len(steps))
	for i, s := range steps {
		out[i] = obj{"case": s.Case, "input": s.Input}
	}
	return out
}

// statuses is a script's expected outcome: per step its case and the statuses the rig sends.
func statuses(steps []rigStep) []any {
	out := make([]any, len(steps))
	for i, s := range steps {
		sts := s.Expect
		if sts == nil {
			sts = []any{}
		}
		out[i] = obj{"case": s.Case, "statuses": sts}
	}
	return out
}

// createdAtBound: asks whose created_at is above 2^53 - 1 (SNP-08 §Transport, P3 R1 PAR-03, P3 R2 PAR-02). The rig
// refuses one with created-at-range before it computes any id (SNP-01 §Reading an event), so the status names the ask
// by d and carries no e: a first version is a final refused entry (a replay is answered with it again), a later
// version leaves the running ask as it was; created_at 2^53 - 1 is applied. The bound holds at 2^53, 2^53 + 1,
// 2^63 + 5 and 2^64 alike — values a float reader would round and a uint64 reader could not hold. Expectations by
// hand, from the spec; snps check.py re-derives them from its reference rig (ref/ask.py).
func createdAtBound(f *file) {
	const now = created
	alice := pub(aliceSK)
	bind := ""
	for range 32 {
		bind += "cd"
	}
	rep := func(s string) string {
		out := ""
		for range 32 {
			out += s
		}
		return out
	}
	p, q, r, s := rep("4d"), rep("5e"), rep("6f"), rep("7a")
	exp := strconv.Itoa(now + 3600)
	rumorAt := func(at any, d string, extra ...[]string) obj {
		tags := append([][]string{{"d", d}, {"expiration", exp}, {"b", bind}}, extra...)
		return obj{"pubkey": alice, "created_at": at, "kind": 1728, "tags": tags, "content": ""}
	}
	rumor := func(at uint64, d string, extra ...[]string) (obj, string) {
		tags := append([][]string{{"d", d}, {"expiration", exp}, {"b", bind}}, extra...)
		ev := nip01.Event{PubKey: alice, CreatedAt: at, Kind: 1728, Tags: tags, Content: ""}
		return rumorAt(at, d, extra...), evt.ID(&ev)
	}
	refused := func(d string) obj { return obj{"d": d, "state": "refused", "reason": "created-at-range"} }
	pr := rumorAt(uint64(1<<53), p)
	qr, qid := rumor(now+2, q)
	q2 := rumorAt(uint64(1<<53), q, []string{"want", "13z00"})
	q4 := rumorAt(json.Number("9223372036854775813"), q, []string{"want", "14z00"})
	q3, q3id := rumor(1<<53-1, q, []string{"want", "13z00"})
	rr := rumorAt(json.Number("9007199254740993"), r)
	sr := rumorAt(json.Number("18446744073709551616"), s)
	steps := []rigStep{
		{"a first ask created at 2^53: refused created-at-range naming no rumor, final", obj{"kind": "ask", "now": now, "rumor": pr}, []any{refused(p)}},
		{"the same rumor again: answered refused again", obj{"kind": "ask", "now": now + 1, "rumor": pr}, []any{refused(p)}},
		{"Alice asks Q: running", obj{"kind": "ask", "now": now + 2, "rumor": qr}, []any{
			obj{"d": q, "e": qid, "state": "queued", "g": "scrypt-aux", "z": "12z00", "queue": 1},
			obj{"d": q, "e": qid, "state": "running", "g": "scrypt-aux", "z": "12z00"},
		}},
		{"Q, newer, created at 2^53: refused created-at-range, Q runs as it was", obj{"kind": "ask", "now": now + 3, "rumor": q2}, []any{refused(q)}},
		{"Q, newer, created at 2^63 + 5: refused created-at-range, Q runs as it was", obj{"kind": "ask", "now": now + 3, "rumor": q4}, []any{refused(q)}},
		{"Q, newer, created at 2^53 - 1, the largest: applied", obj{"kind": "ask", "now": now + 4, "rumor": q3}, []any{
			obj{"d": q, "e": q3id, "state": "running", "g": "scrypt-aux", "z": "12z00"},
		}},
		{"a first ask created at 2^53 + 1: refused created-at-range naming no rumor", obj{"kind": "ask", "now": now + 5, "rumor": rr}, []any{refused(r)}},
		{"a first ask created at 2^64: refused created-at-range naming no rumor", obj{"kind": "ask", "now": now + 6, "rumor": sr}, []any{refused(s)}},
	}
	rig := obj{"owners": obj{alice: 1}, "algorithms": []string{"scrypt-aux"}, "default_z": "12z00", "max_queue": nil}
	f.add("created_at bound: asks past the created_at bound", "rig", obj{"rig": rig, "steps": inputs(steps)}, obj{"steps": statuses(steps)})
}

// statusCases: the status reader (P3R3-PAR-04) — kind:1729 rumors as an owner's client reads them (ParseStatus),
// each valid with the status read, or not valid. The tag sets are the review's 36 (every tag at its edges: e on a
// created-at-range refusal and nowhere else, numbers with leading zeros and past 2^53 − 1, g and z only while queued or
// running, reasons per state) plus every status tag without its value: malformed (SNP-08 §The status), never read as
// the tag left out — the rate case go and py accepted and js refused. Expectations by hand; the generator checks
// them against snp08.ParseStatus.
func statusCases(f *file) {
	rig := pub(rigSK)
	d, e := strings.Repeat("5e", 32), strings.Repeat("ab", 32)
	run := [][]string{{"d", d}, {"e", e}, {"state", "running"}, {"g", "scrypt-aux"}, {"z", "12z00"}}
	queued := [][]string{{"d", d}, {"e", e}, {"state", "queued"}, {"g", "scrypt-aux"}, {"z", "12z00"}}
	plus := func(base [][]string, extra ...[]string) [][]string {
		return append(append([][]string{}, base...), extra...)
	}
	without := func(base [][]string, name string) [][]string {
		var out [][]string
		for _, t := range base {
			if t[0] != name {
				out = append(out, t)
			}
		}
		return out
	}
	replace := func(base [][]string, t []string) [][]string {
		out := append([][]string{}, base...)
		for i := range out {
			if out[i][0] == t[0] {
				out[i] = t
			}
		}
		return out
	}
	head := func(state string, extra ...[]string) [][]string {
		return plus([][]string{{"d", d}, {"e", e}, {"state", state}}, extra...)
	}
	runOut := obj{"d": d, "e": e, "state": "running", "g": "scrypt-aux", "z": "12z00"}
	with := func(o obj, k string, v any) obj {
		out := obj{}
		for kk, vv := range o {
			out[kk] = vv
		}
		out[k] = v
		return out
	}
	add := func(name string, tags [][]string, at uint64, want obj) {
		r := nip01.Event{PubKey: rig, CreatedAt: at, Kind: 1729, Tags: tags, Content: ""}
		if at <= evt.MaxCreatedAt {
			r.ID = evt.ID(&r)
		}
		expect := obj{"valid": false}
		if want != nil {
			expect = obj{"valid": true, "status": want}
		}
		checkStatus(name, &r, expect)
		f.add("status: "+name, "ask_status", obj{"rumor": r}, expect)
	}
	ok := func(name string, tags [][]string, want obj) { add(name+": valid", tags, created, want) }
	bad := func(name string, tags [][]string) { add(name+": not valid", tags, created, nil) }

	ok("running", run, runOut)
	bad("running without e", without(run, "e"))
	ok("refused created-at-range without e", [][]string{{"d", d}, {"state", "refused"}, {"reason", "created-at-range"}},
		obj{"d": d, "state": "refused", "reason": "created-at-range"})
	bad("refused created-at-range with e", head("refused", []string{"reason", "created-at-range"}))
	bad("refused created-at-range with an empty e", [][]string{{"d", d}, {"e", ""}, {"state", "refused"}, {"reason", "created-at-range"}})
	bad("refused queue-full without e", [][]string{{"d", d}, {"state", "refused"}, {"reason", "queue-full"}})
	ok("refused queue-full", head("refused", []string{"reason", "queue-full"}), obj{"d": d, "e": e, "state": "refused", "reason": "queue-full"})
	bad("e in upper case", replace(run, []string{"e", strings.ToUpper(e)}))
	bad("d twice", plus([][]string{{"d", d}}, run...))
	ok("d empty", replace(run, []string{"d", ""}), with(runOut, "d", ""))
	bad("state twice", plus(run, []string{"state", "running"}))
	bad("progress with notes only", plus(run, []string{"progress", "3"}))
	bad("progress 0 notes", plus(run, []string{"progress", "0", "12z00"}))
	bad("progress 2^53 notes", plus(run, []string{"progress", "9007199254740992", "12z00"}))
	ok("progress 2^53 - 1 notes", plus(run, []string{"progress", "9007199254740991", "12z00"}),
		with(runOut, "progress", []any{uint64(9007199254740991), "12z00"}))
	bad("progress 01 notes", plus(run, []string{"progress", "01", "12z00"}))
	bad("progress with a bad Z-bit", plus(run, []string{"progress", "3", "12z100"}))
	ok("progress with an extra element", plus(run, []string{"progress", "3", "12z00", "x"}), with(runOut, "progress", []any{uint64(3), "12z00"}))
	ok("rate 123", plus(run, []string{"rate", "123"}), with(runOut, "rate", "123"))
	ok("rate 0", plus(run, []string{"rate", "0"}), with(runOut, "rate", "0"))
	bad("rate 01", plus(run, []string{"rate", "01"}))
	// P3F11-1 (SNP-01 §Decimals): a rate at most 20 digits, refused by its length.
	ok("rate of 20 digits, the most", plus(run, []string{"rate", nines(20)}), with(runOut, "rate", nines(20)))
	bad("rate of 21 digits", plus(run, []string{"rate", digits(21)}))
	bad("rate of 4400 digits", plus(run, []string{"rate", digits(longDigits)}))
	bad("progress of 4400 digits", plus(run, []string{"progress", digits(longDigits), "12z00"}))
	bad("rate while queued", plus(queued, []string{"queue", "1"}, []string{"rate", "5"}))
	bad("queue while running", plus(run, []string{"queue", "1"}))
	bad("queued, queue 0", plus(queued, []string{"queue", "0"}))
	bad("queued, queue 2^53", plus(queued, []string{"queue", "9007199254740992"}))
	bad("queued without queue", queued)
	ok("queued, queue 2^31", plus(queued, []string{"queue", "2147483648"}),
		obj{"d": d, "e": e, "state": "queued", "g": "scrypt-aux", "z": "12z00", "queue": 2147483648})
	bad("g not an algorithm id (Scrypt)", replace(run, []string{"g", "Scrypt"}))
	bad("g empty", replace(run, []string{"g", ""}))
	bad("z not a Z-bit", replace(run, []string{"z", "12z100"}))
	bad("running without g", without(run, "g"))
	ok("done", head("done"), obj{"d": d, "e": e, "state": "done"})
	ok("done with progress", head("done", []string{"progress", "2", "13z00"}),
		obj{"d": d, "e": e, "state": "done", "progress": []any{uint64(2), "13z00"}})
	bad("done with a reason", head("done", []string{"reason", "queue-full"}))
	bad("done with g and z", head("done", []string{"g", "scrypt-aux"}, []string{"z", "12z00"}))
	bad("failed with a refusal's reason", head("failed", []string{"reason", "queue-full"}))
	ok("failed stopped", head("failed", []string{"reason", "stopped"}), obj{"d": d, "e": e, "state": "failed", "reason": "stopped"})
	bad("an unknown state", head("paused"))
	ok("an empty tag", plus(run, []string{}), runOut)
	bad("g repeated while done", head("done", []string{"g", "scrypt-aux"}, []string{"g", "scrypt-aux"}))
	ok("an unknown tag", plus(run, []string{"x", "1"}), runOut)
	// A status tag without its value (P3R3-PAR-04): malformed, whatever the state.
	bad("rate without its value", plus(run, []string{"rate"}))
	bad("e without its value", replace(run, []string{"e"}))
	bad("d without its value", replace(run, []string{"d"}))
	bad("state without its value", replace(run, []string{"state"}))
	bad("queue without its value (queued)", plus(queued, []string{"queue"}))
	bad("reason without its value (refused)", head("refused", []string{"reason"}))
	bad("g without its value (done)", head("done", []string{"g"}))
	bad("z without its value (done)", head("done", []string{"z"}))
	bad("progress without its Z-bit (done)", head("done", []string{"progress", "2"}))
	bad("progress alone (done)", head("done", []string{"progress"}))
	add("created_at 2^53: not valid", run, 1<<53, nil)
	add("created_at 2^53 - 1: valid", run, evt.MaxCreatedAt, runOut)
}

// checkStatus panics when snp08.ParseStatus reads r otherwise than expect says: the generator asserts each case's
// intent as it writes it.
func checkStatus(name string, r *nip01.Event, expect obj) {
	p, err := snp08.ParseStatus(r)
	if (err == nil) != expect["valid"].(bool) {
		panic(fmt.Sprintf("status %q: ParseStatus %v, expected %v", name, err, expect))
	}
	if err != nil {
		return
	}
	want := expect["status"].(obj)
	got := obj{"d": p.D, "state": string(p.State)}
	for k, v := range map[string]string{"e": p.E, "g": p.G, "z": p.Z, "reason": string(p.Reason)} {
		if v != "" {
			got[k] = v
		}
	}
	if p.Queue > 0 {
		got["queue"] = p.Queue
	}
	if p.ProgressNotes > 0 {
		got["progress"] = []any{p.ProgressNotes, p.ProgressZ}
	}
	if p.Rate != nil {
		got["rate"] = p.Rate.String()
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		panic(fmt.Sprintf("status %q: read %v, expected %v", name, got, want))
	}
}
