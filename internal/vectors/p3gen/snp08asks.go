package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/internal/vectors"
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
		"Ported from the snps SNP-08 vectors (ask side), their expected outcomes unchanged."}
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
