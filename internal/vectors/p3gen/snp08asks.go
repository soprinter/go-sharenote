package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"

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
