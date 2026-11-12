package snp05

import (
	"encoding/json"
	"os"
	"testing"
)

// loadVector unmarshals a conformance vector from snp05/testdata into v. The
// vectors are byte-identical copies of nips/vectors/*.json.
func loadVector(t *testing.T, name string, v any) {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatalf("read vector %s: %v", name, err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatalf("unmarshal vector %s: %v", name, err)
	}
}

func toTags(raw [][]string) [][]string {
	tags := make([][]string, len(raw))
	for i, t := range raw {
		tags[i] = append([]string(nil), t...)
	}
	return tags
}

// findTag / findAllTags are local copies of the unexported tag helpers in snp01,
// used only by the telemetry tests below.

func findTag(tags [][]string, key string) []string {
	for _, t := range tags {
		if len(t) > 0 && t[0] == key {
			return t
		}
	}
	return nil
}

func findAllTags(tags [][]string, key string) [][]string {
	var out [][]string
	for _, t := range tags {
		if len(t) > 0 && t[0] == key {
			out = append(out, t)
		}
	}
	return out
}
