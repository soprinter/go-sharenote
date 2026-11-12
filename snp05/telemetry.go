package snp05

import (
	"errors"
	"fmt"
	"strings"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/snp01"
)

// knownUnitFields are the sub-field prefixes a Telemetry unit defines (SNP-05);
// any other prefix is kept in [Unit.Unknown] (ignore-unknown, never reject).
var knownUnitFields = map[string]struct{}{
	"rate": {}, "msn": {}, "n": {}, "rej": {}, "last": {}, "ua": {},
}

// Unit is one machine's live stats inside a Telemetry gauge (SNP-05). All values
// are advisory display strings; a zero `rej:` is omitted on the wire and read
// back as "" (meaning zero).
type Unit struct {
	ID      string
	Rate    string // rate: units/s (REQUIRED)
	MSN     string // msn: mean-difficulty label
	N       string // n: accepted count
	Rej     string // rej: rejected count (omitted when zero)
	Last    string // last: Unix seconds of the last accepted proof
	UA      string // ua: software-agent string (may contain colons)
	Unknown map[string]string
}

// Telemetry is a kind-20500 live work-rate gauge (SNP-05): advisory, ephemeral,
// never valued or verified. `content` is empty; every value rides a tag.
type Telemetry struct {
	// Algorithm is the algorithm the rate is measured in (`g`, exactly one).
	Algorithm string
	// HasTotal marks a `rate` total present; TotalRate/TotalMSN carry it.
	HasTotal  bool
	TotalRate string
	TotalMSN  string
	// Units are the per-machine snapshots (0+).
	Units []Unit
}

// Event builds the ephemeral kind-20500 event. At least one of a total rate or a
// unit MUST be present. A unit omits any empty sub-field (and a zero `rej:`).
func (t Telemetry) Event() (*nip01.Event, error) {
	if t.Algorithm == "" {
		return nil, errors.New("event: telemetry needs exactly one algorithm (g)")
	}
	if !t.HasTotal && len(t.Units) == 0 {
		return nil, errors.New("event: telemetry needs at least one of a rate total or a unit")
	}
	tags := [][]string{{"v", snp01.SchemaVersion}, {"g", t.Algorithm}}
	if t.HasTotal {
		rate := []string{"rate", t.TotalRate}
		if t.TotalMSN != "" {
			rate = append(rate, "msn:"+t.TotalMSN)
		}
		tags = append(tags, rate)
	}
	for _, u := range t.Units {
		if strings.TrimSpace(u.ID) == "" {
			return nil, errors.New("event: telemetry unit id must be non-empty")
		}
		tag := []string{"unit", u.ID}
		tag = appendSub(tag, "rate", u.Rate)
		tag = appendSub(tag, "msn", u.MSN)
		tag = appendSub(tag, "n", u.N)
		tag = appendSub(tag, "rej", u.Rej) // omitted when "" (zero)
		tag = appendSub(tag, "last", u.Last)
		tag = appendSub(tag, "ua", u.UA)
		tags = append(tags, tag)
	}
	return &nip01.Event{Kind: snp01.KindTelemetry, Content: "", Tags: tags}, nil
}

func appendSub(tag []string, prefix, value string) []string {
	if value == "" {
		return tag
	}
	return append(tag, prefix+":"+value)
}

// ParseTelemetry decodes a kind-20500 event per the self-describing sub-field
// grammar (SNP-05): a `rate`/`unit` tag's element [1] is positional (the total,
// or the unit id); elements [2…] are `<prefix>:<value>` sub-fields split on the
// **first** colon (so a `ua:` value may itself contain colons). An unknown
// sub-field prefix or an unknown top-level tag is ignored, never rejected.
func ParseTelemetry(ev *nip01.Event) (Telemetry, error) {
	if ev == nil {
		return Telemetry{}, snp01.ErrNilEvent
	}
	if ev.Kind != snp01.KindTelemetry {
		return Telemetry{}, fmt.Errorf("event: expected kind %d, got %d", snp01.KindTelemetry, ev.Kind)
	}
	var t Telemetry
	for _, tag := range ev.Tags {
		if len(tag) == 0 {
			continue
		}
		switch tag[0] {
		case "g":
			if t.Algorithm == "" && len(tag) > 1 {
				t.Algorithm = tag[1]
			}
		case "rate":
			if t.HasTotal {
				continue // keep the first
			}
			t.HasTotal = true
			if len(tag) > 1 {
				t.TotalRate = tag[1]
			}
			for _, el := range tag[2:] {
				if k, v, ok := splitSub(el); ok && k == "msn" {
					t.TotalMSN = v
				}
			}
		case "unit":
			if len(tag) < 2 || tag[1] == "" {
				continue
			}
			u := Unit{ID: tag[1], Unknown: map[string]string{}}
			for _, el := range tag[2:] {
				k, v, ok := splitSub(el)
				if !ok {
					continue
				}
				if _, known := knownUnitFields[k]; !known {
					u.Unknown[k] = v
					continue
				}
				switch k {
				case "rate":
					u.Rate = v
				case "msn":
					u.MSN = v
				case "n":
					u.N = v
				case "rej":
					u.Rej = v
				case "last":
					u.Last = v
				case "ua":
					u.UA = v
				}
			}
			t.Units = append(t.Units, u)
		}
	}
	return t, nil
}

// Validate applies the SNP-05 shape checks (T3/T5): exactly one algorithm, at
// least one of a rate total or a unit, and every unit carries a non-empty id and
// a `rate:`. The gauge is never valued (T2).
func (t Telemetry) Validate() error {
	if t.Algorithm == "" {
		return errors.New("event: telemetry needs exactly one algorithm (g)")
	}
	if !t.HasTotal && len(t.Units) == 0 {
		return errors.New("event: telemetry needs at least one of a rate total or a unit")
	}
	for _, u := range t.Units {
		if u.ID == "" {
			return errors.New("event: telemetry unit id must be non-empty")
		}
		if u.Rate == "" {
			return fmt.Errorf("event: telemetry unit %q is missing its rate:", u.ID)
		}
	}
	return nil
}

// splitSub splits a sub-field element on its first colon: the prefix is
// everything before it, the value everything after (which may contain further
// colons). An element with no colon is not a sub-field.
func splitSub(el string) (prefix, value string, ok bool) {
	i := strings.IndexByte(el, ':')
	if i < 0 {
		return "", "", false
	}
	return el[:i], el[i+1:], true
}
