package snp07

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"unicode/utf16"
)

// JCS is the RFC 8785 JSON Canonicalization Scheme of the JSON text raw: objects with their members sorted by the
// UTF-16 code units of their names, no whitespace, strings escaped as ECMAScript's JSON.stringify does (only ", \
// and the controls; \b \f \n \r \t, others \u00xx), numbers in their shortest ECMAScript form — here integers only,
// within ±2^53 (any other number is refused, never rounded: ErrJCSNumber). A signed export over JSON — hashub's
// evidence bundle hub_sig (H5S5-14) — signs this form; vectors "jcs".
func JCS(raw []byte) ([]byte, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var x any
	if err := d.Decode(&x); err != nil {
		return nil, err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("snp07: JCS: trailing data after the JSON value")
	}
	var out bytes.Buffer
	if err := jcsValue(&out, x); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// ErrJCSNumber is returned for a number JCS does not write here (a fraction, an exponent, or an integer past ±2^53).
var ErrJCSNumber = errors.New("snp07: JCS: a number that is not an integer within ±2^53")

func jcsValue(w *bytes.Buffer, x any) error {
	switch v := x.(type) {
	case nil:
		w.WriteString("null")
	case bool:
		w.WriteString(strconv.FormatBool(v))
	case json.Number:
		n, err := strconv.ParseInt(string(v), 10, 64)
		if err != nil || n > 1<<53 || n < -(1<<53) {
			return fmt.Errorf("%w: %s", ErrJCSNumber, v)
		}
		w.WriteString(strconv.FormatInt(n, 10))
	case string:
		jcsString(w, v)
	case []any:
		w.WriteByte('[')
		for i, e := range v {
			if i > 0 {
				w.WriteByte(',')
			}
			if err := jcsValue(w, e); err != nil {
				return err
			}
		}
		w.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, func(a, b string) int { return slices.Compare(utf16.Encode([]rune(a)), utf16.Encode([]rune(b))) })
		w.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				w.WriteByte(',')
			}
			jcsString(w, k)
			w.WriteByte(':')
			if err := jcsValue(w, v[k]); err != nil {
				return err
			}
		}
		w.WriteByte('}')
	default:
		return fmt.Errorf("snp07: JCS: %T", x)
	}
	return nil
}

func jcsString(w *bytes.Buffer, s string) {
	w.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			w.WriteString(`\"`)
		case '\\':
			w.WriteString(`\\`)
		case '\b':
			w.WriteString(`\b`)
		case '\f':
			w.WriteString(`\f`)
		case '\n':
			w.WriteString(`\n`)
		case '\r':
			w.WriteString(`\r`)
		case '\t':
			w.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(w, `\u%04x`, r)
			} else {
				w.WriteRune(r)
			}
		}
	}
	w.WriteByte('"')
}
