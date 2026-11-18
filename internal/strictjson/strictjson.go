// Package strictjson reads JSON text the one way every Sharenote SDK reads it (SNP-01 §Reading JSON): exactly one
// value and nothing after it; object keys compared exactly (byte for byte, case-sensitive), each at most once per
// object; objects and arrays nested at most MaxDepth deep; numbers kept as their literal text. A string's unpaired
// surrogate escape and an invalid UTF-8 sequence are read as U+FFFD. Readers built on it (events, rumors, protojson
// content) then hold every number to the integer rule (IsUint, IsInt).
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// MaxDepth is the deepest nesting of objects and arrays any SNP JSON text may have, the outermost value at depth 1.
const MaxDepth = 64

// ErrSyntax wraps every refusal: text that is not exactly one JSON value, a duplicate key, or nesting deeper than
// MaxDepth.
var ErrSyntax = errors.New("strictjson: not strict JSON")

// Object is a JSON object: its keys in the order written, each once, and their values.
type Object struct {
	Keys []string
	Vals map[string]any
}

// MarshalJSON writes the object with its keys in the order they were read.
func (o *Object) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range o.Keys {
		if i > 0 {
			b.WriteByte(',')
		}
		kb, err := json.Marshal(k)
		if err != nil {
			return nil, err
		}
		vb, err := json.Marshal(o.Vals[k])
		if err != nil {
			return nil, err
		}
		b.Write(kb)
		b.WriteByte(':')
		b.Write(vb)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// Parse reads raw as exactly one JSON value. Values are *Object, []any, string, json.Number (the literal), bool and
// nil.
func Parse(raw []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	v, err := value(d, 1)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: data after the value", ErrSyntax)
	}
	return v, nil
}

func value(d *json.Decoder, depth int) (any, error) {
	t, err := d.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSyntax, err)
	}
	delim, ok := t.(json.Delim)
	if !ok {
		return t, nil
	}
	if depth > MaxDepth {
		return nil, fmt.Errorf("%w: nested deeper than %d", ErrSyntax, MaxDepth)
	}
	switch delim {
	case '{':
		o := &Object{Vals: map[string]any{}}
		for d.More() {
			kt, err := d.Token()
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrSyntax, err)
			}
			k, _ := kt.(string) // the decoder yields only string keys inside an object
			if _, dup := o.Vals[k]; dup {
				return nil, fmt.Errorf("%w: duplicate key %q", ErrSyntax, k)
			}
			v, err := value(d, depth+1)
			if err != nil {
				return nil, err
			}
			o.Keys = append(o.Keys, k)
			o.Vals[k] = v
		}
		if _, err := d.Token(); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrSyntax, err)
		}
		return o, nil
	case '[':
		a := []any{}
		for d.More() {
			v, err := value(d, depth+1)
			if err != nil {
				return nil, err
			}
			a = append(a, v)
		}
		if _, err := d.Token(); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrSyntax, err)
		}
		return a, nil
	}
	return nil, fmt.Errorf("%w: unexpected %v", ErrSyntax, delim)
}

// IsUint reports whether s is an unsigned integer literal: 0, or a digit 1–9 followed by digits — no sign, fraction,
// exponent or leading zero.
func IsUint(s string) bool {
	if s == "" || len(s) > 1 && s[0] == '0' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// IsInt reports whether s is an integer literal: IsUint, or "-" followed by a non-zero IsUint ("-0" is not one).
func IsInt(s string) bool {
	if len(s) > 1 && s[0] == '-' {
		return s[1] != '0' && IsUint(s[1:])
	}
	return IsUint(s)
}
