// Package pjson reads protojson content (SNP-03 NspTerms, SNP-07 BlockReport) the one way every Sharenote SDK reads
// it (SNP-01 §Reading JSON, SNP-03 §Encoding): strict JSON (strictjson), every number an integer literal, proto field
// names only (a lowerCamel JSON name is an unknown key, never an alias), a 32-bit integer field a canonical integer —
// as a number or as a string holding exactly that literal —, a 64-bit one that string only, a bytes field canonical
// standard base64 with padding, an enum a value name (a number is the wrong JSON type). What the message descriptor lacks is handed to the caller's policy.
package pjson

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/soprinter/go-sharenote/v3/internal/strictjson"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// ErrContent wraps every refusal: content no SNP reader takes.
var ErrContent = errors.New("pjson: not SNP protojson")

// Parse reads raw as strict JSON (strictjson.Parse) whose every number is an integer literal.
func Parse(raw []byte) (any, error) {
	v, err := strictjson.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrContent, err)
	}
	if !AllIntegers(v) {
		return nil, fmt.Errorf("%w: a number that is not an integer literal", ErrContent)
	}
	return v, nil
}

// AllIntegers reports whether every number in v (a strictjson value) is an integer literal.
func AllIntegers(v any) bool {
	switch v := v.(type) {
	case json.Number:
		return strictjson.IsInt(string(v))
	case *strictjson.Object:
		for _, k := range v.Keys {
			if !AllIntegers(v.Vals[k]) {
				return false
			}
		}
	case []any:
		for _, e := range v {
			if !AllIntegers(e) {
				return false
			}
		}
	}
	return true
}

// CheckScalar refuses a value of a known scalar field that is not in its one form: a 32-bit integer field a canonical
// integer literal (no "-" for an unsigned kind), as a number or as a string holding exactly it; a 64-bit integer field
// a string holding exactly that literal (protojson's form, which no reader rounds); a bytes field canonical standard
// base64 with padding. Other kinds are left to protojson.
func CheckScalar(fd protoreflect.FieldDescriptor, v any, path string) error {
	var lit string
	switch x := v.(type) {
	case json.Number:
		lit = string(x)
	case string:
		lit = x
	}
	switch fd.Kind() {
	case protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind,
		protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		if _, isString := v.(string); !isString {
			return fmt.Errorf("%w: %s, a 64-bit integer, is not a decimal string", ErrContent, path)
		}
	default:
	}
	switch fd.Kind() {
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind,
		protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		if !strictjson.IsInt(lit) {
			return fmt.Errorf("%w: %s is not an integer literal", ErrContent, path)
		}
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind, protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		if !strictjson.IsUint(lit) {
			return fmt.Errorf("%w: %s is not an unsigned integer literal", ErrContent, path)
		}
	case protoreflect.BytesKind:
		s, ok := v.(string)
		b, err := base64.StdEncoding.DecodeString(s)
		if !ok || err != nil || base64.StdEncoding.EncodeToString(b) != s {
			return fmt.Errorf("%w: %s is not standard base64", ErrContent, path)
		}
	default: // bool, string: protojson checks the JSON type
	}
	return nil
}

// Unknown decides what happens to a key, enum value or oneof case the descriptor lacks at path: nil drops it, an
// error refuses the whole content.
type Unknown func(path string) error

// Decode reads raw into m: Parse, then every key, enum value and scalar checked against m's descriptor (CheckScalar),
// what the descriptor lacks handed to unknown, then protojson over what is left.
func Decode(raw []byte, m proto.Message, unknown Unknown) error {
	v, err := Parse(raw)
	if err != nil {
		return err
	}
	pruned, err := prune(v, m.ProtoReflect().Descriptor(), "", unknown)
	if err != nil {
		return err
	}
	b, err := strictjson.Append(nil, pruned)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrContent, err)
	}
	if err := (protojson.UnmarshalOptions{}).Unmarshal(b, m); err != nil {
		return fmt.Errorf("%w: %v", ErrContent, err)
	}
	return nil
}

func prune(v any, md protoreflect.MessageDescriptor, path string, unknown Unknown) (any, error) {
	o, ok := v.(*strictjson.Object)
	if !ok {
		if v == nil {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: %s is not an object", ErrContent, orRoot(path))
	}
	out := &strictjson.Object{Vals: map[string]any{}}
	for _, k := range o.Keys {
		p := join(path, k)
		fd := md.Fields().ByName(protoreflect.Name(k))
		if fd == nil || string(fd.Name()) != k {
			if err := unknown(p); err != nil {
				return nil, err
			}
			continue
		}
		kept, keep, err := field(o.Vals[k], fd, p, unknown)
		if err != nil {
			return nil, err
		}
		if keep {
			out.Keys = append(out.Keys, k)
			out.Vals[k] = kept
		}
	}
	return out, nil
}

func field(v any, fd protoreflect.FieldDescriptor, path string, unknown Unknown) (any, bool, error) {
	if v == nil {
		return nil, false, nil
	}
	if fd.IsMap() {
		return nil, false, fmt.Errorf("%w: map field %s", ErrContent, path)
	}
	if !fd.IsList() {
		return one(v, fd, path, unknown)
	}
	a, ok := v.([]any)
	if !ok {
		return nil, false, fmt.Errorf("%w: %s is not a list", ErrContent, path)
	}
	out := []any{}
	for i, e := range a {
		kept, keep, err := one(e, fd, path+"["+strconv.Itoa(i)+"]", unknown)
		if err != nil {
			return nil, false, err
		}
		if keep {
			out = append(out, kept)
		}
	}
	return out, true, nil
}

func one(v any, fd protoreflect.FieldDescriptor, path string, unknown Unknown) (any, bool, error) {
	switch fd.Kind() {
	case protoreflect.MessageKind, protoreflect.GroupKind:
		p, err := prune(v, fd.Message(), path, unknown)
		return p, true, err
	case protoreflect.EnumKind:
		values := fd.Enum().Values()
		e, ok := v.(string)
		if !ok {
			return nil, false, fmt.Errorf("%w: %s is not an enum value name", ErrContent, path)
		}
		if values.ByName(protoreflect.Name(e)) != nil {
			return v, true, nil
		}
		return nil, false, unknown(path)
	default:
		if err := CheckScalar(fd, v, path); err != nil {
			return nil, false, err
		}
		return v, true, nil
	}
}

func join(path, k string) string {
	if path == "" {
		return k
	}
	return path + "." + k
}

func orRoot(p string) string {
	if p == "" {
		return "the content"
	}
	return p
}
