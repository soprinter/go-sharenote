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

// Limits bounds list fields, by the field's full name: a list with more entries is refused before any entry is read
// (P3F4-8), so a content inside the value budget never builds entries no valid message holds.
type Limits map[protoreflect.FullName]int

// Decode reads raw into m: Parse, then every key, enum value and scalar checked against m's descriptor (CheckScalar),
// what the descriptor lacks handed to unknown, every list held to limits, and the message filled from the parsed
// tree directly — the text is scanned once and never re-encoded (P3R4-LAT-02). A JSON null is the field unset; a
// message field of a well-known type, a map, a group, a float field or two cases of one oneof are refused.
func Decode(raw []byte, m proto.Message, unknown Unknown, limits Limits) error {
	v, err := Parse(raw)
	if err != nil {
		return err
	}
	d := decoder{unknown: unknown, limits: limits}
	return d.message(v, m.ProtoReflect(), nil)
}

// path is where a value sits, built only when a refusal or the unknown policy needs its text.
type path struct {
	up  *path
	key string // a key; "" for a list entry
	idx int
}

func (p *path) String() string {
	if p == nil {
		return ""
	}
	up := p.up.String()
	if p.key == "" {
		return up + "[" + strconv.Itoa(p.idx) + "]"
	}
	if up == "" {
		return p.key
	}
	return up + "." + p.key
}

func (p *path) orRoot() string {
	if p == nil {
		return "the content"
	}
	return p.String()
}

type decoder struct {
	unknown Unknown
	limits  Limits
}

func (d *decoder) message(v any, m protoreflect.Message, at *path) error {
	o, ok := v.(*strictjson.Object)
	if !ok {
		return fmt.Errorf("%w: %s is not an object", ErrContent, at.orRoot())
	}
	md := m.Descriptor()
	if md.FullName().Parent() == "google.protobuf" {
		return fmt.Errorf("%w: %s, a well-known type, is not read here", ErrContent, at.orRoot())
	}
	for _, k := range o.Keys {
		p := &path{up: at, key: k}
		fd := md.Fields().ByName(protoreflect.Name(k))
		if fd == nil || string(fd.Name()) != k {
			if err := d.unknown(p.String()); err != nil {
				return err
			}
			continue
		}
		val := o.Vals[k]
		if val == nil {
			continue
		}
		if od := fd.ContainingOneof(); od != nil && !od.IsSynthetic() {
			if set := m.WhichOneof(od); set != nil && set != fd {
				return fmt.Errorf("%w: %s: a second case of oneof %s", ErrContent, p, od.Name())
			}
		}
		if err := d.field(val, m, fd, p); err != nil {
			return err
		}
	}
	return nil
}

func (d *decoder) field(v any, m protoreflect.Message, fd protoreflect.FieldDescriptor, at *path) error {
	if fd.IsMap() {
		return fmt.Errorf("%w: map field %s", ErrContent, at)
	}
	if !fd.IsList() {
		if fd.Kind() == protoreflect.MessageKind {
			return d.message(v, m.Mutable(fd).Message(), at)
		}
		val, keep, err := d.scalar(v, fd, at)
		if err == nil && keep {
			m.Set(fd, val)
		}
		return err
	}
	a, ok := v.([]any)
	if !ok {
		return fmt.Errorf("%w: %s is not a list", ErrContent, at)
	}
	if limit, ok := d.limits[fd.FullName()]; ok && len(a) > limit {
		return fmt.Errorf("%w: %s holds %d entries, at most %d", ErrContent, at, len(a), limit)
	}
	if len(a) == 0 {
		return nil
	}
	l := m.Mutable(fd).List()
	el := &path{up: at}
	for i, e := range a {
		el.idx = i
		if e == nil {
			return fmt.Errorf("%w: %s is null", ErrContent, el)
		}
		if fd.Kind() == protoreflect.MessageKind {
			x := l.NewElement()
			if err := d.message(e, x.Message(), el); err != nil {
				return err
			}
			l.Append(x)
			continue
		}
		val, keep, err := d.scalar(e, fd, el)
		if err != nil {
			return err
		}
		if keep {
			l.Append(val)
		}
	}
	return nil
}

// scalar reads one value of a non-message field: keep false for an enum value name the descriptor lacks that the
// unknown policy dropped.
func (d *decoder) scalar(v any, fd protoreflect.FieldDescriptor, at *path) (protoreflect.Value, bool, error) {
	bad := func(what string) (protoreflect.Value, bool, error) {
		return protoreflect.Value{}, false, fmt.Errorf("%w: %s %s", ErrContent, at, what)
	}
	switch fd.Kind() {
	case protoreflect.EnumKind:
		e, ok := v.(string)
		if !ok {
			return bad("is not an enum value name")
		}
		if ev := fd.Enum().Values().ByName(protoreflect.Name(e)); ev != nil {
			return protoreflect.ValueOfEnum(ev.Number()), true, nil
		}
		return protoreflect.Value{}, false, d.unknown(at.String())
	case protoreflect.BoolKind:
		b, ok := v.(bool)
		if !ok {
			return bad("is not a boolean")
		}
		return protoreflect.ValueOfBool(b), true, nil
	case protoreflect.StringKind:
		s, ok := v.(string)
		if !ok {
			return bad("is not a string")
		}
		return protoreflect.ValueOfString(s), true, nil
	case protoreflect.FloatKind, protoreflect.DoubleKind, protoreflect.GroupKind, protoreflect.MessageKind:
		return bad("is of a kind no SNP content holds")
	default: // integers and bytes: their one form below
	}
	if err := CheckScalar(fd, v, at.String()); err != nil {
		return protoreflect.Value{}, false, err
	}
	var lit string
	switch x := v.(type) {
	case json.Number:
		lit = string(x)
	case string:
		lit = x
	}
	switch fd.Kind() {
	case protoreflect.BytesKind:
		b, _ := base64.StdEncoding.DecodeString(lit) // CheckScalar: canonical standard base64
		return protoreflect.ValueOfBytes(b), true, nil
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind:
		n, err := strconv.ParseInt(lit, 10, 32)
		if err != nil {
			return bad("is out of range")
		}
		return protoreflect.ValueOfInt32(int32(n)), true, nil
	case protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		n, err := strconv.ParseInt(lit, 10, 64)
		if err != nil {
			return bad("is out of range")
		}
		return protoreflect.ValueOfInt64(n), true, nil
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind:
		n, err := strconv.ParseUint(lit, 10, 32)
		if err != nil {
			return bad("is out of range")
		}
		return protoreflect.ValueOfUint32(uint32(n)), true, nil
	case protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		n, err := strconv.ParseUint(lit, 10, 64)
		if err != nil {
			return bad("is out of range")
		}
		return protoreflect.ValueOfUint64(n), true, nil
	default:
		return bad("is of an unknown kind")
	}
}
