package snp03

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Unknown is a JSON key, enum value or oneof case of NspTerms content that the reader's message descriptor lacks
// (SNP-03 §Encoding): where it occurs (Path, relative to its scope) and its value as canonical JSON (Value), so two
// versions carrying it at the same path compare as JSON-equal or not.
type Unknown struct {
	Path  string
	Value string
}

// errJSON is content that is not JSON a protojson reader can take: a syntax error, a duplicate key (two readers
// would disagree on which one counts), or a value of the wrong JSON type for its field.
var errJSON = errors.New("snp03: content is not protojson")

// listKey names the field whose value identifies an element of a repeated message, so an unknown inside it has a
// path that does not move when the list is reordered: a group by id, an endpoint by url, a fee by chain.
var listKey = map[protoreflect.FullName]string{
	"sharenote.snp03.v1.Group":    "id",
	"sharenote.snp03.v1.Endpoint": "url",
	"sharenote.snp03.v1.ChainFee": "chain",
}

// strictDecode reads raw (one JSON value) as the message m describes, the way SNP-03 §Encoding prescribes: it first
// walks every JSON key, enum name and oneof case against m's descriptor and collects what the descriptor lacks
// (sorted by path), removes them, then decodes what is left with a strict protojson decoder. Only proto field names
// are known keys: a lowerCamel JSON name is an unknown. Duplicate keys, JSON syntax errors and values protojson
// refuses are errJSON.
func strictDecode(raw []byte, m proto.Message) ([]Unknown, error) {
	v, err := parseJSON(raw)
	if err != nil {
		return nil, err
	}
	var unk []Unknown
	pruned, err := prune(v, m.ProtoReflect().Descriptor(), "", &unk)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(pruned)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errJSON, err)
	}
	if err := (protojson.UnmarshalOptions{}).Unmarshal(b, m); err != nil {
		return nil, fmt.Errorf("%w: %v", errJSON, err)
	}
	sort.Slice(unk, func(i, j int) bool { return unk[i].Path < unk[j].Path })
	return unk, nil
}

// obj is a JSON object read by parseJSON: its keys in order, each once.
type obj struct {
	keys []string
	vals map[string]any
}

// MarshalJSON writes the object with sorted keys, as encoding/json writes a map.
func (o *obj) MarshalJSON() ([]byte, error) { return json.Marshal(o.vals) }

// parseJSON reads exactly one JSON value, numbers as json.Number and objects as *obj, refusing duplicate keys and
// trailing data.
func parseJSON(raw []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	v, err := parseValue(d, 1)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: data after the value", errJSON)
	}
	return v, nil
}

// MaxDepth is the deepest nesting of objects and arrays NspTerms content may have, the outermost object at depth 1:
// deeper content is not protojson this reader takes (every SDK refuses it at the same depth).
const MaxDepth = 64

func parseValue(d *json.Decoder, depth int) (any, error) {
	t, err := d.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errJSON, err)
	}
	if delim, ok := t.(json.Delim); ok && (delim == '{' || delim == '[') && depth > MaxDepth {
		return nil, fmt.Errorf("%w: nested deeper than %d", errJSON, MaxDepth)
	}
	switch t := t.(type) {
	case json.Delim:
		switch t {
		case '{':
			o := &obj{vals: map[string]any{}}
			for d.More() {
				kt, err := d.Token()
				if err != nil {
					return nil, fmt.Errorf("%w: %v", errJSON, err)
				}
				k := kt.(string)
				if _, dup := o.vals[k]; dup {
					return nil, fmt.Errorf("%w: duplicate key %q", errJSON, k)
				}
				v, err := parseValue(d, depth+1)
				if err != nil {
					return nil, err
				}
				o.keys = append(o.keys, k)
				o.vals[k] = v
			}
			if _, err := d.Token(); err != nil {
				return nil, fmt.Errorf("%w: %v", errJSON, err)
			}
			return o, nil
		case '[':
			a := []any{}
			for d.More() {
				v, err := parseValue(d, depth+1)
				if err != nil {
					return nil, err
				}
				a = append(a, v)
			}
			if _, err := d.Token(); err != nil {
				return nil, fmt.Errorf("%w: %v", errJSON, err)
			}
			return a, nil
		}
		return nil, fmt.Errorf("%w: unexpected %v", errJSON, t)
	default:
		return t, nil
	}
}

// canonicalJSON is v as JSON with sorted keys: the form two unknowns are compared in.
func canonicalJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// prune returns v without what md lacks, appending each removed unknown to unk.
func prune(v any, md protoreflect.MessageDescriptor, path string, unk *[]Unknown) (any, error) {
	o, ok := v.(*obj)
	if !ok {
		if v == nil {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: %s is not an object", errJSON, pathOr(path))
	}
	out := &obj{vals: map[string]any{}}
	for _, k := range o.keys {
		val := o.vals[k]
		p := join(path, k)
		fd := md.Fields().ByName(protoreflect.Name(k))
		if fd == nil || string(fd.Name()) != k {
			*unk = append(*unk, Unknown{Path: p, Value: canonicalJSON(val)})
			continue
		}
		kept, keep, err := pruneField(val, fd, p, unk)
		if err != nil {
			return nil, err
		}
		if keep {
			out.keys = append(out.keys, k)
			out.vals[k] = kept
		}
	}
	return out, nil
}

func pruneField(v any, fd protoreflect.FieldDescriptor, path string, unk *[]Unknown) (any, bool, error) {
	if v == nil {
		return nil, false, nil
	}
	if fd.IsMap() {
		return nil, false, fmt.Errorf("%w: map field %s", errJSON, fd.Name())
	}
	if fd.IsList() {
		a, ok := v.([]any)
		if !ok {
			return nil, false, fmt.Errorf("%w: %s is not a list", errJSON, path)
		}
		out := []any{}
		for i, e := range a {
			ep := path + "[" + elementKey(e, fd, i) + "]"
			kept, keep, err := pruneOne(e, fd, ep, unk)
			if err != nil {
				return nil, false, err
			}
			if keep {
				out = append(out, kept)
			}
		}
		return out, true, nil
	}
	return pruneOne(v, fd, path, unk)
}

// pruneOne prunes a single value of fd: a message is walked, an enum value the descriptor lacks is removed (unset:
// "not supported"), any other scalar is kept for protojson to check.
func pruneOne(v any, fd protoreflect.FieldDescriptor, path string, unk *[]Unknown) (any, bool, error) {
	switch fd.Kind() {
	case protoreflect.MessageKind, protoreflect.GroupKind:
		p, err := prune(v, fd.Message(), path, unk)
		return p, true, err
	case protoreflect.EnumKind:
		values := fd.Enum().Values()
		switch e := v.(type) {
		case string:
			if values.ByName(protoreflect.Name(e)) != nil {
				return v, true, nil
			}
		case json.Number:
			if n, err := strconv.ParseInt(string(e), 10, 32); err == nil && values.ByNumber(protoreflect.EnumNumber(n)) != nil {
				return v, true, nil
			}
		default:
			return nil, false, fmt.Errorf("%w: %s is not an enum value", errJSON, path)
		}
		*unk = append(*unk, Unknown{Path: path, Value: canonicalJSON(v)})
		return nil, false, nil
	default:
		return v, true, nil
	}
}

// elementKey is the path segment of a list element: its key field's value (quoted) when its message has one and
// the element carries it as a string, else its index.
func elementKey(e any, fd protoreflect.FieldDescriptor, i int) string {
	if fd.Kind() == protoreflect.MessageKind {
		if k, ok := listKey[fd.Message().FullName()]; ok {
			if o, ok := e.(*obj); ok {
				if s, ok := o.vals[k].(string); ok {
					return strconv.Quote(s)
				}
			}
		}
	}
	return strconv.Itoa(i)
}

func join(path, k string) string {
	if path == "" {
		return k
	}
	return path + "." + k
}

func pathOr(p string) string {
	if p == "" {
		return "the value"
	}
	return p
}
