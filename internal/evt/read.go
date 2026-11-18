package evt

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/strictjson"
)

// Malformed is the stable name of an event text Read refuses for any reason but the created_at bound.
const Malformed = "malformed"

// ErrMalformed wraps every Read refusal but the created_at bound: the text is not an event under SNP-01 §Reading
// an event.
var ErrMalformed = errors.New("evt: " + Malformed)

// MaxKind is the largest event kind: NIP-01 kinds are 0…65535.
const MaxKind = 65535

// required and optional are the event keys: no other key, and no key twice, is read.
var required, optional = []string{"pubkey", "created_at", "kind", "tags", "content"}, []string{"id", "sig"}

// Read reads one event (or rumor) from JSON text the way every SNP reader does (SNP-01 §Reading an event):
//   - exactly one JSON object (strictjson: valid UTF-8, one value, each key once, compared exactly, nesting ≤ 64, at
//     most 65 536 values);
//   - its keys only pubkey, created_at, kind, tags, content (each required) and id, sig (optional; "" is read as
//     absent);
//   - created_at and kind integer literals (no sign, fraction, exponent or leading zero), kind at most 65535;
//   - tags an array of arrays of strings (an empty tag [] included), content a string;
//   - pubkey 64 lowercase hex, id 64 and sig 128 lowercase hex when present.
//
// Anything else is ErrMalformed. A text that passes every rule but has created_at above MaxCreatedAt returns the
// event with ErrCreatedAt and CreatedAt saturated at math.MaxUint64 when the literal exceeds it; its id is never
// computed from that value (a reader refuses such an event before it names it).
func Read(text []byte) (nip01.Event, error) {
	v, err := strictjson.Parse(text)
	if err != nil {
		return nip01.Event{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	o, ok := v.(*strictjson.Object)
	if !ok {
		return nip01.Event{}, fmt.Errorf("%w: not an object", ErrMalformed)
	}
	bad := func(format string, args ...any) (nip01.Event, error) {
		return nip01.Event{}, fmt.Errorf("%w: "+format, append([]any{ErrMalformed}, args...)...)
	}
	for _, k := range o.Keys {
		if !contains(required, k) && !contains(optional, k) {
			return bad("key %q", k)
		}
	}
	for _, k := range required {
		if _, has := o.Vals[k]; !has {
			return bad("no %q", k)
		}
	}
	var ev nip01.Event
	if ev.PubKey, ok = o.Vals["pubkey"].(string); !ok || !IsHex64(ev.PubKey) {
		return bad("pubkey")
	}
	if ev.ID, ok = optionalString(o, "id"); !ok || ev.ID != "" && !IsHex64(ev.ID) {
		return bad("id")
	}
	if ev.Sig, ok = optionalString(o, "sig"); !ok || ev.Sig != "" && !IsHex128(ev.Sig) {
		return bad("sig")
	}
	if ev.Content, ok = o.Vals["content"].(string); !ok {
		return bad("content")
	}
	kind, ok := o.Vals["kind"].(json.Number)
	if !ok || !strictjson.IsUint(string(kind)) || len(kind) > 5 {
		return bad("kind")
	}
	k, _ := strconv.Atoi(string(kind))
	if k > MaxKind {
		return bad("kind above %d", MaxKind)
	}
	ev.Kind = k
	tags, ok := o.Vals["tags"].([]any)
	if !ok {
		return bad("tags")
	}
	ev.Tags = make([][]string, len(tags))
	for i, t := range tags {
		elems, ok := t.([]any)
		if !ok {
			return bad("tag %d", i)
		}
		ev.Tags[i] = make([]string, len(elems))
		for j, e := range elems {
			if ev.Tags[i][j], ok = e.(string); !ok {
				return bad("tag %d element %d", i, j)
			}
		}
	}
	at, ok := o.Vals["created_at"].(json.Number)
	if !ok || !strictjson.IsUint(string(at)) {
		return bad("created_at")
	}
	// SNP-01 §Decimals: a literal longer than 2^53 − 1's 16 digits is past the bound; it is never converted (P3F11-1).
	n := uint64(math.MaxUint64)
	if len(at) <= 16 {
		n, _ = strconv.ParseUint(string(at), 10, 64)
	}
	ev.CreatedAt = n
	if n > MaxCreatedAt {
		return ev, ErrCreatedAt
	}
	return ev, nil
}

// ReadCode is Read's outcome as the vectors name it: "" when the text is an event, CreatedAtRange or Malformed.
func ReadCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrCreatedAt):
		return CreatedAtRange
	default:
		return Malformed
	}
}

func optionalString(o *strictjson.Object, k string) (string, bool) {
	v, has := o.Vals[k]
	if !has {
		return "", true
	}
	s, ok := v.(string)
	return s, ok
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
