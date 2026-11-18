package snp08

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/snp01"
)

// The SNP-08 rumor kinds.
const (
	KindAsk    = 1728
	KindStatus = 1729
	KindReport = 1730
)

// Ask is one version of an ask: a parsed kind:1728 rumor. Optional tags absent from the rumor are zero: G and
// Identity "", Want and Z nil, Relays empty, Priority 0.
type Ask struct {
	Owner      string // the rumor's pubkey
	ID         string // the rumor id (NIP-01 hash), which orders versions with CreatedAt
	CreatedAt  int64
	D          string
	Expiration int64
	Binding    []byte
	Relays     []string
	Want       *snp01.ZBit
	Z          *snp01.ZBit
	G          string
	Identity   string
	Priority   int64
}

// MaxExpiration is the largest valid expiration, of an ask or a report request: 2^53 - 1, which every common integer
// type holds exactly (SNP-08 §Expiration).
const MaxExpiration = 1<<53 - 1

// ParseExpiration reads an expiration tag value: unix seconds as a decimal without leading zeros, at most
// MaxExpiration.
func ParseExpiration(v string) (int64, bool) {
	n, ok := evt.ParseDecimal(v)
	if !ok || n > MaxExpiration {
		return 0, false
	}
	return int64(n), true
}

// ErrInvalidTag is wrapped by every ParseAsk failure: the rig refuses such an ask with reason invalid-tag.
var ErrInvalidTag = errors.New("snp08: invalid-tag")

// ErrKind is returned for a rumor of another kind.
var ErrKind = errors.New("snp08: wrong rumor kind")

// ErrCreatedAt is a rumor whose created_at is above 2^53 − 1 (created-at-range): not a valid rumor of any kind.
var ErrCreatedAt = evt.ErrCreatedAt

// ParseAsk reads a kind:1728 rumor. Every tag of the table must be well-formed: d 64 lowercase hex, expiration a
// valid expiration (ParseExpiration), b lowercase hex, each relay a wss URL, want and z canonical Z-bits, g a lowercase ASCII id, identity a
// valid x-only key, priority a number (a decimal without sign or leading zeros, at most 2^53 − 1; b at most 65535
// bytes, empty for unbound notes); d, expiration and b are required and each tag but relay appears at most
// once. The rumor's id is computed, not read. A rumor whose created_at is above 2^53 − 1 returns ErrCreatedAt before
// any tag is read, with Owner and CreatedAt set and no ID: SNP-01 computes no id over such a created_at, so the
// created-at-range refusal names no rumor (SNP-08 §Transport).
func ParseAsk(r *nip01.Event) (Ask, error) {
	if r.Kind != KindAsk {
		return Ask{}, ErrKind
	}
	a := Ask{Owner: r.PubKey, CreatedAt: int64(min(r.CreatedAt, 1<<63-1))}
	if evt.CheckCreatedAt(r) != nil {
		return a, ErrCreatedAt // no id: the refusal names the ask by d only (created-at-range)
	}
	a.ID = evt.ID(r)
	bad := func(format string, args ...any) (Ask, error) {
		return a, fmt.Errorf("%w: "+format, append([]any{ErrInvalidTag}, args...)...)
	}
	seen := map[string]bool{}
	for _, t := range r.Tags {
		if len(t) == 0 {
			continue
		}
		name := t[0]
		switch name {
		case "d", "expiration", "b", "want", "z", "g", "identity", "priority":
			if seen[name] {
				return bad("%s repeated", name)
			}
			seen[name] = true
		case "relay":
		default:
			continue // tags not listed do not matter
		}
		if len(t) < 2 {
			return bad("%s has no value", name)
		}
		v := t[1]
		switch name {
		case "d":
			if !evt.IsHex64(v) {
				return bad("d is not 64 lowercase hex")
			}
			a.D = v
		case "expiration":
			n, ok := ParseExpiration(v)
			if !ok {
				return bad("expiration is not a decimal of at most 2^53 - 1")
			}
			a.Expiration = n
		case "b":
			if !evt.IsLowerHex(v) || len(v) > 2*snp01.MaxField {
				return bad("b is not lowercase hex of at most 65535 bytes")
			}
			a.Binding, _ = hex.DecodeString(v)
		case "relay":
			if !evt.IsWSS(v) {
				return bad("relay %q is not a wss URL", v)
			}
			a.Relays = append(a.Relays, v)
		case "want", "z":
			z, err := snp01.ParseZBit(v)
			if err != nil {
				return bad("%s is not a Z-bit", name)
			}
			if name == "want" {
				a.Want = &z
			} else {
				a.Z = &z
			}
		case "g":
			if v == "" || !snp01.ValidAlgorithmID(v) {
				return bad("g is not an algorithm id")
			}
			a.G = v
		case "identity":
			if !evt.IsHex64(v) {
				return bad("identity is not 64 lowercase hex")
			}
			k, _ := hex.DecodeString(v)
			if !snp01.ValidIdentity(k) {
				return bad("identity is not an x-only key")
			}
			a.Identity = v
		case "priority":
			p, ok := evt.ParseNumber(v)
			if !ok {
				return bad("priority is not a number: a decimal without sign or leading zeros, at most 2^53 - 1")
			}
			a.Priority = int64(p)
		}
	}
	for _, req := range []string{"d", "expiration", "b"} {
		if !seen[req] {
			return bad("%s missing", req)
		}
	}
	return a, nil
}

// Rumor returns the kind:1728 rumor of a (Owner, CreatedAt and the tags; ID is set to the rumor's hash).
func (a Ask) Rumor() nip01.Event {
	r := nip01.Event{PubKey: a.Owner, CreatedAt: uint64(a.CreatedAt), Kind: KindAsk, Content: "",
		Tags: [][]string{{"d", a.D}, {"expiration", strconv.FormatInt(a.Expiration, 10)}, {"b", hex.EncodeToString(a.Binding)}}}
	for _, rl := range a.Relays {
		r.Tags = append(r.Tags, []string{"relay", rl})
	}
	if a.Want != nil {
		r.Tags = append(r.Tags, []string{"want", a.Want.String()})
	}
	if a.Z != nil {
		r.Tags = append(r.Tags, []string{"z", a.Z.String()})
	}
	if a.G != "" {
		r.Tags = append(r.Tags, []string{"g", a.G})
	}
	if a.Identity != "" {
		r.Tags = append(r.Tags, []string{"identity", a.Identity})
	}
	if a.Priority != 0 {
		r.Tags = append(r.Tags, []string{"priority", strconv.FormatInt(a.Priority, 10)})
	}
	r.ID = evt.ID(&r)
	return r
}

// Newer reports whether version a is applied over version b: a later created_at, ties to the larger rumor id.
func (a Ask) Newer(b Ask) bool {
	if a.CreatedAt != b.CreatedAt {
		return a.CreatedAt > b.CreatedAt
	}
	return a.ID > b.ID
}
