package snp04

import (
	"errors"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ohstr/nmilat/nip19"
	"github.com/soprinter/go-sharenote/v3/snp03"
)

// The refusal codes of a guest connection (SNP-04 §Username, §Options).
const (
	CodeBadUsername = "bad-username"
	CodeBadOption   = "bad-option"
)

// ErrBadUsername is a username breaking a rule of SNP-04 §Username, or naming an unknown scheme.
var ErrBadUsername = errors.New("snp04: " + CodeBadUsername)

// ErrBadOption is a password naming a critical option the server does not know.
var ErrBadOption = errors.New("snp04: " + CodeBadOption)

// MaxIdentity is the longest <identity> of a username, in bytes.
const MaxIdentity = 320

// MaxWorker is the longest <worker> of a username, in bytes.
const MaxWorker = 64

// SchemeLightning is the one scheme SNP-04 defines: ln:<name>@<domain>, a LUD-16 Lightning address.
const SchemeLightning = "ln"

// IdentityKind is what a username's <identity> names.
type IdentityKind int

// The identity kinds, in the order SNP-04 §Username parses them.
const (
	IdentityKey       IdentityKind = iota + 1 // an x-only key, from npub1… or 64 lowercase hex
	IdentityNIP05                             // a NIP-05 name, resolved when the guest connects
	IdentityLightning                         // ln:<name>@<domain>: a Lightning address, no key
	IdentityRig                               // a worker name of the issuer's own rigs, only with the server's password
)

// Username is a parsed guest username `<identity>[/<worker>]`.
type Username struct {
	Kind IdentityKind
	// Key is the x-only key in 64 lowercase hex (IdentityKey).
	Key string
	// Name is the NIP-05 name with its local part lowercased (IdentityNIP05), the Lightning address
	// (IdentityLightning), or the rig worker name (IdentityRig).
	Name string
	// Worker is the part after "/", "" when absent.
	Worker string
}

var schemeRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,15}:`)

// ParseUsername parses a guest username (SNP-04 §Username) in the spec's order: an npub or 64 lowercase hex that is
// a valid x-only key; else `<local>@<domain>` whose local part, lowercased, is of a-z 0-9 - _ . — always a NIP-05
// name; else a scheme `^[a-z][a-z0-9-]{0,15}:` — ln:<name>@<domain> is a Lightning address, any other scheme is
// refused; else a rig worker name, which contains no ':' or '@'. "/" separates at most one <worker> of 1 to 64 of
// A-Z a-z 0-9 . _ -; <identity> is 1 to 320 bytes of valid UTF-8 with no control or bidirectional-formatting
// character. Any rule broken is ErrBadUsername.
func ParseUsername(s string) (Username, error) {
	id, worker, hasWorker := strings.Cut(s, "/")
	if hasWorker && (strings.Contains(worker, "/") || !isWorker(worker)) {
		return Username{}, ErrBadUsername
	}
	if id == "" || len(id) > MaxIdentity || !utf8.ValidString(id) || hasForbidden(id) {
		return Username{}, ErrBadUsername
	}
	u := Username{Worker: worker}
	if k, ok := parseKey(id); ok {
		u.Kind, u.Key = IdentityKey, k
		return u, nil
	}
	if local, domain, ok := strings.Cut(id, "@"); ok && isNIP05Local(asciiLower(local)) {
		if !snp03.IsDomain(asciiLower(domain)) {
			return Username{}, ErrBadUsername
		}
		u.Kind, u.Name = IdentityNIP05, asciiLower(local)+"@"+asciiLower(domain)
		return u, nil
	}
	if m := schemeRE.FindString(id); m != "" {
		if m != SchemeLightning+":" || !snp03.IsLightningAddress(id[len(m):]) {
			return Username{}, ErrBadUsername
		}
		u.Kind, u.Name = IdentityLightning, id[len(m):]
		return u, nil
	}
	if strings.ContainsAny(id, ":@") {
		return Username{}, ErrBadUsername
	}
	u.Kind, u.Name = IdentityRig, id
	return u, nil
}

// parseKey reads an npub (NIP-19) or 64 lowercase hex, either a valid x-only key.
func parseKey(s string) (string, bool) {
	if strings.TrimSpace(s) != s {
		return "", false
	}
	if strings.HasPrefix(s, "npub1") {
		k, err := nip19.ParsePublicKey(s)
		return k, err == nil
	}
	if len(s) == 64 && asciiLower(s) == s {
		k, err := nip19.ParsePublicKey(s)
		return k, err == nil
	}
	return "", false
}

func isNIP05Local(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func isWorker(s string) bool {
	if len(s) == 0 || len(s) > MaxWorker {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// hasForbidden reports a control character (Unicode Cc) or a bidirectional-formatting character (the embeddings,
// overrides, isolates and marks: U+061C, U+200E, U+200F, U+202A–U+202E, U+2066–U+2069).
func hasForbidden(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || r == 0x061C || r == 0x200E || r == 0x200F || (r >= 0x202A && r <= 0x202E) ||
			(r >= 0x2066 && r <= 0x2069) {
			return true
		}
	}
	return false
}

// Option is one `key=value` item of a guest's password field.
type Option struct {
	Key      string // without the leading "!"
	Value    string
	Critical bool
}

// ParseOptions reads a guest's password field (SNP-04 §Options): a comma-separated list of key=value items, split
// at the first '='; an item that is not key=value with a non-empty key (such as the customary "x") is ignored. A key
// starting with '!' is critical: one naming a key not in known is ErrBadOption; other unknown keys are ignored. It
// returns the items whose key is known, in order.
func ParseOptions(password string, known ...string) ([]Option, error) {
	var out []Option
	for _, item := range strings.Split(password, ",") {
		k, v, ok := strings.Cut(item, "=")
		if !ok {
			continue
		}
		o := Option{Key: k, Value: v}
		if strings.HasPrefix(k, "!") {
			o.Key, o.Critical = k[1:], true
		}
		if o.Key == "" {
			continue
		}
		isKnown := false
		for _, kn := range known {
			isKnown = isKnown || kn == o.Key
		}
		switch {
		case isKnown:
			out = append(out, o)
		case o.Critical:
			return nil, ErrBadOption
		}
	}
	return out, nil
}

// asciiLower lowers A-Z only: no Unicode case folding, so the Kelvin sign U+212A never becomes "k" and a non-ASCII
// local part never matches the NIP-05 row (every SDK lowers the same bytes).
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}
