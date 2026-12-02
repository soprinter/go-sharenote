package snp04

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ohstr/nmilat/nip19"
	"github.com/soprinter/go-sharenote/v2/snp03"
)

// The refusal codes of a guest connection (SNP-04 §Username, §Options), sent to a stratum client as the error of its
// mining.authorize (AuthorizeError).
const (
	CodeBadUsername     = "bad-username"
	CodeBadOption       = "bad-option"
	CodeRigAuth         = "rig-auth"         // a rig name without the server's rig secret, or with another
	CodeNIP05Unresolved = "nip05-unresolved" // a NIP-05 name that does not resolve to a key when the guest connects
	// CodeInternal is a refusal the server cannot name: its own failure, never the guest's username (P3R2-UX-L07).
	CodeInternal = "internal"
)

// WhyNotCritical is rig-auth's why for the rig secret written without "!" (rig=<secret>): the guest fixes the "!",
// not the secret (P3R2-UX-L02).
const WhyNotCritical = "not-critical"

// Why a username is refused: the `why` of bad-username (SNP-04 §Username), checked in this order.
const (
	WhyWorker        = "worker"         // the part after "/" is not 1 to 64 of A-Z a-z 0-9 . _ -, or a second "/"
	WhyLength        = "length"         // <identity> empty or longer than 320 bytes
	WhyWhitespace    = "whitespace"     // <identity> starts or ends with white space (a paste: a trailing newline too)
	WhyForbiddenChar = "forbidden-char" // invalid UTF-8, a control or a bidirectional-formatting character
	WhyKey           = "key"            // looks like a key (npub1… in any case, or 64 hex in any case) but is not row 1
	WhyNIP05Domain   = "nip05-domain"   // row 2 with a domain that is not a DNS name
	WhyScheme        = "scheme"         // a scheme other than ln:, or a ":" outside a scheme (LN: included)
	WhyNIP05Local    = "nip05-local"    // an "@" whose local part is not ASCII a-z 0-9 - _ . (lowercased)
	WhyLnAddress     = "ln-address"     // ln: not followed by a Lightning address
	// WhyNIP05Root: row 4 holding a bare domain — a NIP-05 root name as Nostr clients show `_@example.com` (P3F4-6,
	// P3R4-UX-01): the miner is told to write it `_@example.com`. It is never taken as `_@<domain>`, since a pool's
	// `user.worker` is a DNS name too; checked before pool-username, except for a `<user>` that is a coin address.
	WhyNIP05Root = "nip05-root"
	// WhyPoolUsername: a username of a pool, not of Sharenote — a <user>.<worker> (row 4 with a "."), or a coin
	// address (base58check of 25 bytes, or bech32/bech32m with a valid checksum): the miner is pointed to its npub,
	// NIP-05 name or ln: address (P3F3-8), never to a rig secret it has never heard of.
	WhyPoolUsername = "pool-username"
	WhyRigName      = "rig-name" // row 4 not 1 to 64 of A-Z a-z 0-9 _ -
)

// The texts a UI SHOULD show for two whys (SNP-04 §Username), word for word, so every UI says the same (P3R5-UX-L02).
const (
	HelpPoolUsername = "this is a pool username — use your npub, NIP-05 name or `ln:` Lightning address; the payout goes to that identity"
	HelpNIP05Root    = "a NIP-05 name shown as `example.com` is written `_@example.com`; if this is a pool username, use your npub, NIP-05 name or `ln:` Lightning address"
)

// UsernameError is a refused username: bad-username with its why.
type UsernameError struct{ Why string }

func (e *UsernameError) Error() string { return "snp04: " + CodeBadUsername + ": " + e.Why }

// Is matches ErrBadUsername, and a *UsernameError of the same why (or with none).
func (e *UsernameError) Is(target error) bool {
	if target == ErrBadUsername {
		return true
	}
	t, ok := target.(*UsernameError)
	return ok && (t.Why == "" || t.Why == e.Why)
}

// ErrBadUsername matches every refused username (a *UsernameError names its why).
var ErrBadUsername = errors.New("snp04: " + CodeBadUsername)

// ErrBadOption is a password naming a critical option the server does not know.
var ErrBadOption = errors.New("snp04: " + CodeBadOption)

// ErrRigAuth is a rig name connecting without the server's rig secret, or with another (CheckRig).
var ErrRigAuth = errors.New("snp04: " + CodeRigAuth)

// ErrRigNotCritical is the rig secret written without "!" (rig=<secret>): rig-auth with why not-critical; it
// matches ErrRigAuth.
var ErrRigNotCritical = fmt.Errorf("%w: %s", ErrRigAuth, WhyNotCritical)

// ErrNIP05Unresolved is a NIP-05 name the server could not resolve to a key when the guest connected.
var ErrNIP05Unresolved = errors.New("snp04: " + CodeNIP05Unresolved)

// OptionRig is the option key carrying the server's rig secret, written critical (`!rig=<secret>`): a server that
// takes no rig names refuses it with bad-option.
const OptionRig = "rig"

// StratumUnauthorized is the stratum error code of a refused mining.authorize.
const StratumUnauthorized = 24

// AuthorizeError is the error a server answers a refused mining.authorize with (SNP-04 §Username):
// [24, "<code>" or "<code>: <why>", null]. nil for a nil err.
func AuthorizeError(err error) []any {
	if err == nil {
		return nil
	}
	msg := CodeInternal // an error this package does not name is the server's, never a bad username (P3R2-UX-L07)
	var ue *UsernameError
	switch {
	case errors.As(err, &ue):
		msg = CodeBadUsername + ": " + ue.Why
	case errors.Is(err, ErrBadUsername):
		msg = CodeBadUsername
	case errors.Is(err, ErrBadOption):
		msg = CodeBadOption
	case errors.Is(err, ErrRigNotCritical):
		msg = CodeRigAuth + ": " + WhyNotCritical
	case errors.Is(err, ErrRigAuth):
		msg = CodeRigAuth
	case errors.Is(err, ErrNIP05Unresolved):
		msg = CodeNIP05Unresolved
	}
	return []any{StratumUnauthorized, msg, nil}
}

// CheckRig checks a rig-name connection's options against the server's rig secret (non-empty): exactly the option
// rig, critical, equal to secret in constant time; else ErrRigAuth — ErrRigNotCritical when the only rig option is
// written without "!" (whatever its value: the secret is never compared there, so the answer tells nothing of it).
func CheckRig(opts []Option, secret string) error {
	if secret == "" {
		return ErrRigAuth
	}
	plain := false
	for _, o := range opts {
		if o.Key != OptionRig {
			continue
		}
		if !o.Critical {
			plain = true
			continue
		}
		if subtle.ConstantTimeCompare([]byte(o.Value), []byte(secret)) == 1 {
			return nil
		}
		return ErrRigAuth
	}
	if plain {
		return ErrRigNotCritical
	}
	return ErrRigAuth
}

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
	IdentityRig                               // a rig name of the issuer's own rigs, only with its rig secret (CheckRig)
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

// MaxRigName is the longest rig name (row 4), in bytes.
const MaxRigName = 64

// ParseUsername parses a guest username (SNP-04 §Username): `<identity>[/<worker>]`, split at the first "/". The
// identity is matched in the spec's order: an npub or 64 lowercase hex that is a valid x-only key; anything else that
// looks like a key (npub1… or 64 hex, in any case) is refused (key); `<local>@<domain>` whose local part, lowercased,
// is of a-z 0-9 - _ . — always a NIP-05 name; a scheme `^[a-z][a-z0-9-]{0,15}:` — ln:<name>@<domain> is a Lightning
// address, ASCII-lowercased; any other scheme is refused; a pool's username — <user>.<worker>, or a coin address — is
// refused (pool-username); else a rig name of 1 to 64 of A-Z a-z 0-9 _ -. A refusal is a *UsernameError
// (errors.Is ErrBadUsername) naming the first rule broken (Why*).
func ParseUsername(s string) (Username, error) {
	bad := func(why string) (Username, error) { return Username{}, &UsernameError{Why: why} }
	id, worker, hasWorker := strings.Cut(s, "/")
	switch {
	case hasWorker && (strings.Contains(worker, "/") || !isWorker(worker)):
		return bad(WhyWorker)
	case id == "" || len(id) > MaxIdentity:
		return bad(WhyLength)
	}
	// P3R2-UX-L01: leading or trailing White_Space (a pasted newline or tab included) before forbidden-char.
	if first, _ := utf8.DecodeRuneInString(id); unicode.Is(unicode.White_Space, first) {
		return bad(WhyWhitespace)
	}
	if last, _ := utf8.DecodeLastRuneInString(id); unicode.Is(unicode.White_Space, last) {
		return bad(WhyWhitespace)
	}
	if !utf8.ValidString(id) || hasForbidden(id) {
		return bad(WhyForbiddenChar)
	}
	u := Username{Worker: worker}
	if k, ok := parseKey(id); ok {
		u.Kind, u.Key = IdentityKey, k
		return u, nil
	}
	if looksLikeKey(id) {
		return bad(WhyKey)
	}
	if local, domain, ok := strings.Cut(id, "@"); ok && isNIP05Local(asciiLower(local)) {
		if !snp03.IsDomain(asciiLower(domain)) {
			return bad(WhyNIP05Domain)
		}
		u.Kind, u.Name = IdentityNIP05, asciiLower(local)+"@"+asciiLower(domain)
		return u, nil
	}
	if m := schemeRE.FindString(id); m != "" {
		if m != SchemeLightning+":" {
			return bad(WhyScheme)
		}
		addr := asciiLower(id[len(m):])
		if !snp03.IsLightningAddress(addr) {
			return bad(WhyLnAddress)
		}
		u.Kind, u.Name = IdentityLightning, addr
		return u, nil
	}
	switch {
	case strings.Contains(id, ":"):
		return bad(WhyScheme)
	case strings.Contains(id, "@"):
		return bad(WhyNIP05Local)
	case looksLikeNIP05Root(id):
		return bad(WhyNIP05Root)
	case looksLikePoolUsername(id):
		return bad(WhyPoolUsername)
	case len(id) > MaxRigName || !isRigName(id):
		return bad(WhyRigName)
	}
	u.Kind, u.Name = IdentityRig, id
	return u, nil
}

// looksLikeNIP05Root reports a row-4 identity that, ASCII-lowercased, is a DNS name (snp03.IsDomain: no IP address)
// and whose part before the first "." is not a coin address: the bare domain a Nostr client shows for `_@<domain>`
// (SNP-04 §Username, nip05-root). A `<user>.<worker>` whose `<user>` is a coin address stays pool-username.
func looksLikeNIP05Root(s string) bool {
	user, _, _ := strings.Cut(s, ".")
	return snp03.IsDomain(asciiLower(s)) && !isBase58Address(user) && !isBech32(user)
}

// looksLikeKey reports an identity a miner meant as a key: npub1… in any ASCII case, or 64 hex digits in any case.
func looksLikeKey(s string) bool {
	if strings.HasPrefix(asciiLower(s), "npub1") {
		return true
	}
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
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
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

// isRigName reports row 4's alphabet: 1 to 64 of A-Z a-z 0-9 _ - (no "." — that is a pool's user.worker).
func isRigName(s string) bool {
	return len(s) <= MaxRigName && isWorker(s) && !strings.Contains(s, ".")
}

func isWorker(s string) bool {
	if len(s) == 0 || len(s) > MaxWorker {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '.' && c != '_' && c != '-' {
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
