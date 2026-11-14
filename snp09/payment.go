package snp09

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"

	"github.com/soprinter/go-sharenote/v2/internal/uts46"
)

// BindingSize is the size of a payment note's binding: SHA-256(origin) then the epoch.
const BindingSize = 36

// Binding returns SHA-256(origin) ‖ epoch (4 bytes, big-endian): the binding of a note paying origin in epoch.
func Binding(origin string, epoch uint32) [BindingSize]byte {
	var b [BindingSize]byte
	h := sha256.Sum256([]byte(origin))
	copy(b[:32], h[:])
	binary.BigEndian.PutUint32(b[32:], epoch)
	return b
}

// ErrOrigin is returned by Origin for a URL that is not payable.
var ErrOrigin = errors.New("snp09: URL is not payable: not https with a domain-name host")

// Origin serializes the origin of a payable URL as RFC 6454 §6.2 — lowercase scheme and host, default port omitted:
// `https://api.example`. A caller passes the URL that returned the 402.
//
// The URL is parsed by RFC 3986 (not WHATWG): scheme https and an authority whose host is a domain name. Refused, as
// not payable: another scheme or no authority; whitespace, a control character or a backslash anywhere; user
// information; an IP literal — bracketed (IPv6, IPvFuture) or a host whose last label is a number (decimal, or hex
// after 0x), as 127.0.0.1, 127.1, 0x7f.1 and 2130706433 are; percent-encoding in the host; a port that is not a
// decimal number up to 65535. The host becomes an IDNA A-label by UTS #46 non-transitional processing with
// CheckHyphens, CheckBidi, CheckJoiners, UseSTD3ASCIIRules and VerifyDnsLength on the Unicode 15.0 tables, with
// IDNA2008 validity (NV8 and XV8 refused, CONTEXTO not applied); a trailing root dot is refused.
func Origin(rawURL string) (string, error) {
	if strings.ContainsFunc(rawURL, unpayableRune) {
		return "", ErrOrigin
	}
	scheme, rest, ok := strings.Cut(rawURL, ":")
	if !ok || len(scheme) != 5 || strings.ToLower(scheme) != "https" { // ASCII only: no Unicode case folding (ſ, K)
		return "", ErrOrigin
	}
	rest, ok = strings.CutPrefix(rest, "//")
	if !ok {
		return "", ErrOrigin
	}
	authority := rest
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		authority = rest[:i]
	}
	host, port := authority, ""
	if i := strings.LastIndexByte(authority, ':'); i >= 0 {
		host, port = authority[:i], authority[i+1:]
	}
	if host == "" || strings.ContainsAny(host, "@[]%:") {
		return "", ErrOrigin
	}
	a, err := uts46.ToASCII(host)
	if err != nil || endsInNumber(a) {
		return "", ErrOrigin
	}
	origin := "https://" + a
	if port != "" {
		n, err := strconv.ParseUint(port, 10, 16) // digits only (RFC 3986 port), at most 65535
		if err != nil {
			return "", ErrOrigin
		}
		if n != 443 {
			origin += ":" + strconv.FormatUint(n, 10)
		}
	}
	return origin, nil
}

// unpayableRune reports whether r may not occur anywhere in a payable URL: a backslash, a C0 or C1 control, DEL, or
// a Unicode White_Space character.
func unpayableRune(r rune) bool {
	switch {
	case r <= ' ', r >= 0x7f && r <= 0xa0, r == '\\', r == 0x1680, r >= 0x2000 && r <= 0x200a,
		r == 0x2028, r == 0x2029, r == 0x202f, r == 0x205f, r == 0x3000:
		return true
	}
	return false
}

// endsInNumber reports whether the last label of an A-label host is a number — all decimal digits, or 0x followed
// by hex digits: such a host is an IPv4 address to URL parsers, not a domain name.
func endsInNumber(host string) bool {
	last := host[strings.LastIndexByte(host, '.')+1:]
	if h, ok := strings.CutPrefix(last, "0x"); ok {
		return strings.Trim(h, "0123456789abcdef") == ""
	}
	return strings.Trim(last, "0123456789") == ""
}

// ParsePayment splits Sharenote header values — lines combined as one list — into the records' hex strings,
// trimming whitespace and skipping empty elements. The strings are checked by the service checks.
func ParsePayment(lines ...string) []string { return splitList(strings.Join(lines, ",")) }

// FormatPayment returns the Sharenote header value for records, lowercase hex separated by ','.
func FormatPayment(records [][]byte) string {
	parts := make([]string, len(records))
	for i, r := range records {
		parts[i] = hex.EncodeToString(r)
	}
	return strings.Join(parts, ",")
}
