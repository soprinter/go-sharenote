package snp09

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"net/url"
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

// ErrOrigin is returned by Origin for a URL with no serializable origin.
var ErrOrigin = errors.New("snp09: URL has no http(s) origin")

// Origin serializes a URL's origin as RFC 6454 §6.2: lowercase scheme and host, the host as an IDNA A-label (UTS #46
// non-transitional with CheckHyphens, CheckBidi, CheckJoiners, UseSTD3ASCIIRules and VerifyDnsLength; NV8 and XV8
// code points refused), the default port omitted — `https://api.example`. A caller passes the URL that returned
// the 402.
func Origin(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return "", ErrOrigin
	}
	scheme := strings.ToLower(u.Scheme)
	var def string
	switch scheme {
	case "https":
		def = "443"
	case "http":
		def = "80"
	default:
		return "", ErrOrigin
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil {
		if strings.Contains(host, ":") {
			host = "[" + strings.ToLower(host) + "]"
		}
	} else {
		if host, err = uts46.ToASCII(host); err != nil {
			return "", ErrOrigin
		}
	}
	if p := u.Port(); p != "" && p != def {
		host += ":" + p
	}
	return scheme + "://" + host, nil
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
