// Package hostrule holds SNP-03 §NSP's host rule — the one spelling of a host every SDK reads alike — and the URL
// forms built on it: an endpoint (https), a relay (wss, P3F4-11), a stratum server (P3F4-11) and the https URL inside
// an LNURL (P3F5-10).
package hostrule

import (
	"net/netip"
	"strings"
)

// Authority reports whether s is host[:port] under the host rule: a lowercase LDH DNS name — labels of 1 to 63 of
// a-z 0-9 -, not starting or ending with -, joined by single dots, at most 253 in all (A-labels only: an xn-- label is
// checked as LDH only), no trailing dot — whose last label, when all digits or 0x and hex digits, makes it an IPv4
// address that must be a dotted quad (four decimal octets 0–255, no leading zero); or a bracketed IPv6 address in its
// RFC 5952 canonical text (lowercase hex, the longest zero run compressed, no zone, no embedded IPv4). The port is 1 to
// 65535 in decimal without sign or leading zero, required when needPort. Nothing else: no user info, percent-escape,
// backslash, whitespace, control or non-ASCII character.
func Authority(s string, needPort bool) bool {
	host, port, hasPort := s, "", false
	if strings.HasPrefix(s, "[") {
		i := strings.IndexByte(s, ']')
		if i < 0 {
			return false
		}
		host, rest := s[1:i], s[i+1:]
		if rest != "" {
			if rest[0] != ':' {
				return false
			}
			port, hasPort = rest[1:], true
		}
		if !isCanonicalIPv6(host) {
			return false
		}
	} else {
		if i := strings.IndexByte(s, ':'); i >= 0 {
			host, port, hasPort = s[:i], s[i+1:], true
		}
		if !isLDHName(host) || EndsInNumber(host) && !isDottedQuad(host) {
			return false
		}
	}
	if needPort && !hasPort {
		return false
	}
	return !hasPort || IsPort(port)
}

// URL reports whether s is scheme "://" Authority, then nothing, a path ("/" and path characters) or, with query, a
// path and a "?" query. Path and query characters are a-z A-Z 0-9 and - . _ ~ ! $ & ' ( ) * + , ; = : @ /, and "%"
// followed by two hex digits; the query also "?". No fragment, backslash, space, control or non-ASCII character.
func URL(s, scheme string, needPort, query bool) bool {
	rest, ok := strings.CutPrefix(s, scheme+"://")
	if !ok {
		return false
	}
	end := strings.IndexAny(rest, "/?")
	if end < 0 {
		end = len(rest)
	}
	if !Authority(rest[:end], needPort) {
		return false
	}
	tail := rest[end:]
	path, q, hasQ := strings.Cut(tail, "?")
	if hasQ && !query {
		return false
	}
	return pathChars(path, false) && (!hasQ || pathChars(q, true))
}

func pathChars(s string, query bool) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("-._~!$&'()*+,;=:@/", c) >= 0:
		case c == '?' && query:
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			i += 2
		default:
			return false
		}
	}
	return true
}

func isHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }

// EndsInNumber reports a host whose last label is all digits, or 0x and hex digits — one a WHATWG URL parser
// (browsers, Node) and inet_aton (Python) read as an IPv4 address in one of its shorthand forms (P3R3-PAR-03).
func EndsInNumber(h string) bool {
	l := h[strings.LastIndexByte(h, '.')+1:]
	if rest, ok := strings.CutPrefix(l, "0x"); ok {
		return strings.Trim(rest, "0123456789abcdef") == ""
	}
	return strings.Trim(l, "0123456789") == ""
}

// isDottedQuad: four decimal octets 0–255 joined by dots, none with a leading zero — the one IPv4 spelling every
// stack reads as the same address.
func isDottedQuad(h string) bool {
	parts := strings.Split(h, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 3 || len(p) > 1 && p[0] == '0' || strings.Trim(p, "0123456789") != "" {
			return false
		}
		n := 0
		for i := 0; i < len(p); i++ {
			n = n*10 + int(p[i]-'0')
		}
		if n > 255 {
			return false
		}
	}
	return true
}

// isLDHName: a lowercase LDH DNS name of A-labels, at most 253 bytes.
func isLDHName(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			if c := l[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

// isCanonicalIPv6: an IPv6 address written exactly as RFC 5952 writes it, without zone or embedded IPv4.
func isCanonicalIPv6(h string) bool {
	for i := 0; i < len(h); i++ {
		if c := h[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') && c != ':' {
			return false
		}
	}
	a, err := netip.ParseAddr(h)
	return err == nil && a.Is6() && !a.Is4In6() && a.Zone() == "" && a.String() == h
}

// IsPort reports a port: 1 to 65535 in decimal, no sign or leading zero.
func IsPort(p string) bool {
	if p == "" || len(p) > 5 || p[0] == '0' {
		return false
	}
	n := 0
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
		n = n*10 + int(p[i]-'0')
	}
	return n <= 65535
}
