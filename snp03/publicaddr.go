package snp03

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

// nonPublic are the IPv4 ranges a payer never dials besides those netip names (loopback, private, link-local,
// multicast, unspecified): "this network", CGNAT shared space, IETF protocol assignments, benchmarking, and the
// reserved block with the broadcast address.
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// IPv6 prefixes that embed an IPv4 address (judged by it) or reach one by a relay the payer does not control.
var (
	nat64     = netip.MustParsePrefix("64:ff9b::/96")
	nat64Ldp  = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFour = netip.MustParsePrefix("2002::/16")
	teredo    = netip.MustParsePrefix("2001::/32")
	siteLocal = netip.MustParsePrefix("fec0::/10")
)

// PublicAddr reports whether a payer may dial ip for a Pay destination (SNP-03 §Pay, P3F6-2): never loopback,
// unspecified, private (RFC 1918, fc00::/7), link-local (169.254.0.0/16 — cloud metadata — and fe80::/10), multicast,
// 0.0.0.0/8, CGNAT 100.64.0.0/10, 192.0.0.0/24, 198.18.0.0/15 or 240.0.0.0/4 (the broadcast address included), nor
// an IPv6 address that maps, embeds or tunnels to one (::ffff:0:0/96 and IPv4-compatible, NAT64 64:ff9b::/96 judged
// by the address it embeds; 64:ff9b:1::/48, 6to4 2002::/16, Teredo 2001::/32 and site-local fec0::/10 never). The
// check is on the address a name resolved to, at the time of dialling (DialControl), so a public name resolving to an
// internal address — at once or after the grammar was checked — is never reached.
func PublicAddr(ip netip.Addr) bool {
	ip = ip.WithZone("")
	if !ip.IsValid() {
		return false
	}
	if ip.Is4In6() {
		ip = ip.Unmap()
	}
	if ip.Is6() {
		b := ip.As16()
		switch {
		case nat64.Contains(ip):
			return PublicAddr(netip.AddrFrom4([4]byte(b[12:])))
		case nat64Ldp.Contains(ip), sixToFour.Contains(ip), teredo.Contains(ip), siteLocal.Contains(ip):
			return false
		case b == [16]byte{} || [12]byte(b[:12]) == [12]byte{}: // :: and the deprecated IPv4-compatible ::a.b.c.d
			return false
		}
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return false
	}
	for _, p := range nonPublic {
		if ip.Is4() && p.Contains(ip) {
			return false
		}
	}
	return true
}

// ErrNotPublic is a dial a payer refuses: the address is not one PublicAddr allows.
var ErrNotPublic = errors.New("snp03: a payer dials only public addresses")

// DialControl is a net.Dialer Control function for every connection of a payout (PayerClient): it refuses every
// connection to an address PublicAddr refuses, after DNS resolution, so DNS rebinding cannot turn a checked name into
// an internal address (net.Dialer{Control: snp03.DialControl}).
func DialControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return ErrNotPublic
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !PublicAddr(ip) {
		return ErrNotPublic
	}
	return nil
}

// MaxPayerRedirects is the most redirects a payer follows on one connection of a payout (SNP-03 §Pay): the 5th is
// followed, the 6th refused.
const MaxPayerRedirects = 5

// ErrPayerRedirect is a redirect a payer does not follow: to another scheme than https, or past MaxPayerRedirects.
var ErrPayerRedirect = errors.New("snp03: a payer follows a redirect only to https, at most 5 times")

// CheckPayerRedirect is the http.Client CheckRedirect of a payer (SNP-03 §Pay, P3F7-2): a redirect is followed only to
// an https URL, at most MaxPayerRedirects times (via holds the requests made so far, the first one included, so
// len(via) is the number of this redirect); the address it leads to is checked at dialling like every other
// (DialControl).
func CheckPayerRedirect(req *http.Request, via []*http.Request) error {
	if req.URL == nil || req.URL.Scheme != "https" || len(via) > MaxPayerRedirects {
		return ErrPayerRedirect
	}
	return nil
}

// MaxPayerAnswer is the most body bytes a payer reads of one answer of a payout's connection — the lookup's, the
// callback's (SNP-03 §Pay, P3F9-6): 64 KiB, as the JS and Python payers. An answer of exactly MaxPayerAnswer bytes is
// read; one byte more, or a Content-Length above it, holds the payout (ErrPayerAnswer).
const MaxPayerAnswer = 64 << 10

// ErrPayerAnswer is an answer a payer does not read: its body is longer than MaxPayerAnswer.
var ErrPayerAnswer = fmt.Errorf("snp03: a payer reads at most %d bytes of an answer", MaxPayerAnswer)

// ErrPayerScheme is a request a payer does not make: to another scheme than https (the first request included, as
// every redirect, CheckPayerRedirect).
var ErrPayerScheme = errors.New("snp03: a payer calls only https URLs")

// PayerRead reads resp's whole body within MaxPayerAnswer and closes it (SNP-03 §Pay, P3F9-6): ErrPayerAnswer when a
// declared Content-Length or the body itself is longer. A payer reads every answer of a payout with it.
func PayerRead(resp *http.Response) ([]byte, error) {
	defer func() { _ = resp.Body.Close() }()
	if resp.ContentLength > MaxPayerAnswer {
		return nil, ErrPayerAnswer
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxPayerAnswer+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxPayerAnswer {
		return nil, ErrPayerAnswer
	}
	return b, nil
}

// payerTransport makes a payer's requests (PayerClient): https only, the first request included, and every answer's
// body capped at MaxPayerAnswer, so a caller reading it whole (io.ReadAll) gets ErrPayerAnswer, never more bytes.
type payerTransport struct{ base *http.Transport }

func (t payerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL == nil || req.URL.Scheme != "https" {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, ErrPayerScheme
	}
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.ContentLength > MaxPayerAnswer {
		_ = resp.Body.Close()
		return nil, ErrPayerAnswer
	}
	resp.Body = &cappedBody{rc: resp.Body, left: MaxPayerAnswer}
	return resp, nil
}

// cappedBody reads at most left bytes of rc and fails with ErrPayerAnswer when rc holds more.
type cappedBody struct {
	rc   io.ReadCloser
	left int64
}

func (c *cappedBody) Read(p []byte) (int, error) {
	if c.left < 0 {
		return 0, ErrPayerAnswer
	}
	if int64(len(p)) > c.left+1 {
		p = p[:c.left+1]
	}
	n, err := c.rc.Read(p)
	c.left -= int64(n)
	if c.left < 0 {
		return n + int(c.left), ErrPayerAnswer
	}
	return n, err
}

func (c *cappedBody) Close() error { return c.rc.Close() }

// PayerClient is the dial guard a payer makes every connection of a payout with (SNP-03 §Pay, SNP-05 §Zaps,
// P3F7-2, P3F9-6): the destination's lookup (the LNURL or Lightning-address URL), the LNURL-pay callback and every
// redirect. It calls only https URLs (ErrPayerScheme), dials only public addresses, checked after resolution
// (DialControl), never through a proxy (which would dial for it), follows a redirect only to https
// (CheckPayerRedirect), and reads at most MaxPayerAnswer bytes of an answer (ErrPayerAnswer; read it with PayerRead).
// The whole fetch, redirects and body included, is bounded by timeout. A connection it refuses fails, and the payout
// is held.
func PayerClient(timeout time.Duration) *http.Client {
	d := &net.Dialer{Timeout: timeout, Control: DialControl}
	return &http.Client{
		Timeout:       timeout,
		CheckRedirect: CheckPayerRedirect,
		Transport: payerTransport{base: &http.Transport{
			Proxy:               nil,
			DialContext:         d.DialContext,
			TLSHandshakeTimeout: timeout,
			ForceAttemptHTTP2:   true,
		}},
	}
}
