package snp03

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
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

// DialControl is a net.Dialer Control function for a payer's LNURL and Lightning-address lookups: it refuses every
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
