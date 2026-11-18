package snp03

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

// P3F6-2 (P3R6-ATT-02): a payer dials only public addresses: every internal range, in every IPv6 spelling of it, is
// refused; ordinary public addresses pass.
func TestPublicAddr(t *testing.T) {
	for _, a := range []string{"127.0.0.1", "127.255.255.254", "::1", "0.0.0.0", "::", "10.0.0.1", "172.16.0.1", "172.31.255.255",
		"192.168.1.1", "169.254.169.254", "fe80::1", "fe80::1%eth0", "fc00::1", "fd12:3456::1", "100.64.0.1", "100.127.255.255",
		"224.0.0.1", "239.255.255.250", "ff02::1", "ff01::1", "255.255.255.255", "240.0.0.1", "0.1.2.3", "192.0.0.8", "198.18.0.1",
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::127.0.0.1", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::1", "2002:7f00:1::",
		"2001:0:4136:e378:8000:63bf:3fff:fdd2", "fec0::1"} {
		if PublicAddr(netip.MustParseAddr(a)) {
			t.Errorf("%s: public", a)
		}
	}
	for _, a := range []string{"1.1.1.1", "8.8.8.8", "93.184.216.34", "100.63.255.255", "100.128.0.0", "172.15.255.255", "172.32.0.0",
		"192.0.2.1", "2606:4700:4700::1111", "2001:db8::1", "::ffff:8.8.8.8", "64:ff9b::808:808", "2001:4860::1"} {
		if !PublicAddr(netip.MustParseAddr(a)) {
			t.Errorf("%s: not public", a)
		}
	}
	if PublicAddr(netip.Addr{}) {
		t.Error("the zero Addr")
	}
}

// DialControl refuses a dial to an internal address after resolution: a connection to a listener on 127.0.0.1 never
// opens.
func TestDialControl(t *testing.T) {
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = ln.Close() }()
	d := net.Dialer{Control: DialControl, Timeout: time.Second}
	c, err := d.DialContext(context.Background(), "tcp", ln.Addr().String())
	if err == nil {
		_ = c.Close()
		t.Fatal("dialled 127.0.0.1")
	}
	if !errors.Is(err, ErrNotPublic) {
		t.Fatal(err)
	}
	for _, a := range []string{"8.8.8.8:443", "[2606:4700::1]:443"} {
		if err := DialControl("tcp", a, nil); err != nil {
			t.Error(a, err)
		}
	}
	for _, a := range []string{"169.254.169.254:80", "[::1]:443", "localhost:443", "nonsense"} {
		if err := DialControl("tcp", a, nil); !errors.Is(err, ErrNotPublic) {
			t.Error(a, err)
		}
	}
}

// FuzzPublicAddr: any 16 bytes, as an IPv6 address and (its last 4) as IPv4, never panic, and an IPv4-mapped address
// is judged as the IPv4 address it maps.
func FuzzPublicAddr(f *testing.F) {
	f.Add([]byte("\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x7f\x00\x00\x01"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) != 16 {
			return
		}
		a6 := netip.AddrFrom16([16]byte(b))
		v4 := netip.AddrFrom4([4]byte(b[12:]))
		_ = PublicAddr(a6)
		if PublicAddr(netip.AddrFrom16(v4.As16())) != PublicAddr(v4) {
			t.Fatalf("%v mapped judged apart from %v", a6, v4)
		}
	})
}
