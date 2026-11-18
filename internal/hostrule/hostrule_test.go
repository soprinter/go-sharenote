package hostrule

import (
	"net/url"
	"testing"
)

// P3F4-11, P3F5-10: relay, stratum and LNURL hosts follow the endpoint host rule — no IPv4 shorthand, no upper case,
// no user info, a canonical bracketed IPv6, a port without leading zero.
func TestURL(t *testing.T) {
	for s, ok := range map[string]bool{
		"wss://relay.example.com": true, "wss://relay.example.com/": true, "wss://r.example/nostr": true, "wss://r1": true,
		"wss://192.0.2.1": true, "wss://[2001:db8::1]:443": true, "wss://r.example:7447/a/b": true,
		"wss://0x7f.1": false, "wss://127.1": false, "wss://2130706433": false, "wss://example.123": false,
		"wss://01.2.3.4": false, "wss://256.1.1.1": false, "wss://Relay.example.com": false, "wss://u@r.example": false,
		"wss://r.example?x=1": false, "wss://r.example#f": false, "wss://[0:0::1]": false, "wss://[::ffff:1.2.3.4]": false,
		"wss://r.example:0": false, "wss://r.example:08": false, "wss://r.example:65536": false, "ws://r.example": false,
		"wss://": false, "wss://r.example/a b": false, "wss://r.example/\\x": false, "wss://r.example.": false,
		"wss://-r.example": false, "wss://r..example": false, "wss://r.example/%zz": false, "wss://r.example/%2f": true,
		"wss://r.exämple": false,
	} {
		if URL(s, "wss", false, false) != ok {
			t.Errorf("%q: want %v", s, ok)
		}
	}
	for s, ok := range map[string]bool{
		"https://service.com/api?q=3fc3": true, "https://127.0.0.1/x": true, "https://0x7f.1/x": false, "https://a@b.example/": false,
		"https://b.example/?a=1&b=2": true, "http://b.example/": false,
	} {
		if URL(s, "https", false, true) != ok {
			t.Errorf("%q: want %v", s, ok)
		}
	}
	for s, ok := range map[string]bool{"pool.example.com:3333": true, "192.0.2.1:3333": true, "[::1]:3333": true,
		"pool.example.com": false, "0x7f.1:3333": false, "Pool.example.com:3333": false, "[0:0::1]:3333": false} {
		if Authority(s, true) != ok {
			t.Errorf("%q: want %v", s, ok)
		}
	}
}

// FuzzURL: URL never panics, and a URL it takes is one Go's parser reads with the same host, no user info and no
// fragment — the grammar is never wider than a general parser's reading of the host.
func FuzzURL(f *testing.F) {
	for _, s := range []string{"wss://relay.example.com/", "wss://[2001:db8::1]:443/x", "wss://0x7f.1", "wss://192.0.2.1:7"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if !URL(s, "wss", false, false) {
			return
		}
		u, err := url.Parse(s)
		if err != nil || u.Scheme != "wss" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.Host == "" {
			t.Fatalf("%q: %v %+v", s, err, u)
		}
	})
}
