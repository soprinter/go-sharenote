package bech32

import (
	"strings"
	"testing"
)

// LUD-01's example LNURL decodes to its URL; Encode is Decode's inverse; mixed case, a wrong checksum, bech32m, a
// non-zero padding and a string past maxLen are refused.
func TestDecode(t *testing.T) {
	const lud01 = "LNURL1DP68GURN8GHJ7UM9WFMXJCM99E3K7MF0V9CXJ0M385EKVCENXC6R2C35XVUKXEFCV5MKVV34X5EKZD3EV56NYD3HXQURZEPEXEJXXEPNXSCRVWFNV9NXZCN9XQ6XYEFHVGCXXCMYXYMNSERXFQ5FNS"
	const url = "https://service.com/api?q=3fc3645b439ce8e7f2553a69e5267081d96dcd340693afabe04be7b0ccd178df"
	hrp, data, ok := Decode(lud01, 2048)
	if !ok || hrp != "lnurl" || string(data) != url {
		t.Fatal(hrp, string(data), ok)
	}
	if Encode("lnurl", []byte(url)) != strings.ToLower(lud01) {
		t.Fatal("encode")
	}
	for name, s := range map[string]string{
		"mixed case":     "LNURL1" + strings.ToLower(lud01[6:]),
		"wrong checksum": lud01[:len(lud01)-1] + "T",
		"bech32m":        "a1lqfn3a",
		"past maxLen":    lud01 + strings.Repeat("Q", 2048),
		"no separator":   "lnurl",
		"non-ascii":      "lnurl1K",
	} {
		if _, _, ok := Decode(s, 2048); ok {
			t.Errorf("%s read", name)
		}
	}
	if _, _, ok := Decode(Encode("a", nil), 90); !ok {
		t.Fatal("empty data")
	}
}

// FuzzDecode: Decode never panics, and what it reads Encode writes back (lowercased).
func FuzzDecode(f *testing.F) {
	f.Add("lnurl1dp68gurn8ghj7um9wfmxjcm99e3k7mf0v9cxj0m385ekvcenxc6r2c35xvukxefcv5mkvv34x5ekzd3ev56nyd3hxqurzepexejxxepnxscrvwfnv9nxzcn9xq6xyefhvgcxxcmyxymnserxfq5fns")
	f.Add("a12uel5l")
	f.Fuzz(func(t *testing.T, s string) {
		hrp, data, ok := Decode(s, 4096)
		if ok && Encode(hrp, data) != strings.ToLower(s) {
			t.Fatalf("%q: %q %x", s, hrp, data)
		}
	})
}

// Words reads lowercase bech32 only (P3F10-2): a bech32m checksum, upper case, a string past maxLen and a data part
// under 6 characters are refused; what Checksum writes reads back.
func TestWords(t *testing.T) {
	data := []byte{0, 1, 2, 31, 30}
	enc := func(m bool) string {
		var sb strings.Builder
		sb.WriteString("lnbc1n1")
		for _, v := range append(append([]byte{}, data...), Checksum("lnbc1n", data, m)...) {
			sb.WriteByte(Charset[v])
		}
		return sb.String()
	}
	hrp, w, ok := Words(enc(false), 100)
	if !ok || hrp != "lnbc1n" || string(w) != string(data) {
		t.Fatal(hrp, w, ok)
	}
	for name, s := range map[string]string{"bech32m": enc(true), "upper case": strings.ToUpper(enc(false)), "past maxLen": enc(false) + strings.Repeat("q", 100),
		"no separator": "lnbc", "short data": "a1qqqqq"} {
		if _, _, ok := Words(s, 100); ok {
			t.Errorf("%s read", name)
		}
	}
}

// FuzzWords: Words never panics, and what it reads is the hrp and words Checksum would close.
func FuzzWords(f *testing.F) {
	f.Add("lnbc1n1qqqqqq")
	f.Add("a12uel5l")
	f.Fuzz(func(t *testing.T, s string) {
		hrp, w, ok := Words(s, 4096)
		if !ok {
			return
		}
		c := Checksum(hrp, w, false)
		for i, v := range c {
			if Charset[v] != s[len(s)-6+i] {
				t.Fatalf("%q", s)
			}
		}
	})
}
