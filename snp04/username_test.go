package snp04

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ohstr/nmilat/nip19"
)

func TestParseUsername(t *testing.T) {
	key := hex.EncodeToString(snp01Key(t))
	npub, err := nip19.EncodePublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		in     string
		kind   IdentityKind
		name   string
		worker string
	}{
		{key, IdentityKey, "", ""},
		{key + "/asic1", IdentityKey, "", "asic1"},
		{npub + "/asic1", IdentityKey, "", "asic1"},
		{"alice@example.com/asic1", IdentityNIP05, "alice@example.com", "asic1"},
		{"Alice.B_c-d@Example.COM", IdentityNIP05, "alice.b_c-d@example.com", ""},
		{"ln:alice+tips@example.com/asic1", IdentityLightning, "alice+tips@example.com", "asic1"},
		{"ln:alice@example.com", IdentityLightning, "alice@example.com", ""},
		{"rig-7", IdentityRig, "rig-7", ""},
		{"rig 7/a.B_c-9", IdentityRig, "rig 7", "a.B_c-9"},
		{strings.ToUpper(key), IdentityRig, strings.ToUpper(key), ""}, // not lowercase hex: a worker name
		{"npub1notakey", IdentityRig, "npub1notakey", ""},
		{"K@Example.com", IdentityNIP05, "k@example.com", ""}, // ASCII lowering only
		{" " + key, IdentityRig, " " + key, ""},               // spaces are not stripped: not a key, so a worker name
		{key + " ", IdentityRig, key + " ", ""},
		{"x/" + strings.Repeat("w", 64), IdentityRig, "x", strings.Repeat("w", 64)},
		{strings.Repeat("é", 160), IdentityRig, strings.Repeat("é", 160), ""}, // 320 bytes
	}
	for _, c := range cases {
		u, err := ParseUsername(c.in)
		if err != nil || u.Kind != c.kind || u.Worker != c.worker || (c.kind == IdentityKey && u.Key != key) ||
			(c.kind != IdentityKey && u.Name != c.name) {
			t.Errorf("%q: %+v %v", c.in, u, err)
		}
	}
	for _, bad := range []string{
		"", "/asic1", "alice@example.com/", "alice@example.com/a/b", "alice@example.com/a b", "alice@example.com/" + strings.Repeat("w", 65),
		"alice@localhost", "alice@-bad.com", "alice@", "ln:", "ln:alice", "ln:Alice@example.com", "ln:alice@@example.com",
		"btc:bc1qxyz", "x:", "a-very-long-scheme-name:x", "rig:7", "rig@", "a@b@c", "alice@ex ample.com",
		"\u212Aelvin@example.com", "alice@example.co\u212A", "\u00c9mile@example.com", // PY-2: no Unicode folding
		"rig\x00", "rig\t7", "rig\u202e7", "rig\u2066", "\u200frig", strings.Repeat("é", 161), string([]byte{0xff, 0xfe}),
	} {
		if _, err := ParseUsername(bad); !errors.Is(err, ErrBadUsername) {
			t.Errorf("%q: %v, want bad-username", bad, err)
		}
	}
	if !strings.Contains(ErrBadUsername.Error(), CodeBadUsername) {
		t.Fatal(ErrBadUsername)
	}
}

func TestParseOptions(t *testing.T) {
	opts, err := ParseOptions("x,d=512,!mode=solo,junk,=v,!=w,extra=1", "d", "mode")
	if err != nil || len(opts) != 2 || opts[0] != (Option{Key: "d", Value: "512"}) || opts[1] != (Option{Key: "mode", Value: "solo", Critical: true}) {
		t.Fatal(opts, err)
	}
	if _, err := ParseOptions("d=1,!unknown=1", "d"); !errors.Is(err, ErrBadOption) {
		t.Fatal(err)
	}
	if o, err := ParseOptions("", "d"); err != nil || len(o) != 0 {
		t.Fatal(o, err)
	}
	if o, err := ParseOptions("a=b=c", "a"); err != nil || o[0].Value != "b=c" {
		t.Fatal(o, err)
	}
	// SNP-04 defines no key: every critical option is refused by a v1 server.
	if _, err := ParseOptions("!d=1"); !errors.Is(err, ErrBadOption) {
		t.Fatal(err)
	}
}

func FuzzParseUsername(f *testing.F) {
	for _, s := range []string{"alice@example.com/asic1", "ln:a@b.example", "rig/w", "npub1x", "a:b", "\u202e"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		u, err := ParseUsername(s)
		if err != nil {
			return
		}
		id, _, _ := strings.Cut(s, "/")
		if len(id) > MaxIdentity || !utf8.ValidString(s) || hasForbidden(id) || len(u.Worker) > MaxWorker {
			t.Fatalf("accepted %q", s)
		}
		switch u.Kind {
		case IdentityKey:
			if len(u.Key) != 64 {
				t.Fatal(u)
			}
		case IdentityRig:
			if strings.ContainsAny(u.Name, ":@") {
				t.Fatal(u)
			}
		case IdentityNIP05, IdentityLightning:
			if !strings.Contains(u.Name, "@") {
				t.Fatal(u)
			}
		default:
			t.Fatal(u)
		}
	})
}

func FuzzParseOptions(f *testing.F) {
	f.Add("x,d=1,!m=2")
	f.Fuzz(func(t *testing.T, s string) {
		opts, err := ParseOptions(s, "d")
		if err != nil {
			return
		}
		for _, o := range opts {
			if o.Key != "d" {
				t.Fatal(o)
			}
		}
	})
}
