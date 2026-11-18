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
		{"ln:Alice@Example.com", IdentityLightning, "alice@example.com", ""}, // UX-10: ASCII-lowercased like row 2
		{"rig-7", IdentityRig, "rig-7", ""},
		{"Rig_7a/a.B_c-9", IdentityRig, "Rig_7a", "a.B_c-9"},  // a "." stays allowed in <worker>
		{"K@Example.com", IdentityNIP05, "k@example.com", ""}, // ASCII lowering only
		{"x/" + strings.Repeat("w", 64), IdentityRig, "x", strings.Repeat("w", 64)},
		{strings.Repeat("r", 64), IdentityRig, strings.Repeat("r", 64), ""},
	}
	for _, c := range cases {
		u, err := ParseUsername(c.in)
		if err != nil || u.Kind != c.kind || u.Worker != c.worker || (c.kind == IdentityKey && u.Key != key) ||
			(c.kind != IdentityKey && u.Name != c.name) {
			t.Errorf("%q: %+v %v", c.in, u, err)
		}
	}
	// UX-04 / UX-09: every refusal names its why, the first rule broken.
	for in, why := range map[string]string{
		"": WhyLength, "/asic1": WhyLength, "alice@example.com/": WhyWorker, "alice@example.com/a/b": WhyWorker,
		"alice@example.com/a b": WhyWorker, "alice@example.com/" + strings.Repeat("w", 65): WhyWorker,
		"alice@localhost": WhyNIP05Domain, "alice@-bad.com": WhyNIP05Domain, "alice@": WhyNIP05Domain,
		"alice@ex ample.com": WhyNIP05Domain, "alice@example.com ": WhyWhitespace, " alice@example.com": WhyWhitespace,
		"alice@example.com\u00a0": WhyWhitespace, "\u3000rig": WhyWhitespace,
		"ln:": WhyLnAddress, "ln:alice": WhyLnAddress, "ln:alice@@example.com": WhyLnAddress,
		"btc:bc1qxyz": WhyScheme, "x:": WhyScheme, "a-very-long-scheme-name:x": WhyScheme, "rig:7": WhyScheme, "LN:a@b.com": WhyScheme,
		"Ln:a@b.com": WhyScheme, "rig@": WhyNIP05Domain, "a@b@c": WhyNIP05Domain,
		"\u212aelvin@example.com": WhyNIP05Local, "alice@example.co\u212a": WhyNIP05Domain, "\u00c9mile@example.com": WhyNIP05Local,
		"rig\x00": WhyForbiddenChar, "rig\x097": WhyForbiddenChar, "rig\u202e7": WhyForbiddenChar, "rig\u2066": WhyForbiddenChar,
		"\u200frig": WhyForbiddenChar, string([]byte{0xff, 0xfe}): WhyForbiddenChar, strings.Repeat("a", 321): WhyLength,
		"npub1notakey": WhyKey, "NPUB1" + strings.Repeat("q", 58): WhyKey, strings.ToUpper(key): WhyKey,
		strings.Repeat("0", 64): WhyKey, // 64 hex, not a valid x-only key
		"rig 7":                 WhyRigName, "\u212aelvin": WhyRigName, "rig\u200b7": WhyRigName, "r\u0131g": WhyRigName, "\ufb01": WhyRigName,
		strings.Repeat("r", 65): WhyRigName, strings.Repeat("\u00e9", 160): WhyRigName,
		// P3R3-UX-04 (P3F3-8): a pool's username — <user>.<worker>, or a coin address — is pool-username.
		"bob.rig1": WhyPoolUsername, "bob.rig1/asic": WhyPoolUsername, "Rig_7.a/a.B_c-9": WhyPoolUsername, ".": WhyPoolUsername,
		"bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq": WhyPoolUsername, "BC1QAR0SRRR7XFKVY5L643LYDNW9RE59GTZZWF5MDQ": WhyPoolUsername,
		"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa": WhyPoolUsername, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa/s19": WhyPoolUsername,
		"bob.rig 1": WhyPoolUsername,
	} {
		_, err := ParseUsername(in)
		var ue *UsernameError
		if !errors.Is(err, ErrBadUsername) || !errors.As(err, &ue) || ue.Why != why {
			t.Errorf("%q: %v, want bad-username %s", in, err, why)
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

// UX-04: the rig secret rides in the critical option !rig; a wrong, missing or non-critical one is rig-auth, and a
// server that takes no rig names refuses the option itself with bad-option.
func TestRigAuthAndStratumError(t *testing.T) {
	opts, err := ParseOptions("x,!rig=s3cret", OptionRig)
	if err != nil || CheckRig(opts, "s3cret") != nil {
		t.Fatal(opts, err)
	}
	for _, pw := range []string{"x", "!rig=wrong", "rig=s3cret", "!rig=", "rig=s3cret,!rig=wrong"} {
		o, _ := ParseOptions(pw, OptionRig)
		if !errors.Is(CheckRig(o, "s3cret"), ErrRigAuth) {
			t.Errorf("%q accepted", pw)
		}
	}
	for pw, want := range map[string]error{"rig=s3cret": ErrRigNotCritical, "rig=wrong": ErrRigNotCritical, "!rig=wrong,rig=s3cret": ErrRigAuth} {
		o, _ := ParseOptions(pw, OptionRig)
		if err := CheckRig(o, "s3cret"); err != want {
			t.Errorf("%q: %v", pw, err)
		}
	}
	if !errors.Is(CheckRig(opts, ""), ErrRigAuth) {
		t.Fatal("no configured secret accepts nothing")
	}
	if _, err := ParseOptions("!rig=s3cret"); !errors.Is(err, ErrBadOption) {
		t.Fatal(err)
	}
	_, err = ParseUsername("npub1nope")
	for e, want := range map[error]string{err: "bad-username: key", ErrBadOption: "bad-option", ErrRigAuth: "rig-auth",
		ErrNIP05Unresolved: "nip05-unresolved", ErrRigNotCritical: "rig-auth: not-critical", ErrBadUsername: "bad-username",
		errors.New("resolver: timeout"): "internal"} {
		if got := AuthorizeError(e); got[0] != StratumUnauthorized || got[1] != want || got[2] != nil {
			t.Errorf("%v: %v", e, got)
		}
	}
	if AuthorizeError(nil) != nil {
		t.Fatal("nil")
	}
}
