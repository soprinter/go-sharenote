package snp09

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip98"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/internal/vectors"
)

// TestReadAuthSpellings (P3F5-1, P3R5-COR-01/ATT-02): every non-canonical Sharenote-Auth spelling in the vectors is
// refused by ReadAuth with ErrAuthRead — and most of them were accepted by the lenient nip98.DecodeEvent this SDK
// used before, so the vectors tell a strict reader from a lenient one.
func TestReadAuthSpellings(t *testing.T) {
	var v struct {
		Keyed struct {
			Calls []struct{ Case, Auth string }
		}
	}
	vectors.Load(t, "snp09.json", &v)
	lenientOK, n := 0, 0
	for _, c := range v.Keyed.Calls {
		if !strings.HasPrefix(c.Case, "Sharenote-Auth: ") {
			continue
		}
		n++
		if _, err := ReadAuth(c.Auth); !errors.Is(err, ErrAuthRead) {
			t.Errorf("%s: read (%v)", c.Case, err)
		}
		if ev, err := nip98.DecodeEvent(c.Auth); err == nil && evt.CheckSigned(ev) == nil {
			lenientOK++
		}
	}
	if n < 11 || lenientOK < 6 {
		t.Fatalf("%d spellings, %d read and signed by the lenient decoder", n, lenientOK)
	}
}

// TestReadAuthRoundTrip: what BuildAuth writes, ReadAuth reads back to the same signed event, and VerifyAuth takes.
func TestReadAuthRoundTrip(t *testing.T) {
	sk := strings.Repeat("01", 32)
	req := AuthRequest{Origin: "https://api.example", Target: "/v1/run", Method: "POST", Body: []byte(`{}`)}
	recs := [][]byte{{1, 2, 3}}
	now := time.Unix(1731000000, 0)
	a, err := BuildAuth(sk, req, recs, now)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := ReadAuth(a)
	if err != nil || evt.CheckSigned(ev) != nil {
		t.Fatalf("%v", err)
	}
	if _, err := VerifyAuth(a, req, recs, now); err != nil {
		t.Fatal(err)
	}
	// past MaxAuth the value is refused before it is decoded; an empty value is never read
	if _, err := ReadAuth(strings.Repeat("A", MaxAuth+4)); !errors.Is(err, evt.ErrBase64) {
		t.Fatalf("past MaxAuth: %v", err)
	}
	if _, err := ReadAuth(""); !errors.Is(err, ErrAuthRead) {
		t.Fatal("empty value read")
	}
}

// FuzzReadAuth: ReadAuth never panics, reads only canonical base64 of at most MaxAuth bytes, and reads exactly what
// evt.Read reads from the decoded bytes.
func FuzzReadAuth(f *testing.F) {
	f.Add(base64.StdEncoding.EncodeToString([]byte(`{"kind":27235,"pubkey":"` + strings.Repeat("a", 64) + `","created_at":1,"tags":[],"content":""}`)))
	f.Add("eyJ9\r\n")
	f.Add("e30")
	f.Fuzz(func(t *testing.T, s string) {
		ev, err := ReadAuth(s)
		b, derr := base64.StdEncoding.DecodeString(s)
		canonical := derr == nil && s != "" && len(s) <= MaxAuth && base64.StdEncoding.EncodeToString(b) == s
		if err == nil && !canonical {
			t.Fatalf("read a non-canonical value %q", s)
		}
		if canonical {
			want, werr := evt.Read(b)
			if (err == nil) != (werr == nil) || (err == nil && ev.ID != want.ID) {
				t.Fatalf("%q: ReadAuth %v, evt.Read %v", s, err, werr)
			}
		}
	})
}

// P3F6-1 (P3R6-ATT-01): the caller proof's u, method and payload tags are counted whatever their length and compared
// byte for byte: a second u or method, a short one, a third element, a second or upper-case payload, a payload without
// a body over another body — each refused before nmilat's NIP-98 checks, which would take some of them.
func TestCallerTags(t *testing.T) {
	body := []byte(`{"q":1}`)
	sum := sha256.Sum256(body)
	pl := hex.EncodeToString(sum[:])
	empty := sha256.Sum256(nil)
	u, m := []string{"u", "https://api.example/v1/run"}, []string{"method", "POST"}
	for name, c := range map[string]struct {
		tags [][]string
		body []byte
		ok   bool
	}{
		"one each, with a body":         {[][]string{u, m, {"payload", pl}}, body, true},
		"no body, no payload":           {[][]string{u, m}, nil, true},
		"no body, the empty payload":    {[][]string{u, m, {"payload", hex.EncodeToString(empty[:])}}, nil, true},
		"no body, another payload":      {[][]string{u, m, {"payload", pl}}, nil, false},
		"a body, no payload":            {[][]string{u, m}, body, false},
		"u twice":                       {[][]string{u, u, m, {"payload", pl}}, body, false},
		"a short u before u":            {[][]string{{"u"}, u, m, {"payload", pl}}, body, false},
		"u with a third element":        {[][]string{{"u", u[1], "x"}, m, {"payload", pl}}, body, false},
		"no u":                          {[][]string{m, {"payload", pl}}, body, false},
		"method twice":                  {[][]string{u, m, m, {"payload", pl}}, body, false},
		"a short method":                {[][]string{u, {"method"}, {"payload", pl}}, body, false},
		"payload twice":                 {[][]string{u, m, {"payload", pl}, {"payload", pl}}, body, false},
		"payload upper case":            {[][]string{u, m, {"payload", strings.ToUpper(pl)}}, body, false},
		"payload with a third element":  {[][]string{u, m, {"payload", pl, "x"}}, body, false},
		"an empty tag is not a u":       {[][]string{{}, u, m, {"payload", pl}}, body, true},
		"another tag named U is no u":   {[][]string{{"U", "x"}, u, m, {"payload", pl}}, body, true},
		"a payload of the right length": {[][]string{u, m, {"payload", strings.Repeat("0", 64)}}, body, false},
		// P3F7-11 (P3R7-PAR-02): a body of 0 bytes is no body.
		"an empty body, no payload":        {[][]string{u, m}, []byte{}, true},
		"an empty body, the empty payload": {[][]string{u, m, {"payload", hex.EncodeToString(empty[:])}}, []byte{}, true},
		"an empty body, another payload":   {[][]string{u, m, {"payload", pl}}, []byte{}, false},
	} {
		err := callerTags(&nip01.Event{Tags: c.tags}, c.body)
		if (err == nil) != c.ok || err != nil && !errors.Is(err, ErrAuthTags) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// FuzzCallerTags: any tags never panic, and a set callerTags takes has exactly one two-element u and method and at
// most one payload, the body's lowercase hex SHA-256.
func FuzzCallerTags(f *testing.F) {
	f.Add("u", "x", "method", "POST", "payload", "", true)
	f.Fuzz(func(t *testing.T, n1, v1, n2, v2, n3, v3 string, withBody bool) {
		var body []byte
		if withBody {
			body = []byte(v3)
		}
		ev := &nip01.Event{Tags: [][]string{{n1, v1}, {n2, v2}, {n3, v3}, {n1}}}
		if callerTags(ev, body) != nil {
			return
		}
		count := map[string]int{}
		for _, tg := range ev.Tags {
			count[tg[0]]++
			if (tg[0] == "u" || tg[0] == "method" || tg[0] == "payload") && len(tg) != 2 {
				t.Fatalf("took %v", ev.Tags)
			}
		}
		if count["u"] != 1 || count["method"] != 1 || count["payload"] > 1 {
			t.Fatalf("took %v", ev.Tags)
		}
	})
}

// P3F7-11 (P3R7-PAR-02): a caller that sends no body and a service that reads every body (io.ReadAll gives []byte{})
// agree; P3R7-PAR-06: the sharenote tag has exactly two elements, like u, method and payload.
func TestEmptyBodyIsNoBody(t *testing.T) {
	sk := strings.Repeat("01", 32)
	recs := [][]byte{{1, 2, 3}}
	now := time.Unix(1731000000, 0)
	for _, sent := range [][]byte{nil, {}} {
		for _, read := range [][]byte{nil, {}} {
			req := AuthRequest{Origin: "https://api.example", Target: "/v1/run", Method: "POST", Body: sent}
			a, err := BuildAuth(sk, req, recs, now)
			if err != nil {
				t.Fatal(err)
			}
			req.Body = read
			if _, err := VerifyAuth(a, req, recs, now); err != nil {
				t.Errorf("sent %v, read %v: %v", sent != nil, read != nil, err)
			}
		}
	}
	req := AuthRequest{Origin: "https://api.example", Target: "/v1/run", Method: "GET"}
	ev := nip98.NewEvent(req.nip98(recs), now)
	for i, tg := range ev.Tags {
		if tg[0] == "sharenote" {
			ev.Tags[i] = append(tg, "x")
		}
	}
	if err := ev.Sign(sk); err != nil {
		t.Fatal(err)
	}
	a, _ := nip98.EncodeEvent(ev)
	if _, err := VerifyAuth(a, req, recs, now); !errors.Is(err, ErrAuthSharenote) {
		t.Fatalf("a sharenote tag of three elements: %v", err)
	}
}
