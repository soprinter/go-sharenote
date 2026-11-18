package snp09

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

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
