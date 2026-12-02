package snp07_test

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v2/snp07"
	"github.com/soprinter/go-sharenote/v2/snp07/snp07test"
	"github.com/soprinter/go-sharenote/v2/snp07/snp07v1"
)

// P3R8-LAT-01 / UX-L01 / COR-06: the payload is checked once, by the exact lowercase hex SHA-256 of the received
// bytes, after every other check (so payload-mismatch is the last why), and it is always required — a 0-byte request
// message included (SHA-256 of the empty string), never optional as SNP-09's empty body is.
func TestAuthPayloadOnceAndLast(t *testing.T) {
	now := nowT()
	m := snp07v1.Templates_ChainInfo_FullMethodName
	a := snp07.AuthCheck{EndpointURL: endpoint, Now: nowT}
	empty := sha256.Sum256(nil)
	build := func(url, payload string, forge bool) *nip01.Event {
		ev := &nip01.Event{Kind: 27235, CreatedAt: uint64(now.Unix()),
			Tags: [][]string{{"u", url}, {"method", "POST"}}}
		if payload != "" {
			ev.Tags = append(ev.Tags, []string{"payload", payload})
		}
		if err := ev.Sign(snp07test.Hex(snp07test.Client)); err != nil {
			t.Fatal(err)
		}
		if forge {
			ev.Sig = ev.Sig[:len(ev.Sig)-2] + "00"
		}
		return ev
	}
	call := snp07.CallURL(endpoint, m)
	for name, c := range map[string]struct {
		ev   *nip01.Event
		body []byte
		why  string // "" accepted
	}{
		"0-byte body, payload SHA-256 of the empty string": {build(call, hex.EncodeToString(empty[:]), false), nil, ""},
		"0-byte body, no payload tag":                      {build(call, "", false), []byte{}, snp07.WhyPayloadMismatch},
		"a 1-byte body, the empty string's hash":           {build(call, hex.EncodeToString(empty[:]), false), []byte{0}, snp07.WhyPayloadMismatch},
		"a wrong url and a wrong payload: url first":       {build(call+"x", "00", false), nil, snp07.WhyURL},
		"a forged signature and a wrong payload: bad-sig":  {build(call, "00", true), nil, snp07.WhyBadSig},
	} {
		_, r := a.Verify(c.ev, m, c.body)
		switch {
		case c.why == "" && r != nil:
			t.Errorf("%s: %v", name, r)
		case c.why != "" && (r == nil || r.Code != snp07.CodeAuthInvalid || r.Metadata["why"] != c.why):
			t.Errorf("%s: %v, want why %s", name, r, c.why)
		}
	}
}

// BenchmarkAuthVerify: one keyed call's auth over a 20 KiB SubmitBlock body, hashed once (P3R8-LAT-01).
func BenchmarkAuthVerify(b *testing.B) {
	now := nowT()
	m := snp07v1.Templates_SubmitBlock_FullMethodName
	body := make([]byte, 20<<10)
	ev := snp07.AuthEvent(endpoint, m, body, now)
	if err := ev.Sign(snp07test.Hex(snp07test.Client)); err != nil {
		b.Fatal(err)
	}
	a := snp07.AuthCheck{EndpointURL: endpoint, Now: nowT}
	b.ReportAllocs()
	for b.Loop() {
		if _, r := a.Verify(ev, m, body); r != nil {
			b.Fatal(r)
		}
	}
}
