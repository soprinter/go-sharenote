package snp03

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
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

// P3F7-2 (P3R7-ATT-02): every connection of a payout goes through the dial guard — a lookup, a callback or a redirect
// aimed at an internal address is never made, and a redirect is followed only to https.
func TestPayerClient(t *testing.T) {
	hit := 0
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit++ }))
	defer srv.Close()
	c := PayerClient(2 * time.Second)
	// P3F9-6 (P3R9-PAR-03): the first request is https only, as every redirect; an http one is never sent.
	for _, u := range []string{srv.URL, "http://ln.example/.well-known/lnurlp/alice", "ftp://ln.example/"} {
		r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, u, nil)
		resp, err := c.Do(r)
		if err == nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, ErrPayerScheme) {
			t.Errorf("%s: %v, want ErrPayerScheme", u, err)
		}
	}
	for _, u := range []string{"https://127.0.0.1:1/cb", "https://[::1]:1/", "https://169.254.169.254/latest/meta-data/"} {
		r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, u, nil)
		resp, err := c.Do(r)
		if err == nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, ErrNotPublic) {
			t.Errorf("%s: %v, want ErrNotPublic", u, err)
		}
	}
	if hit != 0 {
		t.Fatalf("the internal server was reached %d times", hit)
	}
	if c.Transport.(payerTransport).base.Proxy != nil {
		t.Fatal("a proxy would dial for the payer")
	}
	req := func(u string) *http.Request {
		r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, u, nil)
		return r
	}
	for u, ok := range map[string]bool{"https://ln.example/cb": true, "http://ln.example/cb": false, "ftp://ln.example/": false,
		"https://127.0.0.1/": true /* refused at dialling */} {
		if err := CheckPayerRedirect(req(u), nil); (err == nil) != ok {
			t.Errorf("redirect to %s: %v", u, err)
		}
	}
	// via holds the requests made so far, the first one included: len(via) is the number of this redirect.
	via := make([]*http.Request, MaxPayerRedirects+1)
	for n := 1; n <= MaxPayerRedirects; n++ {
		if err := CheckPayerRedirect(req("https://ln.example/"), via[:n]); err != nil {
			t.Fatalf("redirect %d: %v", n, err)
		}
	}
	if err := CheckPayerRedirect(req("https://ln.example/"), via); !errors.Is(err, ErrPayerRedirect) {
		t.Fatalf("redirect %d: %v", MaxPayerRedirects+1, err)
	}
}

// TestPayerRedirectChain runs real https redirect chains through CheckPayerRedirect (P3F8-4, P3R8-COR-02): a chain
// of 5 redirects is followed to its end, a chain of 6 is refused, and so is an A→B→A loop at its 6th redirect.
func TestPayerRedirectChain(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		left, _ := strconv.Atoi(r.URL.Query().Get("left"))
		switch {
		case r.URL.Path == "/loop":
			http.Redirect(w, r, srv.URL+"/loop", http.StatusFound)
		case left > 0:
			http.Redirect(w, r, fmt.Sprintf("%s/hop?left=%d", srv.URL, left-1), http.StatusTemporaryRedirect)
		default:
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer srv.Close()
	c := srv.Client()
	c.CheckRedirect = CheckPayerRedirect
	get := func(path string) error {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		r, err := c.Do(req)
		if err == nil {
			_ = r.Body.Close()
		}
		return err
	}
	for hops := 0; hops <= MaxPayerRedirects; hops++ {
		if err := get(fmt.Sprintf("/hop?left=%d", hops)); err != nil {
			t.Fatalf("%d redirects: %v", hops, err)
		}
	}
	if err := get(fmt.Sprintf("/hop?left=%d", MaxPayerRedirects+1)); !errors.Is(err, ErrPayerRedirect) {
		t.Fatalf("%d redirects: %v", MaxPayerRedirects+1, err)
	}
	if err := get("/loop"); !errors.Is(err, ErrPayerRedirect) {
		t.Fatalf("redirect loop: %v", err)
	}
}

// TestPayerAnswerCap: P3F9-6 (P3R9-UX-02, PAR-03, COR-05) — a payer reads at most MaxPayerAnswer bytes of one answer,
// as the JS and Python payers: exactly 64 KiB is read, one byte more holds the payout, with or without a
// Content-Length; a server streaming megabytes is cut at the cap, so a caller's io.ReadAll never grows past it.
func TestPayerAnswerCap(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		body := make([]byte, n)
		for i := range body {
			body[i] = 'a'
		}
		if r.URL.Query().Get("chunked") == "" {
			w.Header().Set("Content-Length", strconv.Itoa(n))
			_, _ = w.Write(body)
			return
		}
		for len(body) > 0 { // no Content-Length: flushed in pieces
			k := min(len(body), 4096)
			_, _ = w.Write(body[:k])
			w.(http.Flusher).Flush()
			body = body[k:]
		}
	}))
	defer srv.Close()
	c := &http.Client{Transport: payerTransport{base: srv.Client().Transport.(*http.Transport)}, CheckRedirect: CheckPayerRedirect}
	for _, chunked := range []string{"", "1"} {
		for n, ok := range map[int]bool{0: true, 1: true, MaxPayerAnswer - 1: true, MaxPayerAnswer: true,
			MaxPayerAnswer + 1: false, 70 << 10: false, 8 << 20: false} {
			u := fmt.Sprintf("%s/lnurlp?n=%d&chunked=%s", srv.URL, n, chunked)
			// through the client's transport, read whole as a caller that does not know the cap would
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, u, nil)
			resp, err := c.Do(req)
			var got []byte
			if err == nil {
				got, err = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
			}
			if ok && (err != nil || len(got) != n) {
				t.Errorf("n=%d chunked=%q: %d bytes, %v", n, chunked, len(got), err)
			}
			if !ok && (!errors.Is(err, ErrPayerAnswer) || len(got) > MaxPayerAnswer) {
				t.Errorf("n=%d chunked=%q: %d bytes, %v, want ErrPayerAnswer", n, chunked, len(got), err)
			}
			// PayerRead over a plain client: the same outcome
			req, _ = http.NewRequestWithContext(t.Context(), http.MethodGet, u, nil)
			resp, err = srv.Client().Do(req) //nolint:bodyclose // PayerRead closes it
			if err != nil {
				t.Fatal(err)
			}
			got, err = PayerRead(resp)
			if ok != (err == nil) || ok && len(got) != n || !ok && !errors.Is(err, ErrPayerAnswer) {
				t.Errorf("PayerRead n=%d chunked=%q: %d bytes, %v", n, chunked, len(got), err)
			}
		}
	}
}

// TestCappedBody reads a capped body in reads of every size: the bytes up to the cap come through, then
// ErrPayerAnswer, and the reader never hands out a byte past the cap.
func TestCappedBody(t *testing.T) {
	for _, size := range []int{1, 7, 4096, MaxPayerAnswer, MaxPayerAnswer + 1, 1 << 20} {
		for _, n := range []int{MaxPayerAnswer, MaxPayerAnswer + 1, MaxPayerAnswer + 4096} {
			cb := &cappedBody{rc: io.NopCloser(strings.NewReader(strings.Repeat("x", n))), left: MaxPayerAnswer}
			total, buf := 0, make([]byte, size)
			var err error
			for err == nil {
				var k int
				k, err = cb.Read(buf)
				total += k
			}
			want := io.EOF
			if n > MaxPayerAnswer {
				want = ErrPayerAnswer
			}
			if !errors.Is(err, want) || total > MaxPayerAnswer {
				t.Errorf("read %d of %d: %d bytes, %v", size, n, total, err)
			}
		}
	}
}

// FuzzCappedBody: whatever the body's length and the reader's buffer size, a capped body hands out at most
// MaxPayerAnswer bytes, the body's own bytes in order, and ends in io.EOF exactly when the body fits.
func FuzzCappedBody(f *testing.F) {
	f.Add(uint32(MaxPayerAnswer), uint16(4096))
	f.Add(uint32(MaxPayerAnswer+1), uint16(1))
	f.Add(uint32(0), uint16(0))
	f.Fuzz(func(t *testing.T, n uint32, size uint16) {
		n %= 4 * MaxPayerAnswer
		body := make([]byte, n)
		for i := range body {
			body[i] = byte(i)
		}
		cb := &cappedBody{rc: io.NopCloser(bytes.NewReader(body)), left: MaxPayerAnswer}
		got, buf := []byte{}, make([]byte, int(size)+1)
		var err error
		for err == nil {
			var k int
			k, err = cb.Read(buf)
			got = append(got, buf[:k]...)
		}
		if len(got) > MaxPayerAnswer || !bytes.Equal(got, body[:len(got)]) {
			t.Fatalf("n=%d: %d bytes handed out", n, len(got))
		}
		if fits := n <= MaxPayerAnswer; fits != errors.Is(err, io.EOF) || !fits && !errors.Is(err, ErrPayerAnswer) {
			t.Fatalf("n=%d: %v", n, err)
		}
	})
}
