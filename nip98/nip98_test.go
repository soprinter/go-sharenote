package nip98

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

func TestBuildVerify(t *testing.T) {
	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	now := time.Unix(1731000000, 0)
	req := Request{URL: "https://prov.example/orders", Method: "POST", Body: []byte(`{"count":3}`), Tags: nostr.Tags{{"x", "y"}}}
	ev, err := Build(sk, req, now)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseAuthorization(Authorization(&ev))
	if err != nil {
		t.Fatal(err)
	}
	if who, err := Verify(&got, req, now.Add(30*time.Second)); err != nil || who != pk {
		t.Fatal(who, err)
	}
	cases := map[string]struct {
		ev   func() nostr.Event
		req  Request
		now  time.Time
		want error
	}{
		"late":       {func() nostr.Event { return ev }, req, now.Add(61 * time.Second), ErrTime},
		"early":      {func() nostr.Event { return ev }, req, now.Add(-61 * time.Second), ErrTime},
		"url":        {func() nostr.Event { return ev }, Request{URL: "https://prov.example/orders/", Method: "POST", Body: req.Body}, now, ErrURL},
		"method":     {func() nostr.Event { return ev }, Request{URL: req.URL, Method: "GET", Body: req.Body}, now, ErrMethod},
		"payload":    {func() nostr.Event { return ev }, Request{URL: req.URL, Method: "POST", Body: []byte("{}")}, now, ErrPayload},
		"kind":       {func() nostr.Event { e := ev; e.Kind = 1; return e }, req, now, ErrKind},
		"tampered":   {func() nostr.Event { e := ev; e.Tags = append(nostr.Tags{}, e.Tags[:2]...); return e }, req, now, ErrSigned},
		"no payload": {func() nostr.Event { e, _ := Build(sk, Request{URL: req.URL, Method: "POST"}, now); return e }, req, now, ErrPayload},
	}
	for name, c := range cases {
		e := c.ev()
		if _, err := Verify(&e, c.req, c.now); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	// A body-less request does not look at payload.
	e, _ := Build(sk, Request{URL: req.URL, Method: "GET"}, now)
	if _, err := Verify(&e, Request{URL: req.URL, Method: "GET"}, now); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"Bearer x", "Nostr !!", "Nostr " + "aGVsbG8="} {
		if _, err := ParseAuthorization(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
	if Encode(&ev)[len(Encode(&ev))-1] != '=' && len(Encode(&ev))%4 != 0 {
		t.Fatal("padded base64")
	}
}

func TestBuildWith(t *testing.T) {
	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	now := time.Unix(1731000000, 0)
	req := Request{URL: "https://prov.example/orders", Method: "POST", Body: []byte(`{"count":3}`), Tags: nostr.Tags{{"x", "y"}}}
	u := Unsigned(req, now)
	if u.Kind != Kind || u.PubKey != "" || u.Sig != "" || len(u.Tags) != 4 || u.Tags[2][0] != "payload" {
		t.Fatalf("%+v", u)
	}
	raw, _ := Build(sk, req, now)
	ev, err := BuildWith(t.Context(), SecretKeySigner(sk), req, now)
	if err != nil {
		t.Fatal(err)
	}
	// The signer path gives the raw-key path's event: same tags, same id (BIP-340 signatures differ by aux rand).
	if ev.ID != raw.ID || ev.PubKey != pk || string(ev.Serialize()) != string(raw.Serialize()) {
		t.Fatalf("signer event %s, raw-key event %s", ev.ID, raw.ID)
	}
	if who, err := Verify(&ev, req, now); err != nil || who != pk {
		t.Fatal(who, err)
	}
	boom := errors.New("bunker unreachable")
	if _, err := BuildWith(t.Context(), func(context.Context, *nostr.Event) error { return boom }, req, now); !errors.Is(err, boom) {
		t.Fatal("signer error not surfaced:", err)
	}
	for name, sign := range map[string]SignFunc{
		"changes a tag": func(ctx context.Context, e *nostr.Event) error {
			e.Tags = append(e.Tags, nostr.Tag{"extra"})
			return e.Sign(sk)
		},
		"changes created_at": func(ctx context.Context, e *nostr.Event) error { e.CreatedAt++; return e.Sign(sk) },
		"bad signature": func(ctx context.Context, e *nostr.Event) error {
			if err := e.Sign(sk); err != nil {
				return err
			}
			last := "00" // always a different last byte, so the signature never stays valid
			if strings.HasSuffix(e.Sig, last) {
				last = "01"
			}
			e.Sig = e.Sig[:len(e.Sig)-2] + last
			return nil
		},
		"no signature": func(ctx context.Context, e *nostr.Event) error { e.PubKey = pk; return nil },
		"wrong id": func(ctx context.Context, e *nostr.Event) error {
			if err := e.Sign(sk); err != nil {
				return err
			}
			e.ID = raw.ID[:63] + "x"
			return nil
		},
	} {
		if _, err := BuildWith(t.Context(), sign, req, now); !errors.Is(err, ErrSigner) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
