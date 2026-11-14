package snp03

import (
	"errors"
	"testing"

	"github.com/nbd-wtf/go-nostr"
	"github.com/soprinter/go-sharenote/v2/internal/vectors"
)

type withdrawalFile struct {
	Withdrawal []struct {
		Case         string
		Announcement nostr.Event
		Deletions    []nostr.Event
		Now          nostr.Timestamp
		Withdrawn    bool
		Expired      bool
	}
	ExpirationEdges []struct {
		Case         string
		Announcement nostr.Event
		Valid        bool
	} `json:"expiration_edges"`
}

// parseAny validates an announcement by its kind and returns its Expired method.
func parseAny(ev *nostr.Event) (func(nostr.Timestamp) bool, error) {
	switch ev.Kind {
	case KindProvider:
		p, err := ParseProvider(ev)
		return p.Expired, err
	case KindNSP:
		n, err := ParseNSP(ev)
		return n.Expired, err
	default:
		p, err := ParsePay(ev)
		return p.Expired, err
	}
}

func TestWithdrawalVectors(t *testing.T) {
	var v withdrawalFile
	vectors.Load(t, "snp03.json", &v)
	if len(v.Withdrawal) == 0 || len(v.ExpirationEdges) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range v.Withdrawal {
		isExpired, err := parseAny(&c.Announcement)
		if err != nil {
			t.Fatalf("%s: %v", c.Case, err)
		}
		if got := Withdrawn(&c.Announcement, c.Deletions); got != c.Withdrawn {
			t.Errorf("%s: withdrawn %v, want %v", c.Case, got, c.Withdrawn)
		}
		if got := isExpired(c.Now); got != c.Expired {
			t.Errorf("%s: expired %v, want %v", c.Case, got, c.Expired)
		}
		if got := Live(&c.Announcement, c.Deletions, c.Now); got != (!c.Withdrawn && !c.Expired) {
			t.Errorf("%s: live %v", c.Case, got)
		}
	}
	for _, c := range v.ExpirationEdges {
		_, err := parseAny(&c.Announcement)
		if (err == nil) != c.Valid {
			t.Errorf("%s: %v, want valid %v", c.Case, err, c.Valid)
		}
		if err != nil && !errors.Is(err, ErrExpiration) {
			t.Errorf("%s: %v, want ErrExpiration", c.Case, err)
		}
		if _, _, err := Expiration(&c.Announcement); (err == nil) != c.Valid {
			t.Errorf("%s: Expiration %v", c.Case, err)
		}
	}
}

func TestWithdrawalBuild(t *testing.T) {
	v := load(t)
	n, _ := ParseNSP(&v.NSP)
	other := Address{Kind: KindNSP, PubKey: n.PubKey, D: "other"}
	w := Withdrawal{Addresses: []Address{n.Address(), other, n.Address()}, Content: "closed", CreatedAt: n.CreatedAt + 10}
	ev, err := w.Build(sk(nspSK))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Kind != KindDeletion || len(ev.Tags) != 4 || ev.Tags[3][0] != "k" || ev.Tags[3][1] != "31725" {
		t.Fatal(ev.Tags)
	}
	back, err := ParseWithdrawal(&ev)
	if err != nil || back.PubKey != n.PubKey || len(back.Addresses) != 2 || back.Content != "closed" {
		t.Fatal(back, err)
	}
	if !back.Withdraws(n.Address(), n.CreatedAt) || !back.Withdraws(n.Address(), n.CreatedAt+10) || back.Withdraws(n.Address(), n.CreatedAt+11) {
		t.Fatal("withdraws versions up to its created_at")
	}
	if !Withdrawn(&v.NSP, []nostr.Event{ev}) || Live(&v.NSP, []nostr.Event{ev}, 0) {
		t.Fatal("withdrawn")
	}
	// A tampered deletion, and one of another kind, are ignored.
	bad := ev
	bad.Sig = "00" + bad.Sig[2:]
	if _, err := ParseWithdrawal(&bad); !errors.Is(err, ErrSignature) || Withdrawn(&v.NSP, []nostr.Event{bad}) {
		t.Fatal("tampered deletion")
	}
	k1 := mutate(t, ev, nspSK, func(e *nostr.Event) { e.Kind = 1 })
	if _, err := ParseWithdrawal(&k1); !errors.Is(err, ErrKind) || Withdrawn(&v.NSP, []nostr.Event{k1}) {
		t.Fatal("kind 1")
	}
	// Only a tags naming an announcement of the author count: not another key's, not another kind, not malformed;
	// a relay hint after the address is fine.
	mixed := mutate(t, ev, nspSK, set(
		nostr.Tag{"a", Address{Kind: KindNSP, PubKey: v.Provider.PubKey, D: "main"}.String()},
		nostr.Tag{"a", Address{Kind: 30023, PubKey: n.PubKey, D: "main"}.String()},
		nostr.Tag{"a", "31725:" + n.PubKey},
		nostr.Tag{"a"},
		nostr.Tag{"e", v.NSP.ID},
		nostr.Tag{"a", n.Address().String(), "wss://relay.example"},
	))
	if mw, err := ParseWithdrawal(&mixed); err != nil || len(mw.Addresses) != 1 || mw.Addresses[0] != n.Address() {
		t.Fatal(mw, err)
	}
	// Build refuses addresses that the signing key cannot withdraw.
	for name, as := range map[string][]Address{
		"none":         nil,
		"another key":  {{Kind: KindNSP, PubKey: v.Provider.PubKey, D: "main"}},
		"another kind": {{Kind: 30023, PubKey: n.PubKey, D: "main"}},
	} {
		if _, err := (&Withdrawal{Addresses: as}).Build(sk(nspSK)); !errors.Is(err, ErrWithdrawalAddress) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := (&Withdrawal{Addresses: []Address{n.Address()}}).Build("zz"); err == nil {
		t.Fatal("bad key")
	}
}

func TestExpirationRoundTrip(t *testing.T) {
	v := load(t)
	n, _ := ParseNSP(&v.NSP)
	n.Expiration, n.HasExpiration = n.CreatedAt+1000, true
	ev, err := n.Build(sk(nspSK))
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseNSP(&ev)
	if err != nil || !back.HasExpiration || back.Expiration != n.CreatedAt+1000 || back.Expired(n.CreatedAt+999) || !back.Expired(n.CreatedAt+1000) {
		t.Fatal(back, err)
	}
	if !Live(&ev, nil, n.CreatedAt+999) || Live(&ev, nil, n.CreatedAt+1000) {
		t.Fatal("live")
	}
	p, _ := ParseProvider(&v.Provider)
	p.Expiration, p.HasExpiration = 0, true
	if ev, err := p.Build(sk(provSK)); err != nil || !(&p).Expired(0) || !Live(&v.Provider, nil, 1<<40) {
		t.Fatal(ev, err)
	}
	pay, _ := ParsePay(&v.Pay)
	pay.Expiration, pay.HasExpiration = MaxExpiration+1, true
	if _, err := pay.Build(sk(aliceSK)); !errors.Is(err, ErrExpiration) {
		t.Fatal(err)
	}
	if pay.HasExpiration = false; pay.Expired(MaxExpiration + 1) {
		t.Fatal("no expiration never expires")
	}
	broken := mutate(t, v.NSP, nspSK, func(e *nostr.Event) { e.Tags = append(e.Tags, nostr.Tag{"expiration", "01"}) })
	if Live(&broken, nil, 0) {
		t.Fatal("a malformed expiration is not live")
	}
}
