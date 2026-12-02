package snp03

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v2/internal/vectors"
)

type withdrawalFile struct {
	Withdrawal []struct {
		Case         string
		Announcement nip01.Event
		Deletions    []nip01.Event
		Now          uint64
		Withdrawn    bool
		Expired      bool
	}
	ExpirationEdges []struct {
		Case         string
		Announcement nip01.Event
		Valid        bool
	} `json:"expiration_edges"`
}

// legacyNSP reports an NSP announcement of the snps vector file written before SNP-03 terms became NspTerms
// protojson: its content is not a JSON object.
func legacyNSP(ev *nip01.Event) bool {
	return ev.Kind == KindNSP && !strings.HasPrefix(strings.TrimSpace(ev.Content), "{")
}

// parseAny validates an announcement by its kind and returns its Expired method.
func parseAny(ev *nip01.Event) (func(uint64) bool, error) {
	switch ev.Kind {
	case KindProvider:
		p, err := ParseProvider(ev)
		return p.Expired, err
	case KindNSP:
		if legacyNSP(ev) {
			// The snps file's NSP announcements predate NspTerms content: not valid now; withdrawal and expiration
			// are read from their tags alone.
			if _, err := ParseNSP(ev); !errors.Is(err, ErrContent) && !errors.Is(err, ErrExpiration) {
				return nil, fmt.Errorf("a legacy NSP announcement parsed: %v", err)
			}
			at, has, err := Expiration(ev)
			return func(now uint64) bool { return has && now >= at }, err
		}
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
	v.NSP = sampleNSPEvent(t, 1700000000)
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
	if !Withdrawn(&v.NSP, []nip01.Event{ev}) || Live(&v.NSP, []nip01.Event{ev}, 0) {
		t.Fatal("withdrawn")
	}
	// A tampered deletion, and one of another kind, are ignored.
	bad := ev
	bad.Sig = "00" + bad.Sig[2:]
	if _, err := ParseWithdrawal(&bad); !errors.Is(err, ErrSignature) || Withdrawn(&v.NSP, []nip01.Event{bad}) {
		t.Fatal("tampered deletion")
	}
	k1 := mutate(t, ev, nspSK, func(e *nip01.Event) { e.Kind = 1 })
	if _, err := ParseWithdrawal(&k1); !errors.Is(err, ErrKind) || Withdrawn(&v.NSP, []nip01.Event{k1}) {
		t.Fatal("kind 1")
	}
	// Only a tags naming an announcement of the author count: not another key's, not another kind, not malformed;
	// a relay hint after the address is fine.
	mixed := mutate(t, ev, nspSK, set(
		[]string{"a", Address{Kind: KindNSP, PubKey: v.Provider.PubKey, D: "main"}.String()},
		[]string{"a", Address{Kind: 30023, PubKey: n.PubKey, D: "main"}.String()},
		[]string{"a", "31725:" + n.PubKey},
		[]string{"a"},
		[]string{"e", v.NSP.ID},
		[]string{"a", n.Address().String(), "wss://relay.example"},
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
	v.NSP = sampleNSPEvent(t, 1700000000)
	n, _ := ParseNSP(&v.NSP)
	ev, err := NSPEvent(n.D, n.Terms(), n.CreatedAt, n.CreatedAt+1000, true)
	if err != nil {
		t.Fatal(err)
	}
	if ev, err = sign(ev, sk(nspSK), ParseNSP); err != nil {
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
	broken := mutate(t, v.NSP, nspSK, func(e *nip01.Event) { e.Tags = append(e.Tags, []string{"expiration", "01"}) })
	if Live(&broken, nil, 0) {
		t.Fatal("a malformed expiration is not live")
	}
}
