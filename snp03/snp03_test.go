package snp03

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/vectors"
	"github.com/soprinter/go-sharenote/v3/snp01"
)

type vecFile struct {
	Provider, NSP, Pay nip01.Event
	Addresses          map[string]string
	TagEdges           []struct {
		Case         string
		Announcement nip01.Event
		Valid        bool
	} `json:"tag_edges"`
}

// Each tag at the edge of its rule: numbers in digits (seconds and items at most 2^53 - 1, amounts at most 20 digits), one g
// and one price per algorithm.
func TestVectorTagEdges(t *testing.T) {
	v := load(t)
	if len(v.TagEdges) == 0 {
		t.Fatal("no tag_edges")
	}
	for _, c := range v.TagEdges {
		if legacyNSP(&c.Announcement) {
			if _, err := ParseNSP(&c.Announcement); !errors.Is(err, ErrContent) {
				t.Errorf("%s: a legacy NSP announcement: %v", c.Case, err)
			}
			continue
		}
		if _, err := parseAny(&c.Announcement); (err == nil) != c.Valid {
			t.Errorf("%s: %v, want valid %v", c.Case, err, c.Valid)
		}
	}
	p, _ := ParseProvider(&v.Provider)
	if p.Horizon != DefaultHorizon || p.HasHorizon {
		t.Fatal("default horizon", p.Horizon)
	}
	for _, c := range v.TagEdges {
		if c.Case == "provider: horizon 1, the smallest" {
			if p, err := ParseProvider(&c.Announcement); err != nil || p.Horizon != 1 || !p.HasHorizon {
				t.Fatal(p, err)
			}
		}
	}
}

func load(t *testing.T) vecFile {
	var v vecFile
	vectors.Load(t, "snp03.json", &v)
	return v
}

func sk(n uint64) string { return fmt.Sprintf("%064x", n) }

const (
	provSK, nspSK, aliceSK = 0x9A0, 0x5E4, 0xA11CE
	genesis                = "12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2"
)

func TestVectors(t *testing.T) {
	v := load(t)
	p, err := ParseProvider(&v.Provider)
	if err != nil {
		t.Fatal(err)
	}
	if p.MaxNotes != 100 || len(p.Mined) != 1 || p.Mined[0].Largest.String() != "24z00" {
		t.Fatal(p)
	}
	if pr, ok := p.PriceIn("sha256d"); !ok || pr.Amount != "1" || pr.Unit != "sat" || pr.ZBit.String() != "16z00" {
		t.Fatal(pr)
	}
	// The NSP announcement: NspTerms content (snps 96d071e on), both of its groups usable by a v1 reader; a file of
	// snps main before that carries a legacy NSP announcement, not valid now.
	if legacyNSP(&v.NSP) {
		if _, err := ParseNSP(&v.NSP); !errors.Is(err, ErrContent) {
			t.Fatal(err)
		}
	} else {
		n, err := ParseNSP(&v.NSP)
		if err != nil {
			t.Fatal(err)
		}
		if g := n.UsableGroups(DefaultReader()); len(g) != 2 || g[0] != "scrypt-main" || g[1] != "other" || n.Address().String() != v.Addresses["nsp"] {
			t.Fatal(g, n.Address())
		}
	}
	pay, err := ParsePay(&v.Pay)
	if err != nil {
		t.Fatal(err)
	}
	if pay.Min == nil || pay.Min.Amount != "100" || len(pay.Relays) != 1 {
		t.Fatal(pay)
	}
	for key, ev := range map[string]*nip01.Event{"provider": &v.Provider, "nsp": &v.NSP, "pay": &v.Pay} {
		a := AddressOf(ev)
		if a.String() != v.Addresses[key] {
			t.Errorf("%s: %s want %s", key, a, v.Addresses[key])
		}
		back, err := ParseAddress(v.Addresses[key])
		if err != nil || back != a {
			t.Errorf("%s: parse %v %v", key, back, err)
		}
	}
}

// TestBuildReproduces rebuilds every vector from its typed form: same id (the signature differs only by nonce).
func TestBuildReproduces(t *testing.T) {
	v := load(t)
	p, _ := ParseProvider(&v.Provider)
	pay, _ := ParsePay(&v.Pay)
	for name, c := range map[string]struct {
		build func() (nip01.Event, error)
		want  nip01.Event
	}{
		"provider": {func() (nip01.Event, error) { return p.Build(sk(provSK)) }, v.Provider},
		"pay":      {func() (nip01.Event, error) { return pay.Build(sk(aliceSK)) }, v.Pay},
	} {
		ev, err := c.build()
		if err != nil || ev.ID != c.want.ID {
			t.Errorf("%s: %v id %s want %s", name, err, ev.ID, c.want.ID)
		}
	}
}

func TestSelect(t *testing.T) {
	p := Pay{Destinations: []Destination{{"onchain", "addr"}, {Lightning, "a@b.example"}}}
	if d, ok := p.Select(Lightning); !ok || d.Destination != "a@b.example" {
		t.Fatal(d)
	}
	if d, _ := p.Select(Lightning, "onchain"); d.Method != "onchain" {
		t.Fatal("preference is the payee's order")
	}
	if _, ok := p.Select("paypal"); ok {
		t.Fatal("unsupported")
	}
	if f := Filter("ab"); f.Kinds[0] != KindPay || !slices.Equal(f.Tags["d"], []string{Lightning}) || !slices.Equal(f.Authors, []string{"ab"}) {
		t.Fatal(f)
	}
}

// mutate re-signs a copy of base whose tags are tags.
func mutate(t *testing.T, base nip01.Event, key uint64, f func(e *nip01.Event)) nip01.Event {
	e := base
	e.Tags = append([][]string{}, base.Tags...)
	f(&e)
	if err := e.Sign(sk(key)); err != nil {
		t.Fatal(err)
	}
	return e
}

func set(tags ...[]string) func(e *nip01.Event) { return func(e *nip01.Event) { e.Tags = tags } }

func TestProviderRules(t *testing.T) {
	v := load(t)
	d, g, m, pr := v.Provider.Tags[0], v.Provider.Tags[1], v.Provider.Tags[2], v.Provider.Tags[3]
	u := []string{"url", "https://prov.example"}
	cases := map[string]struct {
		f    func(e *nip01.Event)
		want *Error
	}{
		"kind":            {func(e *nip01.Event) { e.Kind = KindNSP }, ErrKind},
		"no d":            {set(g, m), ErrD},
		"two d":           {set(d, d, g, m), ErrD},
		"a url":           {set(d, u, g, m), ErrProviderURL},
		"two urls":        {set(d, u, u, g, m), ErrProviderURL},
		"an empty url":    {set(d, []string{"url", ""}, g, m), ErrProviderURL},
		"url no value":    {set(d, g, m, []string{"url"}), ErrProviderURL},
		"no g":            {set(d, m), ErrG},
		"g unregistered":  {set(d, []string{"g", "blake3", "24z00"}, m), ErrG},
		"g no z-bit":      {set(d, []string{"g", "sha256d"}, m), ErrG},
		"g bad z-bit":     {set(d, []string{"g", "sha256d", "24Z00"}, m), ErrG},
		"g twice":         {set(d, g, g, m), ErrG},
		"no max":          {set(d, g), ErrMax},
		"two max":         {set(d, g, m, m), ErrMax},
		"max leading 0":   {set(d, g, []string{"max", "0100"}), ErrMax},
		"max too big":     {set(d, g, []string{"max", "99999999999999999999"}), ErrMax},
		"price twice":     {set(d, g, m, pr, pr), ErrPrice},
		"price amount":    {set(d, g, m, []string{"price", "1.5", "sat", "sha256d", "16z00"}), ErrPrice},
		"price no unit":   {set(d, g, m, []string{"price", "1", "", "sha256d", "16z00"}), ErrPrice},
		"price short":     {set(d, g, m, []string{"price", "1", "sat", "sha256d"}), ErrPrice},
		"price bad z-bit": {set(d, g, m, []string{"price", "1", "sat", "sha256d", "0z00"}), ErrPrice},
		"price unlisted":  {set(d, g, m, []string{"price", "1", "sat", "scrypt", "16z00"}), ErrPrice},
		"max 0":           {set(d, g, []string{"max", "0"}), ErrMax},
	}
	for name, c := range cases {
		e := mutate(t, v.Provider, provSK, c.f)
		if _, err := ParseProvider(&e); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	bad := v.Provider
	bad.Sig = "00" + bad.Sig[2:]
	if _, err := ParseProvider(&bad); !errors.Is(err, ErrSignature) {
		t.Fatal(err)
	}
	// A price in an algorithm, a second algorithm, and a description all validate.
	e := mutate(t, v.Provider, provSK, func(e *nip01.Event) {
		e.Tags = append(e.Tags, []string{"g", "scrypt-aux", "12z50"})
		e.Content = "fast notes"
	})
	if p, err := ParseProvider(&e); err != nil || len(p.Mined) != 2 {
		t.Fatal(err)
	}
	if _, ok := (&Provider{}).MinedIn("x"); ok {
		t.Fatal("MinedIn")
	}
	if _, ok := (&Provider{}).PriceIn("x"); ok {
		t.Fatal("PriceIn")
	}
}

func TestPayRules(t *testing.T) {
	v := load(t)
	d, p, m, r := v.Pay.Tags[0], v.Pay.Tags[1], v.Pay.Tags[2], v.Pay.Tags[3]
	ln := []string{"d", Lightning}
	cases := map[string]struct {
		f    func(e *nip01.Event)
		want *Error
	}{
		"d neither":         {set([]string{"d", "bitcoin"}, p), ErrD},
		"no pay":            {set(d, m), ErrPayTag},
		"empty lightning":   {set(d, []string{"pay", "lightning", ""}), ErrPayTag},
		"short lightning":   {set(d, []string{"pay", "lightning"}), ErrPayTag},
		"secret in a 4th":   {set(d, []string{"pay", "onchain", "addr", "x?secret=1"}), ErrPayTag},
		"2049-byte element": {set(d, []string{"pay", "onchain", strings.Repeat("a", 2049)}), ErrPayTag},
		"wallet connection": {set(d, []string{"pay", "lightning", "nostr+walletconnect://abc?relay=wss://r&secret=00"}), ErrPayTag},
		"two mins":          {set(d, p, m, m), ErrMin},
		"min not decimal":   {set(d, p, []string{"min", "1e3", "sat"}), ErrMin},
		"min no unit":       {set(d, p, []string{"min", "100"}), ErrMin},
		// P3R14-EXT-01: a min is in msat or sat; any other unit makes the announcement not valid.
		"min usd":            {set(d, p, []string{"min", "5", "usd"}), ErrMin},
		"min SAT":            {set(d, p, []string{"min", "1", "SAT"}), ErrMin},
		"min lightning-msat": {set(d, p, []string{"min", "1000", "lightning-msat"}), ErrMin},
		"min empty unit":     {set(d, p, []string{"min", "1", ""}), ErrMin},
		"relay ws":           {set(d, p, []string{"relay", "ws://alice.example"}), ErrRelay},
	}
	for name, c := range cases {
		e := mutate(t, v.Pay, aliceSK, c.f)
		if _, err := ParsePay(&e); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	e := mutate(t, v.Pay, aliceSK, set(d, []string{"pay", "onchain", "addr"}, p, r, r))
	if pay, err := ParsePay(&e); err != nil || len(pay.Destinations) != 2 || len(pay.Relays) != 2 {
		t.Fatal(err)
	}
	// G-4: a method other than lightning is skipped, not refused; with no lightning destination the announcement
	// is valid and pays nothing.
	for _, tags := range [][][]string{{d, []string{"pay", "paypal", "x"}}, {ln, []string{"pay", "onchain", "addr"}}} {
		e := mutate(t, v.Pay, aliceSK, set(tags...))
		pay, err := ParsePay(&e)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := pay.Lightning(); ok {
			t.Fatal("no lightning destination")
		}
	}
	// P3R7-EXT-01: a pay tag of another method is skipped whatever its other elements; only the bound and the
	// secret rule read them.
	for _, tg := range [][]string{{"pay", "keysend"}, {"pay", "onchain", ""}, {"pay", "", "x"}, {"pay"}, {"pay", "x", "a", "b"},
		{"pay", "onchain", strings.Repeat("a", 2048)}} {
		e := mutate(t, v.Pay, aliceSK, set(ln, tg, []string{"pay", "lightning", "alice@ln.example"}))
		pay, err := ParsePay(&e)
		if err != nil {
			t.Fatalf("%v: %v", tg, err)
		}
		if l, ok := pay.Lightning(); !ok || l.Destination != "alice@ln.example" {
			t.Fatalf("%v: pays %q", tg, l)
		}
	}
	// Content may describe the payee, and round-trips.
	e = mutate(t, v.Pay, aliceSK, func(e *nip01.Event) { e.Content = "pay me" })
	if pay, err := ParsePay(&e); err != nil || pay.Content != "pay me" || pay.Event().Content != "pay me" {
		t.Fatal(err)
	}
}

func TestAddress(t *testing.T) {
	for _, s := range []string{"", "31725:ab:main", "x:" + genesis + ":main", "031725:" + genesis + ":d", "99999:" + genesis + ":d", "31725:" + genesis} {
		if _, err := ParseAddress(s); err == nil {
			t.Errorf("%q parsed", s)
		}
	}
	a, err := ParseAddress("31726:" + genesis + ":a:b")
	if err != nil || a.D != "a:b" {
		t.Fatal(a, err)
	}
	if (&Error{Rule: "x"}).Error() != "snp03: x" || ErrD.Error() == "" {
		t.Fatal("error text")
	}
	_ = snp01.AlgSHA256D
}

func FuzzParse(f *testing.F) {
	f.Add("d", "main", "url", "https://x.example", "g", "sha256d", "1z00")
	f.Fuzz(func(t *testing.T, a, b, c, d, e, g, h string) {
		ev := nip01.Event{Tags: [][]string{{a, b}, {c, d}, {e, g, h}, {"pay", g, h}, {"min", b, d}}, Content: ""}
		for _, kind := range []int{KindProvider, KindNSP, KindPay} {
			ev.Kind = kind
			if err := ev.Sign(sk(provSK)); err != nil {
				t.Fatal(err)
			}
			_, _ = ParseProvider(&ev)
			_, _ = ParseNSP(&ev)
			if p, err := ParsePay(&ev); err == nil && len(p.Destinations) == 0 {
				t.Fatal("pay without destination")
			}
		}
		_, _ = ParseAddress(a + ":" + b)
	})
}

// TestR3A03PayRelays: a Pay announcement carries at most MaxRelays relay tags, each wss (CheckRelays); one with more
// is not valid, never truncated.
func TestR3A03PayRelays(t *testing.T) {
	relays := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("wss://r%d.example", i)
		}
		return out
	}
	if err := CheckRelays(relays(MaxRelays)); err != nil {
		t.Fatal(err)
	}
	for name, rs := range map[string][]string{"9 relays": relays(MaxRelays + 1), "not wss": {"https://r.example"}, "empty": {""}} {
		if err := CheckRelays(rs); !errors.Is(err, ErrRelay) {
			t.Errorf("%s: %v", name, err)
		}
	}
	v := load(t)
	var seen int
	for _, c := range v.TagEdges {
		switch c.Case {
		case "pay: 8 relays, the most":
			if p, err := ParsePay(&c.Announcement); err != nil || len(p.Relays) != MaxRelays {
				t.Fatal(c.Case, err)
			}
			seen++
		case "pay: 9 relays":
			if _, err := ParsePay(&c.Announcement); !errors.Is(err, ErrRelay) {
				t.Fatal(c.Case, err)
			}
			seen++
		}
	}
	if seen != 2 {
		t.Fatal("relay cases missing")
	}
}
