package snp03

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/urlprobes"
	"github.com/soprinter/go-sharenote/v3/snp03/snp03v1"
	"github.com/soprinter/go-sharenote/v3/types/typesv1"
)

// p2pkh is a P2PKH script paying hash h (20 bytes of h).
func p2pkh(h byte) []byte {
	s := []byte{0x76, 0xa9, 0x14}
	for i := 0; i < 20; i++ {
		s = append(s, h)
	}
	return append(s, 0x88, 0xac)
}

func p2wpkh(h byte) []byte {
	s := []byte{0x00, 0x14}
	for i := 0; i < 20; i++ {
		s = append(s, h)
	}
	return s
}

func key32(b byte) []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = b
	}
	return k
}

// sampleGroup is the v1 group of SNP-03's example: flokicoin with dogecoin, 1 % on flokicoin, hourly 50 000 msat,
// 24 hours at least, two endpoints.
func sampleGroup() *snp03v1.Group {
	return &snp03v1.Group{
		Id: "scrypt-main", Label: "Flokicoin + Dogecoin", Algorithm: "scrypt-aux", Parent: "flokicoin", Aux: []string{"dogecoin"},
		Endpoints: []*snp03v1.Endpoint{
			{Url: "https://nsp1.example.com", Priority: 0, Weight: 1, ReceiptPubkey: key32(1)},
			{Url: "https://nsp2.example.com", Priority: 1, Weight: 1, ReceiptPubkey: key32(2)},
		},
		Model: &snp03v1.Group_Service{Service: &snp03v1.ServiceTerms{
			Fees: []*snp03v1.ChainFee{
				{Chain: "flokicoin", Fee: &snp03v1.ChainFee_PpmFee{PpmFee: &snp03v1.PpmFee{Ppm: 10000, Script: p2wpkh(0xdb)}}},
				{Chain: "dogecoin", Fee: &snp03v1.ChainFee_NoFee{NoFee: &snp03v1.NoFee{}}},
			},
			Pricing: &snp03v1.ServiceTerms_Hourly{Hourly: &snp03v1.Hourly{
				Price: &typesv1.Amount{Unit: typesv1.Unit_UNIT_LIGHTNING_MSAT, Value: "50000"}, MinHours: 24}},
		}},
	}
}

func feeOnlyGroup(id string) *snp03v1.Group {
	return &snp03v1.Group{
		Id: id, Algorithm: "scrypt-aux", Parent: "flokicoin",
		Endpoints: []*snp03v1.Endpoint{{Url: "https://nsp1.example.com", ReceiptPubkey: key32(1)}},
		Model: &snp03v1.Group_Service{Service: &snp03v1.ServiceTerms{
			Fees:    []*snp03v1.ChainFee{{Chain: "flokicoin", Fee: &snp03v1.ChainFee_PpmFee{PpmFee: &snp03v1.PpmFee{Ppm: 5000, Script: p2pkh(0x11)}}}},
			Pricing: &snp03v1.ServiceTerms_FeeOnly{FeeOnly: &snp03v1.FeeOnly{}},
		}},
	}
}

func sampleTerms() *snp03v1.NspTerms {
	return &snp03v1.NspTerms{
		Groups:  []*snp03v1.Group{sampleGroup()},
		Payment: []*snp03v1.PaymentMethod{{Method: &snp03v1.PaymentMethod_Zap{Zap: &snp03v1.Zap{LightningAddress: "billing@nsp.example.com", Relays: []string{"wss://relay.example.com"}}}}},
		Info:    &snp03v1.Info{Label: "Example NSP", Contact: "ops@nsp.example.com"},
	}
}

func sampleNSPEvent(t testing.TB, createdAt uint64) nip01.Event {
	t.Helper()
	ev, err := BuildNSP(sk(nspSK), "main", sampleTerms(), createdAt)
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

// signContent signs a kind:31725 at d whose content is the JSON content, tags derived from it.
func signContent(t testing.TB, d, content string, createdAt uint64) nip01.Event {
	t.Helper()
	ev, err := NSPEventContent(d, content, createdAt, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := ev.Sign(sk(nspSK)); err != nil {
		t.Fatal(err)
	}
	return ev
}

// edit returns terms' JSON after f changed its generic form.
func edit(t testing.TB, terms *snp03v1.NspTerms, f func(m map[string]any)) string {
	t.Helper()
	s, err := MarshalTerms(terms)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatal(err)
	}
	f(m)
	b, _ := json.Marshal(m)
	return string(b)
}

func group0(m map[string]any) map[string]any { return m["groups"].([]any)[0].(map[string]any) }

func parseOK(t testing.TB, ev *nip01.Event) NSP {
	t.Helper()
	n, err := ParseNSP(ev)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestNSPParse(t *testing.T) {
	ev := sampleNSPEvent(t, 1700000000)
	n := parseOK(t, &ev)
	if !slices.Equal(n.Chains, []string{"dogecoin", "flokicoin"}) || !slices.Equal(n.Algorithms, []string{"scrypt-aux"}) ||
		!slices.Equal(n.Models, []string{"hourly"}) {
		t.Fatal(n.Chains, n.Algorithms, n.Models)
	}
	if n.Address().String() != "31725:"+ev.PubKey+":main" || len(n.Groups) != 1 || n.Groups[0].ID != "scrypt-main" {
		t.Fatal(n)
	}
	u, err := n.Usable("scrypt-main", DefaultReader())
	if err != nil {
		t.Fatal(err)
	}
	if len(u.Aux) != 1 || u.Aux[0].ID != "dogecoin" || len(u.Endpoints) != 2 || !u.Price.Valid() {
		t.Fatal(u)
	}
	// The example's content as the spec prints it decodes to the same terms.
	example := `{"groups":[{"id":"scrypt-main","label":"Flokicoin + Dogecoin","algorithm":"scrypt-aux","parent":"flokicoin","aux":["dogecoin"],
	"endpoints":[{"url":"https://nsp1.example.com","priority":0,"weight":1,"receipt_pubkey":"urogPCS9qa9mmpsvVxhAdMVCSt7olNfJm8/5dPLow9o="},
	{"url":"https://nsp2.example.com","priority":1,"weight":1,"receipt_pubkey":"PaWOhCfWxih9vc29KBVxFyqmiAXvT6fIEVN1GFJ8M34="}],
	"service":{"fees":[{"chain":"flokicoin","ppm_fee":{"ppm":10000,"script":"ABTbaCzxl4fqFFd2F2jX9iejEAJmNQ=="}},{"chain":"dogecoin","no_fee":{}}],
	"hourly":{"price":{"unit":"UNIT_LIGHTNING_MSAT","value":"50000"},"min_hours":24}}}],
	"payment":[{"zap":{"lightning_address":"billing@nsp.example.com","relays":["wss://relay.example.com"]}}],
	"info":{"label":"Example NSP","contact":"ops@nsp.example.com"}}`
	ex := signContent(t, "main", example, 1700000000)
	en := parseOK(t, &ex)
	if _, err := en.Usable("scrypt-main", DefaultReader()); err != nil {
		t.Fatal(err)
	}
	var tags []string
	for _, tg := range ex.Tags[1:] {
		tags = append(tags, tg[0]+"="+tg[1])
	}
	if !slices.Equal(tags, []string{"c=dogecoin", "c=flokicoin", "g=scrypt-aux", "m=hourly"}) {
		t.Fatal(tags)
	}
}

func TestNSPInvalid(t *testing.T) {
	good := sampleNSPEvent(t, 1700000000)
	retag := func(f func(tags [][]string) [][]string) nip01.Event {
		e := good
		e.Tags = f(append([][]string{}, good.Tags...))
		if err := e.Sign(sk(nspSK)); err != nil {
			t.Fatal(err)
		}
		return e
	}
	content := func(c string) nip01.Event {
		e := good
		e.Content = c
		if err := e.Sign(sk(nspSK)); err != nil {
			t.Fatal(err)
		}
		return e
	}
	forged := good
	forged.Sig = strings.Repeat("0", 128)
	cases := []struct {
		name string
		ev   nip01.Event
		want *Error
	}{
		{"forged signature", forged, ErrSignature},
		{"a c tag missing", retag(func(t [][]string) [][]string { return slices.Delete(t, 1, 2) }), ErrNSPTags},
		{"a c tag repeated", retag(func(t [][]string) [][]string { return append(t, []string{"c", "dogecoin"}) }), ErrNSPTags},
		{"an extra c tag", retag(func(t [][]string) [][]string { return append(t, []string{"c", "pepecoin"}) }), ErrNSPTags},
		{"g missing", retag(func(t [][]string) [][]string { return slices.Delete(t, 3, 4) }), ErrNSPTags},
		{"m fee-only beside hourly", retag(func(t [][]string) [][]string { return append(t, []string{"m", "fee-only"}) }), ErrNSPTags},
		{"m missing", retag(func(t [][]string) [][]string { return slices.Delete(t, 4, 5) }), ErrNSPTags},
		{"content not JSON", content("{"), ErrContent},
		{"content a list", content("[]"), ErrContent},
		{"trailing data", content(good.Content + "{}"), ErrContent},
		{"a duplicate key", content(strings.Replace(good.Content, `{"groups"`, `{"info":{},"groups"`, 1)), ErrContent},
		{"info of the wrong type", content(strings.Replace(good.Content, `"info":{`, `"info":7,"x":{`, 1)), ErrContent},
		{"payment not a list", content(strings.Replace(good.Content, `"payment":[`, `"payment":{"a":[`, 1) + "}"), ErrContent},
		{"no group", content(`{"groups":[]}`), ErrGroups},
		{"two d", retag(func(t [][]string) [][]string { return append(t, []string{"d", "x"}) }), ErrD},
	}
	for _, c := range cases {
		if _, err := ParseNSP(&c.ev); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	// P3F-6: an unknown top-level key (a post-v1 field, or a lowerCamel name) is ignored and kept for display; the
	// version stays valid with every group as it was.
	for _, c := range []struct {
		name, content string
		want          []Unknown
	}{
		{"an unknown field in NspTerms", strings.Replace(good.Content, `{"groups"`, `{"sla":{"x":1},"groups"`, 1), []Unknown{{"sla", `{"x":1}`}}},
		{"a lowerCamel top-level name", strings.Replace(good.Content, `"info"`, `"Info"`, 1), nil},
		{"two unknowns, sorted", strings.Replace(good.Content, `{"groups"`, `{"zz":1,"aa":"b","groups"`, 1), []Unknown{{"aa", `"b"`}, {"zz", "1"}}},
	} {
		ev := content(c.content)
		n, err := ParseNSP(&ev)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if c.want != nil && !slices.Equal(n.Unknowns, c.want) {
			t.Errorf("%s: unknowns %v, want %v", c.name, n.Unknowns, c.want)
		}
		if len(n.Unknowns) == 0 {
			t.Errorf("%s: no unknown kept", c.name)
		}
		if g := n.UsableGroups(DefaultReader()); len(g) == 0 {
			t.Errorf("%s: no usable group", c.name)
		}
	}
	// An m value this reader does not know is not compared: the group whose case it is adds none for this reader.
	e := retag(func(t [][]string) [][]string { return append(t, []string{"m", "per-block"}) })
	if _, err := ParseNSP(&e); err != nil {
		t.Fatal(err)
	}
	// No groups and no tags: invalid because a version has one or more groups.
	empty := signContent(t, "main", `{"groups":[]}`, 1)
	if _, err := ParseNSP(&empty); !errors.Is(err, ErrGroups) {
		t.Fatal(err)
	}
}

func TestUsable(t *testing.T) {
	r := DefaultReader()
	type mod func(g *snp03v1.Group, terms *snp03v1.NspTerms)
	svc := func(g *snp03v1.Group) *snp03v1.ServiceTerms { return g.GetService() }
	cases := []struct {
		name string
		f    mod
		why  string
	}{
		{"v1 example", func(*snp03v1.Group, *snp03v1.NspTerms) {}, ""},
		{"id empty", func(g *snp03v1.Group, _ *snp03v1.NspTerms) { g.Id = "" }, WhyID},
		{"id upper case", func(g *snp03v1.Group, _ *snp03v1.NspTerms) { g.Id = "Main" }, WhyID},
		{"id 65 bytes", func(g *snp03v1.Group, _ *snp03v1.NspTerms) { g.Id = strings.Repeat("a", 65) }, WhyID},
		{"model unset", func(g *snp03v1.Group, _ *snp03v1.NspTerms) { g.Model = nil }, WhyModel},
		{"pricing unset", func(g *snp03v1.Group, _ *snp03v1.NspTerms) { svc(g).Pricing = nil }, WhyPricing},
		{"parent fee unset", func(g *snp03v1.Group, _ *snp03v1.NspTerms) { svc(g).Fees[0].Fee = nil }, WhyParentFee},
		{"a ChainFee missing", func(g *snp03v1.Group, _ *snp03v1.NspTerms) { svc(g).Fees = svc(g).Fees[:1] }, WhyFeeEntries},
		{"a ChainFee repeated", func(g *snp03v1.Group, _ *snp03v1.NspTerms) { svc(g).Fees = append(svc(g).Fees, svc(g).Fees[1]) }, WhyFeeEntries},
		{"a ChainFee for a chain outside the group", func(g *snp03v1.Group, _ *snp03v1.NspTerms) {
			svc(g).Fees = append(svc(g).Fees, &snp03v1.ChainFee{Chain: "pepecoin", Fee: &snp03v1.ChainFee_NoFee{NoFee: &snp03v1.NoFee{}}})
		}, WhyFeeEntries},
		{"ppm 0", func(g *snp03v1.Group, _ *snp03v1.NspTerms) { svc(g).Fees[0].GetPpmFee().Ppm = 0 }, WhyPPM},
		{"ppm 1000001", func(g *snp03v1.Group, _ *snp03v1.NspTerms) { svc(g).Fees[0].GetPpmFee().Ppm = 1000001 }, WhyPPM},
		{"fee script P2SH", func(g *snp03v1.Group, _ *snp03v1.NspTerms) {
			svc(g).Fees[0].GetPpmFee().Script = append(append([]byte{0xa9, 0x14}, make([]byte, 20)...), 0x87)
		}, WhyFeeScript},
		{"fee script P2WPKH on a chain without segwit", func(g *snp03v1.Group, _ *snp03v1.NspTerms) {
			svc(g).Fees[1].Fee = &snp03v1.ChainFee_PpmFee{PpmFee: &snp03v1.PpmFee{Ppm: 1, Script: p2wpkh(1)}}
		}, WhyFeeScript},
		{"fee script carrying FA BE 6D 6D", func(g *snp03v1.Group, _ *snp03v1.NspTerms) {
			s := p2pkh(0)
			copy(s[5:], []byte{0xfa, 0xbe, 0x6d, 0x6d})
			svc(g).Fees[0].GetPpmFee().Script = s
		}, WhyFeeScript},
		{"parent unknown", func(g *snp03v1.Group, _ *snp03v1.NspTerms) { g.Parent = "bitcoin"; svc(g).Fees[0].Chain = "bitcoin" }, WhyParent},
		{"parent aux-only", func(g *snp03v1.Group, _ *snp03v1.NspTerms) {
			g.Parent, g.Aux = "dogecoin", []string{"flokicoin"}
			svc(g).Fees[0].Chain, svc(g).Fees[1].Chain = "dogecoin", "flokicoin"
		}, WhyParent},
		{"algorithm not the parent's", func(g *snp03v1.Group, _ *snp03v1.NspTerms) { g.Algorithm = "sha256d-aux" }, WhyAlgorithm},
		{"algorithm not merged", func(g *snp03v1.Group, _ *snp03v1.NspTerms) { g.Algorithm = "scrypt" }, WhyAlgorithm},
		{"aux the parent", func(g *snp03v1.Group, _ *snp03v1.NspTerms) {
			g.Aux = []string{"flokicoin"}
			svc(g).Fees = svc(g).Fees[:1]
		}, WhyAux},
		{"aux repeated", func(g *snp03v1.Group, _ *snp03v1.NspTerms) { g.Aux = []string{"dogecoin", "dogecoin"} }, WhyAux},
		{"hourly without payment", func(_ *snp03v1.Group, terms *snp03v1.NspTerms) { terms.Payment = nil }, WhyPayment},
		{"hourly with a zap without a Lightning address", func(_ *snp03v1.Group, terms *snp03v1.NspTerms) {
			terms.Payment[0].GetZap().LightningAddress = "not-an-address"
		}, WhyPayment},
		{"hourly with a zap of 9 relays", func(_ *snp03v1.Group, terms *snp03v1.NspTerms) {
			z := terms.Payment[0].GetZap()
			for len(z.Relays) < 9 {
				z.Relays = append(z.Relays, "wss://r.example")
			}
		}, WhyPayment},
		{"price 0", func(g *snp03v1.Group, _ *snp03v1.NspTerms) { svc(g).GetHourly().Price.Value = "0" }, WhyPrice},
		{"price in chain sat", func(g *snp03v1.Group, _ *snp03v1.NspTerms) {
			svc(g).GetHourly().Price = &typesv1.Amount{Unit: typesv1.Unit_UNIT_CHAIN_SAT, Chain: "flokicoin", Value: "5"}
		}, WhyPrice},
		{"price unit unset", func(g *snp03v1.Group, _ *snp03v1.NspTerms) { svc(g).GetHourly().Price.Unit = 0 }, WhyPrice},
		{"price a leading zero", func(g *snp03v1.Group, _ *snp03v1.NspTerms) { svc(g).GetHourly().Price.Value = "050" }, WhyPrice},
		{"price negative", func(g *snp03v1.Group, _ *snp03v1.NspTerms) { svc(g).GetHourly().Price.Value = "-5" }, WhyPrice},
		{"price absent", func(g *snp03v1.Group, _ *snp03v1.NspTerms) { svc(g).GetHourly().Price = nil }, WhyPrice},
		{"min_hours 0", func(g *snp03v1.Group, _ *snp03v1.NspTerms) { svc(g).GetHourly().MinHours = 0 }, WhyPrice},
		{"a top-level required capability unknown", func(_ *snp03v1.Group, terms *snp03v1.NspTerms) {
			terms.RequiredCapabilities = []string{"snp07.client-tree"}
		}, WhyCapability},
		{"a group required capability unknown", func(g *snp03v1.Group, _ *snp03v1.NspTerms) { g.RequiredCapabilities = []string{"snp99.x"} }, WhyCapability},
		{"an offered capability unknown: ignored", func(g *snp03v1.Group, terms *snp03v1.NspTerms) {
			g.Capabilities, terms.Capabilities = []string{"snp99.x"}, []string{"snp99.y"}
		}, ""},
		{"no usable endpoint: receipt_pubkey missing", func(g *snp03v1.Group, _ *snp03v1.NspTerms) {
			for _, e := range g.Endpoints {
				e.ReceiptPubkey = nil
			}
		}, WhyNoEndpoint},
		{"no usable endpoint: http and a path", func(g *snp03v1.Group, _ *snp03v1.NspTerms) {
			g.Endpoints[0].Url, g.Endpoints[1].Url = "http://nsp1.example.com", "https://nsp2.example.com/v1"
		}, WhyNoEndpoint},
		{"no usable endpoint: unknown required capability", func(g *snp03v1.Group, _ *snp03v1.NspTerms) {
			for _, e := range g.Endpoints {
				e.RequiredCapabilities = []string{"snp07.client-tree"}
			}
		}, WhyNoEndpoint},
		// P3F8-5 (P3R8-AUD-02): no receipt key at two urls of the version; P3R9-AUD-04: no url with two keys.
		{"one receipt key at two endpoints", func(g *snp03v1.Group, _ *snp03v1.NspTerms) {
			g.Endpoints[1].ReceiptPubkey = key32(1)
		}, WhyReceiptKeyShared},
		{"one url with two receipt keys", func(g *snp03v1.Group, _ *snp03v1.NspTerms) {
			g.Endpoints = append(g.Endpoints, &snp03v1.Endpoint{Url: "https://nsp1.example.com", ReceiptPubkey: key32(3)})
		}, WhyReceiptKeyShared},
		{"one url with two receipt keys in two groups", func(_ *snp03v1.Group, terms *snp03v1.NspTerms) {
			o := feeOnlyGroup("other")
			o.Endpoints[0].ReceiptPubkey = key32(3)
			terms.Groups = append(terms.Groups, o)
		}, WhyReceiptKeyShared},
		{"one url with a short second key: not compared", func(g *snp03v1.Group, _ *snp03v1.NspTerms) {
			g.Endpoints = append(g.Endpoints, &snp03v1.Endpoint{Url: "https://nsp1.example.com", ReceiptPubkey: []byte{3}})
		}, ""},
		{"one receipt key shared with another group's endpoint", func(_ *snp03v1.Group, terms *snp03v1.NspTerms) {
			o := feeOnlyGroup("other")
			o.Endpoints[0].Url = "https://nsp3.example.com"
			terms.Groups = append(terms.Groups, o)
		}, WhyReceiptKeyShared},
		{"one receipt key shared with an unusable endpoint (http)", func(g *snp03v1.Group, _ *snp03v1.NspTerms) {
			g.Endpoints = append(g.Endpoints, &snp03v1.Endpoint{Url: "http://nsp9.example.com", ReceiptPubkey: key32(2)})
		}, WhyReceiptKeyShared},
		{"one url and key listed by two groups", func(_ *snp03v1.Group, terms *snp03v1.NspTerms) {
			terms.Groups = append(terms.Groups, feeOnlyGroup("other"))
		}, ""},
		{"a short receipt key repeated: skipped, not compared", func(g *snp03v1.Group, _ *snp03v1.NspTerms) {
			g.Endpoints = append(g.Endpoints, &snp03v1.Endpoint{Url: "https://nsp8.example.com", ReceiptPubkey: []byte{1}},
				&snp03v1.Endpoint{Url: "https://nsp9.example.com", ReceiptPubkey: []byte{1}})
		}, ""},
		{"no usable endpoint before a shared key", func(g *snp03v1.Group, _ *snp03v1.NspTerms) {
			g.Endpoints[0].Url, g.Endpoints[1].Url = "http://nsp1.example.com", "http://nsp2.example.com"
			g.Endpoints[1].ReceiptPubkey = key32(1)
		}, WhyNoEndpoint},
		{"fee-only needs no payment", func(g *snp03v1.Group, terms *snp03v1.NspTerms) {
			*g = *feeOnlyGroup("scrypt-main")
			terms.Payment = nil
		}, ""},
	}
	for _, c := range cases {
		terms := sampleTerms()
		c.f(terms.Groups[0], terms)
		id := terms.Groups[0].Id
		ev, err := BuildNSP(sk(nspSK), "main", terms, 1)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		n := parseOK(t, &ev)
		_, err = n.Usable(id, r)
		var ue *UnusableError
		switch {
		case c.why == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.why != "" && (!errors.As(err, &ue) || ue.Code != c.why):
			t.Errorf("%s: %v, want %q", c.name, err, c.why)
		}
	}
}

func TestUsableUnknowns(t *testing.T) {
	r := DefaultReader()
	terms := sampleTerms()
	terms.Groups = append(terms.Groups, feeOnlyGroup("other"))
	usable := func(content, id string) error {
		ev := signContent(t, "main", content, 1)
		n := parseOK(t, &ev)
		_, err := n.Usable(id, r)
		return err
	}
	cases := []struct {
		name  string
		f     func(m map[string]any)
		id    string
		usage string // "" usable, else the reason prefix
	}{
		{"an unknown model case: model unset", func(m map[string]any) {
			g := group0(m)
			g["lease"] = g["service"]
			delete(g, "service")
		}, "scrypt-main", WhyModel},
		{"an unknown pricing case: pricing unset", func(m map[string]any) {
			s := group0(m)["service"].(map[string]any)
			s["per_block"] = s["hourly"]
			delete(s, "hourly")
		}, "scrypt-main", WhyPricing},
		{"an unknown fee case on the parent: fee unset", func(m map[string]any) {
			f := group0(m)["service"].(map[string]any)["fees"].([]any)[0].(map[string]any)
			f["share_fee"] = f["ppm_fee"]
			delete(f, "ppm_fee")
		}, "scrypt-main", WhyParentFee},
		{"an unknown fee case on an aux: that aux not offered, the group usable", func(m map[string]any) {
			f := group0(m)["service"].(map[string]any)["fees"].([]any)[1].(map[string]any)
			f["share_fee"] = f["no_fee"]
			delete(f, "no_fee")
		}, "scrypt-main", ""},
		{"an unknown enum value of the price unit: unit unset", func(m map[string]any) {
			group0(m)["service"].(map[string]any)["hourly"].(map[string]any)["price"].(map[string]any)["unit"] = "UNIT_USD_CENT"
		}, "scrypt-main", WhyPrice},
		{"an unknown field in the group: usable (readers ignore it)", func(m map[string]any) { group0(m)["sla"] = "99.9" }, "scrypt-main", ""},
		{"two oneof cases set: the group malformed", func(m map[string]any) {
			group0(m)["service"].(map[string]any)["fee_only"] = map[string]any{}
		}, "scrypt-main", WhyMalformed},
		{"a group of the wrong JSON type: malformed, the other usable", func(m map[string]any) {
			gs := m["groups"].([]any)
			gs[0] = map[string]any{"id": "scrypt-main", "aux": "dogecoin", "parent": "flokicoin", "algorithm": "scrypt-aux"}
		}, "other", ""},
		{"a v1 group beside a group with an unknown model and its own required capability stays usable", func(m map[string]any) {
			gs := m["groups"].([]any)
			gs = append(gs, map[string]any{"id": "lease", "algorithm": "scrypt-aux", "parent": "flokicoin",
				"required_capabilities": []any{"snp03.lease"}, "lease": map[string]any{"term": "30d"}})
			m["groups"] = gs
		}, "other", ""},
	}
	for _, c := range cases {
		content := edit(t, terms, c.f)
		err := usable(content, c.id)
		var ue *UnusableError
		switch {
		case c.usage == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.usage != "" && (!errors.As(err, &ue) || ue.Code != c.usage):
			t.Errorf("%s: %v, want %q", c.name, err, c.usage)
		}
	}
	// The aux chain whose fee is unknown is not offered.
	content := edit(t, terms, cases[3].f)
	ev := signContent(t, "main", content, 1)
	n := parseOK(t, &ev)
	if u, err := n.Usable("scrypt-main", r); err != nil || len(u.Aux) != 0 {
		t.Fatal(u, err)
	}
	// An aux chain unknown to the registry is not offered.
	terms2 := sampleTerms()
	terms2.Groups[0].Aux = []string{"dogecoin", "newcoin"}
	svc := terms2.Groups[0].GetService()
	svc.Fees = append(svc.Fees, &snp03v1.ChainFee{Chain: "newcoin", Fee: &snp03v1.ChainFee_NoFee{NoFee: &snp03v1.NoFee{}}})
	ev2, err := BuildNSP(sk(nspSK), "main", terms2, 1)
	if err != nil {
		t.Fatal(err)
	}
	n2 := parseOK(t, &ev2)
	if u, err := n2.Usable("scrypt-main", r); err != nil || len(u.Aux) != 1 {
		t.Fatal(u, err)
	}
	// A repeated group id within one version: neither is usable.
	terms3 := sampleTerms()
	terms3.Groups = append(terms3.Groups, sampleGroup())
	ev3, _ := BuildNSP(sk(nspSK), "main", terms3, 1)
	n3 := parseOK(t, &ev3)
	if _, err := n3.Usable("scrypt-main", r); err == nil || !strings.Contains(err.Error(), WhyIDRepeated) {
		t.Fatal(err)
	}
	// A reader that knows a capability uses the scope that requires it.
	terms4 := sampleTerms()
	terms4.RequiredCapabilities = []string{"snp07.client-tree"}
	ev4, _ := BuildNSP(sk(nspSK), "main", terms4, 1)
	n4 := parseOK(t, &ev4)
	if _, err := n4.Usable("scrypt-main", &Reader{Registry: r.Registry, Capabilities: []string{"snp07.client-tree"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := n4.Usable("absent", r); err == nil {
		t.Fatal("absent group")
	}
}

func TestEndpointUsable(t *testing.T) {
	r := DefaultReader()
	for _, c := range []struct {
		url  string
		key  []byte
		caps []string
		ok   bool
	}{
		{"https://nsp.example.com", key32(1), nil, true},
		{"https://nsp.example.com:8443", key32(1), nil, true},
		{"https://nsp.example.com/", key32(1), nil, false},
		{"https://nsp.example.com/v1", key32(1), nil, false},
		{"https://nsp.example.com?x=1", key32(1), nil, false},
		{"https://user@nsp.example.com", key32(1), nil, false},
		{"http://nsp.example.com", key32(1), nil, false},
		{"https://nsp.example.com", key32(1)[:31], nil, false},
		{"https://nsp.example.com", append(key32(1), 1), nil, false},
		{"https://nsp.example.com", key32(1), []string{"snp07.client-tree"}, false},
	} {
		e := &snp03v1.Endpoint{Url: c.url, ReceiptPubkey: c.key, RequiredCapabilities: c.caps}
		if EndpointUsable(e, r) != c.ok {
			t.Errorf("%s %d %v: want %v", c.url, len(c.key), c.caps, c.ok)
		}
	}
}

func TestVersionsOrder(t *testing.T) {
	a := NSP{ID: "bb", CreatedAt: 10}
	b := NSP{ID: "aa", CreatedAt: 10}
	c := NSP{ID: "00", CreatedAt: 9}
	if !Newer(&b, &a) || Newer(&a, &b) || !Newer(&a, &c) || Newer(&c, &a) {
		t.Fatal("order: created_at, then the lower id")
	}
	vs := []NSP{a, c, b}
	SortVersions(vs)
	if vs[0].ID != "00" || vs[1].ID != "bb" || vs[2].ID != "aa" {
		t.Fatal(vs)
	}
	// A group's newest version is the newest that contains it.
	e1, e2 := sampleNSPEvent(t, 100), sampleNSPEvent(t, 200)
	terms := sampleTerms()
	terms.Groups = []*snp03v1.Group{feeOnlyGroup("other")}
	e3, _ := BuildNSP(sk(nspSK), "main", terms, 300)
	n1, n2, n3 := parseOK(t, &e1), parseOK(t, &e2), parseOK(t, &e3)
	if v, ok := GroupNewest([]NSP{n3, n1, n2}, "scrypt-main"); !ok || v.ID != n2.ID {
		t.Fatal(v)
	}
	if _, ok := GroupNewest([]NSP{n1}, "other"); ok {
		t.Fatal("not contained")
	}
}

func TestGroupIDTaken(t *testing.T) {
	main := sampleNSPEvent(t, 100)
	second, err := BuildNSP(sk(nspSK), "second", sampleTerms(), 200)
	if err != nil {
		t.Fatal(err)
	}
	other, err := BuildNSP(sk(provSK), "main", sampleTerms(), 50)
	if err != nil {
		t.Fatal(err)
	}
	m, s, o := parseOK(t, &main), parseOK(t, &second), parseOK(t, &other)
	all := []NSP{m, s, o}
	if h, ok := GroupHolder(all, m.PubKey, "scrypt-main"); !ok || h != m.Address() {
		t.Fatal(h)
	}
	if err := CheckGroupID(&s, all, "scrypt-main"); !errors.Is(err, ErrGroupIDTaken) {
		t.Fatal("a second address of the announcer reusing a held id", err)
	}
	if err := CheckGroupID(&m, all, "scrypt-main"); err != nil {
		t.Fatal("the holder", err)
	}
	// Another announcer's group of the same id is its own: ids are unique per announcer.
	if err := CheckGroupID(&o, all, "scrypt-main"); err != nil {
		t.Fatal(err)
	}
	// A later version of the holder keeps the id.
	m2 := sampleNSPEvent(t, 300)
	mv := parseOK(t, &m2)
	if err := CheckGroupID(&mv, all, "scrypt-main"); err != nil {
		t.Fatal(err)
	}
}

func TestProviderPayment(t *testing.T) {
	v := load(t)
	base := v.Provider
	cases := []struct {
		name  string
		tags  [][]string
		ok    bool
		known int
	}{
		{"a zap with relays", [][]string{{"payment", "zap", "orders@prov.example.com", "wss://r1.example", "wss://r2.example"}}, true, 1},
		{"a zap without relays", [][]string{{"payment", "zap", "orders@prov.example.com"}}, true, 1},
		{"an unknown case is kept and skipped", [][]string{{"payment", "bolt12", "lno1xyz"}, {"payment", "zap", "a@b.example"}}, true, 1},
		{"only an unknown case", [][]string{{"payment", "bolt12", "lno1xyz"}}, true, 0},
		{"a zap without an address", [][]string{{"payment", "zap"}}, false, 0},
		{"a zap to a bad address", [][]string{{"payment", "zap", "Orders@prov.example.com"}}, false, 0},
		{"a zap with a ws relay", [][]string{{"payment", "zap", "a@b.example", "ws://r.example"}}, false, 0},
		{"a zap with 9 relays", [][]string{append([]string{"payment", "zap", "a@b.example"}, slices.Repeat([]string{"wss://r.example"}, 9)...)}, false, 0},
		{"an empty case", [][]string{{"payment", ""}}, false, 0},
	}
	for _, c := range cases {
		e := mutate(t, base, provSK, func(e *nip01.Event) { e.Tags = append(e.Tags, c.tags...) })
		p, err := ParseProvider(&e)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if err != nil {
			if !errors.Is(err, ErrPayment) {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		z, ok := p.Zap()
		if ok != (c.known == 1) {
			t.Errorf("%s: zap %v", c.name, ok)
		}
		// Round trip.
		back, err := ParseProvider(&e)
		if ev := p.Event(); err != nil || len(ev.Tags) != len(e.Tags) || (ok && z.Address != back.Payment[len(back.Payment)-1].Address) {
			t.Errorf("%s: round trip", c.name)
		}
	}
}

func TestLightningAddress(t *testing.T) {
	for s, ok := range map[string]bool{
		"alice@example.com": true, "a.b-c_d+tips@sub.example.co": true, "0@x.io": true, "alice@xn--bcher-kva.example": true,
		"": false, "alice": false, "@example.com": false, "alice@": false, "Alice@example.com": false, "alice@Example.com": false,
		"alice@localhost": false, "alice@-x.com": false, "alice@x-.com": false, "alice@x..com": false, "a@b@c.com": false,
		"alice@exa mple.com": false, "ali ce@example.com": false, strings.Repeat("a", 310) + "@example.com": false,
		// P3F4-6 (P3R4-COR-02): a domain is a name, never an IP address — no dotted quad, no IPv4 shorthand.
		"a@127.0.0.1": false, "a@0x7f.0.0.1": false, "a@0x7f.1": false, "a@example.123": false, "a@1.2.3.4": false,
		"a@169.254.169.254": false, "a@example.0x": false, "a@example.0xab": false, "a@0xab.example.com": true,
		"a@123.example.com": true, "a@example.x123": true, "a@example.0x1g": true,
	} {
		if IsLightningAddress(s) != ok {
			t.Errorf("%q: want %v", s, ok)
		}
	}
}

func FuzzParseNSP(f *testing.F) {
	ev := sampleNSPEvent(f, 1)
	f.Add(ev.Content)
	f.Add(`{"groups":[{"id":"x","service":{"fee_only":{},"hourly":{}}}]}`)
	f.Add(`{"groups":[{"id":"x","x":{"y":[1,2,{"z":null}]}}],"payment":[{"q":1}]}`)
	f.Fuzz(func(t *testing.T, content string) {
		e, err := NSPEventContent("main", content, 1, 0, false)
		if err != nil {
			return
		}
		if err := e.Sign(sk(nspSK)); err != nil {
			t.Fatal(err)
		}
		n, err := ParseNSP(&e)
		if err != nil {
			return
		}
		// Whatever parses has groups, and each decided group has a decision that does not panic.
		for _, g := range n.Groups {
			_, _ = n.Usable(g.ID, DefaultReader())
			_ = AutoAccept(&n, &n, g.ID, DefaultReader())
		}
		// The known part re-encodes to content that parses with the same usable groups.
		re, err := BuildNSP(sk(nspSK), "main", n.Terms(), 1)
		if err != nil {
			return // a malformed group was dropped, which may leave no group
		}
		back := parseOK(t, &re)
		if !slices.Equal(back.UsableGroups(DefaultReader()), n.UsableGroups(DefaultReader())) &&
			len(n.Groups) == len(back.Groups) {
			t.Fatalf("usable groups changed: %v vs %v", back.UsableGroups(DefaultReader()), n.UsableGroups(DefaultReader()))
		}
	})
}

func FuzzStrictDecode(f *testing.F) {
	f.Add(`{"id":"a","endpoints":[{"url":"https://x.example","zz":[1]}],"service":{"fees":[{"chain":"c","q":{}}]}}`)
	f.Add(`{"a":1,"a":2}`)
	f.Fuzz(func(t *testing.T, s string) {
		g := &snp03v1.Group{}
		unk, err := strictDecode([]byte(s), g)
		if err != nil {
			return
		}
		for i := 1; i < len(unk); i++ {
			if unk[i-1].Path > unk[i].Path {
				t.Fatal("unknowns not sorted")
			}
		}
	})
}

// PY-1: content nested deeper than MaxDepth is not protojson this reader takes; at MaxDepth it is.
func TestNSPDepth(t *testing.T) {
	nested := func(depth int) string {
		// The top object (1), groups (2), a group (3), then depth − 3 arrays in an unknown field of the group.
		inner := strings.Repeat("[", depth-3) + strings.Repeat("]", depth-3)
		g := edit(t, sampleTerms(), func(map[string]any) {})
		return strings.Replace(g, `"id":"scrypt-main"`, `"id":"scrypt-main","deep":`+inner, 1)
	}
	at := signContent(t, "main", nested(MaxDepth), 1)
	n, err := ParseNSP(&at)
	if err != nil || len(n.UsableGroups(DefaultReader())) != 1 {
		t.Fatal(err)
	}
	past := at // the same tags: NSPEventContent refuses to derive them from content it cannot read
	past.Content = nested(MaxDepth + 1)
	if err := past.Sign(sk(nspSK)); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseNSP(&past); !errors.Is(err, ErrContent) {
		t.Fatal(err)
	}
	if _, err := parseJSON([]byte(strings.Repeat("[", 100000) + strings.Repeat("]", 100000))); err == nil {
		t.Fatal("a 100 000-deep list")
	}
}

// P3R2-ATT-08: one endpoint-url grammar. The table probes the spellings general URL parsers disagree on.
func TestIsEndpointURL(t *testing.T) {
	for u, ok := range urlprobes.Endpoint() {
		if IsEndpointURL(u) != ok {
			t.Errorf("%q: want %v", u, ok)
		}
	}
	long := strings.Repeat("a", 63)
	for u, ok := range map[string]bool{
		"https://" + long + ".com":                                         true,
		"https://" + long + "a.com":                                        false,
		"https://" + strings.Repeat(long+".", 3) + strings.Repeat("a", 61): true,  // 253
		"https://" + strings.Repeat(long+".", 3) + strings.Repeat("a", 62): false, // 254
	} {
		if IsEndpointURL(u) != ok {
			t.Errorf("%d bytes: want %v", len(u), ok)
		}
	}
}

// FuzzIsEndpointURL: an accepted url is pure printable ASCII with no character outside the grammar's.
func FuzzIsEndpointURL(f *testing.F) {
	for u := range urlprobes.Endpoint() {
		f.Add(u)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if !IsEndpointURL(s) {
			return
		}
		for i := 0; i < len(s); i++ {
			c := s[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && strings.IndexByte(".-:/[]", c) < 0 {
				t.Fatalf("%q accepted with %q", s, c)
			}
		}
	})
}
