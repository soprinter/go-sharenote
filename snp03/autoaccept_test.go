package snp03

import (
	"errors"
	"math/rand/v2"
	"strconv"
	"testing"

	"github.com/soprinter/go-sharenote/v3/snp03/snp03v1"
)

// acceptBase is the accepted version: the client's group scrypt-main (hourly), another group (fee-only), one zap.
func acceptBase() *snp03v1.NspTerms {
	t := sampleTerms()
	t.Groups = append(t.Groups, feeOnlyGroup("other"))
	return t
}

type jm = map[string]any

func grp(m jm, id string) jm {
	for _, g := range m["groups"].([]any) {
		if g.(jm)["id"] == id {
			return g.(jm)
		}
	}
	return nil
}

func svcOf(m jm, id string) jm { return grp(m, id)["service"].(jm) }

func feeOf(m jm, id string, i int) jm { return svcOf(m, id)["fees"].([]any)[i].(jm) }

func hourlyOf(m jm) jm { return svcOf(m, "scrypt-main")["hourly"].(jm) }

func endpointOf(m jm, i int) jm { return grp(m, "scrypt-main")["endpoints"].([]any)[i].(jm) }

func zapOf(m jm, i int) jm { return m["payment"].([]any)[i].(jm)["zap"].(jm) }

func addPayment(m jm, entry jm) { m["payment"] = append(m["payment"].([]any), entry) }

func removeGroup(m jm, id string) {
	var out []any
	for _, g := range m["groups"].([]any) {
		if g.(jm)["id"] != id {
			out = append(out, g)
		}
	}
	m["groups"] = out
}

// AutoAcceptCase is one row of SNP-03 §Auto-accept: old and new as edits of acceptBase, and the outcome.
type autoCase struct {
	name     string
	old, new func(m jm)
	ok       bool
}

func none(jm) {}

// autoCases are the rows of the spec's table and the plan's P3 vectors, one pair of versions each.
var autoCases = []autoCase{
	{"the same terms", none, none, true},
	{"a lower ppm in group", none, func(m jm) { feeOf(m, "scrypt-main", 0)["ppm_fee"].(jm)["ppm"] = 9999 }, true},
	{"a lower price in group", none, func(m jm) { hourlyOf(m)["price"].(jm)["value"] = "49999" }, true},
	{"a lower min_hours in group", none, func(m jm) { hourlyOf(m)["min_hours"] = 1 }, true},
	{"a fee dropped to no_fee", none, func(m jm) {
		f := feeOf(m, "scrypt-main", 0)
		delete(f, "ppm_fee")
		f["no_fee"] = jm{}
	}, true},
	{"another group's price raised", none, func(m jm) { feeOf(m, "other", 0)["ppm_fee"].(jm)["ppm"] = 900000 }, true},
	{"another group's endpoints changed", none, func(m jm) {
		e := grp(m, "other")["endpoints"].([]any)[0].(jm)
		e["url"], e["receipt_pubkey"] = "https://elsewhere.example.com", "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=" // its own key (P3F8-5)
	}, true},
	{"an unknown case in another group", none, func(m jm) {
		g := grp(m, "other")
		g["lease"] = g["service"]
		delete(g, "service")
	}, true},
	{"a group other than group added", none, func(m jm) {
		m["groups"] = append(m["groups"].([]any), jm{"id": "new", "algorithm": "scrypt-aux", "parent": "flokicoin"})
	}, true},
	{"a group other than group removed", none, func(m jm) { removeGroup(m, "other") }, true},
	{"an unknown field in info", none, func(m jm) { m["info"].(jm)["motd"] = "hi" }, true},
	{"payment entries reordered", func(m jm) { addPayment(m, jm{"bolt12": jm{"offer": "lno1"}}) }, func(m jm) {
		addPayment(m, jm{"bolt12": jm{"offer": "lno1"}})
		p := m["payment"].([]any)
		p[0], p[1] = p[1], p[0]
	}, true},
	{"only a receipt_pubkey of group's endpoints", none, func(m jm) {
		endpointOf(m, 1)["receipt_pubkey"] = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="
	}, true},
	{"only a weight of group's endpoints", none, func(m jm) { endpointOf(m, 1)["weight"] = 7 }, true},
	{"an unknown payment case already in old identically, another group changed", func(m jm) {
		addPayment(m, jm{"bolt12": jm{"offer": "lno1"}})
	}, func(m jm) {
		addPayment(m, jm{"bolt12": jm{"offer": "lno1"}})
		feeOf(m, "other", 0)["ppm_fee"].(jm)["ppm"] = 1
	}, true},
	{"the label, the zap relays and offered capabilities changed", none, func(m jm) {
		grp(m, "scrypt-main")["label"] = "renamed"
		zapOf(m, 0)["relays"] = []any{"wss://other.example"}
		grp(m, "scrypt-main")["capabilities"] = []any{"snp99.offered"}
		m["capabilities"] = []any{"snp99.offered"}
	}, true},
	{"an unknown field in group already in old with the same value", func(m jm) { grp(m, "scrypt-main")["sla"] = "99.9" },
		func(m jm) { grp(m, "scrypt-main")["sla"] = "99.9" }, true},
	{"an endpoint reordered", none, func(m jm) {
		e := grp(m, "scrypt-main")["endpoints"].([]any)
		e[0], e[1] = e[1], e[0]
	}, true},

	{"a higher ppm", none, func(m jm) { feeOf(m, "scrypt-main", 0)["ppm_fee"].(jm)["ppm"] = 10001 }, false},
	{"a higher price", none, func(m jm) { hourlyOf(m)["price"].(jm)["value"] = "50001" }, false},
	{"a higher min_hours", none, func(m jm) { hourlyOf(m)["min_hours"] = 25 }, false},
	{"a fee added where there was none", none, func(m jm) {
		f := feeOf(m, "scrypt-main", 1)
		delete(f, "no_fee")
		f["ppm_fee"] = jm{"ppm": 1, "script": "dqkUERERERERERERERERERERERERERGIrA=="}
	}, false},
	{"price in another unit, even lower", none, func(m jm) {
		hourlyOf(m)["price"] = jm{"unit": "UNIT_CHAIN_MSAT", "chain": "flokicoin", "value": "1"}
	}, false},
	{"the pricing case changed, even to fee_only", none, func(m jm) {
		s := svcOf(m, "scrypt-main")
		delete(s, "hourly")
		s["fee_only"] = jm{}
	}, false},
	{"group's fee script changed", none, func(m jm) {
		feeOf(m, "scrypt-main", 0)["ppm_fee"].(jm)["script"] = "ABQRERERERERERERERERERERERERERE="
	}, false},
	{"an endpoint's url changed", none, func(m jm) { endpointOf(m, 1)["url"] = "https://nsp9.example.com" }, false},
	{"an endpoint's priority changed", none, func(m jm) { endpointOf(m, 0)["priority"] = 5 }, false},
	{"an endpoint added", none, func(m jm) {
		g := grp(m, "scrypt-main")
		g["endpoints"] = append(g["endpoints"].([]any), jm{"url": "https://nsp3.example.com", "receipt_pubkey": "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="})
	}, false},
	{"the aux set changed", none, func(m jm) {
		g := grp(m, "scrypt-main")
		g["aux"] = []any{}
		s := g["service"].(jm)
		s["fees"] = s["fees"].([]any)[:1]
	}, false},
	{"group removed", none, func(m jm) { removeGroup(m, "scrypt-main") }, false},
	{"an unknown field in group", none, func(m jm) { grp(m, "scrypt-main")["sla"] = "99.9" }, false},
	{"an unknown field in group changed its value", func(m jm) { grp(m, "scrypt-main")["sla"] = "99.9" },
		func(m jm) { grp(m, "scrypt-main")["sla"] = "99.0" }, false},
	{"an unknown field in an endpoint of group", none, func(m jm) { endpointOf(m, 0)["region"] = "eu" }, false},
	{"an unknown enum value in group", none, func(m jm) { hourlyOf(m)["price"].(jm)["unit"] = "UNIT_USD_CENT" }, false},
	{"an unknown payment case added, a known zap kept", none, func(m jm) { addPayment(m, jm{"bolt12": jm{"offer": "lno1"}}) }, false},
	{"an unknown field in the zap entry", none, func(m jm) { zapOf(m, 0)["fallback"] = "x" }, false},
	{"a second zap entry, the same address", none, func(m jm) {
		addPayment(m, jm{"zap": jm{"lightning_address": "billing@nsp.example.com"}})
	}, false},
	{"a changed lightning_address", none, func(m jm) { zapOf(m, 0)["lightning_address"] = "evil@attacker.example" }, false},
	{"an unknown top-level required capability", none, func(m jm) { m["required_capabilities"] = []any{"snp07.client-tree"} }, false},
	{"a group required capability added", none, func(m jm) { grp(m, "scrypt-main")["required_capabilities"] = []any{"snp99.x"} }, false},
	{"the parent changed", none, func(m jm) { grp(m, "scrypt-main")["parent"] = "flokicoin-regtest" }, false},
	{"the group unusable in new: no usable endpoint", none, func(m jm) {
		for _, e := range grp(m, "scrypt-main")["endpoints"].([]any) {
			delete(e.(jm), "receipt_pubkey")
		}
	}, false},
}

func versionPair(t testing.TB, c autoCase) (*NSP, *NSP) {
	t.Helper()
	base := acceptBase()
	oc := edit(t, base, c.old)
	nc := edit(t, base, c.new)
	oe := signContent(t, "main", oc, 100)
	ne := signContent(t, "main", nc, 200)
	o, n := parseOK(t, &oe), parseOK(t, &ne)
	return &o, &n
}

func TestAutoAccept(t *testing.T) {
	r := DefaultReader()
	for _, c := range autoCases {
		o, n := versionPair(t, c)
		err := AutoAccept(o, n, "scrypt-main", r)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v, want auto-acceptable %v", c.name, err, c.ok)
		}
		if err != nil && !errors.Is(err, ErrAsk) {
			t.Errorf("%s: %T", c.name, err)
		}
	}
	// Once accepted, a client holding the version with an unknown payment case pays by the zap it knows.
	o, n := versionPair(t, autoCase{old: none, new: func(m jm) { addPayment(m, jm{"bolt12": jm{"offer": "lno1"}}) }})
	if z, ok := n.Zap(); !ok || z.LightningAddress != "billing@nsp.example.com" {
		t.Fatal(z)
	}
	if AutoAcceptable(o, n, "scrypt-main", r) || !AutoAcceptable(n, n, "scrypt-main", r) {
		t.Fatal("asked once, then accepted")
	}
	// A client of the other group is unaffected by anything in scrypt-main.
	o, n = versionPair(t, autoCase{old: none, new: func(m jm) { grp(m, "scrypt-main")["sla"] = "x" }})
	if !AutoAcceptable(o, n, "other", r) {
		t.Fatal("other group")
	}
	// A group absent from old cannot be auto-accepted into.
	o, n = versionPair(t, autoCase{old: func(m jm) { removeGroup(m, "other") }, new: none})
	if AutoAcceptable(o, n, "other", r) {
		t.Fatal("a group the client never accepted")
	}
}

// Property: lowering the client's group's ppm, price or min_hours by any amount stays auto-acceptable; raising any
// of them by any amount does not.
func TestAutoAcceptMonotone(t *testing.T) {
	r := DefaultReader()
	rng := rand.New(rand.NewPCG(1, 2))
	for i := 0; i < 60; i++ {
		ppm := 1 + rng.IntN(10000)
		price := 1 + rng.IntN(50000)
		hours := 1 + rng.IntN(24)
		up := i%2 == 1
		if up {
			ppm, price, hours = 10000+1+rng.IntN(990000), 50000+1+rng.IntN(1<<30), 24+1+rng.IntN(1000)
		}
		which := i % 3
		c := autoCase{old: none, new: func(m jm) {
			switch which {
			case 0:
				feeOf(m, "scrypt-main", 0)["ppm_fee"].(jm)["ppm"] = ppm
			case 1:
				hourlyOf(m)["price"].(jm)["value"] = strconv.Itoa(price)
			case 2:
				hourlyOf(m)["min_hours"] = hours
			}
		}}
		o, n := versionPair(t, c)
		if got := AutoAcceptable(o, n, "scrypt-main", r); got == up {
			t.Fatalf("case %d (which %d, up %v): auto-acceptable %v", i, which, up, got)
		}
	}
}
