package snp05

import (
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/soprinter/go-sharenote/v3/snp04"
)

// lnTagged is z with its payee tag value replaced by v.
func lnTagged(z *ZapRequest, v string) *ZapRequest {
	c := *z
	c.Tags = nil
	for _, t := range z.Tags {
		if t[0] == "payee" {
			t = []string{"payee", v}
		}
		c.Tags = append(c.Tags, t)
	}
	return &c
}

// N2SF-36 (SNPS-0067, N2FIX4R1-AUD-01/ATT-01/COR-04/MON-02/UX-02/EXT-01), attack: an ln: payee is read by SNP-04 row
// 3's ASCII grammar, never by a runtime's Unicode case tables — a capital Unicode 16 added (U+A7CB), the Kelvin sign,
// a Latin-1 capital, no @, a space, two @, upper-case ASCII anywhere, a one-label domain, an IP literal, or a value
// past SNP-04's 320 bytes is no payee in every SDK and every Unicode version; the payer holds it (PayoutRead) and the
// readers settle nothing with it.
func TestReadPayeeASCII(t *testing.T) {
	long := func(n int) string { return "ln:" + strings.Repeat("a", n) + "@x.example" }
	for v, ok := range map[string]bool{
		payeeKey:                          true,
		"ln:alice@ln.example":             true,
		"ln:a.b_c+d-e@x-y.example":        true,
		long(307):                         true, // 320 bytes in all, SNP-04's most
		long(308):                         false,
		"ln:Ɤ@x.example":                  false, // Ɤ: a capital since Unicode 16
		"ln:K@x.example":                  false, // the Kelvin sign
		"ln:É@x.com":                      false,
		"ln:é@x.com":                      false,
		"ln:alice":                        false,
		"ln:al ice@x.example":             false,
		"ln:a@b@c.example":                false,
		"ln:Alice@ln.example":             false,
		"ln:alice@LN.example":             false,
		"LN:alice@ln.example":             false,
		"ln:alice@localhost":              false,
		"ln:alice@10.0.0.1":               false,
		"ln:alice@ln.example/w":           false,
		"ln:":                             false,
		"":                                false,
		strings.ToUpper(payeeKey):         false,
		"npub1" + strings.Repeat("q", 58): false,
	} {
		p, err := ReadPayee([][]string{{"payee", v, "extra"}})
		if (err == nil) != ok || err != nil && !errors.Is(err, ErrPayee) || ok && p != v {
			t.Fatalf("%q: %q %v, want %v", v, p, err, ok)
		}
		if !strings.HasPrefix(v, "ln:") {
			continue
		}
		g := hourGrid(1, 100)
		z := lnTagged(lnZapN(t, 1, LnPeriod{g.offer, 0, hr, big.NewInt(100)}), v)
		if read := PayoutRead(z); (read == nil) != ok {
			t.Fatalf("PayoutRead %q: %v", v, read)
		}
		if ok {
			continue
		}
		// An own settled payment with that payee may have paid alice: every plan is refused, never "another guest's".
		mustBehind(t, func() error {
			_, _, _, _, err := PlanLnPeriods(starts(g.offer, 0, 1), []Sent{sentOf(z, SentSettled)}, "alice@ln.example", g, nil, noCap)
			return err
		}, nil, []string{hashOf(z.ID)})
	}
}

// FuzzReadPayee: ReadPayee reads an ln: value exactly when SNP-04 row 3 writes it — snp04.ParseUsername reads it as
// a Lightning address with no worker and returns it unchanged — and any other value only when it is 64 lowercase
// hex; what it reads is ASCII with no A-Z.
func FuzzReadPayee(f *testing.F) {
	for _, s := range []string{payeeKey, "ln:alice@ln.example", "ln:Ɤ@x.example", "ln:K@x.example", "ln:alice",
		"LN:alice@ln.example", "ln:Alice@ln.example", "ln:a@b.c/w", "ln: a@b.example", "ln:a@b.example\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		p, err := ReadPayee([][]string{{"payee", v}})
		var want bool
		if strings.HasPrefix(v, "ln:") {
			u, uerr := snp04.ParseUsername(v)
			want = uerr == nil && u.Kind == snp04.IdentityLightning && u.Worker == "" && "ln:"+u.Name == v
		} else {
			want = len(v) == 64 && strings.Trim(v, "0123456789abcdef") == ""
		}
		if (err == nil) != want {
			t.Fatalf("%q: read %v, SNP-04 row 3 / hex %v", v, err, want)
		}
		if err == nil {
			for i := 0; i < len(p); i++ {
				if p[i] >= 0x80 || p[i] >= 'A' && p[i] <= 'Z' {
					t.Fatalf("%q read with byte %#x", p, p[i])
				}
			}
		}
	})
}

// issuerAs is a Ledger whose issuer key is written k.
type issuerAs struct {
	*ledger
	k string
}

func (l issuerAs) Issuer() string { return l.k }

// gridIssuerAs is an LnLedger whose issuer key is written k.
type gridIssuerAs struct {
	*gridLedger
	k string
}

func (g gridIssuerAs) Issuer() string { return g.k }

// N2SF-38 (SNPS-0069, N2FIX4R1-COR-01/ATT-02/EXT-03), attack: a Sent whose signer is present but not 64 lowercase hex
// (upper case, an npub, padded) would name nothing and its periods be paid again; it is no wallet's list (ErrSent),
// in SplitSent and both planners, whatever its state. An issuer key in another form is ErrSent too.
func TestSentSignerForm(t *testing.T) {
	g := hourGrid(2, 100)
	for _, signer := range []string{strings.ToUpper(issuerKey), "npub1" + strings.Repeat("q", 58), " " + issuerKey, issuerKey[1:]} {
		z := zapN(1, rng(0, 2, 300))
		z.Signer = signer
		lz := lnZapN(t, 1, LnPeriod{g.offer, 0, hr, big.NewInt(100)})
		lz.Signer = signer
		for _, st := range []SentState{SentSettled, SentPending, SentFailed} {
			if _, err := SplitSent([]Sent{sentOf(z, st)}, issuerKey); !errors.Is(err, ErrSent) {
				t.Fatal("SplitSent", signer, err)
			}
			if _, _, _, _, err := PlanSettles(dueAll(3), []Sent{sentOf(z, st)}, hourly(3), nil, noCap); !errors.Is(err, ErrSent) {
				t.Fatal("PlanSettles", signer, err)
			}
			if _, _, _, _, err := PlanLnPeriods(starts(g.offer, 0, 2), []Sent{sentOf(lz, st)}, "alice@ln.example", g, nil, noCap); !errors.Is(err, ErrSent) {
				t.Fatal("PlanLnPeriods", signer, err)
			}
		}
	}
	for _, k := range []string{strings.ToUpper(issuerKey), "", "npub1" + strings.Repeat("q", 58)} {
		if _, _, _, _, err := PlanSettles(dueAll(3), nil, issuerAs{hourly(3), k}, nil, noCap); !errors.Is(err, ErrSent) {
			t.Fatal("PlanSettles issuer", k, err)
		}
		if _, _, _, _, err := PlanLnPeriods(starts(g.offer, 0, 2), nil, "alice@ln.example", gridIssuerAs{g, k}, nil, noCap); !errors.Is(err, ErrSent) {
			t.Fatal("PlanLnPeriods issuer", k, err)
		}
	}
}

// N2SF-37 (SNPS-0068, N2FIX4R1-COR-03/ATT-03/MON-01/LAT-01/UX-01/AUD-02/EXT-02/PAR-01): sent is the whole wallet,
// read once per round by SplitSent into per-payee buckets; a plan over the whole wallet equals the plan over its
// bucket, other payees' payments change nothing, and one own payment whose payee cannot be read refuses every payee's
// plan (the books cannot tell whose it was), whatever payee the caller plans for.
func TestSplitSent(t *testing.T) {
	l := hourly(3)
	g := hourGrid(3, 100)
	mine := sentOf(zapN(1, one100(0)), SentSettled)
	bobs := sentOf(lnTagged(zapN(2, one100(1)), strangerKey), SentPending)
	alices := sentOf(lnZapN(t, 3, LnPeriod{g.offer, 0, hr, big.NewInt(100)}), SentSettled)
	failed := sentOf(zapN(4, one100(1)), SentFailed)
	stranger := sentOf(zapN(5, one100(2)), SentSettled)
	stranger.Zap.Signer = strangerKey
	wallet := []Sent{stranger, mine, alices, bobs, failed}
	own, err := SplitSent(wallet, issuerKey)
	if err != nil || len(own) != 3 || !slices.Equal(own[payeeKey], []Sent{mine}) || !slices.Equal(own[strangerKey], []Sent{bobs}) ||
		!slices.Equal(own["ln:alice@ln.example"], []Sent{alices}) {
		t.Fatal(own, err)
	}
	whole, rest, _, _, err1 := PlanSettles(dueAll(3), wallet, l, nil, noCap)
	part, rest2, _, _, err2 := PlanSettles(dueAll(3), own[payeeKey], l, nil, noCap)
	if err1 != nil || err2 != nil || !slices.EqualFunc(whole, part, func(a, b Settles) bool { return a.Tag()[1] == b.Tag()[1] }) ||
		len(whole) != 2 || len(rest)+len(rest2) != 0 {
		t.Fatal(whole, part, err1, err2)
	}
	lw, _, _, _, err1 := PlanLnPeriods(starts(g.offer, 0, 3), wallet, "alice@ln.example", g, nil, noCap)
	lp, _, _, _, err2 := PlanLnPeriods(starts(g.offer, 0, 3), own["ln:alice@ln.example"], "alice@ln.example", g, nil, noCap)
	if err1 != nil || err2 != nil || len(lw) != 2 || len(lp) != 2 || lw[0].Start != hr || lp[0].Start != hr {
		t.Fatal(lw, lp, err1, err2)
	}
	// One unreadable own payment — to bob, say — stops alice's and the key payee's plans too.
	bad := sentOf(lnTagged(zapN(6, one100(1)), "LN:BOB@LN.EXAMPLE"), SentSettled)
	wallet = append(wallet, bad)
	if _, err := SplitSent(wallet, issuerKey); !errors.Is(err, ErrBooksBehind) {
		t.Fatal(err)
	}
	mustBehind(t, func() error { _, _, _, _, err := PlanSettles(dueAll(3), wallet, l, nil, noCap); return err }, nil, []string{bad.PaymentHash})
	mustBehind(t, func() error {
		_, _, _, _, err := PlanLnPeriods(starts(g.offer, 0, 3), wallet, "alice@ln.example", g, nil, noCap)
		return err
	}, nil, []string{bad.PaymentHash})
	bad.State = SentFailed
	wallet[len(wallet)-1] = bad
	if _, err := SplitSent(wallet, issuerKey); err != nil {
		t.Fatal("a failed unreadable payment names nothing:", err)
	}
	if _, err := SplitSent(nil, "x"); !errors.Is(err, ErrSent) {
		t.Fatal(err)
	}
}

// payeeAs is a Ledger whose payee is written p.
type payeeAs struct {
	*ledger
	p string
}

func (l payeeAs) Payee() string { return l.p }

// N2SF-39 (SNPS-0070, N2FIX4R1-COR-02/ATT-04/MON-03/UX-03/AUD-03), attack: one payee reader everywhere. A guest or a
// ledger payee ReadPayee does not read is refused at the call: PlanLnPeriods / PlanSettles ErrSettles (its own payments
// would name nothing and paid periods be planned again), LnGuestZap ErrPayee (every reader would refuse the zap), and
// the judges settle nothing for it (a zap whose payee is ln:Alice@… never counts as paid).
func TestOnePayeeReader(t *testing.T) {
	g := hourGrid(2, 100)
	paid := sentOf(lnZapN(t, 1, LnPeriod{g.offer, 0, hr, big.NewInt(100)}), SentSettled)
	for _, guest := range []string{"Alice@ln.example", "alice", "alice@LN.example", "Klice@ln.example"} {
		if _, _, _, _, err := PlanLnPeriods(starts(g.offer, 0, 2), []Sent{paid}, guest, g, nil, noCap); !errors.Is(err, ErrSettles) {
			t.Fatal("PlanLnPeriods", guest, err)
		}
		if _, err := LnGuestZap(guest, serverKey, []LnPeriod{{g.offer, 0, hr, big.NewInt(100)}}, nil, 1); !errors.Is(err, ErrPayee) {
			t.Fatal("LnGuestZap", guest, err)
		}
		z := lnTagged(lnZapN(t, 2, LnPeriod{g.offer, 0, hr, big.NewInt(100)}), "ln:"+guest)
		if v := judgeLn(z, guest, g); !errors.Is(v.Err, ErrPayee) || len(v.Periods) != 0 {
			t.Fatal("JudgeLnPayouts", guest, v.Err, v.Periods)
		}
	}
	for _, p := range []string{strings.ToUpper(payeeKey), "ln:alice@ln.example", ""} {
		l := payeeAs{hourly(3), p}
		if _, _, _, _, err := PlanSettles(dueAll(3), nil, l, nil, noCap); !errors.Is(err, ErrSettles) {
			t.Fatal("PlanSettles", p, err)
		}
		z := lnTagged(zapN(1, one100(0)), p)
		if v := JudgePayouts(paidOf(z), l)[0]; !errors.Is(v.Err, ErrPayee) {
			t.Fatal("JudgePayouts", p, v.Err)
		}
	}
}
