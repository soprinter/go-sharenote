package snp05

import (
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
)

// payoutTagPool is what a hand-built payout request may carry (P3F12-3, P3R12-PAR-01): payee, e, settles and period
// tags good, re-cased, doubled, cut short or out of form.
var payoutTagPool = [][]string{
	{"payee", payeeKey},
	{"payee", strings.ToUpper(payeeKey)},
	{"payee"},
	{"payee", "ln:alice@ln.example"},
	{"payee", "ln:"},
	{"payee", "ln:Alice@ln.example"},
	{"e", testOffer},
	{"e", strings.ToUpper(testOffer)},
	{"e"},
	{"e", otherOffer},
	{"settles", rid(0), "100"},
	{"settles", rid(1), "0"},
	{"settles", rid(2), "0100"},
	{"settles", rid(3), "1" + strings.Repeat("0", 20)},
	{"settles", rid(4), "200", rid(5)},
	{"settles", rid(0), "100", "X"},
	{"settles", rid(6)},
	{"period", testOffer, "0", "3600", "100"},
	{"period", testOffer, "3600", "7200", "0"},
	{"period", otherOffer, "0", "3600", "100"},
	{"unknown", "x"},
}

// FuzzPayoutReadIsTheZapLevel (P3F12-3): PayoutRead — what CheckPayoutRequest holds a payout by — is exactly the zap
// level a reader judges when it holds no receipt or period (nothing the ledger decides): a request it passes settles
// for no reader only for a reason the ledger gives, and a request it refuses is refused at zap level by every reader,
// so a payer never pays a payout no reader counts (the issuer would owe it again).
func FuzzPayoutReadIsTheZapLevel(f *testing.F) {
	f.Add([]byte{0, 5, 9}, uint16(100))
	f.Add([]byte{1, 5, 9}, uint16(100))
	f.Add([]byte{3, 5, 16}, uint16(100))
	f.Add([]byte{0, 5, 9, 10}, uint16(100))
	f.Add([]byte{0, 5, 13}, uint16(200))
	f.Fuzz(func(t *testing.T, picks []byte, amount uint16) {
		if len(picks) > 12 {
			return
		}
		z := &ZapRequest{Signer: issuerKey, Payee: payeeKey, AmountMsat: big.NewInt(int64(amount)), CreatedAt: 1, ID: rid(900)}
		for _, b := range picks {
			z.Tags = append(z.Tags, payoutTagPool[int(b)%len(payoutTagPool)])
		}
		read := PayoutRead(z)
		empty := &ledger{refs: map[string]ReceiptRef{}, owed: map[uint64]int64{}, notFinal: map[uint64]bool{}}
		key := JudgePayouts(paidOf(z), empty)[0].Err
		ln := JudgeLnPayouts(paidOf(z), "alice@ln.example", &lnLedger{offer: testOffer, periods: map[uint64][2]int64{}})[0].Err
		p, _ := ParsePayee(z.Tags)
		switch {
		case strings.HasPrefix(p, "ln:") && p != "ln:":
			if (read == nil) != (ln == nil) {
				t.Fatalf("ln: %v: PayoutRead %v, the zap level %v", z.Tags, read, ln)
			}
		default:
			if (read == nil) != (key == nil) {
				t.Fatalf("%v: PayoutRead %v, the zap level %v", z.Tags, read, key)
			}
		}
	})
}

// P3F12-3 (P3R12-PAR-01): CheckPayoutRequest holds every payout that a reader's zap level refuses, not only one whose
// receipt does not read: an upper-case, missing or doubled payee, missing settles, a settles msat of 0100 or of 21
// digits, a single of 0 msat. What PayoutZap and LnGuestZap build passes.
func TestCheckPayoutRequestZapLevel(t *testing.T) {
	sign := func(tags ...[]string) *nip01.Event {
		ev := nip01.Event{Kind: KindZapRequest, CreatedAt: 1700000000,
			Tags: append([][]string{{"p", serverKey}, {"amount", "100"}, {"relays", "wss://relay.example.com"}}, tags...)}
		if err := ev.Sign(strings.Repeat("0", 60) + "155e"); err != nil {
			t.Fatal(err)
		}
		return &ev
	}
	good := []string{"settles", rid(0), "100"}
	payee, e := []string{"payee", payeeKey}, []string{"e", testOffer}
	if err := CheckPayoutRequest(sign(payee, e, good)); err != nil {
		t.Fatal(err)
	}
	if err := CheckPayoutRequest(sign([]string{"payee", "ln:alice@ln.example"}, e, []string{"period", testOffer, "0", "3600", "100"})); err != nil {
		t.Fatal(err)
	}
	for name, tags := range map[string][][]string{
		"upper-case payee":     {{"payee", strings.ToUpper(payeeKey)}, e, good},
		"no payee":             {e, good},
		"two payee":            {payee, payee, e, good},
		"payee ln: alone":      {{"payee", "ln:"}, e, {"period", testOffer, "0", "3600", "100"}},
		"payee ln: mis-cased":  {{"payee", "ln:Alice@ln.example"}, e, {"period", testOffer, "0", "3600", "100"}},
		"no settles":           {payee, e},
		"msat 0100":            {payee, e, {"settles", rid(0), "0100"}},
		"msat of 21 digits":    {payee, e, {"settles", rid(0), "1" + strings.Repeat("0", 20)}},
		"settles short of it":  {payee, e, {"settles", rid(0), "99"}},
		"a single of 0 msat":   {payee, e, good, {"settles", rid(1), "0"}},
		"no e":                 {payee, good},
		"ln: with a settles":   {{"payee", "ln:alice@ln.example"}, e, {"period", testOffer, "0", "3600", "100"}, good},
		"ln: e another offer":  {{"payee", "ln:alice@ln.example"}, {"e", otherOffer}, {"period", testOffer, "0", "3600", "100"}},
		"a receipt-level read": {payee, e, good, {"lnurl", "x"}},
	} {
		if err := CheckPayoutRequest(sign(tags...)); !errors.Is(err, ErrPayoutUnreadable) {
			t.Errorf("%s: %v, want payout-unreadable", name, err)
		}
	}
	// The request's own failure keeps its own reason.
	forged := sign(payee, e, good)
	forged.Sig = strings.Repeat("0", 128)
	if err := CheckPayoutRequest(forged); errors.Is(err, ErrPayoutUnreadable) || err == nil {
		t.Errorf("a forged request: %v", err)
	}
}
