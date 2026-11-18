package snp05

import (
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
)

// signAmount signs a zap request carrying amount as written, past every builder check.
func signAmount(t testing.TB, amount string, tags ...[]string) nip01.Event {
	t.Helper()
	ev := nip01.Event{Kind: KindZapRequest, CreatedAt: 1700000000, Tags: append([][]string{{"p", pubOf(bobK)}, {"amount", amount},
		{"relays", "wss://relay.example.com"}}, tags...)}
	if err := ev.Sign(sk(aliceK)); err != nil {
		t.Fatal(err)
	}
	return ev
}

// P3F13-1 (P3R13-MON-01): a payout whose amount is past MaxZapMsat has a receipt no reader reads (its bolt11 is past
// the reader's bound), so the payer never pays it: CheckPayoutInvoice gives ParseZapRequest's ErrZapAmount, even at
// a server whose maxSendable takes it and an invoice of exactly that amount. MaxZapMsat itself pays. Attack: an
// issuer (or a buggy PlanSettles caller) paying a payout every rig then shows unpaid.
func TestPayoutPastMaxZapMsatIsNeverPaid(t *testing.T) {
	offer := strings.Repeat("0", 63) + "e"
	for _, c := range []struct {
		amount string
		want   error
	}{{"922337203685477580", nil}, {"922337203685477581", ErrZapAmount}, {"9223372036854775808", ErrZapAmount}} {
		zr := signAmount(t, c.amount, []string{"payee", pubOf(bobK)}, []string{"e", offer}, []string{"settles", strings.Repeat("0", 63) + "1", c.amount})
		h, err := DescriptionHash(&zr)
		if err != nil {
			t.Fatal(err)
		}
		amount, _ := new(big.Int).SetString(c.amount, 10)
		inv := &Invoice{AmountMsat: amount, DescriptionHash: h, Network: "lnbc", PaymentHash: strings.Repeat("cd", 32)}
		srv := &LNURLPay{MinSendable: big.NewInt(1000), MaxSendable: new(big.Int).SetUint64(1<<63 - 1), AllowsNostr: true, NostrPubkey: pubOf(bobK)}
		err = CheckPayoutInvoice(&zr, srv, inv, "lnbc", func(string) bool { return false })
		if !errors.Is(err, c.want) && (c.want != nil || err != nil) {
			t.Errorf("%s: %v, want %v", c.amount, err, c.want)
		}
		if err := PayoutRead(&ZapRequest{AmountMsat: amount, Tags: zr.Tags[3:]}); c.want == nil && err != nil {
			t.Errorf("%s: PayoutRead %v", c.amount, err)
		}
	}
}

// FuzzZapAmountBound: ParseZapRequest reads an amount exactly when it is a positive decimal without leading zeros of
// at most MaxZapMsat, whatever its length.
func FuzzZapAmountBound(f *testing.F) {
	for _, s := range []string{"1", "922337203685477580", "922337203685477581", "9223372036854775807", "0", "01", "99999999999999999999", strings.Repeat("9", 40)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, amount string) {
		if len(amount) > 64 {
			return
		}
		ev := signAmount(t, amount)
		_, err := ParseZapRequest(&ev)
		v, ok := new(big.Int).SetString(amount, 10)
		want := ok && amount[0] != '0' && amount[0] != '+' && amount[0] != '-' && v.Sign() > 0 && v.Cmp(big.NewInt(MaxZapMsat)) <= 0 &&
			strings.Trim(amount, "0123456789") == ""
		if (err == nil) != want {
			t.Fatalf("amount %q: %v, want read %v", amount, err, want)
		}
	})
}
