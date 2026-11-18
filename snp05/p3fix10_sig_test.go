package snp05_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/snp05"
	"github.com/soprinter/go-sharenote/v3/snp05/snp05test"
)

// P3F10-3 (P3R10-COR-03, AUD-01, PAR-02): sig is 128 lowercase hex at every entry point. sig is outside the event id,
// so a relay or any peer re-cases a genuine receipt (or the request a server signed a receipt for) without a key: the
// BIP-340 signature still verifies, and a reader that took it would disagree with one that reads the event text.
func TestReadZapReceiptSigCase(t *testing.T) {
	zr := request(t, issuerSK, pub(serverSK), 1700000000, single(0, 100))
	good := snp05test.Receipt{Request: zr, ServerKey: serverSK, PaymentHash: hash(1), CreatedAt: 1700000005}
	read(t, good)

	for name, recase := range map[string]func(string) string{"upper": strings.ToUpper, "one letter": func(s string) string {
		i := strings.IndexAny(s, "abcdef")
		return s[:i] + strings.ToUpper(s[i:i+1]) + s[i+1:]
	}} {
		// The receipt's own sig.
		ev := good.Event()
		ev.Sig = recase(ev.Sig)
		if ev.Verify(nip01.WithoutPowCheck()) != nil {
			t.Fatalf("%s: nmilat refuses a re-cased sig; the test no longer shows the attack", name)
		}
		if _, err := snp05.ReadZapReceipt(&ev); !errors.Is(err, snp05.ErrReceiptInvalid) {
			t.Errorf("receipt sig %s case: %v", name, err)
		}
		// The request's sig, inside the description the invoice hashes (the server signed a receipt for it).
		req := zr
		req.Sig = recase(zr.Sig)
		canon, err := snp05.CanonicalZapRequest(&req)
		if err != nil {
			t.Fatal(err)
		}
		r := good
		r.Description = string(canon)
		rev := r.Event()
		if _, err := snp05.ReadZapReceipt(&rev); !errors.Is(err, snp05.ErrReceiptInvalid) {
			t.Errorf("request sig %s case: %v", name, err)
		}
		// And the request alone, as a payee's server reads it before invoicing.
		if _, err := snp05.ParseZapRequest(&req); !errors.Is(err, snp05.ErrZapRequest) {
			t.Errorf("ParseZapRequest sig %s case: %v", name, err)
		}
	}
}
