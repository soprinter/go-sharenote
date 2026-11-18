package snp03

import (
	"errors"
	"math/big"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/vectors"
)

type versionsFile struct {
	Versions []struct {
		Case    string
		Address string
		Events  []nip01.Event
		Newest  *string
		Valid   bool
	}
	MinPayments []struct {
		Case         string
		Announcement nip01.Event
		Payment      [2]string
		Expect       string
	} `json:"min_payments"`
}

// The newest signed version of an address is the announcement; an invalid newest leaves the address with none, never
// an older version (R2-A-06).
func TestVectorVersions(t *testing.T) {
	var v versionsFile
	vectors.Load(t, "snp03.json", &v)
	if len(v.Versions) == 0 {
		t.Fatal("no versions")
	}
	for _, c := range v.Versions {
		a, err := ParseAddress(c.Address)
		if err != nil {
			t.Fatal(c.Case, err)
		}
		ev, ok := Newest(c.Events, a)
		got := (*string)(nil)
		if ok {
			got = &ev.ID
		}
		if (got == nil) != (c.Newest == nil) || (got != nil && *got != *c.Newest) {
			t.Errorf("%s: newest %v, want %v", c.Case, got, c.Newest)
		}
		cur, err := Current(c.Events, a)
		if (err == nil) != c.Valid {
			t.Errorf("%s: current %v, want valid %v", c.Case, err, c.Valid)
		}
		if c.Newest == nil && !errors.Is(err, ErrNoVersion) {
			t.Errorf("%s: %v, want ErrNoVersion", c.Case, err)
		}
		if err == nil && cur.ID != *c.Newest {
			t.Errorf("%s: current %s is not the newest", c.Case, cur.ID)
		}
	}
}

// min is compared only in the payment's unit, or between sat and msat; any other unit is not paid by (R2-A-08).
func TestVectorMinPayments(t *testing.T) {
	var v versionsFile
	vectors.Load(t, "snp03.json", &v)
	if len(v.MinPayments) == 0 {
		t.Fatal("no min_payments")
	}
	for _, c := range v.MinPayments {
		p, err := ParsePay(&c.Announcement)
		if err != nil {
			t.Fatal(c.Case, err)
		}
		amount, ok := new(big.Int).SetString(c.Payment[0], 10)
		if !ok {
			t.Fatal(c.Case, c.Payment)
		}
		if got := p.Due(amount, c.Payment[1]); got.String() != c.Expect {
			t.Errorf("%s: %s, want %s", c.Case, got, c.Expect)
		}
	}
}

func TestDueNoPayment(t *testing.T) {
	p := Pay{Min: &Min{Amount: "1", Unit: "sat"}}
	if p.Due(nil, "sat") != DueNone || p.Due(big.NewInt(-1), "sat") != DueNone {
		t.Fatal("a nil or negative amount is no payment")
	}
	if (&Pay{}).Due(big.NewInt(1), "usd") != DuePay {
		t.Fatal("no min: any unit pays")
	}
	// MON-08: 0 is nothing to pay, with or without a min (a zap's amount is positive).
	if (&Pay{}).Due(big.NewInt(0), "msat") != DueNone || (&Pay{Min: &Min{Amount: "0", Unit: "sat"}}).Due(big.NewInt(0), "msat") != DueNone {
		t.Fatal("a payment of 0 is DueNone")
	}
}

func TestValidateKinds(t *testing.T) {
	v := load(t)
	for _, ev := range []nip01.Event{v.Provider, sampleNSPEvent(t, 1), v.Pay, v.PayLightning} {
		if err := Validate(&ev); err != nil {
			t.Fatal(ev.Kind, err)
		}
	}
	ev := v.Pay
	ev.Kind = 1
	if err := Validate(&ev); !errors.Is(err, ErrKind) {
		t.Fatal(err)
	}
}
