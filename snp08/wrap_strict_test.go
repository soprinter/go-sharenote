package snp08

import (
	"errors"
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip44"
	"github.com/ohstr/nmilat/nip59"
	"github.com/ohstr/nmilat/utils"
	"github.com/soprinter/go-sharenote/v3/snp01"
)

// sealText seals plaintext as given (no re-encoding) by sealer to recipient and gift-wraps the seal.
func sealText(t *testing.T, plaintext, sealer, recipient string) nip01.Event {
	t.Helper()
	c, err := nip44.EncryptHex(plaintext, sealer, recipient)
	if err != nil {
		t.Fatal(err)
	}
	seal := nip01.Event{Kind: KindSeal, Content: c, CreatedAt: 1, Tags: [][]string{}}
	if err := seal.Sign(sealer); err != nil {
		t.Fatal(err)
	}
	w, err := nip59.WrapSeal(&seal, recipient)
	if err != nil {
		t.Fatal(err)
	}
	return *w
}

// P3 R2 PAR-01/PAR-02: UnwrapWith reads the rumor under SNP-01 §Reading an event. Attacks: one rumor text carrying two
// asks under case-variant keys, a duplicate key, a non-integer created_at, upper-case hex, an unknown key — each is
// ErrRumor, never an ask some SDK reads one way and another SDK another; a created_at at 2^53, 2^53 + 1, 2^64 and
// 10^30 reaches the rig without an id (CreatedAt saturated) and is refused created-at-range naming no rumor; a rumor
// from another author is still dropped.
func TestUnwrapStrictRumor(t *testing.T) {
	owner, rig := newKey(t), newKey(t)
	ownerPub, _ := utils.GetPublicKey(owner)
	rigPub, _ := utils.GetPublicKey(rig)
	d := strings.Repeat("4d", 32)
	tags := `[["d","` + d + `"],["expiration","1731086400"],["b","cd"]]`
	text := func(at, extra string) string {
		return `{"pubkey":"` + ownerPub + `","created_at":` + at + `,"kind":1728,"tags":` + tags + `,"content":""` + extra + `}`
	}
	ok := sealText(t, text("1731000000", ""), owner, rigPub)
	got, err := Unwrap(&ok, rig)
	if err != nil || got.ID == "" || got.CreatedAt != 1731000000 {
		t.Fatal(got, err)
	}
	for name, plain := range map[string]string{
		"case-variant keys":       text("1731000000", `,"Tags":[["d","`+strings.Repeat("5e", 32)+`"]]`),
		"duplicate key":           text("1731000000", `,"content":"x"`),
		"created_at 1731000000.0": text("1731000000.0", ""),
		"created_at 1.731e9":      text("1.731e9", ""),
		"unknown key":             text("1731000000", `,"relay":"wss://r.example.com"`),
		"kind 65536":              strings.Replace(text("1731000000", ""), `"kind":1728`, `"kind":65536`, 1),
		"upper-case pubkey":       strings.Replace(text("1731000000", ""), ownerPub, strings.ToUpper(ownerPub), 1),
		"tags null":               strings.Replace(text("1731000000", ""), tags, "null", 1),
	} {
		w := sealText(t, plain, owner, rigPub)
		if _, err := Unwrap(&w, rig); !errors.Is(err, ErrRumor) || !errors.Is(err, snp01.ErrMalformedEvent) {
			t.Fatal(name, err)
		}
	}
	z, _ := snp01.ParseZBit("12z00")
	r, err := NewRig(Config{Owners: map[string]int{ownerPub: 1}, Algorithms: []string{"scrypt-aux"}, DefaultZ: z})
	if err != nil {
		t.Fatal(err)
	}
	for i, at := range []string{"9007199254740992", "9007199254740993", "18446744073709551616", "1000000000000000000000000000000"} {
		dd := strings.Repeat("0", 63) + strconv.Itoa(i)
		w := sealText(t, strings.Replace(text(at, ""), d, dd, 1), owner, rigPub)
		got, err := Unwrap(&w, rig)
		if err != nil || got.ID != "" || got.CreatedAt <= 1<<53-1 || (i >= 2) != (got.CreatedAt == math.MaxUint64) {
			t.Fatal(at, got, err)
		}
		sts, err := r.Ask(&got, 1731000000)
		if err != nil || len(sts) != 1 || sts[0].Reason != ReasonCreatedAtRange || sts[0].E != "" || sts[0].D != dd {
			t.Fatal(at, sts, err)
		}
	}
	// The bound does not lift the author check.
	mallory := newKey(t)
	w := sealText(t, text("18446744073709551616", ""), mallory, rigPub)
	if _, err := Unwrap(&w, rig); !errors.Is(err, ErrAuthorMismatch) {
		t.Fatal(err)
	}
	// A seal that is not an event under the rule is ErrSeal.
	sealPlain := `{"pubkey":"` + ownerPub + `","created_at":1,"kind":13,"tags":[],"content":"x","Content":"y"}`
	wrapKey := newKey(t)
	bad := nip01.Event{Kind: KindGiftWrap, CreatedAt: 1, Tags: [][]string{{"p", rigPub}}}
	if bad.Content, err = nip44.EncryptHex(sealPlain, wrapKey, rigPub); err != nil {
		t.Fatal(err)
	}
	if err := bad.Sign(wrapKey); err != nil {
		t.Fatal(err)
	}
	if _, err := Unwrap(&bad, rig); !errors.Is(err, ErrSeal) || !errors.Is(err, snp01.ErrMalformedEvent) {
		t.Fatal(err)
	}
}
