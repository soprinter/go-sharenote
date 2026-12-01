package snp07_test

import (
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/flokiorg/go-flokicoin/crypto"
	"github.com/flokiorg/go-flokicoin/crypto/schnorr"
	"github.com/soprinter/go-sharenote/v3/snp07"
)

// TestTransferRequestRoundTrip: a request signed by the old key verifies to (old, new, id); a re-pointed p fails.
func TestTransferRequestRoundTrip(t *testing.T) {
	oldK, _ := crypto.NewPrivateKey()
	newK, _ := crypto.NewPrivateKey()
	var to [32]byte
	copy(to[:], schnorr.SerializePubKey(newK.PubKey()))
	ann := "50db6ced48946673cea8802d704fe3bf1e84e8e20ff9789e4af24d7a8298b47d"
	now := time.Unix(1_800_000_000, 0)
	ev := snp07.NewTransferRequestEvent(to, ann, now)
	if err := ev.Sign(hexKey(oldK)); err != nil {
		t.Fatal(err)
	}
	r, err := snp07.VerifyTransferRequest(ev, ann, now)
	if err != nil {
		t.Fatal(err)
	}
	if r.To != to || r.ID != ev.ID || string(r.From[:]) != string(schnorr.SerializePubKey(oldK.PubKey())) {
		t.Fatalf("got %+v", r)
	}
	if _, err := snp07.VerifyTransferRequest(ev, ann, now.Add(snp07.TransferMaxAge+time.Second)); !errors.Is(err, snp07.ErrTransferTime) {
		t.Fatalf("old request: %v", err)
	}
	if _, err := snp07.VerifyTransferRequest(ev, ann[:63]+"e", now); !errors.Is(err, snp07.ErrTransferRequest) {
		t.Fatalf("other announcer: %v", err)
	}
}

func hexKey(k *crypto.PrivateKey) string { return hex.EncodeToString(k.Serialize()) }

// TestTransferRequestWholeSeconds (V1XR1-07): the window is read on whole seconds — a now 0.9 s past the 7-day edge is
// still the edge (js and py compare unix seconds).
func TestTransferRequestWholeSeconds(t *testing.T) {
	oldK, _ := crypto.NewPrivateKey()
	newK, _ := crypto.NewPrivateKey()
	var to [32]byte
	copy(to[:], schnorr.SerializePubKey(newK.PubKey()))
	ann := "50db6ced48946673cea8802d704fe3bf1e84e8e20ff9789e4af24d7a8298b47d"
	created := time.Unix(1_800_000_000, 0)
	ev := snp07.NewTransferRequestEvent(to, ann, created)
	if err := ev.Sign(hexKey(oldK)); err != nil {
		t.Fatal(err)
	}
	if _, err := snp07.VerifyTransferRequest(ev, ann, created.Add(snp07.TransferMaxAge+900*time.Millisecond)); err != nil {
		t.Fatalf("7 d + 0.9 s is the 7-day edge on whole seconds: %v", err)
	}
	ahead := snp07.NewTransferRequestEvent(to, ann, created.Add(snp07.TransferMaxAhead))
	if err := ahead.Sign(hexKey(oldK)); err != nil {
		t.Fatal(err)
	}
	if _, err := snp07.VerifyTransferRequest(ahead, ann, created.Add(-900*time.Millisecond)); !errors.Is(err, snp07.ErrTransferTime) {
		t.Fatalf("10 min ahead of a now 0.9 s before the second: past the edge on whole seconds: %v", err)
	}
}
