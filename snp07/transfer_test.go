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
