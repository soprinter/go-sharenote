package event

import (
	"encoding/hex"
	"math/big"
	"testing"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/utils"
	sharenote "github.com/soprinter/go-sharenote"
)

// TestSharenote1733Vector reproduces vectors/sharenote-1733.json byte-for-byte:
// the preimage hashes to H, H clears the target, the achieved label is 20z67,
// the verdict is ATTRIBUTED, and a wrong signer is REJECTed (A1).
func TestSharenote1733Vector(t *testing.T) {
	var v struct {
		PreimageHex         string `json:"preimage_hex"`
		HHex                string `json:"H_hex"`
		AchievedLabel       string `json:"achieved_label"`
		Pubkey              string `json:"pubkey"`
		Verdict             string `json:"verdict"`
		NegativeWrongPubkey string `json:"negative_wrong_pubkey"`
		Identity            string `json:"identity"`
	}
	loadVector(t, "sharenote-1733.json", &v)

	ev := &nip01.Event{Kind: KindSharenote, Content: v.PreimageHex, PubKey: v.Pubkey}
	verdict, h, err := EvaluateSharenote(ev)
	if err != nil {
		t.Fatalf("EvaluateSharenote: %v", err)
	}
	if got := hex.EncodeToString(h); got != v.HHex {
		t.Fatalf("H = %s, want %s", got, v.HHex)
	}
	if verdict.String() != v.Verdict {
		t.Fatalf("verdict = %s, want %s", verdict, v.Verdict)
	}
	if got := sharenote.TargetToLabel(new(big.Int).SetBytes(h)); got != v.AchievedLabel {
		t.Fatalf("achieved label = %s, want %s", got, v.AchievedLabel)
	}

	// A re-wrap under another key fails the identity check (REJECT, fail-closed).
	evWrong := &nip01.Event{Kind: KindSharenote, Content: v.PreimageHex, PubKey: v.NegativeWrongPubkey}
	wv, _, _ := EvaluateSharenote(evWrong)
	if wv != VerdictReject {
		t.Fatalf("wrong-pubkey verdict = %s, want REJECT", wv)
	}

	// Parse round-trip surfaces the committed identity.
	s, err := ParseSharenote(ev)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(s.Preimage.Identity) != v.Identity {
		t.Fatalf("parsed identity = %x, want %s", s.Preimage.Identity, v.Identity)
	}
}

// TestSharenoteCLICases reproduces vectors/sharenote-cli-cases.json: the
// app-scoped (bound) ATTRIBUTED note, the non-canonical trailing-byte REJECT, and
// the unknown-algorithm SKIP.
func TestSharenoteCLICases(t *testing.T) {
	var v struct {
		Cases struct {
			BoundNote struct {
				PreimageHex string `json:"preimage_hex"`
				HHex        string `json:"H_hex"`
				BindingHex  string `json:"binding_hex"`
				Pubkey      string `json:"pubkey"`
				Verdict     string `json:"verdict"`
			} `json:"bound_note"`
			NonCanonical struct {
				PreimageHex string `json:"preimage_hex"`
			} `json:"non_canonical_trailing_byte"`
			UnknownAlgo struct {
				PreimageHex string `json:"preimage_hex"`
			} `json:"unknown_algorithm_skip"`
		} `json:"cases"`
	}
	loadVector(t, "sharenote-cli-cases.json", &v)

	// bound note: ATTRIBUTED, non-empty binding inside the hash.
	b := v.Cases.BoundNote
	ev := &nip01.Event{Kind: KindSharenote, Content: b.PreimageHex, PubKey: b.Pubkey}
	verdict, h, err := EvaluateSharenote(ev)
	if err != nil {
		t.Fatalf("bound note: %v", err)
	}
	if verdict.String() != b.Verdict {
		t.Fatalf("bound verdict = %s, want %s", verdict, b.Verdict)
	}
	if hex.EncodeToString(h) != b.HHex {
		t.Fatalf("bound H = %x, want %s", h, b.HHex)
	}
	s, err := ParseSharenote(ev)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(s.Preimage.Binding); got != b.BindingHex {
		t.Fatalf("bound binding = %s, want %s", got, b.BindingHex)
	}
	if len(s.Preimage.Binding) == 0 {
		t.Fatal("bound note must have a non-empty binding")
	}

	// non-canonical: trailing byte after nonce → REJECT (not SKIP).
	evNC := &nip01.Event{Kind: KindSharenote, Content: v.Cases.NonCanonical.PreimageHex,
		PubKey: b.Pubkey}
	ncv, _, err := EvaluateSharenote(evNC)
	if ncv != VerdictReject {
		t.Fatalf("non-canonical verdict = %s (err=%v), want REJECT", ncv, err)
	}
	if IsSkip(err) {
		t.Fatal("non-canonical must not be SKIP")
	}

	// unknown algorithm → SKIP (cannot evaluate, never reject-as-fraud).
	evSkip := &nip01.Event{Kind: KindSharenote, Content: v.Cases.UnknownAlgo.PreimageHex,
		PubKey: b.Pubkey}
	sv, _, err := EvaluateSharenote(evSkip)
	if sv != VerdictSkip {
		t.Fatalf("unknown-algo verdict = %s (err=%v), want SKIP", sv, err)
	}
}

// TestSharenoteBuildSignVerify exercises the full A1 gate including the signature
// (check 1): a freshly built, signed generic Sharenote verifies ATTRIBUTED, a
// tampered copy fails the signature → REJECT, and a committed identity that is
// not the signer → REJECT.
func TestSharenoteBuildSignVerify(t *testing.T) {
	sk := generatePrivateKey(t)
	pk, err := utils.GetPublicKey(sk)
	if err != nil {
		t.Fatal(err)
	}
	identity := mustHexBytes(t, pk)
	easyTarget := make([]byte, 32) // all 0xff → any H clears it
	for i := range easyTarget {
		easyTarget[i] = 0xff
	}
	s := Sharenote{Preimage: Preimage{
		Version:   PreimageVersion,
		Algorithm: "sha256d",
		Identity:  identity,
		Target:    easyTarget,
		Nonce:     []byte{0x01},
	}}
	ev, err := s.Event()
	if err != nil {
		t.Fatal(err)
	}
	ev.CreatedAt = uint64(time.Now().Unix())
	if err := ev.Sign(sk); err != nil {
		t.Fatal(err)
	}
	verdict, _, err := VerifySharenote(ev)
	if err != nil || verdict != VerdictAttributed {
		t.Fatalf("VerifySharenote = %s (err=%v), want ATTRIBUTED", verdict, err)
	}

	// Tamper with a tag after signing → signature no longer verifies → REJECT.
	tampered := *ev
	tampered.Tags = append([][]string{{"z", "99z00"}}, ev.Tags[1:]...)
	if v, _, _ := VerifySharenote(&tampered); v != VerdictReject {
		t.Fatalf("tampered verdict = %s, want REJECT", v)
	}

	// Committed identity != signer → REJECT (fail-closed) even with a valid sig
	// over the event.
	other := generatePrivateKey(t)
	otherPk, _ := utils.GetPublicKey(other)
	s2 := Sharenote{Preimage: Preimage{
		Version: PreimageVersion, Algorithm: "sha256d",
		Identity: mustHexBytes(t, otherPk), Target: easyTarget, Nonce: []byte{0x01},
	}}
	ev2, _ := s2.Event()
	ev2.CreatedAt = uint64(time.Now().Unix())
	if err := ev2.Sign(sk); err != nil { // signed by sk, but commits otherPk
		t.Fatal(err)
	}
	if v, _, _ := VerifySharenote(ev2); v != VerdictReject {
		t.Fatalf("wrong-identity verdict = %s, want REJECT", v)
	}
}
