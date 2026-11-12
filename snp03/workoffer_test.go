package snp03

import (
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/snp01"
)

// TestWorkOfferVector reproduces vectors/work-offer.json: the binding derivation
// for both the template-folded and bare branches, the proof-of-templates check
// (V2–V5 → on-template), the ATTRIBUTED verdict, and an off-template rejection
// against the wrong offer.
func TestWorkOfferVector(t *testing.T) {
	var v struct {
		Cases []struct {
			Name  string `json:"name"`
			Offer struct {
				ID      string     `json:"id"`
				Pubkey  string     `json:"pubkey"`
				Kind    int        `json:"kind"`
				Tags    [][]string `json:"tags"`
				Content string     `json:"content"`
			} `json:"offer"`
			OfferID          string `json:"offer_id"`
			BindingHex       string `json:"binding_hex"`
			SharePreimageHex string `json:"share_preimage_hex"`
			ProofHashHex     string `json:"proof_hash_hex"`
			AchievedLabel    string `json:"achieved_label"`
			Verdict          string `json:"verdict"`
			OnTemplate       bool   `json:"on_template"`
		} `json:"cases"`
	}
	loadVector(t, "work-offer.json", &v)

	byName := map[string]int{}
	for i, c := range v.Cases {
		byName[c.Name] = i
	}

	for _, c := range v.Cases {
		offerEv := &nip01.Event{Kind: c.Offer.Kind, PubKey: c.Offer.Pubkey,
			Content: c.Offer.Content, Tags: toTags(c.Offer.Tags)}
		offer, err := ParseWorkOffer(offerEv)
		if err != nil {
			t.Fatalf("%s: ParseWorkOffer: %v", c.Name, err)
		}

		offerID := mustHexBytes(t, c.OfferID)
		var template []byte
		if offer.HasTemplate {
			template = []byte(offer.Content)
		}
		binding := OfferBinding(offerID, template)
		if got := hex.EncodeToString(binding); got != c.BindingHex {
			t.Fatalf("%s: binding = %s, want %s", c.Name, got, c.BindingHex)
		}

		// Recompute H from the share preimage and run proof-of-templates.
		preBytes := mustHexBytes(t, c.SharePreimageHex)
		h, err := snp01.ProofHash("sha256d", preBytes)
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(h); got != c.ProofHashHex {
			t.Fatalf("%s: H = %s, want %s", c.Name, got, c.ProofHashHex)
		}
		share, err := snp01.ParseSharenote(&nip01.Event{Kind: snp01.KindSharenote, Content: c.SharePreimageHex,
			PubKey: c.Offer.Pubkey})
		if err != nil {
			t.Fatal(err)
		}
		if err := offer.VerifyShare(offerID, share, h); err != nil {
			if c.OnTemplate {
				t.Fatalf("%s: expected on-template, got: %v", c.Name, err)
			}
		} else if !c.OnTemplate {
			t.Fatalf("%s: expected off-template", c.Name)
		}

		// Achieved label (case-insensitive — the fixture predates lowercase).
		if got := snp01.TargetToLabel(new(big.Int).SetBytes(h)); !strings.EqualFold(got, c.AchievedLabel) {
			t.Fatalf("%s: achieved label = %s, want %s", c.Name, got, c.AchievedLabel)
		}

		// Attribution: committed identity == signer → ATTRIBUTED.
		ev := &nip01.Event{Kind: snp01.KindSharenote, Content: c.SharePreimageHex, PubKey: c.Offer.Pubkey}
		verdict, _, _ := snp01.EvaluateSharenote(ev)
		if verdict.String() != c.Verdict {
			t.Fatalf("%s: verdict = %s, want %s", c.Name, verdict, c.Verdict)
		}
	}

	// Off-template: the template-folded share's binding does NOT derive from the
	// bare offer's id (SNP-03 V5).
	tf := v.Cases[byName["template-folded"]]
	bare := v.Cases[byName["bare"]]
	tfShare, _ := snp01.ParseSharenote(&nip01.Event{Kind: snp01.KindSharenote, Content: tf.SharePreimageHex,
		PubKey: tf.Offer.Pubkey})
	tfH, _ := snp01.ProofHash("sha256d", mustHexBytes(t, tf.SharePreimageHex))
	bareOffer, _ := ParseWorkOffer(&nip01.Event{Kind: bare.Offer.Kind, PubKey: bare.Offer.Pubkey,
		Content: bare.Offer.Content, Tags: toTags(bare.Offer.Tags)})
	if err := bareOffer.VerifyShare(mustHexBytes(t, bare.OfferID), tfShare, tfH); err == nil {
		t.Fatal("template-folded share must be off-template against the bare offer (V5)")
	}
}

// TestWorkOfferBuildRoundTrip covers the 1734 builder and V1 shape checks.
func TestWorkOfferBuildRoundTrip(t *testing.T) {
	o := WorkOffer{Algorithm: "sha256d", Floor: "16z00",
		Content: "btc-block-template:height=843000", HasTemplate: true, Expires: 1760000000}
	ev, err := o.Event()
	if err != nil {
		t.Fatal(err)
	}
	if ev.Kind != snp01.KindWorkOffer {
		t.Fatalf("kind = %d", ev.Kind)
	}
	got, err := ParseWorkOffer(ev)
	if err != nil {
		t.Fatal(err)
	}
	if got.Algorithm != "sha256d" || got.Floor != "16z00" || !got.HasTemplate || got.Expires != 1760000000 {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
	// > 1 g is rejected (V1).
	bad := &nip01.Event{Kind: snp01.KindWorkOffer, Tags: [][]string{{"g", "sha256d"}, {"g", "scrypt-1024"}, {"z", "16z00"}}}
	if _, err := ParseWorkOffer(bad); err == nil {
		t.Fatal("expected > 1 g rejection (V1)")
	}
}
