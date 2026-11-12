package event

import (
	"bytes"
	"encoding/hex"
	"testing"
	"time"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/utils"
)

// Deterministic Tier-2 fixture (SNP-10 §Inclusion-proof verification). The signer
// is secp256k1 private key 1, whose x-only pubkey is the well-known generator
// x-coordinate — so the whole fixture (coinbase, branch, header, H) is fixed and a
// Python re-implementation reproduces it byte-for-byte.
const (
	tier2SK     = "0000000000000000000000000000000000000000000000000000000000000001"
	tier2Pubkey = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
	// Locked outputs of the construction below (see the report / tier2_fixture.py).
	tier2MerkleRoot = "537144d39c8ad0b9ccdb5b10e0800112fd64ece6382f4bc0685cbf6927a62fd1"
	tier2H          = "ecb0188a35ea0b6307eb5d68b5cc5864b39d214cc28e5d889832aa4e6774964a"
)

// sha256dT is the package double-SHA256 (algorithm.go) wrapped for tests.
func sha256dT(t *testing.T, b []byte) []byte {
	t.Helper()
	h, err := sha256d(b)
	if err != nil {
		t.Fatalf("sha256d: %v", err)
	}
	return h
}

// buildTier2Coinbase wraps a fixed, deterministic coinbase-tx skeleton around a
// scriptSig payload (which for Tier-2 is SNID ‖ pubkey(32) ‖ binding(32)). Only the
// scriptSig bytes vary between the positive and the tampered-identity cases, and
// the payload stays 68 bytes so the single-byte scriptSig length varint is stable.
func buildTier2Coinbase(t *testing.T, scriptSig []byte) []byte {
	t.Helper()
	if len(scriptSig) >= 0xfd {
		t.Fatalf("scriptSig %d too long for a 1-byte varint", len(scriptSig))
	}
	var b bytes.Buffer
	b.Write(mustHexBytes(t, "01000000"))         // tx version
	b.WriteByte(0x01)                            // input count
	b.Write(make([]byte, 32))                    // prevout hash (null)
	b.Write(mustHexBytes(t, "ffffffff"))         // prevout index
	b.WriteByte(byte(len(scriptSig)))            // scriptSig length varint
	b.Write(scriptSig)                           // scriptSig = SNID ‖ pubkey ‖ binding
	b.Write(mustHexBytes(t, "ffffffff"))         // sequence
	b.WriteByte(0x01)                            // output count
	b.Write(mustHexBytes(t, "00f2052a01000000")) // output value (50 coins)
	b.WriteByte(0x00)                            // scriptPubKey length (empty)
	b.Write(mustHexBytes(t, "00000000"))         // locktime
	return b.Bytes()
}

// tier2Script builds SNID ‖ pubkey(32) ‖ binding(32).
func tier2Script(pubkey, binding []byte) []byte {
	s := append([]byte(nil), []byte("SNID")...)
	s = append(s, pubkey...)
	s = append(s, binding...)
	return s
}

// foldBranch folds a leaf up a merkle branch, coinbase at index 0 (sibling on the
// right each step): acc = sha256d(acc ‖ sibling).
func foldBranch(t *testing.T, leaf []byte, siblings [][]byte) []byte {
	t.Helper()
	acc := leaf
	for _, s := range siblings {
		acc = sha256dT(t, append(append([]byte(nil), acc...), s...))
	}
	return acc
}

// tier2Header assembles an 80-byte header whose merkle-root field [36:68] is root.
func tier2Header(root []byte) []byte {
	h := make([]byte, 80)
	h[0] = 0x20 // version byte; all other fields zero (unverified by this profile)
	copy(h[36:68], root)
	return h
}

// TestSharenoteHeaderClassTier2 constructs a valid header-class Tier-2 share
// deterministically and asserts VerifySharenote ⇒ ATTRIBUTED, then the three
// normative negatives (SNP-10 §Attribution tiers / §Inclusion-proof verification):
// a tampered coinbase identity ⇒ REJECT, the same header under the Tier-1 id ⇒
// UNATTRIBUTED, and a branch that does not fold to the header root ⇒ REJECT.
func TestSharenoteHeaderClassTier2(t *testing.T) {
	pk, err := utils.GetPublicKey(tier2SK)
	if err != nil {
		t.Fatalf("GetPublicKey: %v", err)
	}
	if pk != tier2Pubkey {
		t.Fatalf("fixture signer pubkey = %s, want %s", pk, tier2Pubkey)
	}
	pubkey := mustHexBytes(t, pk)
	binding := bytes.Repeat([]byte{0x11}, 32) // == the offer id (o tag)

	// --- construct the valid Tier-2 share ---
	coinbase := buildTier2Coinbase(t, tier2Script(pubkey, binding))
	cbHash := sha256dT(t, coinbase)
	siblings := [][]byte{
		bytes.Repeat([]byte{0xaa}, 32),
		bytes.Repeat([]byte{0xbb}, 32),
		bytes.Repeat([]byte{0xcc}, 32),
	}
	root := foldBranch(t, cbHash, siblings)
	if got := hex.EncodeToString(root); got != tier2MerkleRoot {
		t.Fatalf("merkle root = %s, want %s", got, tier2MerkleRoot)
	}
	header := tier2Header(root)
	if got := hex.EncodeToString(sha256dT(t, header)); got != tier2H {
		t.Fatalf("H = %s, want %s", got, tier2H)
	}
	target := bytes.Repeat([]byte{0xff}, 32) // easy: any H clears it

	branchTag := []string{"branch"}
	for _, s := range siblings {
		branchTag = append(branchTag, hex.EncodeToString(s))
	}
	tags := func(g, coinbaseHex string, branch []string) [][]string {
		return [][]string{
			{"v", "1"},
			{"g", g},
			{"z", "0z00"},
			{"target", hex.EncodeToString(target)},
			{"o", hex.EncodeToString(binding)},
			{"c", "21"},
			{"b", "843000"},
			{"coinbase", coinbaseHex},
			branch,
		}
	}

	// Positive: full A1 gate (signature + inclusion proof) ⇒ ATTRIBUTED.
	ev := &nip01.Event{
		Kind:    KindSharenote,
		Content: hex.EncodeToString(header),
		Tags:    tags("sha256d-btcheader-id", hex.EncodeToString(coinbase), branchTag),
	}
	ev.CreatedAt = uint64(time.Now().Unix())
	if err := ev.Sign(tier2SK); err != nil {
		t.Fatalf("sign: %v", err)
	}
	verdict, h, err := VerifySharenote(ev)
	if err != nil || verdict != VerdictAttributed {
		t.Fatalf("VerifySharenote = %s (err=%v), want ATTRIBUTED", verdict, err)
	}
	if got := hex.EncodeToString(h); got != tier2H {
		t.Fatalf("verified H = %s, want %s", got, tier2H)
	}
	// EvaluateSharenote (no signature) agrees.
	if v, _, _ := EvaluateSharenote(ev); v != VerdictAttributed {
		t.Fatalf("EvaluateSharenote = %s, want ATTRIBUTED", v)
	}

	// Negative 1 — tampered pubkey in the coinbase scriptSig ⇒ REJECT. The
	// embedded identity is recommitted to another key and the header root is
	// recomputed so the merkle fold still matches; only the identity differs from
	// the signer, isolating step 3.
	otherPubkey := bytes.Repeat([]byte{0x02}, 32)
	cbTampered := buildTier2Coinbase(t, tier2Script(otherPubkey, binding))
	rootTampered := foldBranch(t, sha256dT(t, cbTampered), siblings)
	evTampered := &nip01.Event{
		Kind:    KindSharenote,
		PubKey:  pk, // signer is still the original key
		Content: hex.EncodeToString(tier2Header(rootTampered)),
		Tags:    tags("sha256d-btcheader-id", hex.EncodeToString(cbTampered), branchTag),
	}
	if v, _, _ := EvaluateSharenote(evTampered); v != VerdictReject {
		t.Fatalf("tampered-identity verdict = %s, want REJECT", v)
	}

	// Negative 2 — the SAME header under the Tier-1 id sha256d-btcheader ⇒
	// UNATTRIBUTED (bound by signature only; no coinbase needed).
	evTier1 := &nip01.Event{
		Kind:    KindSharenote,
		PubKey:  pk,
		Content: hex.EncodeToString(header),
		Tags: [][]string{
			{"v", "1"},
			{"g", "sha256d-btcheader"},
			{"z", "0z00"},
			{"target", hex.EncodeToString(target)},
		},
	}
	if v, _, _ := EvaluateSharenote(evTier1); v != VerdictUnattributed {
		t.Fatalf("Tier-1 verdict = %s, want UNATTRIBUTED", v)
	}

	// Negative 3 — a branch that does not fold to the header root ⇒ REJECT. The
	// coinbase (correct identity) and header (correct root) are the valid ones,
	// but the submitted branch siblings are wrong, so step 2 fails.
	badBranch := []string{"branch", hex.EncodeToString(bytes.Repeat([]byte{0xdd}, 32))}
	evBadBranch := &nip01.Event{
		Kind:    KindSharenote,
		PubKey:  pk,
		Content: hex.EncodeToString(header),
		Tags:    tags("sha256d-btcheader-id", hex.EncodeToString(coinbase), badBranch),
	}
	if v, _, _ := EvaluateSharenote(evBadBranch); v != VerdictReject {
		t.Fatalf("bad-branch verdict = %s, want REJECT", v)
	}

	// Negative 4 (structural) — a Tier-2 id with no coinbase tag ⇒ REJECT
	// (fail-closed), never UNATTRIBUTED.
	evNoCoinbase := &nip01.Event{
		Kind:    KindSharenote,
		PubKey:  pk,
		Content: hex.EncodeToString(header),
		Tags: [][]string{
			{"v", "1"}, {"g", "sha256d-btcheader-id"}, {"z", "0z00"},
			{"target", hex.EncodeToString(target)},
		},
	}
	if v, _, _ := EvaluateSharenote(evNoCoinbase); v != VerdictReject {
		t.Fatalf("missing-coinbase verdict = %s, want REJECT", v)
	}
}
