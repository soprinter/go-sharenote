package snp08

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip44"
)

// TestNIP44Vectors runs NIP-44 v2's published vectors (paulmillr/nip44, nip44.vectors.json) through the NIP-44
// implementation the gift wrap helpers use.
func TestNIP44Vectors(t *testing.T) {
	b, err := os.ReadFile("testdata/nip44.vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		V2 struct {
			Valid struct {
				ConversationKey []struct {
					Sec1, Pub2      string
					ConversationKey string `json:"conversation_key"`
				} `json:"get_conversation_key"`
				EncryptDecrypt []struct {
					Sec1, Sec2, Nonce, Plaintext, Payload string
					ConversationKey                       string `json:"conversation_key"`
				} `json:"encrypt_decrypt"`
			}
			Invalid struct {
				Decrypt []struct {
					Nonce, Plaintext, Payload, Note string
					ConversationKey                 string `json:"conversation_key"`
				} `json:"decrypt"`
			}
		} `json:"v2"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.V2.Valid.ConversationKey) == 0 || len(v.V2.Valid.EncryptDecrypt) == 0 || len(v.V2.Invalid.Decrypt) == 0 {
		t.Fatal("vectors missing")
	}
	for _, c := range v.V2.Valid.ConversationKey {
		ck, err := nip44.GenerateConversationKey(c.Pub2, c.Sec1)
		if err != nil || hex.EncodeToString(ck[:]) != c.ConversationKey {
			t.Errorf("conversation key %s: %x %v", c.Sec1, ck, err)
		}
	}
	for _, c := range v.V2.Valid.EncryptDecrypt {
		pub2, _ := nostr.GetPublicKey(c.Sec2)
		ck, err := nip44.GenerateConversationKey(pub2, c.Sec1)
		if err != nil || hex.EncodeToString(ck[:]) != c.ConversationKey {
			t.Fatalf("conversation key: %v", err)
		}
		nonce, _ := hex.DecodeString(c.Nonce)
		payload, err := nip44.Encrypt(c.Plaintext, ck, nip44.WithCustomNonce(nonce))
		if err != nil || payload != c.Payload {
			t.Errorf("encrypt %q: %v", c.Plaintext, err)
		}
		if pt, err := nip44.Decrypt(c.Payload, ck); err != nil || pt != c.Plaintext {
			t.Errorf("decrypt %q: %v", c.Plaintext, err)
		}
	}
	for _, c := range v.V2.Invalid.Decrypt {
		var ck [32]byte
		k, _ := hex.DecodeString(c.ConversationKey)
		copy(ck[:], k)
		if _, err := nip44.Decrypt(c.Payload, ck); err == nil {
			t.Errorf("invalid payload decrypted: %s", c.Note)
		}
	}
}

func TestWrapUnwrap(t *testing.T) {
	owner, rig := nostr.GeneratePrivateKey(), nostr.GeneratePrivateKey()
	ownerPub, _ := nostr.GetPublicKey(owner)
	rigPub, _ := nostr.GetPublicKey(rig)
	ask := Ask{Owner: ownerPub, CreatedAt: 1731000000, D: dA, Expiration: 1731086400, Binding: []byte{0xcd}}
	r := ask.Rumor()
	now := time.Unix(1731000000, 0)
	w, err := Wrap(r, owner, rigPub, WrapOptions{Now: now, Expiration: ask.Expiration})
	if err != nil {
		t.Fatal(err)
	}
	if w.Kind != KindGiftWrap || w.PubKey == ownerPub || w.Tags[0][1] != rigPub || w.Tags[1][1] != "1731086400" {
		t.Fatal(w)
	}
	if int64(w.CreatedAt) > now.Unix() || int64(w.CreatedAt) < now.Unix()-int64(MaxTweak/time.Second) {
		t.Fatal("randomized time out of range")
	}
	got, err := Unwrap(&w, rig)
	if err != nil || got.ID != r.ID || got.PubKey != ownerPub {
		t.Fatal(got, err)
	}
	if a, err := ParseAsk(&got); err != nil || a.D != dA {
		t.Fatal(err)
	}
	// Another recipient cannot open it; a tampered wrap fails its signature.
	if _, err := Unwrap(&w, owner); err == nil {
		t.Fatal("opened by the wrong key")
	}
	bad := w
	bad.Content = "x" + w.Content[1:]
	if _, err := Unwrap(&bad, rig); !errors.Is(err, ErrWrap) {
		t.Fatal(err)
	}
	if _, err := Wrap(r, rig, ownerPub, WrapOptions{}); err == nil {
		t.Fatal("a rumor wrapped by a key other than its author")
	}
	// A seal whose author differs from its rumor's: dropped.
	mallory := nostr.GeneratePrivateKey()
	forged := forgeWrap(t, r, mallory, rigPub)
	if _, err := Unwrap(&forged, rig); !errors.Is(err, ErrAuthorMismatch) {
		t.Fatal(err)
	}
	// Default options: no expiration tag.
	w2, _ := Wrap(r, owner, rigPub, WrapOptions{})
	if len(w2.Tags) != 1 {
		t.Fatal(w2.Tags)
	}
}

// forgeWrap seals rumor (authored by someone else) with sealer's key.
func forgeWrap(t *testing.T, rumor nostr.Event, sealer, recipient string) nostr.Event {
	ck, _ := nip44.GenerateConversationKey(recipient, sealer)
	c, _ := nip44.Encrypt(rumor.String(), ck)
	seal := nostr.Event{Kind: KindSeal, Content: c, CreatedAt: 1, Tags: nostr.Tags{}}
	if err := seal.Sign(sealer); err != nil {
		t.Fatal(err)
	}
	one := nostr.GeneratePrivateKey()
	wk, _ := nip44.GenerateConversationKey(recipient, one)
	c2, _ := nip44.Encrypt(seal.String(), wk)
	w := nostr.Event{Kind: KindGiftWrap, Content: c2, CreatedAt: 1, Tags: nostr.Tags{{"p", recipient}}}
	if err := w.Sign(one); err != nil {
		t.Fatal(err)
	}
	return w
}

// keyring is a Sealer that never exposes its secret and can be locked, as a keyring or a NIP-46 signer would be.
type keyring struct {
	key    SecretKey
	locked bool
}

var errLocked = errors.New("key locked")

func (k *keyring) PublicKey() string { return k.key.PublicKey() }

func (k *keyring) Sign(ctx context.Context, e *nostr.Event) error {
	if k.locked {
		return errLocked
	}
	return k.key.Sign(ctx, e)
}

func (k *keyring) Encrypt(ctx context.Context, peer, plaintext string) (string, error) {
	if k.locked {
		return "", errLocked
	}
	return k.key.Encrypt(ctx, peer, plaintext)
}

func (k *keyring) Decrypt(ctx context.Context, peer, ciphertext string) (string, error) {
	if k.locked {
		return "", errLocked
	}
	return k.key.Decrypt(ctx, peer, ciphertext)
}

func TestWrapWithSealer(t *testing.T) {
	ctx := context.Background()
	ownerKey, _ := NewSecretKey(nostr.GeneratePrivateKey())
	rigSecret := nostr.GeneratePrivateKey()
	rigKey, _ := NewSecretKey(rigSecret)
	owner, rig := &keyring{key: ownerKey}, &keyring{key: rigKey}
	r := Ask{Owner: owner.PublicKey(), CreatedAt: 1731000000, D: dA, Expiration: 1731086400, Binding: []byte{0xcd}}.Rumor()
	w, err := WrapWith(ctx, r, owner, rig.PublicKey(), WrapOptions{Expiration: 1731086400})
	if err != nil {
		t.Fatal(err)
	}
	// The two constructions are one: the hex-key Unwrap opens a WrapWith wrap, UnwrapWith a Wrap wrap.
	if got, err := Unwrap(&w, rigSecret); err != nil || got.ID != r.ID {
		t.Fatal(got, err)
	}
	w2, err := Wrap(r, ownerKey.secret, rig.PublicKey(), WrapOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := UnwrapWith(ctx, &w2, rig); err != nil || got.ID != r.ID || got.PubKey != owner.PublicKey() {
		t.Fatal(got, err)
	}
	// A locked key fails, its error kept.
	rig.locked = true
	if _, err := UnwrapWith(ctx, &w, rig); !errors.Is(err, ErrWrap) || !errors.Is(err, errLocked) {
		t.Fatal(err)
	}
	owner.locked = true
	if _, err := WrapWith(ctx, r, owner, rig.PublicKey(), WrapOptions{}); !errors.Is(err, errLocked) {
		t.Fatal(err)
	}
	owner.locked, rig.locked = false, false
	// A wrap naming another recipient in its p tag is not addressed to this key.
	if _, err := UnwrapWith(ctx, &w, owner); !errors.Is(err, ErrWrap) {
		t.Fatal(err)
	}
	if _, err := WrapWith(ctx, r, owner, "not a key", WrapOptions{}); err == nil {
		t.Fatal("a recipient that is no x-only key")
	}
	if _, err := Unwrap(&w, "zz"); !errors.Is(err, ErrWrap) {
		t.Fatal(err)
	}
}
