package snp08

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ohstr/nmilat/keys"
	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip44"
	"github.com/ohstr/nmilat/nip59"
	"github.com/ohstr/nmilat/utils"
)

func TestWrapUnwrap(t *testing.T) {
	owner, rig := newKey(t), newKey(t)
	ownerPub, _ := utils.GetPublicKey(owner)
	rigPub, _ := utils.GetPublicKey(rig)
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
	mallory := newKey(t)
	forged := forgeWrap(t, r, mallory, rigPub)
	if _, err := Unwrap(&forged, rig); !errors.Is(err, ErrAuthorMismatch) {
		t.Fatal(err)
	}
	// A rumor whose id is not its hash, and a bare seal handed over as a wrap, are refused.
	wrongID := r
	wrongID.ID = strings.Repeat("0", 64)
	badID := forgeWrap(t, wrongID, owner, rigPub)
	if _, err := Unwrap(&badID, rig); !errors.Is(err, ErrRumor) {
		t.Fatal(err)
	}
	seal, err := nip59.Seal(context.Background(), mustSecret(t, owner), &r, rigPub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Unwrap(seal, rig); !errors.Is(err, ErrWrap) {
		t.Fatal(err)
	}
	// Default options: no expiration tag.
	w2, _ := Wrap(r, owner, rigPub, WrapOptions{})
	if len(w2.Tags) != 1 {
		t.Fatal(w2.Tags)
	}
}

// newKey returns a fresh secret key, 64 hex digits.
func newKey(t *testing.T) string {
	t.Helper()
	k, err := utils.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// mustSecret returns the key object of a hex secret key.
func mustSecret(t *testing.T, secret string) *keys.Secret {
	t.Helper()
	k, err := secretKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// forgeWrap seals rumor (authored by someone else) with sealer's key, which nip59.Seal refuses to do.
func forgeWrap(t *testing.T, rumor nip01.Event, sealer, recipient string) nip01.Event {
	plain, err := json.Marshal(rumor)
	if err != nil {
		t.Fatal(err)
	}
	c, err := nip44.EncryptHex(string(plain), sealer, recipient)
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

// keyring is a keys.Sealer that never exposes its secret and can be locked, as a keyring or a NIP-46 signer would be.
type keyring struct {
	key    *keys.Secret
	locked bool
}

var errLocked = errors.New("key locked")

func (k *keyring) PubKey() string { return k.key.PubKey() }

func (k *keyring) Sign(ctx context.Context, e *nip01.Event) error {
	if k.locked {
		return errLocked
	}
	return k.key.Sign(ctx, e)
}

func (k *keyring) Encrypt(ctx context.Context, scheme, peer, plaintext string) (string, error) {
	if k.locked {
		return "", errLocked
	}
	return k.key.Encrypt(ctx, scheme, peer, plaintext)
}

func (k *keyring) Decrypt(ctx context.Context, scheme, peer, ciphertext string) (string, error) {
	if k.locked {
		return "", errLocked
	}
	return k.key.Decrypt(ctx, scheme, peer, ciphertext)
}

func TestWrapWithSealer(t *testing.T) {
	ctx := context.Background()
	ownerSecret, rigSecret := newKey(t), newKey(t)
	ownerKey, err := secretKey(ownerSecret)
	if err != nil {
		t.Fatal(err)
	}
	rigKey, err := secretKey(rigSecret)
	if err != nil {
		t.Fatal(err)
	}
	owner, rig := &keyring{key: ownerKey}, &keyring{key: rigKey}
	r := Ask{Owner: owner.PubKey(), CreatedAt: 1731000000, D: dA, Expiration: 1731086400, Binding: []byte{0xcd}}.Rumor()
	w, err := WrapWith(ctx, r, owner, rig.PubKey(), WrapOptions{Expiration: 1731086400})
	if err != nil {
		t.Fatal(err)
	}
	// The two constructions are one: the hex-key Unwrap opens a WrapWith wrap, UnwrapWith a Wrap wrap.
	if got, err := Unwrap(&w, rigSecret); err != nil || got.ID != r.ID {
		t.Fatal(got, err)
	}
	w2, err := Wrap(r, ownerSecret, rig.PubKey(), WrapOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := UnwrapWith(ctx, &w2, rig); err != nil || got.ID != r.ID || got.PubKey != owner.PubKey() {
		t.Fatal(got, err)
	}
	// A locked key fails, its error kept.
	rig.locked = true
	if _, err := UnwrapWith(ctx, &w, rig); !errors.Is(err, ErrWrap) || !errors.Is(err, errLocked) {
		t.Fatal(err)
	}
	owner.locked = true
	if _, err := WrapWith(ctx, r, owner, rig.PubKey(), WrapOptions{}); !errors.Is(err, errLocked) {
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

// P3R5-PAR-02: a rumor holding U+FFFD or invalid UTF-8 in any string is refused at the sender (ErrRumorText), since
// every reader would drop it without a word.
func TestWrapRefusesReplacement(t *testing.T) {
	owner, rig := newKey(t), newKey(t)
	ownerPub, _ := utils.GetPublicKey(owner)
	rigPub, _ := utils.GetPublicKey(rig)
	for name, edit := range map[string]func(r *nip01.Event){
		"U+FFFD in content":        func(r *nip01.Event) { r.Content = "a�b" },
		"U+FFFD in a tag":          func(r *nip01.Event) { r.Tags = append(r.Tags, []string{"x", "�"}) },
		"invalid UTF-8 in a tag":   func(r *nip01.Event) { r.Tags = append(r.Tags, []string{"x\xff"}) },
		"a lone surrogate's bytes": func(r *nip01.Event) { r.Content = "\xed\xa0\x80" },
	} {
		ask := Ask{Owner: ownerPub, CreatedAt: 1731000000, D: dA, Expiration: 1731086400}
		r := ask.Rumor()
		edit(&r)
		if _, err := Wrap(r, owner, rigPub, WrapOptions{}); !errors.Is(err, ErrRumorText) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
