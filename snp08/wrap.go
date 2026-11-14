package snp08

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip44"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
)

// NIP-59 kinds.
const (
	KindSeal     = 13
	KindGiftWrap = 1059
)

// MaxTweak is how far back NIP-59 seal and wrap timestamps are randomized: up to two days. A reader resuming a
// subscription of gift wraps overlaps its since by this much, or it misses wraps dated back.
const MaxTweak = 2 * 24 * time.Hour

const maxTweak = int64(MaxTweak / time.Second)

// Unwrap errors.
var (
	ErrWrap           = errors.New("snp08: not a valid gift wrap")
	ErrSeal           = errors.New("snp08: not a valid seal")
	ErrRumor          = errors.New("snp08: not a valid rumor")
	ErrAuthorMismatch = errors.New("snp08: seal pubkey differs from rumor pubkey: dropped")
)

// Sealer is a key that signs and holds NIP-44 v2 conversations: what a NIP-59 gift wrap needs of its sender (to seal)
// and of its recipient (to open). Its secret need not leave it — a keyring, or a NIP-46 remote signer, is a Sealer;
// SecretKey is one for a plain secret key.
type Sealer interface {
	// PublicKey returns the key's x-only public key as 64 lowercase hex digits.
	PublicKey() string
	// Sign sets e's PubKey, ID and Sig (NIP-01).
	Sign(ctx context.Context, e *nostr.Event) error
	// Encrypt encrypts plaintext for peer (64 hex digits, x-only) under the NIP-44 v2 conversation key of this key
	// and peer's.
	Encrypt(ctx context.Context, peer, plaintext string) (string, error)
	// Decrypt opens a NIP-44 v2 payload that peer sent to this key.
	Decrypt(ctx context.Context, peer, ciphertext string) (string, error)
}

// SecretKey is a Sealer over a plain secret key, for tests and simple callers.
type SecretKey struct {
	secret, public string
}

var _ Sealer = SecretKey{}

// NewSecretKey returns the Sealer of a secret key given as 64 hex digits.
func NewSecretKey(secret string) (SecretKey, error) {
	public, err := nostr.GetPublicKey(secret)
	if err != nil {
		return SecretKey{}, err
	}
	return SecretKey{secret: secret, public: public}, nil
}

// PublicKey returns the key's x-only public key.
func (k SecretKey) PublicKey() string { return k.public }

// Sign signs e with the key.
func (k SecretKey) Sign(_ context.Context, e *nostr.Event) error { return e.Sign(k.secret) }

// Encrypt encrypts plaintext for peer (NIP-44 v2).
func (k SecretKey) Encrypt(_ context.Context, peer, plaintext string) (string, error) {
	ck, err := nip44.GenerateConversationKey(peer, k.secret)
	if err != nil {
		return "", err
	}
	return nip44.Encrypt(plaintext, ck)
}

// Decrypt opens a NIP-44 v2 payload from peer.
func (k SecretKey) Decrypt(_ context.Context, peer, ciphertext string) (string, error) {
	ck, err := nip44.GenerateConversationKey(peer, k.secret)
	if err != nil {
		return "", err
	}
	return nip44.Decrypt(ciphertext, ck)
}

// WrapOptions tunes Wrap. The zero value randomizes timestamps from the current time and adds no expiration.
type WrapOptions struct {
	// Now is the reference time; zero means time.Now().
	Now time.Time
	// Expiration, when non-zero, is set as the gift wrap's NIP-40 expiration tag (SNP-08 asks SHOULD carry it).
	Expiration int64
}

// WrapWith seals rumor with sender and gift-wraps it for recipient (NIP-59 over NIP-44): the rumor is unsigned and
// its pubkey must be the sender's; the seal (kind 13, no tags) is signed by sender; the wrap (kind 1059, a p tag to
// the recipient) is signed by a fresh one-time key. Seal and wrap times are randomized up to two days back. An error
// of sender (such as a locked keyring) is wrapped.
func WrapWith(ctx context.Context, rumor nostr.Event, sender Sealer, recipient string, opt WrapOptions) (nostr.Event, error) {
	if rumor.PubKey != sender.PublicKey() {
		return nostr.Event{}, fmt.Errorf("snp08: rumor pubkey is not the sender's key")
	}
	if !nostr.IsValidPublicKey(recipient) {
		return nostr.Event{}, fmt.Errorf("snp08: recipient %q is not an x-only key", recipient)
	}
	now := opt.Now
	if now.IsZero() {
		now = time.Now()
	}
	rumor.Sig = ""
	rumor.ID = rumor.GetID()
	sealed, err := sender.Encrypt(ctx, recipient, rumor.String())
	if err != nil {
		return nostr.Event{}, fmt.Errorf("snp08: seal: %w", err)
	}
	seal := nostr.Event{Kind: KindSeal, Content: sealed, CreatedAt: tweak(now), Tags: nostr.Tags{}}
	if err := sender.Sign(ctx, &seal); err != nil {
		return nostr.Event{}, fmt.Errorf("snp08: sign seal: %w", err)
	}
	oneTime, err := NewSecretKey(nostr.GeneratePrivateKey())
	if err != nil {
		return nostr.Event{}, err
	}
	wrapped, err := oneTime.Encrypt(ctx, recipient, seal.String())
	if err != nil {
		return nostr.Event{}, err
	}
	wrap := nostr.Event{Kind: KindGiftWrap, Content: wrapped, CreatedAt: tweak(now), Tags: nostr.Tags{{"p", recipient}}}
	if opt.Expiration != 0 {
		wrap.Tags = append(wrap.Tags, nostr.Tag{"expiration", strconv.FormatInt(opt.Expiration, 10)})
	}
	if err := oneTime.Sign(ctx, &wrap); err != nil {
		return nostr.Event{}, err
	}
	return wrap, nil
}

// Wrap is WrapWith for a sender's secret key given as 64 hex digits.
func Wrap(rumor nostr.Event, senderKey, recipient string, opt WrapOptions) (nostr.Event, error) {
	sender, err := NewSecretKey(senderKey)
	if err != nil {
		return nostr.Event{}, err
	}
	return WrapWith(context.Background(), rumor, sender, recipient, opt)
}

func tweak(now time.Time) nostr.Timestamp {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return nostr.Timestamp(now.Unix() - int64(binary.BigEndian.Uint64(b[:])%uint64(maxTweak)))
}

// UnwrapWith opens a gift wrap addressed to recipient and returns the rumor with its id computed: the wrap must be
// signed and name recipient in a p tag, the seal signed and of kind 13, and — SNP-08 §Transport — the seal's pubkey
// must equal the rumor's, else ErrAuthorMismatch (the message is dropped). Other failures wrap ErrWrap, ErrSeal or
// ErrRumor, and recipient's error (such as a locked keyring) when it is the cause.
func UnwrapWith(ctx context.Context, wrap *nostr.Event, recipient Sealer) (nostr.Event, error) {
	if wrap.Kind != KindGiftWrap || evt.CheckSigned(wrap) != nil {
		return nostr.Event{}, ErrWrap
	}
	if !wrap.Tags.ContainsAny("p", []string{recipient.PublicKey()}) {
		return nostr.Event{}, fmt.Errorf("%w: not addressed to this key", ErrWrap)
	}
	sealJSON, err := recipient.Decrypt(ctx, wrap.PubKey, wrap.Content)
	if err != nil {
		return nostr.Event{}, fmt.Errorf("%w: %w", ErrWrap, err)
	}
	var seal nostr.Event
	if err := json.Unmarshal([]byte(sealJSON), &seal); err != nil || seal.Kind != KindSeal || evt.CheckSigned(&seal) != nil {
		return nostr.Event{}, ErrSeal
	}
	rumorJSON, err := recipient.Decrypt(ctx, seal.PubKey, seal.Content)
	if err != nil {
		return nostr.Event{}, fmt.Errorf("%w: %w", ErrSeal, err)
	}
	var rumor nostr.Event
	if err := json.Unmarshal([]byte(rumorJSON), &rumor); err != nil {
		return nostr.Event{}, ErrRumor
	}
	if rumor.PubKey != seal.PubKey {
		return nostr.Event{}, ErrAuthorMismatch
	}
	rumor.ID = rumor.GetID()
	return rumor, nil
}

// Unwrap is UnwrapWith for a recipient's secret key given as 64 hex digits.
func Unwrap(wrap *nostr.Event, recipientKey string) (nostr.Event, error) {
	recipient, err := NewSecretKey(recipientKey)
	if err != nil {
		return nostr.Event{}, ErrWrap
	}
	return UnwrapWith(context.Background(), wrap, recipient)
}
