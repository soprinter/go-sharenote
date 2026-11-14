package snp08

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip44"
	"github.com/soprinter/go-sharenote/v2/internal/evt"
)

// NIP-59 kinds.
const (
	KindSeal     = 13
	KindGiftWrap = 1059
)

// maxTweak is how far back NIP-59 timestamps are randomized: up to two days.
const maxTweak = 2 * 24 * 60 * 60

// Unwrap errors.
var (
	ErrWrap           = errors.New("snp08: not a valid gift wrap")
	ErrSeal           = errors.New("snp08: not a valid seal")
	ErrRumor          = errors.New("snp08: not a valid rumor")
	ErrAuthorMismatch = errors.New("snp08: seal pubkey differs from rumor pubkey: dropped")
)

// WrapOptions tunes Wrap. The zero value randomizes timestamps from the current time and adds no expiration.
type WrapOptions struct {
	// Now is the reference time; zero means time.Now().
	Now time.Time
	// Expiration, when non-zero, is set as the gift wrap's NIP-40 expiration tag (SNP-08 asks SHOULD carry it).
	Expiration int64
}

// Wrap seals rumor with the sender's key and gift-wraps it for recipient (NIP-59 over NIP-44): the rumor is unsigned
// and its pubkey must be the sender's; the seal (kind 13, no tags) is signed by the sender; the wrap (kind 1059, a p
// tag to the recipient) is signed by a fresh one-time key. Seal and wrap times are randomized up to two days back.
func Wrap(rumor nostr.Event, senderKey, recipient string, opt WrapOptions) (nostr.Event, error) {
	senderPub, err := nostr.GetPublicKey(senderKey)
	if err != nil {
		return nostr.Event{}, err
	}
	if rumor.PubKey != senderPub {
		return nostr.Event{}, fmt.Errorf("snp08: rumor pubkey is not the sender's key")
	}
	now := opt.Now
	if now.IsZero() {
		now = time.Now()
	}
	rumor.Sig = ""
	rumor.ID = rumor.GetID()
	ck, err := nip44.GenerateConversationKey(recipient, senderKey)
	if err != nil {
		return nostr.Event{}, err
	}
	sealed, err := nip44.Encrypt(rumor.String(), ck)
	if err != nil {
		return nostr.Event{}, err
	}
	seal := nostr.Event{Kind: KindSeal, Content: sealed, CreatedAt: tweak(now), Tags: nostr.Tags{}}
	if err := seal.Sign(senderKey); err != nil {
		return nostr.Event{}, err
	}
	oneTime := nostr.GeneratePrivateKey()
	wk, err := nip44.GenerateConversationKey(recipient, oneTime)
	if err != nil {
		return nostr.Event{}, err
	}
	wrapped, err := nip44.Encrypt(seal.String(), wk)
	if err != nil {
		return nostr.Event{}, err
	}
	wrap := nostr.Event{Kind: KindGiftWrap, Content: wrapped, CreatedAt: tweak(now), Tags: nostr.Tags{{"p", recipient}}}
	if opt.Expiration != 0 {
		wrap.Tags = append(wrap.Tags, nostr.Tag{"expiration", strconv.FormatInt(opt.Expiration, 10)})
	}
	if err := wrap.Sign(oneTime); err != nil {
		return nostr.Event{}, err
	}
	return wrap, nil
}

func tweak(now time.Time) nostr.Timestamp {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return nostr.Timestamp(now.Unix() - int64(binary.BigEndian.Uint64(b[:])%maxTweak))
}

// Unwrap opens a gift wrap addressed to the holder of recipientKey and returns the rumor with its id computed: the
// wrap and the seal must be signed, the seal of kind 13, and — SNP-08 §Transport — the seal's pubkey must equal the
// rumor's, else ErrAuthorMismatch (the message is dropped).
func Unwrap(wrap *nostr.Event, recipientKey string) (nostr.Event, error) {
	if wrap.Kind != KindGiftWrap || evt.CheckSigned(wrap) != nil {
		return nostr.Event{}, ErrWrap
	}
	wk, err := nip44.GenerateConversationKey(wrap.PubKey, recipientKey)
	if err != nil {
		return nostr.Event{}, ErrWrap
	}
	sealJSON, err := nip44.Decrypt(wrap.Content, wk)
	if err != nil {
		return nostr.Event{}, fmt.Errorf("%w: %v", ErrWrap, err)
	}
	var seal nostr.Event
	if err := json.Unmarshal([]byte(sealJSON), &seal); err != nil || seal.Kind != KindSeal || evt.CheckSigned(&seal) != nil {
		return nostr.Event{}, ErrSeal
	}
	ck, err := nip44.GenerateConversationKey(seal.PubKey, recipientKey)
	if err != nil {
		return nostr.Event{}, ErrSeal
	}
	rumorJSON, err := nip44.Decrypt(seal.Content, ck)
	if err != nil {
		return nostr.Event{}, fmt.Errorf("%w: %v", ErrSeal, err)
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
