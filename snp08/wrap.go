package snp08

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/ohstr/nmilat/keys"
	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip59"
	"github.com/ohstr/nmilat/utils"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
)

// NIP-59 kinds.
const (
	KindSeal     = nip59.KindSeal
	KindGiftWrap = nip59.KindGiftWrap
)

// MaxTweak is how far back NIP-59 seal and wrap timestamps are randomized: up to two days. A reader resuming a
// subscription of gift wraps overlaps its since by this much, or it misses wraps dated back.
const MaxTweak = 2 * 24 * time.Hour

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
	// Expiration, when above zero, is set as the gift wrap's NIP-40 expiration tag (SNP-08 asks SHOULD carry it).
	Expiration int64
}

func (o WrapOptions) nip59() []nip59.WrapOption {
	opts := []nip59.WrapOption{nip59.WithWrapExpiration(o.Expiration)}
	if now := o.Now; !now.IsZero() {
		opts = append(opts, nip59.WithNow(func() time.Time { return now }))
	}
	return opts
}

// WrapWith seals rumor with sender and gift-wraps it for recipient (NIP-59 over NIP-44, nmilat's nip59.Seal and
// nip59.WrapSeal): the rumor is unsigned and its pubkey must be the sender's; the seal (kind 13, no tags) is signed by
// sender; the wrap (kind 1059, a p tag naming the recipient) is signed by a fresh one-time key. Seal and wrap times
// are randomized up to MaxTweak back. sender may keep its secret (a keyring, a NIP-46 signer); its errors (such as a
// locked keyring) are wrapped.
func WrapWith(ctx context.Context, rumor nip01.Event, sender keys.Sealer, recipient string, opt WrapOptions) (nip01.Event, error) {
	if rumor.PubKey != sender.PubKey() {
		return nip01.Event{}, errors.New("snp08: rumor pubkey is not the sender's key")
	}
	if !utils.IsValidPublicKey(recipient) {
		return nip01.Event{}, fmt.Errorf("snp08: recipient %q is not an x-only key", recipient)
	}
	opts := opt.nip59()
	seal, err := nip59.Seal(ctx, sender, &rumor, recipient, opts...)
	if err != nil {
		return nip01.Event{}, fmt.Errorf("snp08: seal: %w", err)
	}
	wrap, err := nip59.WrapSeal(seal, recipient, opts...)
	if err != nil {
		return nip01.Event{}, fmt.Errorf("snp08: wrap: %w", err)
	}
	return *wrap, nil
}

// Wrap is WrapWith for a sender's secret key given as 64 hex digits.
func Wrap(rumor nip01.Event, senderKey, recipient string, opt WrapOptions) (nip01.Event, error) {
	sender, err := secretKey(senderKey)
	if err != nil {
		return nip01.Event{}, err
	}
	defer sender.Zero()
	return WrapWith(context.Background(), rumor, sender, recipient, opt)
}

// UnwrapWith opens a gift wrap addressed to recipient (nmilat's nip59.Unwrap) and returns the rumor with its id
// computed: the wrap must be a kind 1059, name recipient in a p tag and be signed; the seal signed and of kind 13; the
// rumor's id, when it has one, its hash; and — SNP-08 §Transport — the seal's pubkey must equal the rumor's, else
// ErrAuthorMismatch (the message is dropped). Other failures wrap ErrWrap, ErrSeal or ErrRumor by the layer that
// failed, and recipient's error (such as a locked keyring) when it is the cause.
func UnwrapWith(ctx context.Context, wrap *nip01.Event, recipient keys.Sealer) (nip01.Event, error) {
	if wrap.Kind != KindGiftWrap {
		return nip01.Event{}, ErrWrap
	}
	if !addressedTo(wrap, recipient.PubKey()) {
		return nip01.Event{}, fmt.Errorf("%w: not addressed to this key", ErrWrap)
	}
	opened, err := nip59.Unwrap(ctx, recipient, wrap, nip59.OpenOptions{})
	switch {
	case err == nil:
	case errors.Is(err, nip59.ErrRumorAuthor):
		return nip01.Event{}, ErrAuthorMismatch
	case errors.Is(err, nip59.ErrBadRumor):
		return nip01.Event{}, fmt.Errorf("%w: %w", ErrRumor, err)
	case errors.Is(err, nip59.ErrBadSeal):
		return nip01.Event{}, fmt.Errorf("%w: %w", ErrSeal, err)
	default:
		return nip01.Event{}, fmt.Errorf("%w: %w", ErrWrap, err)
	}
	rumor := *opened.Rumor
	// nip59 compares the authors ignoring case; SNP-08 wants the one spelling.
	if rumor.PubKey != opened.Seal.PubKey {
		return nip01.Event{}, ErrAuthorMismatch
	}
	if rumor.ID == "" {
		rumor.ID = evt.ID(&rumor)
	}
	return rumor, nil
}

// Unwrap is UnwrapWith for a recipient's secret key given as 64 hex digits.
func Unwrap(wrap *nip01.Event, recipientKey string) (nip01.Event, error) {
	recipient, err := secretKey(recipientKey)
	if err != nil {
		return nip01.Event{}, ErrWrap
	}
	defer recipient.Zero()
	return UnwrapWith(context.Background(), wrap, recipient)
}

// addressedTo reports whether wrap names pubkey in a p tag.
func addressedTo(wrap *nip01.Event, pubkey string) bool {
	for _, t := range evt.All(wrap, "p") {
		if len(t) >= 2 && t[1] == pubkey {
			return true
		}
	}
	return false
}

// secretKey returns the key object of a secret key given as 64 hex digits.
func secretKey(secret string) (*keys.Secret, error) {
	b, err := hex.DecodeString(secret)
	if err != nil {
		return nil, fmt.Errorf("snp08: secret key: %w", err)
	}
	defer clear(b)
	return keys.NewSecret(b)
}
