package snp08

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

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
	// ErrRumorText is a rumor WrapWith refuses to send: a string of it (content or a tag element) holds U+FFFD or
	// is not valid UTF-8 (which JSON would write as U+FFFD). Every reader drops such a seal or rumor (SNP-01 §Reading
	// JSON, P3F4-10), so the sender is told now instead of the message vanishing (P3R5-PAR-02).
	ErrRumorText = errors.New("snp08: a rumor string holds U+FFFD or invalid UTF-8: every reader would drop it")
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
// are randomized up to MaxTweak back. A rumor holding U+FFFD or invalid UTF-8 in any string is ErrRumorText: every
// reader would drop it (SNP-01 §Reading JSON). sender may keep its secret (a keyring, a NIP-46 signer); its errors (such as a
// locked keyring) are wrapped.
func WrapWith(ctx context.Context, rumor nip01.Event, sender keys.Sealer, recipient string, opt WrapOptions) (nip01.Event, error) {
	if rumor.PubKey != sender.PubKey() {
		return nip01.Event{}, errors.New("snp08: rumor pubkey is not the sender's key")
	}
	if !utils.IsValidPublicKey(recipient) {
		return nip01.Event{}, fmt.Errorf("snp08: recipient %q is not an x-only key", recipient)
	}
	if !rumorText(&rumor) {
		return nip01.Event{}, ErrRumorText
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

// rumorText reports whether every string of the rumor is valid UTF-8 without U+FFFD.
func rumorText(ev *nip01.Event) bool {
	if !utf8.ValidString(ev.Content) {
		return false
	}
	for _, t := range ev.Tags {
		for _, v := range t {
			if !utf8.ValidString(v) {
				return false
			}
		}
	}
	return !evt.HasReplacement(ev)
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
// ErrAuthorMismatch (the message is dropped). The seal's and the rumor's JSON are read under SNP-01 §Reading an
// event (snp01.ReadPlaintext), so a text another SDK reads differently — keys in another case or twice, a non-integer
// number, upper-case hex, invalid UTF-8, or U+FFFD in any string (which a remote signer's plaintext may hold for
// bytes it replaced, P3F4-10) — is never a rumor here: a malformed seal is ErrSeal, a malformed rumor ErrRumor. A rumor
// whose created_at is past 2^53 − 1 (up to and past 2^64) is returned without an id and with CreatedAt saturated, so
// a rig can refuse it created-at-range naming no rumor; every other reader drops it. Other failures wrap ErrWrap,
// ErrSeal or ErrRumor by the layer that failed, and recipient's error (such as a locked keyring) when it is the cause.
func UnwrapWith(ctx context.Context, wrap *nip01.Event, recipient keys.Sealer) (nip01.Event, error) {
	if wrap.Kind != KindGiftWrap {
		return nip01.Event{}, ErrWrap
	}
	if !addressedTo(wrap, recipient.PubKey()) {
		return nip01.Event{}, fmt.Errorf("%w: not addressed to this key", ErrWrap)
	}
	strict := &strictOpener{Opener: recipient}
	opened, err := nip59.Unwrap(ctx, strict, wrap, nip59.OpenOptions{})
	switch {
	case err == nil:
	case errors.Is(err, errRangeRumor):
		// The seal verified and is of kind 13 (nip59 checks both before it opens the rumor); nip59 cannot hold the
		// rumor's created_at, so the author check is made here on the texts read.
		rumor := strict.rumor
		if rumor.PubKey != strict.seal.PubKey {
			return nip01.Event{}, ErrAuthorMismatch
		}
		rumor.ID = ""
		return rumor, nil
	case errors.Is(err, errStrict):
		if strict.opened < 2 {
			return nip01.Event{}, fmt.Errorf("%w: %w", ErrSeal, err)
		}
		return nip01.Event{}, fmt.Errorf("%w: %w", ErrRumor, err)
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

// errStrict is a seal or rumor plaintext that is not an event under SNP-01 §Reading an event; errRangeRumor stops
// nip59 at a well-formed rumor whose created_at is past 2^53 − 1, which its decoder cannot hold above 2^64 − 1.
var (
	errStrict     = errors.New("snp08: not an event under SNP-01 §Reading an event")
	errRangeRumor = errors.New("snp08: rumor created_at past 2^53 - 1")
)

// strictOpener is recipient as nip59.Unwrap opens a gift wrap with it: the first plaintext is the seal, the second
// the rumor, and each must read under SNP-01 §Reading an event before nip59 decodes it (a text strictly read decodes
// to the same event in encoding/json, so nip59 sees what every SDK sees).
type strictOpener struct {
	nip59.Opener
	opened      int
	seal, rumor nip01.Event
}

func (o *strictOpener) Decrypt(ctx context.Context, scheme, peer, ciphertext string) (string, error) {
	plain, err := o.Opener.Decrypt(ctx, scheme, peer, ciphertext)
	if err != nil {
		return "", err
	}
	o.opened++
	// P3F4-10: U+FFFD in a string is malformed too — a remote signer's plaintext may hold its replacement of bytes.
	ev, rerr := evt.ReadPlaintext([]byte(plain))
	switch {
	case rerr == nil:
	case o.opened == 2 && errors.Is(rerr, evt.ErrCreatedAt):
		o.rumor = ev
		return "", errRangeRumor
	default:
		return "", fmt.Errorf("%w: %w", errStrict, rerr)
	}
	if o.opened == 1 {
		o.seal = ev
	} else {
		o.rumor = ev
	}
	return plain, nil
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
