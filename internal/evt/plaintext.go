package evt

import (
	"errors"
	"fmt"
	"strings"

	"github.com/ohstr/nmilat/nip01"
)

// replacement is U+FFFD REPLACEMENT CHARACTER, as UTF-8.
const replacement = "�"

// ReadPlaintext reads a NIP-44 plaintext — a gift wrap's seal or rumor — under SNP-01 §Reading JSON (P3F4-10): Read,
// and then any string of the event (content or a tag element) holding U+FFFD makes it ErrMalformed, however the text
// wrote it (the bytes EF BF BD, the escape �, or an unpaired surrogate escape Read turns into U+FFFD). A remote
// signer (NIP-46) hands back a plaintext it already decoded with its own replacement policy; this rule makes that
// path and the local-key bytes path drop the same wraps. U+FFFD is checked before the created_at bound: a rumor
// holding it is malformed, never created-at-range.
func ReadPlaintext(text []byte) (nip01.Event, error) {
	ev, err := Read(text)
	if err != nil && !errors.Is(err, ErrCreatedAt) {
		return ev, err
	}
	if HasReplacement(&ev) {
		return nip01.Event{}, fmt.Errorf("%w: U+FFFD in a seal or rumor", ErrMalformed)
	}
	return ev, err
}

// HasReplacement reports whether the event's content or any tag element holds U+FFFD.
func HasReplacement(ev *nip01.Event) bool {
	if strings.Contains(ev.Content, replacement) {
		return true
	}
	for _, t := range ev.Tags {
		for _, v := range t {
			if strings.Contains(v, replacement) {
				return true
			}
		}
	}
	return false
}
