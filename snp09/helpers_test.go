package snp09

import (
	"github.com/nbd-wtf/go-nostr"
	"github.com/soprinter/go-sharenote/v2/nip98"
)

func encodeEvent(ev *nostr.Event) string { return nip98.Encode(ev) }
