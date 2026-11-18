package snp07test

import (
	"encoding/json"
	"strings"

	"github.com/ohstr/nmilat/nip01"
)

// UpperSig returns the signed event raw with its sig in upper case (P3F11-2): the signature still verifies, since
// hex decodes in either case, but SNP-01 reads only 128 lowercase hex, so every reader refuses it. It panics when the
// sig has no letter, which would leave the event unchanged.
func UpperSig(raw json.RawMessage) json.RawMessage {
	var ev nip01.Event
	if err := json.Unmarshal(raw, &ev); err != nil {
		panic(err)
	}
	up := strings.ToUpper(ev.Sig)
	if up == ev.Sig {
		panic("snp07test: UpperSig of a sig without a letter")
	}
	ev.Sig = up
	out, _ := json.Marshal(ev)
	return out
}
