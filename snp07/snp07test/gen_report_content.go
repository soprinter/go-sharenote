package snp07test

import (
	"bytes"
	"encoding/base64"
	"strings"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v2/snp07"
	"github.com/soprinter/go-sharenote/v2/snp07/snp07v1"
	"github.com/soprinter/go-sharenote/v2/types"
)

// genReportContent: how every SDK reads a block report's content (SNP-07 §Block report, SNP-01 §Reading JSON; P3 R2
// ATT-05, EXT-01). Each row is the honest withheld-on-both-chains report with its content rewritten and the event
// re-signed by the miner, so only the content rule decides: the receipt subtree is signed, so a key it lacks (a
// lowerCamel spelling of a receipt field included) or a value not in its one form makes the report invalid; elsewhere
// an unknown key is ignored; a receipt under an encoding tag the reader does not know is unknown-version.
func genReportContent(b *builder, fx *Fixture, blk *Block, honest *snp07v1.SubmitReceipt, keys []AnnouncedJSON) {
	proof, err := blk.Job.AuxPoW(fx.Registry, Aux, blk.Coinbase, blk.Header)
	if err != nil {
		panic(err)
	}
	auxH := []*snp07v1.ChainHeader{{Chain: string(Aux), Header: bytes.Clone(fx.Template.Aux[0].Header[:]), Auxpow: proof}}
	claims := map[types.ChainID]string{Parent: snp07.ClaimWithheld, Aux: snp07.ClaimWithheld}
	var base string
	reportEvent(honest, blk.Header[:], auxH, claims, Client, func(e *nip01.Event) { base = e.Content })
	sig := base64.StdEncoding.EncodeToString(honest.GetSig())
	row := func(name string, rewrite func(string) string, w map[string]any) {
		content := rewrite(base)
		if content == base {
			panic("report content rewrite changed nothing: " + name)
		}
		ev := reportEvent(honest, blk.Header[:], auxH, claims, Client, func(e *nip01.Event) { e.Content = content })
		b.add("reports", "content: "+name, ReportInput{Event: ev, Versions: keys}, w)
	}
	replace := func(from, to string) func(string) string {
		return func(s string) string {
			if strings.Count(s, from) != 1 {
				panic("report content: " + from)
			}
			return strings.Replace(s, from, to, 1)
		}
	}
	invalid := map[string]any{"valid": false, "unknown_version": false}
	valid := map[string]any{"valid": true, "unknown_version": false}
	const at = `"received_at":"1800000000500"`

	// Inside the receipt: one form only.
	row("received_at under both spellings (receivedAt beside it): invalid", replace(at, at+`,"receivedAt":"1800000000500"`), invalid)
	row("received_at only as receivedAt: invalid", replace(at, `"receivedAt":"1800000000500"`), invalid)
	row("received_at \"+1800000000500\": invalid", replace(at, `"received_at":"+1800000000500"`), invalid)
	row("received_at \"01800000000500\": invalid", replace(at, `"received_at":"01800000000500"`), invalid)
	row("received_at \"1.8000000005e12\": invalid", replace(at, `"received_at":"1.8000000005e12"`), invalid)
	row("received_at the number 1800000000500 (a 64-bit field is a string): invalid", replace(at, `"received_at":1800000000500`), invalid)
	row("a chain state as the quoted number \"2\": invalid", func(s string) string {
		return strings.Replace(s, `"state":"STATE_ACCEPTED"`, `"state":"2"`, 1)
	}, invalid)
	row("a chain state as the number 2: invalid", func(s string) string {
		return strings.Replace(s, `"state":"STATE_ACCEPTED"`, `"state":2`, 1)
	}, invalid)
	row("the receipt sig with a leading space: invalid", replace(`"sig":"`+sig+`"`, `"sig":" `+sig+`"`), invalid)
	row("the receipt sig with a line break inside: invalid", replace(`"sig":"`+sig+`"`, `"sig":"`+sig[:40]+`\n`+sig[40:]+`"`), invalid)
	row("the receipt sig without padding: invalid", replace(`"sig":"`+sig+`"`, `"sig":"`+strings.TrimRight(sig, "=")+`"`), invalid)
	row("the receipt sig in URL-safe base64: invalid", replace(`"sig":"`+sig+`"`,
		`"sig":"`+strings.NewReplacer("+", "-", "/", "_").Replace(sig)+`"`), invalid)
	row("an unknown key in the receipt body: invalid", replace(at, at+`,"fee_paid":"1"`), invalid)
	row("an unknown key in the receipt's first chain: invalid", replace(`"tip_height":"119"`, `"tip_height":"119","orphaned":true`), invalid)
	row("an unknown key in the receipt beside body and sig: invalid", replace(`"sig":"`+sig+`"`, `"sig":"`+sig+`","note":"x"`), invalid)
	row("the receipt twice: invalid", func(s string) string {
		i := strings.Index(s, `,"parent":`)
		return s[:i] + "," + s[1:i] + s[i:]
	}, invalid)
	// Outside the receipt: unknown keys ignored; the JSON rules still hold everywhere.
	row("an unknown top-level key: ignored, valid", func(s string) string { return `{"note":"x",` + s[1:] }, valid)
	row("an unknown key in the parent header: ignored, valid", replace(`"parent":{`, `"parent":{"source":"rig-7",`), valid)
	// P3R12-EXT-01 (SNP-01 §Decimals): a value a reader ignores is never checked or converted — a 4400-digit integer
	// literal under an unknown key.
	row("an unknown key in the parent header holding a 4400-digit integer: ignored, valid",
		replace(`"parent":{`, `"parent":{"n":1`+strings.Repeat("0", 4399)+`,`), valid)
	row("an unknown top-level key nested 60 deep: ignored, valid", func(s string) string {
		return `{"deep":` + strings.Repeat("[", 60) + strings.Repeat("]", 60) + "," + s[1:]
	}, valid)
	row("an unknown top-level key nested 100 deep: invalid (past 64)", func(s string) string {
		return `{"deep":` + strings.Repeat("[", 100) + strings.Repeat("]", 100) + "," + s[1:]
	}, invalid)
	row("an unknown top-level key holding 1.0: invalid (not an integer literal)", func(s string) string { return `{"x":1.0,` + s[1:] }, invalid)
	row("a key twice at the top level: invalid", func(s string) string { return `{"note":"x","note":"y",` + s[1:] }, invalid)
	row("whitespace between tokens: valid", func(s string) string { return strings.Replace(s, `{"receipt":`, "{\n  \"receipt\" : ", 1) }, valid)
	// The receipt's encoding tag (EXT-01).
	tagged := func(t string) func(string) string { return replace(`"sig":"`+sig+`"`, `"sig":"`+sig+`","tag":"`+t+`"`) }
	row("tag snp07-receipt-v1 written out: valid", tagged(snp07.ReceiptTag), valid)
	row("tag snp07-receipt-v9: unknown-version, not valid", tagged("snp07-receipt-v9"), map[string]any{"valid": false, "unknown_version": true})
	row("tag snp07-receipt-v9 with a body field this reader lacks: unknown-version", func(s string) string {
		return tagged("snp07-receipt-v9")(replace(at, at+`,"fee_paid":"1"`)(s))
	}, map[string]any{"valid": false, "unknown_version": true})
}
