package snp04

import (
	"errors"
	"fmt"
	"math/big"
	"strconv"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/snp01"
)

// Accounting statement types, discriminated by the `acct` tag (SNP-04).
const (
	AcctAggregate = "aggregate"
	AcctSplit     = "split"
	AcctPayout    = "payout"
)

// AccountingType returns the `acct` discriminator of a kind-1735 event
// (aggregate | split | payout), or an error if the event is not a 1735 or
// carries no `acct` tag.
func AccountingType(ev *nip01.Event) (string, error) {
	if ev == nil {
		return "", snp01.ErrNilEvent
	}
	if ev.Kind != snp01.KindAccounting {
		return "", fmt.Errorf("event: expected kind %d, got %d", snp01.KindAccounting, ev.Kind)
	}
	acct := tagValue(ev.Tags, "acct")
	if acct == "" {
		return "", errors.New("event: accounting event is missing its acct tag")
	}
	return acct, nil
}

// --- aggregate ---

// Aggregate is an `acct=aggregate` receipt (SNP-04): a deduped-by-proof-hash,
// single-algorithm sum of the cited notes' difficulty, rendered as a display
// label.
type Aggregate struct {
	Algorithm string   // g, exactly one
	OfferID   string   // o, optional
	ChainID   string   // c, optional (decimal)
	Height    int64    // b, optional (0 omits)
	NoteIDs   []string // note tags (1+), each a Sharenote event id
	N         int      // n, count of DISTINCT proof hashes after dedup
	Total     string   // total, the deduped D-sum as a display label
}

// Event builds the kind-1735 aggregate event.
func (a Aggregate) Event() (*nip01.Event, error) {
	if a.Algorithm == "" {
		return nil, errors.New("event: aggregate needs exactly one algorithm (g)")
	}
	if len(a.NoteIDs) == 0 {
		return nil, errors.New("event: aggregate needs at least one note")
	}
	if a.Total == "" {
		return nil, errors.New("event: aggregate needs a total label")
	}
	tags := [][]string{
		{"v", snp01.SchemaVersion},
		{"acct", AcctAggregate},
		{"g", a.Algorithm},
	}
	if a.OfferID != "" {
		tags = append(tags, []string{"o", a.OfferID})
	}
	if a.ChainID != "" {
		tags = append(tags, []string{"c", a.ChainID})
	}
	if a.Height > 0 {
		tags = append(tags, []string{"b", strconv.FormatInt(a.Height, 10)})
	}
	for _, id := range a.NoteIDs {
		tags = append(tags, []string{"note", id})
	}
	tags = append(tags, []string{"n", strconv.Itoa(a.N)}, []string{"total", a.Total})
	return &nip01.Event{Kind: snp01.KindAccounting, Tags: tags}, nil
}

// ParseAggregate decodes an `acct=aggregate` kind-1735 event.
func ParseAggregate(ev *nip01.Event) (Aggregate, error) {
	if acct, err := AccountingType(ev); err != nil {
		return Aggregate{}, err
	} else if acct != AcctAggregate {
		return Aggregate{}, fmt.Errorf("event: expected acct=aggregate, got %q", acct)
	}
	a := Aggregate{
		Algorithm: tagValue(ev.Tags, "g"),
		OfferID:   tagValue(ev.Tags, "o"),
		ChainID:   tagValue(ev.Tags, "c"),
		Total:     tagValue(ev.Tags, "total"),
	}
	if b := tagValue(ev.Tags, "b"); b != "" {
		h, err := strconv.ParseInt(b, 10, 64)
		if err != nil {
			return Aggregate{}, fmt.Errorf("event: aggregate b height %q is not an integer: %w", b, err)
		}
		a.Height = h
	}
	for _, t := range findAllTags(ev.Tags, "note") {
		if len(t) > 1 {
			a.NoteIDs = append(a.NoteIDs, t[1])
		}
	}
	if len(a.NoteIDs) == 0 {
		return Aggregate{}, errors.New("event: aggregate has no note tags")
	}
	if n := tagValue(ev.Tags, "n"); n != "" {
		v, err := strconv.Atoi(n)
		if err != nil {
			return Aggregate{}, fmt.Errorf("event: aggregate n %q is not an integer: %w", n, err)
		}
		a.N = v
	}
	return a, nil
}

// VerifyTotal recomputes the aggregate from the cited notes' deduped-by-H,
// single-algorithm difficulty sum and checks it against the declared `n` and
// `total` (SNP-04 row 1). hashes are the recomputed proof hashes H of the cited
// notes (duplicates allowed — they are deduped here). The exact D-sum is
// authoritative; the label is compared canonically (A2).
func (a Aggregate) VerifyTotal(hashes []*big.Int) error {
	seen := make(map[string]struct{}, len(hashes))
	dSum := new(big.Rat)
	for _, h := range hashes {
		if h == nil || h.Sign() <= 0 {
			return errors.New("event: aggregate cited a non-positive proof hash")
		}
		key := h.Text(16)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		dSum.Add(dSum, new(big.Rat).SetFrac(two256, h))
	}
	if len(seen) != a.N {
		return fmt.Errorf("event: aggregate n = %d, recomputed distinct count = %d", a.N, len(seen))
	}
	if got := snp01.DifficultyToLabel(dSum); got != a.Total {
		return fmt.Errorf("event: aggregate total = %q, recomputed = %q", a.Total, got)
	}
	return nil
}

// --- split ---

// Slice is one `split` allocation: a recipient/item, its amount in base units,
// and the ids of the Sharenotes whose weights back it (1+). The notes are the
// authoritative basis; no weight is carried on the wire (SNP-01 A6).
type Slice struct {
	Recipient string
	Amount    *big.Int
	NoteIDs   []string
}

// Split is an `acct=split` reward apportionment (SNP-04).
type Split struct {
	Algorithm string // g, exactly one
	OfferID   string // o, optional
	Reward    *big.Int
	Slices    []Slice
}

// Event builds the kind-1735 split event, emitting each slice as
// ["slice", recipient, amount, note-id…].
func (s Split) Event() (*nip01.Event, error) {
	if s.Algorithm == "" {
		return nil, errors.New("event: split needs exactly one algorithm (g)")
	}
	if s.Reward == nil || s.Reward.Sign() < 0 {
		return nil, errors.New("event: split reward must be a non-negative integer")
	}
	if len(s.Slices) == 0 {
		return nil, errors.New("event: split needs at least one slice")
	}
	tags := [][]string{
		{"v", snp01.SchemaVersion},
		{"acct", AcctSplit},
		{"g", s.Algorithm},
	}
	if s.OfferID != "" {
		tags = append(tags, []string{"o", s.OfferID})
	}
	tags = append(tags, []string{"reward", s.Reward.String()})
	for _, sl := range s.Slices {
		if sl.Amount == nil {
			return nil, errors.New("event: split slice amount must not be nil")
		}
		tag := []string{"slice", sl.Recipient, sl.Amount.String()}
		tag = append(tag, sl.NoteIDs...)
		tags = append(tags, tag)
	}
	return &nip01.Event{Kind: snp01.KindAccounting, Tags: tags}, nil
}

// ParseSplit decodes an `acct=split` kind-1735 event.
func ParseSplit(ev *nip01.Event) (Split, error) {
	if acct, err := AccountingType(ev); err != nil {
		return Split{}, err
	} else if acct != AcctSplit {
		return Split{}, fmt.Errorf("event: expected acct=split, got %q", acct)
	}
	s := Split{Algorithm: tagValue(ev.Tags, "g"), OfferID: tagValue(ev.Tags, "o")}
	r := tagValue(ev.Tags, "reward")
	reward, ok := new(big.Int).SetString(r, 10)
	if !ok {
		return Split{}, fmt.Errorf("event: split reward %q is not a decimal integer", r)
	}
	s.Reward = reward
	for _, t := range findAllTags(ev.Tags, "slice") {
		if len(t) < 3 {
			return Split{}, errors.New("event: split slice needs a recipient and an amount")
		}
		amount, ok := new(big.Int).SetString(t[2], 10)
		if !ok {
			return Split{}, fmt.Errorf("event: split slice amount %q is not a decimal integer", t[2])
		}
		s.Slices = append(s.Slices, Slice{
			Recipient: t[1],
			Amount:    amount,
			NoteIDs:   append([]string(nil), t[3:]...),
		})
	}
	if len(s.Slices) == 0 {
		return Split{}, errors.New("event: split has no slice tags")
	}
	return s, nil
}

// Verify recomputes the fixed-point largest-remainder allocation from each
// slice's backing-note proof hashes and checks that **every** slice amount
// reproduces and that the amounts sum to the reward (SNP-01 A6): a cooked split
// that still sums to reward but redistributes a unit is rejected per-amount.
// hashesBySlice[i] are the recomputed proof hashes H of slice i's notes (a slice
// with several notes sums their weights; its tie-key is its smallest H).
func (s Split) Verify(hashesBySlice [][]*big.Int) error {
	if len(hashesBySlice) != len(s.Slices) {
		return fmt.Errorf("event: split has %d slices but %d hash sets", len(s.Slices), len(hashesBySlice))
	}
	weights := make([]*big.Int, len(s.Slices))
	tieKeys := make([]*big.Int, len(s.Slices))
	for i, hs := range hashesBySlice {
		if len(hs) == 0 {
			return fmt.Errorf("event: split slice %d cites no notes", i)
		}
		w := new(big.Int)
		var minH *big.Int
		for _, h := range hs {
			wi, err := snp01.Weight(h)
			if err != nil {
				return fmt.Errorf("event: split slice %d: %w", i, err)
			}
			w.Add(w, wi)
			if minH == nil || h.Cmp(minH) < 0 {
				minH = h
			}
		}
		weights[i] = w
		tieKeys[i] = minH
	}
	want, err := snp01.LargestRemainderSplit(s.Reward, weights, tieKeys)
	if err != nil {
		return err
	}
	sum := new(big.Int)
	for i, sl := range s.Slices {
		if sl.Amount == nil || sl.Amount.Cmp(want[i]) != 0 {
			return fmt.Errorf("event: split slice %d amount = %v, recomputed = %s (A6 reject per-amount)", i, sl.Amount, want[i].String())
		}
		sum.Add(sum, sl.Amount)
	}
	if sum.Cmp(s.Reward) != 0 {
		return fmt.Errorf("event: split Σ amount = %s != reward %s", sum.String(), s.Reward.String())
	}
	return nil
}

// --- payout ---

// Settlement is a `payout`'s on-chain settlement reference (SNP-04): the fixed
// 4-element `settle` tag ["settle", txid, height|”, blockhash|”]. Confirmed is
// true iff the height element is non-empty.
type Settlement struct {
	Txid        string
	Confirmed   bool
	BlockHeight int64
	BlockHash   string
}

// Payout is an `acct=payout` settlement record (SNP-04).
type Payout struct {
	Payee  string   // y: identity pubkey (hex) or settlement address
	Amount *big.Int // net base units settled to y
	Fee    *big.Int // optional network fee attributed to this payout
	For    string   // optional slice/owed reference (gross owed)
	Settle Settlement
}

// Event builds the kind-1735 payout event.
func (p Payout) Event() (*nip01.Event, error) {
	if p.Payee == "" {
		return nil, errors.New("event: payout needs a payee (y)")
	}
	if p.Amount == nil || p.Amount.Sign() < 0 {
		return nil, errors.New("event: payout amount must be a non-negative integer")
	}
	if p.Settle.Txid == "" {
		return nil, errors.New("event: payout needs a settle txid")
	}
	tags := [][]string{
		{"v", snp01.SchemaVersion},
		{"acct", AcctPayout},
		{"y", p.Payee},
		{"amount", p.Amount.String()},
	}
	if p.Fee != nil {
		tags = append(tags, []string{"fee", p.Fee.String()})
	}
	if p.For != "" {
		tags = append(tags, []string{"for", p.For})
	}
	height := ""
	if p.Settle.Confirmed {
		height = strconv.FormatInt(p.Settle.BlockHeight, 10)
	}
	tags = append(tags, []string{"settle", p.Settle.Txid, height, p.Settle.BlockHash})
	return &nip01.Event{Kind: snp01.KindAccounting, Tags: tags}, nil
}

// ParsePayout decodes an `acct=payout` kind-1735 event.
func ParsePayout(ev *nip01.Event) (Payout, error) {
	if acct, err := AccountingType(ev); err != nil {
		return Payout{}, err
	} else if acct != AcctPayout {
		return Payout{}, fmt.Errorf("event: expected acct=payout, got %q", acct)
	}
	p := Payout{Payee: tagValue(ev.Tags, "y"), For: tagValue(ev.Tags, "for")}
	if p.Payee == "" {
		return Payout{}, errors.New("event: payout is missing its y tag")
	}
	amount, ok := new(big.Int).SetString(tagValue(ev.Tags, "amount"), 10)
	if !ok {
		return Payout{}, errors.New("event: payout amount is not a decimal integer")
	}
	p.Amount = amount
	if f := tagValue(ev.Tags, "fee"); f != "" {
		fee, ok := new(big.Int).SetString(f, 10)
		if !ok {
			return Payout{}, fmt.Errorf("event: payout fee %q is not a decimal integer", f)
		}
		p.Fee = fee
	}
	st := findTag(ev.Tags, "settle")
	if len(st) < 2 || st[1] == "" {
		return Payout{}, errors.New("event: payout needs a settle txid")
	}
	p.Settle = Settlement{Txid: st[1]}
	if len(st) >= 4 && st[2] != "" {
		h, err := strconv.ParseInt(st[2], 10, 64)
		if err != nil {
			return Payout{}, fmt.Errorf("event: settle height %q is not an integer: %w", st[2], err)
		}
		p.Settle.BlockHeight = h
		p.Settle.BlockHash = st[3]
		p.Settle.Confirmed = true
	}
	return p, nil
}
