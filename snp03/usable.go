package snp03

import (
	"fmt"
	"regexp"
	"slices"

	"github.com/soprinter/go-sharenote/v3/snp03/snp03v1"
	"github.com/soprinter/go-sharenote/v3/types"
)

// Reader is what a reader of NSP terms knows: its chain registry and the capabilities it understands. v1 defines
// no capability (SNP-03 §Capabilities).
type Reader struct {
	Registry     *types.Registry
	Capabilities []string
}

// DefaultReader is a v1 reader: the built-in registry, no capability.
func DefaultReader() *Reader { return &Reader{Registry: types.Default()} }

func (r *Reader) knows(capability string) bool {
	return IsCapability(capability) && slices.Contains(r.Capabilities, capability)
}

// MaxCapabilities is the most names a capability list holds (SNP-03 §Capabilities).
const MaxCapabilities = 32

var capabilityRE = regexp.MustCompile(`^snp[0-9]{2}\.[a-z][a-z0-9-]{0,31}$`)

// IsCapability reports whether s is a capability name: `snp<NN>.<feature>`, the feature a lowercase letter then up
// to 31 of a-z 0-9 - (SNP-03 §Capabilities). Case-sensitive; nothing is trimmed. A name outside the grammar is
// unknown to every reader.
func IsCapability(s string) bool { return capabilityRE.MatchString(s) }

// knowsAll reports whether r knows every capability of a required list, else the first it does not; a list of more
// than MaxCapabilities names is never known (SNP-03 §Capabilities).
func (r *Reader) knowsAll(caps []string) (string, bool) {
	if len(caps) > MaxCapabilities {
		return fmt.Sprintf("%d names, more than %d", len(caps), MaxCapabilities), false
	}
	for _, c := range caps {
		if !r.knows(c) {
			return c, false
		}
	}
	return "", true
}

// UnusableError is a group a reader does not use (SNP-03 §Usable groups): Code is the stable reason code of the rule
// that made it so (one of the Why constants, the spec's table), Detail what it names (a capability, a script error).
type UnusableError struct {
	Group  string
	Code   string
	Detail string
}

func (e *UnusableError) Error() string {
	s := fmt.Sprintf("snp03: group %q unusable: %s (%s)", e.Group, e.Code, UnusableText(e.Code))
	if e.Detail != "" {
		s += ": " + e.Detail
	}
	return s
}

// Is matches an *UnusableError of the target's code, or any when the target has none (errors.Is(err, ErrUnusable)).
func (e *UnusableError) Is(target error) bool {
	t, ok := target.(*UnusableError)
	return ok && (t.Code == "" || t.Code == e.Code)
}

// ErrUnusable matches every *UnusableError.
var ErrUnusable = &UnusableError{}

// Why a group is unusable: the stable reason codes of SNP-03 §Usable groups, as UnusableError.Code, in the order
// Usable checks them. WhyGroupIDTaken is CheckGroupID's.
const (
	WhyAbsent       = "absent"
	WhyIDRepeated   = "id-repeated"
	WhyMalformed    = "malformed"
	WhyID           = "id"
	WhyCapability   = "capability"
	WhyModel        = "model"
	WhyPricing      = "pricing"
	WhyParent       = "parent"
	WhyAlgorithm    = "algorithm"
	WhyAux          = "aux"
	WhyFeeEntries   = "fee-entries"
	WhyParentFee    = "parent-fee"
	WhyPPM          = "ppm"
	WhyFeeScript    = "fee-script"
	WhyPrice        = "price"
	WhyPayment      = "payment"
	WhyNoEndpoint   = "no-endpoint"
	WhyGroupIDTaken = "group-id-taken"
	// WhyReceiptKeyShared is a version that lists one receipt_pubkey at two endpoint urls, or two at one url (P3F8-5,
	// P3R9-AUD-04): every group of it is unusable, checked after no-endpoint.
	WhyReceiptKeyShared = "receipt-key-shared"
)

var unusableText = map[string]string{
	WhyAbsent:           "no such group",
	WhyIDRepeated:       "id repeated within the announcement",
	WhyMalformed:        "malformed",
	WhyID:               "id is not 1 to 64 bytes of [a-z0-9._-]",
	WhyCapability:       "a required capability is unknown",
	WhyModel:            "model unset",
	WhyPricing:          "pricing unset",
	WhyParent:           "parent not in the registry, or without the parent role",
	WhyAlgorithm:        "algorithm is not the registry's for parent",
	WhyAux:              "aux chain repeated or the parent",
	WhyFeeEntries:       "a ChainFee missing, repeated or for a chain outside the group",
	WhyParentFee:        "parent fee unset",
	WhyPPM:              "ppm outside 1 to 1000000",
	WhyFeeScript:        "fee script not accepted",
	WhyPrice:            "price is not a Lightning msat amount from 1 to 2^64 - 1, or min_hours is 0",
	WhyPayment:          "hourly without a known payment method that pays the price's unit",
	WhyNoEndpoint:       "no usable endpoint",
	WhyGroupIDTaken:     "id taken by another address of the announcer",
	WhyReceiptKeyShared: "the version lists one receipt key at two endpoint urls, or two at one url",
}

// UnusableText is the English sentence for an unusable reason code ("" for a code this SDK does not define): a UI
// keys its own translations by the code.
func UnusableText(code string) string { return unusableText[code] }

// Usable is a group as a reader uses it: the chains it is offered (the parent first, then the aux chains in the
// registry with a set fee) and the endpoints it may try, in the announcement's order.
type Usable struct {
	Group     *snp03v1.Group
	Parent    types.Chain
	Aux       []types.Chain // offered aux chains, in the group's order
	Endpoints []*snp03v1.Endpoint
	// Price is the hourly price (Valid only for an hourly group).
	Price types.Amount
}

// Usable decides whether r uses the group with id in this version (SNP-03 §Usable groups): it returns the group as
// used, or an *UnusableError naming the first rule that fails. Unset means unknown: an absent model, pricing or
// parent fee, or a case r does not know, is never read as free or fee-less.
func (n *NSP) Usable(id string, r *Reader) (*Usable, error) {
	bad := func(why string) (*Usable, error) { return nil, &UnusableError{Group: id, Code: why} }
	badOf := func(why, detail string) (*Usable, error) {
		return nil, &UnusableError{Group: id, Code: why, Detail: detail}
	}
	var g *Group
	count := 0
	for i := range n.Groups {
		if n.Groups[i].ID == id {
			g, count = &n.Groups[i], count+1
		}
	}
	switch {
	case g == nil:
		return bad(WhyAbsent)
	case count > 1:
		return bad(WhyIDRepeated)
	case g.Proto == nil:
		return bad(WhyMalformed)
	case !IsGroupID(id):
		return bad(WhyID)
	}
	pg := g.Proto
	if c, ok := r.knowsAll(n.RequiredCapabilities); !ok {
		return badOf(WhyCapability, c)
	}
	if c, ok := r.knowsAll(pg.RequiredCapabilities); !ok {
		return badOf(WhyCapability, c)
	}
	svc := pg.GetService()
	if svc == nil {
		return bad(WhyModel)
	}
	if svc.GetPricing() == nil {
		return bad(WhyPricing)
	}
	parent, ok := r.Registry.Lookup(types.ChainID(pg.Parent))
	if !ok || !parent.HasRole(types.RoleParent) {
		return bad(WhyParent)
	}
	if pg.Algorithm != parent.Algorithm+"-aux" || !registered(pg.Algorithm) {
		return bad(WhyAlgorithm)
	}
	chains := append([]string{pg.Parent}, pg.Aux...)
	for i, a := range pg.Aux {
		if a == pg.Parent || slices.Contains(pg.Aux[:i], a) {
			return bad(WhyAux)
		}
	}
	fees := map[string]*snp03v1.ChainFee{}
	for _, f := range svc.Fees {
		if _, dup := fees[f.Chain]; dup || !slices.Contains(chains, f.Chain) {
			return bad(WhyFeeEntries)
		}
		fees[f.Chain] = f
	}
	if len(fees) != len(chains) {
		return bad(WhyFeeEntries)
	}
	if fees[pg.Parent].GetFee() == nil {
		return bad(WhyParentFee)
	}
	u := &Usable{Group: pg, Parent: parent}
	for _, id := range chains {
		f := fees[id]
		c, known := r.Registry.Lookup(types.ChainID(id))
		if id != pg.Parent && (!known || !c.HasRole(types.RoleAux) || c.Network != parent.Network || f.GetFee() == nil) {
			continue // an aux chain the reader cannot take is not offered; the group stays usable
		}
		if p := f.GetPpmFee(); p != nil {
			if p.Ppm < 1 || p.Ppm > MaxFeePPM {
				return bad(WhyPPM)
			}
			if err := c.CheckPayoutScript(p.Script); err != nil {
				return badOf(WhyFeeScript, types.ErrorCode(err))
			}
		}
		if id != pg.Parent {
			u.Aux = append(u.Aux, c)
		}
	}
	if h := svc.GetHourly(); h != nil {
		price, err := types.ParseAmount(h.GetPrice())
		if err != nil || price.Unit() != types.UnitLightningMsat || price.IsZero() || !fitsUint64(price) || h.MinHours == 0 {
			return bad(WhyPrice)
		}
		if !n.paysLightning() {
			return bad(WhyPayment)
		}
		u.Price = price
	}
	for _, e := range pg.Endpoints {
		if EndpointUsable(e, r) {
			u.Endpoints = append(u.Endpoints, e)
		}
	}
	if len(u.Endpoints) == 0 {
		return bad(WhyNoEndpoint)
	}
	if !n.receiptKeysDistinct() {
		return bad(WhyReceiptKeyShared)
	}
	return u, nil
}

// receiptKeysDistinct reports whether the version pairs each url with one receipt_pubkey, in both directions (SNP-03
// §Usable groups, P3F8-5, P3R9-AUD-04): no 32-byte key at two endpoint urls, no url with two 32-byte keys. A "same
// server" receipt is matched by key alone (SNP-07 §Receipts), so a key two servers share would let one server's late
// receipt stand as the other's; and a url names one server, signing with one key. Only 32-byte keys are compared, at
// every endpoint of every group that decodes (a skipped endpoint included; a malformed group lists no endpoint,
// P3F9-8); one url listed with the same key in several groups is one server.
func (n *NSP) receiptKeysDistinct() bool {
	urlOf, keyOf := map[string]string{}, map[string]string{}
	for _, g := range n.Groups {
		if g.Proto == nil {
			continue
		}
		for _, e := range g.Proto.Endpoints {
			if len(e.ReceiptPubkey) != 32 {
				continue
			}
			k := string(e.ReceiptPubkey)
			if had, ok := urlOf[k]; ok && had != e.Url {
				return false
			}
			if had, ok := keyOf[e.Url]; ok && had != k {
				return false
			}
			urlOf[k], keyOf[e.Url] = e.Url, k
		}
	}
	return true
}

// paysLightning reports whether a payment entry has a case the reader knows that pays UNIT_LIGHTNING_MSAT (v1: a
// zap with a Lightning address).
func (n *NSP) paysLightning() bool {
	_, ok := n.Zap()
	return ok
}

// Zap returns the first payment entry whose case the reader knows (v1: zap) with a usable Lightning address and
// relays: the method a client pays hourly access by. Entries with an unknown case are skipped.
func (n *NSP) Zap() (*snp03v1.Zap, bool) {
	for _, p := range n.Payment {
		if z := p.Proto.GetZap(); z != nil && IsLightningAddress(z.LightningAddress) && CheckRelays(z.Relays) == nil {
			return z, true
		}
	}
	return nil, false
}

// EndpointUsable reports whether a client may try e: an https url with no path, a 32-byte receipt_pubkey, and
// every required capability known to r. An endpoint that is not usable is skipped, never tried.
func EndpointUsable(e *snp03v1.Endpoint, r *Reader) bool {
	_, ok := r.knowsAll(e.RequiredCapabilities)
	return ok && IsEndpointURL(e.Url) && len(e.ReceiptPubkey) == 32
}

// UsableGroups returns the ids of the version's groups r uses, in order.
func (n *NSP) UsableGroups(r *Reader) []string {
	var out []string
	for _, g := range n.Groups {
		if _, err := n.Usable(g.ID, r); err == nil && !slices.Contains(out, g.ID) {
			out = append(out, g.ID)
		}
	}
	return out
}

// Newer reports whether version a is newer than b (SNP-03 §Versions): the greater signed created_at, then on a tie
// the lower event id. It never depends on when a reader saw either.
func Newer(a, b *NSP) bool {
	if a.CreatedAt != b.CreatedAt {
		return a.CreatedAt > b.CreatedAt
	}
	return a.ID < b.ID
}

// SortVersions orders versions oldest first.
func SortVersions(vs []NSP) {
	slices.SortFunc(vs, func(a, b NSP) int {
		switch {
		case a.ID == b.ID:
			return 0
		case Newer(&b, &a):
			return -1
		}
		return 1
	})
}

// GroupNewest returns the newest of versions that contains a group with id (SNP-03 §Versions): a group's newest
// version, whether or not the group is usable in it.
func GroupNewest(versions []NSP, id string) (*NSP, bool) {
	var best *NSP
	for i := range versions {
		v := &versions[i]
		if _, ok := v.Group(id); ok && (best == nil || Newer(v, best)) {
			best = v
		}
	}
	return best, best != nil
}

// ErrGroupIDTaken matches a version reusing a group id another address of its announcer holds (WhyGroupIDTaken).
var ErrGroupIDTaken = &UnusableError{Code: WhyGroupIDTaken}

// GroupHolder returns the address that holds group id among the versions of one announcer's NSP announcements
// (every d): the address of the oldest version (Newer order) that contains the id. Group ids are unique per announcer
// across all its addresses (SNP-03 §Terms), so a version at any other address reusing the id is not valid for that
// group (CheckGroupID). ok is false when no version contains it.
func GroupHolder(versions []NSP, pubkey, id string) (Address, bool) {
	var oldest *NSP
	for i := range versions {
		v := &versions[i]
		if v.PubKey != pubkey {
			continue
		}
		if _, ok := v.Group(id); ok && (oldest == nil || Newer(oldest, v)) {
			oldest = v
		}
	}
	if oldest == nil {
		return Address{}, false
	}
	return oldest.Address(), true
}

// CheckGroupID returns ErrGroupIDTaken when group id of version v is held by another address of v's author among
// versions (GroupHolder): v is then not valid for that group.
func CheckGroupID(v *NSP, versions []NSP, id string) error {
	holder, ok := GroupHolder(append(slices.Clone(versions), *v), v.PubKey, id)
	if ok && holder != v.Address() {
		return &UnusableError{Group: id, Code: WhyGroupIDTaken, Detail: "held by " + holder.String()}
	}
	return nil
}

// fitsUint64 reports an amount of at most 2^64 − 1: an hourly price above it is unusable (SNP-03 §Usable groups), as
// the credit arithmetic keeps a carry below the price in a uint64 (SNP-07 §Crediting).
func fitsUint64(a types.Amount) bool { _, ok := a.Uint64(); return ok }
