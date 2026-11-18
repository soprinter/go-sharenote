package snp03

import (
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/v3/internal/evt"
	"github.com/soprinter/go-sharenote/v3/snp03/snp03v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// MaxFeePPM is one million parts per million: the whole coinbase value.
const MaxFeePPM = 1_000_000

// MaxGroupID is the longest group id, in bytes.
const MaxGroupID = 64

// The `m` tag values: the pricing cases of SNP-03 §NSP.
const (
	ModelFeeOnly = "fee-only"
	ModelHourly  = "hourly"
)

// The NSP rules a version breaks outside every group, which make it invalid (SNP-03 §Versions).
var (
	ErrContent = &Error{Rule: "content is NspTerms in protojson"}
	ErrNSPTags = &Error{Rule: "c, g and m tags are the sets the content gives"}
	ErrGroups  = &Error{Rule: "one or more groups"}
)

// NSP is a kind:31725 announcement (SNP-03 §NSP): one version of an NSP's terms. Its content is read strictly by
// scope: an unknown key at the top level of NspTerms is ignored and kept for display (Unknowns) — a must-understand
// addition comes with a top-level required capability; one inside a group, a payment entry or info is kept
// (Group.Unknowns, Payment.Unknowns) for AutoAcceptable. No unknown breaks the version.
type NSP struct {
	ID        string
	PubKey    string
	D         string
	CreatedAt uint64
	// Expiration is when the announcement expires (SNP-03 §Common rules), when HasExpiration.
	Expiration    uint64
	HasExpiration bool
	// Chains, Algorithms and Models are the c, g and m tags, in tag order.
	Chains, Algorithms, Models []string
	// Groups are the content's groups in order, each as read (a malformed one has Err set and Proto nil).
	Groups []Group
	// Payment are the content's payment entries in order.
	Payment []Payment
	// Info is the content's info (nil when absent); its unknowns are ignored.
	Info *snp03v1.Info
	// RequiredCapabilities and Capabilities are the announcement's top-level lists.
	RequiredCapabilities []string
	Capabilities         []string
	// Unknowns are the top-level keys of NspTerms this reader does not know, by key, sorted: shown, never compared
	// (SNP-03 §Encoding).
	Unknowns []Unknown
	Content  string
}

// Group is one group of an NSP version as read.
type Group struct {
	// ID is the group's id as the content gives it ("" when absent or not a string).
	ID string
	// Proto is the decoded group; nil when it did not decode (Err).
	Proto *snp03v1.Group
	// Unknowns are the fields, enum values and oneof cases inside the group the reader lacks, by path relative to
	// the group.
	Unknowns []Unknown
	// Err is why the group did not decode: it is unusable.
	Err error
}

// Payment is one entry of an NSP's payment list as read.
type Payment struct {
	Proto    *snp03v1.PaymentMethod
	Unknowns []Unknown
	// JSON is the entry as canonical JSON: an entry with an unknown case is identified by it.
	JSON string
}

// Case returns the entry's case: "zap", or for a case the reader does not know, its JSON key (the unknown).
func (p *Payment) Case() string {
	if p.Proto.GetZap() != nil {
		return "zap"
	}
	if len(p.Unknowns) > 0 {
		return p.Unknowns[0].Path
	}
	return ""
}

// Known reports whether the entry's case is one the reader knows (v1: zap).
func (p *Payment) Known() bool { return p.Proto.GetZap() != nil }

// Address returns the service's address `31725:<pubkey>:<d>`.
func (n *NSP) Address() Address { return Address{Kind: KindNSP, PubKey: n.PubKey, D: n.D} }

// Expired reports whether the announcement is expired at now.
func (n *NSP) Expired(now uint64) bool { return expired(n.Expiration, n.HasExpiration, now) }

// Group returns the group with id, and whether this version has it. A group id repeated within one version is
// unusable (Usable); Group returns the first.
func (n *NSP) Group(id string) (*Group, bool) {
	for i := range n.Groups {
		if n.Groups[i].ID == id {
			return &n.Groups[i], true
		}
	}
	return nil, false
}

// GroupIDs returns the ids of the version's groups, in order.
func (n *NSP) GroupIDs() []string {
	out := make([]string, len(n.Groups))
	for i, g := range n.Groups {
		out[i] = g.ID
	}
	return out
}

// Terms returns the version's terms as one NspTerms: the decoded groups and payment entries (unknowns dropped, a
// malformed group left out), info and the top-level lists.
func (n *NSP) Terms() *snp03v1.NspTerms {
	t := &snp03v1.NspTerms{Info: n.Info, RequiredCapabilities: n.RequiredCapabilities, Capabilities: n.Capabilities}
	for _, g := range n.Groups {
		if g.Proto != nil {
			t.Groups = append(t.Groups, g.Proto)
		}
	}
	for _, p := range n.Payment {
		t.Payment = append(t.Payment, p.Proto)
	}
	return t
}

// NSPEvent returns the unsigned kind:31725 event of terms at d: content the protojson of terms (MarshalTerms), tags
// d, then c, g and m as TagSets gives them, then the expiration when has.
func NSPEvent(d string, terms *snp03v1.NspTerms, createdAt uint64, expiration uint64, has bool) (nip01.Event, error) {
	content, err := MarshalTerms(terms)
	if err != nil {
		return nip01.Event{}, err
	}
	return NSPEventContent(d, content, createdAt, expiration, has)
}

// NSPEventContent is NSPEvent for content already in JSON (which may carry what this reader does not know): the c,
// g and m tags are derived from it.
func NSPEventContent(d, content string, createdAt uint64, expiration uint64, has bool) (nip01.Event, error) {
	v, err := parseJSON([]byte(content))
	if err != nil {
		return nip01.Event{}, err
	}
	top, ok := v.(*obj)
	if !ok {
		return nip01.Event{}, fail(ErrContent, "not an object")
	}
	c, g, m := tagSets(top)
	tags := [][]string{{"d", d}}
	for _, x := range c {
		tags = append(tags, []string{"c", x})
	}
	for _, x := range g {
		tags = append(tags, []string{"g", x})
	}
	for _, x := range m {
		tags = append(tags, []string{"m", x})
	}
	tags = expirationTag(tags, expiration, has)
	return nip01.Event{Kind: KindNSP, CreatedAt: createdAt, Tags: tags, Content: content}, nil
}

// BuildNSP signs NSPEvent and checks the result parses.
func BuildNSP(secretKey, d string, terms *snp03v1.NspTerms, createdAt uint64) (nip01.Event, error) {
	ev, err := NSPEvent(d, terms, createdAt, 0, false)
	if err != nil {
		return nip01.Event{}, err
	}
	return sign(ev, secretKey, ParseNSP)
}

// ParseNSP validates a kind:31725 event (SNP-03 §NSP): a valid signature, exactly one d, at most one expiration,
// content an NspTerms in protojson (an unknown top-level key ignored, kept in Unknowns) with one or more groups, and c, g, m tags each
// value once and equal, as sets, to the chains (parent and aux), algorithms and known pricing cases of the content's
// groups — m values this reader does not know are not compared, as a group whose pricing case it does not know adds
// none. A rule broken inside one group does not fail the parse: that group is unusable (Usable).
func ParseNSP(ev *nip01.Event) (NSP, error) {
	d, err := checkHead(ev, KindNSP)
	if err != nil {
		return NSP{}, err
	}
	exp, hasExp, err := Expiration(ev)
	if err != nil {
		return NSP{}, err
	}
	n := NSP{ID: ev.ID, PubKey: ev.PubKey, D: d, CreatedAt: ev.CreatedAt, Expiration: exp, HasExpiration: hasExp, Content: ev.Content}
	v, err := parseJSON([]byte(ev.Content))
	if err != nil {
		return NSP{}, fail(ErrContent, "%v", err)
	}
	top, ok := v.(*obj)
	if !ok {
		return NSP{}, fail(ErrContent, "not an object")
	}
	if err := n.readContent(top); err != nil {
		return NSP{}, err
	}
	if len(n.Groups) == 0 {
		return NSP{}, fail(ErrGroups, "no group")
	}
	for _, spec := range []struct {
		name string
		dst  *[]string
	}{{"c", &n.Chains}, {"g", &n.Algorithms}, {"m", &n.Models}} {
		for _, t := range evt.All(ev, spec.name) {
			if len(t) < 2 || slices.Contains(*spec.dst, t[1]) {
				return NSP{}, fail(ErrNSPTags, "%v", t)
			}
			*spec.dst = append(*spec.dst, t[1])
		}
	}
	c, g, m := tagSets(top)
	knownModels := slices.DeleteFunc(slices.Clone(n.Models), func(s string) bool { return s != ModelFeeOnly && s != ModelHourly })
	if !sameSet(n.Chains, c) || !sameSet(n.Algorithms, g) || !sameSet(knownModels, m) {
		return NSP{}, fail(ErrNSPTags, "tags c%v g%v m%v, content gives c%v g%v m%v", n.Chains, n.Algorithms, n.Models, c, g, m)
	}
	return n, nil
}

// topKeys are NspTerms' fields: any other top-level key is an unknown, ignored (P3F-6).
var topKeys = []string{"groups", "payment", "info", "required_capabilities", "capabilities"}

func (n *NSP) readContent(top *obj) error {
	for _, k := range top.keys {
		if !slices.Contains(topKeys, k) {
			n.Unknowns = append(n.Unknowns, Unknown{Path: k, Value: canonicalJSON(top.vals[k])})
		}
	}
	sort.Slice(n.Unknowns, func(i, j int) bool { return n.Unknowns[i].Path < n.Unknowns[j].Path })
	lists := &obj{vals: map[string]any{}}
	for _, k := range []string{"required_capabilities", "capabilities"} {
		if v, ok := top.vals[k]; ok {
			lists.keys = append(lists.keys, k)
			lists.vals[k] = v
		}
	}
	var t snp03v1.NspTerms
	if _, err := strictDecodeValue(lists, &t); err != nil {
		return fail(ErrContent, "%v", err)
	}
	n.RequiredCapabilities, n.Capabilities = t.RequiredCapabilities, t.Capabilities
	if v := top.vals["info"]; v != nil {
		info := &snp03v1.Info{}
		if _, err := strictDecodeValue(v, info); err != nil {
			return fail(ErrContent, "info: %v", err)
		}
		n.Info = info
	}
	if v, ok := top.vals["payment"]; ok && v != nil {
		entries, ok := v.([]any)
		if !ok {
			return fail(ErrContent, "payment is not a list")
		}
		for i, e := range entries {
			p := Payment{Proto: &snp03v1.PaymentMethod{}, JSON: canonicalJSON(e)}
			u, err := strictDecodeValue(e, p.Proto)
			if err != nil {
				return fail(ErrContent, "payment[%d]: %v", i, err)
			}
			p.Unknowns = u
			n.Payment = append(n.Payment, p)
		}
	}
	if v, ok := top.vals["groups"]; ok && v != nil {
		gs, ok := v.([]any)
		if !ok {
			return fail(ErrContent, "groups is not a list")
		}
		for _, e := range gs {
			g := Group{}
			if o, ok := e.(*obj); ok {
				g.ID, _ = o.vals["id"].(string)
			}
			pg := &snp03v1.Group{}
			u, err := strictDecodeValue(e, pg)
			if err != nil {
				g.Err = err
			} else {
				g.Proto, g.Unknowns = pg, u
			}
			n.Groups = append(n.Groups, g)
		}
	}
	return nil
}

// strictDecodeValue is strictDecode of an already parsed value.
func strictDecodeValue(v any, m proto.Message) ([]Unknown, error) {
	return strictDecode([]byte(canonicalJSON(v)), m)
}

// tagSets returns the c, g and m values a content gives, each sorted and once: every group's parent and aux chains
// and its algorithm, read as strings wherever they are strings (a malformed group included), and the known pricing
// cases of groups whose model is service.
func tagSets(top *obj) (c, g, m []string) {
	gs, _ := top.vals["groups"].([]any)
	add := func(s *[]string, v any) {
		if x, ok := v.(string); ok && !slices.Contains(*s, x) {
			*s = append(*s, x)
		}
	}
	for _, e := range gs {
		o, ok := e.(*obj)
		if !ok {
			continue
		}
		add(&c, o.vals["parent"])
		if aux, ok := o.vals["aux"].([]any); ok {
			for _, a := range aux {
				add(&c, a)
			}
		}
		add(&g, o.vals["algorithm"])
		if svc, ok := o.vals["service"].(*obj); ok {
			if _, ok := svc.vals["fee_only"]; ok {
				add(&m, ModelFeeOnly)
			}
			if _, ok := svc.vals["hourly"]; ok {
				add(&m, ModelHourly)
			}
		}
	}
	sort.Strings(c)
	sort.Strings(g)
	sort.Strings(m)
	return c, g, m
}

// sameSet compares two lists of distinct values as sets.
func sameSet(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	sort.Strings(x)
	sort.Strings(y)
	return slices.Equal(x, y)
}

var marshalOpts = protojson.MarshalOptions{UseProtoNames: true}

// MarshalTerms encodes terms as SNP-03 §Encoding prescribes: protojson with proto field names, enums by name,
// 64-bit integers as decimal strings, bytes in standard base64. The output is compact; its key order is protojson's.
func MarshalTerms(terms *snp03v1.NspTerms) (string, error) {
	b, err := marshalOpts.Marshal(terms)
	if err != nil {
		return "", err
	}
	// protojson's output is not byte-stable across versions; re-encode through the JSON reader for a stable form.
	v, err := parseJSON(b)
	if err != nil {
		return "", err
	}
	return canonicalJSON(v), nil
}

// IsGroupID reports whether s is a group id: 1 to 64 bytes of [a-z0-9._-].
func IsGroupID(s string) bool {
	if len(s) == 0 || len(s) > MaxGroupID {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// IsEndpointURL reports whether s is an endpoint url (SNP-03 §NSP, P3R2-ATT-08): exactly "https://" ‖ host ‖ an
// optional ":" port. The host is a lowercase LDH DNS name — labels of 1 to 63 of a-z 0-9 -, not starting or ending
// with -, joined by single dots, at most 253 in all (A-labels only: no other character, no trailing dot; an xn-- label
// is checked as LDH only, its punycode not decoded); a host whose last label is all digits, or 0x and hex digits, is an
// IPv4 address and must be a dotted quad (four decimal octets 0–255, no leading zero) — or a
// bracketed IPv6 address in its RFC 5952 canonical text (lowercase hex, the longest zero run compressed, no zone, no
// embedded IPv4). The port is 1 to 65535 in decimal without sign or leading zero. Nothing else: no user info, path,
// query, fragment, percent-escape, backslash, whitespace, control or non-ASCII character. Every SDK checks this
// grammar itself; a general URL parser accepts spellings it does not.
func IsEndpointURL(s string) bool {
	rest, ok := strings.CutPrefix(s, "https://")
	if !ok {
		return false
	}
	host, port, hasPort := rest, "", false
	if strings.HasPrefix(rest, "[") {
		i := strings.IndexByte(rest, ']')
		if i < 0 {
			return false
		}
		host, rest = rest[1:i], rest[i+1:]
		if rest != "" {
			if rest[0] != ':' {
				return false
			}
			port, hasPort = rest[1:], true
		}
		if !isCanonicalIPv6(host) {
			return false
		}
	} else {
		if i := strings.IndexByte(rest, ':'); i >= 0 {
			host, port, hasPort = rest[:i], rest[i+1:], true
		}
		if !isLDHName(host) || endsInNumber(host) && !isDottedQuad(host) {
			return false
		}
	}
	return !hasPort || isPort(port)
}

// endsInNumber: the host's last label is all digits, or 0x and hex digits — a host a WHATWG URL parser (browsers,
// Node) and inet_aton (Python) read as an IPv4 address in one of its shorthand forms (P3R3-PAR-03).
func endsInNumber(h string) bool {
	l := h[strings.LastIndexByte(h, '.')+1:]
	if rest, ok := strings.CutPrefix(l, "0x"); ok {
		return strings.Trim(rest, "0123456789abcdef") == ""
	}
	return strings.Trim(l, "0123456789") == ""
}

// isDottedQuad: four decimal octets 0–255 joined by dots, none with a leading zero — the one IPv4 spelling every
// stack reads as the same address.
func isDottedQuad(h string) bool {
	parts := strings.Split(h, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		n, ok := evt.ParseDecimal(p)
		if !ok || n > 255 {
			return false
		}
	}
	return true
}

// isLDHName: a lowercase LDH DNS name of A-labels, at most 253 bytes.
func isLDHName(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			if c := l[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

// isCanonicalIPv6: an IPv6 address written exactly as RFC 5952 writes it, without zone or embedded IPv4.
func isCanonicalIPv6(h string) bool {
	for i := 0; i < len(h); i++ {
		if c := h[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') && c != ':' {
			return false
		}
	}
	a, err := netip.ParseAddr(h)
	return err == nil && a.Is6() && !a.Is4In6() && a.Zone() == "" && a.String() == h
}

// isPort: 1 to 65535 in decimal, no sign or leading zero.
func isPort(p string) bool {
	if p == "" || len(p) > 5 || p[0] == '0' {
		return false
	}
	n := 0
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
		n = n*10 + int(p[i]-'0')
	}
	return n <= 65535
}
