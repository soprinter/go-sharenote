package snp02

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"github.com/ohstr/nmilat/nip01"
	"github.com/soprinter/go-sharenote/snp01"
)

// Endpoint is a reachability hint ["endpoint", <uri>, <type>] (SNP-02); Type is
// e.g. "relay", "stratum", "http".
type Endpoint struct {
	URI  string
	Type string
}

// Addr is an advisory settlement address ["addr", <system>, <address>]; System
// is a decimal chain/system id (SNP-01 §Wire Conventions).
type Addr struct {
	System  string
	Address string
}

// Identity is a kind-10500 role-neutral discovery profile (SNP-02): the
// algorithms a pubkey works (`g`, the discovery key), the roles it plays, where
// to reach it, and where to pay it. It is **replaceable** and carries **no proof
// and confers no trust** — standing is computed from the pubkey's ATTRIBUTED
// shares, never declared here.
type Identity struct {
	// Algorithms are the lowercase registry ids this identity works (`g`, 0+) —
	// the relay-indexed discovery key.
	Algorithms []string
	// Roles are advisory capabilities (`role`, 0+), e.g. "minter", "issuer".
	Roles []string
	// Endpoints are reachability hints (0+).
	Endpoints []Endpoint
	// Addrs are advisory settlement addresses (0+).
	Addrs []Addr
	// Content is the OPTIONAL kind-0-style metadata JSON (empty, or valid JSON).
	Content string
}

// Event builds the replaceable kind-10500 event (no `d` tag).
func (i Identity) Event() (*nip01.Event, error) {
	if i.Content != "" && !json.Valid([]byte(i.Content)) {
		return nil, errors.New("event: identity content must be empty or valid JSON")
	}
	tags := [][]string{{"v", snp01.SchemaVersion}}
	for _, g := range i.Algorithms {
		if g != strings.ToLower(g) {
			return nil, fmt.Errorf("event: identity algorithm %q must be lowercase", g)
		}
		tags = append(tags, []string{"g", g})
	}
	for _, r := range i.Roles {
		tags = append(tags, []string{"role", r})
	}
	for _, e := range i.Endpoints {
		tags = append(tags, []string{"endpoint", e.URI, e.Type})
	}
	for _, a := range i.Addrs {
		tags = append(tags, []string{"addr", a.System, a.Address})
	}
	return &nip01.Event{Kind: snp01.KindIdentity, Content: i.Content, Tags: tags}, nil
}

// ParseIdentity decodes a kind-10500 event. Unknown tags are ignored (SNP-02 V3).
func ParseIdentity(ev *nip01.Event) (Identity, error) {
	if ev == nil {
		return Identity{}, snp01.ErrNilEvent
	}
	if ev.Kind != snp01.KindIdentity {
		return Identity{}, fmt.Errorf("event: expected kind %d, got %d", snp01.KindIdentity, ev.Kind)
	}
	id := Identity{Content: ev.Content}
	for _, t := range findAllTags(ev.Tags, "g") {
		if len(t) > 1 {
			id.Algorithms = append(id.Algorithms, t[1])
		}
	}
	for _, t := range findAllTags(ev.Tags, "role") {
		if len(t) > 1 {
			id.Roles = append(id.Roles, t[1])
		}
	}
	for _, t := range findAllTags(ev.Tags, "endpoint") {
		e := Endpoint{}
		if len(t) > 1 {
			e.URI = t[1]
		}
		if len(t) > 2 {
			e.Type = t[2]
		}
		id.Endpoints = append(id.Endpoints, e)
	}
	for _, t := range findAllTags(ev.Tags, "addr") {
		a := Addr{}
		if len(t) > 1 {
			a.System = t[1]
		}
		if len(t) > 2 {
			a.Address = t[2]
		}
		id.Addrs = append(id.Addrs, a)
	}
	return id, nil
}

// Validate applies the SNP-02 shape checks (V3): non-empty content is valid
// JSON, every `g` is lowercase, and every `addr` system is a decimal integer. An
// unknown tag is never a rejection. The Identity confers no trust (V4).
func (i Identity) Validate() error {
	if i.Content != "" && !json.Valid([]byte(i.Content)) {
		return errors.New("event: identity content must be empty or valid JSON")
	}
	for _, g := range i.Algorithms {
		if g != strings.ToLower(g) {
			return fmt.Errorf("event: identity algorithm %q must be lowercase", g)
		}
	}
	for _, a := range i.Addrs {
		if _, err := strconv.Atoi(a.System); err != nil {
			return fmt.Errorf("event: addr system %q must be a decimal id", a.System)
		}
	}
	return nil
}

// Works reports whether the identity advertises algorithm g (the #g discovery
// predicate a relay answers from the indexed tag, SNP-02).
func (i Identity) Works(g string) bool {
	for _, a := range i.Algorithms {
		if a == g {
			return true
		}
	}
	return false
}

// Standing is a **computed** reputation total (SNP-02): the deduped-by-proof-hash,
// single-algorithm sum of continuous difficulty over a pubkey's ATTRIBUTED
// shares. It is never read from the Identity event. DSum is the authoritative
// exact **integer** D-total (Σ ⌊2**256/H⌋ per distinct share, matching
// vectors/check.py); Label is a lossy display projection (A2).
type Standing struct {
	DSum *big.Int
	N    int
}

// Label renders the standing's display label via the effective target
// floor(2**256 / DSum) (SNP-01 §Z-Arithmetic, target → label). Zero standing is
// "0z00".
func (s Standing) Label() string {
	if s.DSum == nil || s.DSum.Sign() <= 0 {
		return "0z00"
	}
	t := new(big.Int).Quo(two256, s.DSum)
	return snp01.TargetToLabel(t)
}

// ComputeStanding sums the ATTRIBUTED, same-algorithm shares' difficulty,
// deduped by proof hash H (SNP-02 §Reputation): each distinct H contributes its
// integer realized value ⌊2**256/H⌋ exactly once, and the total is an exact
// integer D-sum. The caller passes only the recomputed proof hashes of shares
// that already verified ATTRIBUTED in the one algorithm — an UNATTRIBUTED or
// cross-algorithm note contributes nothing and must be excluded upstream.
func ComputeStanding(attributedHashes []*big.Int) Standing {
	seen := make(map[string]struct{}, len(attributedHashes))
	dSum := new(big.Int)
	for _, h := range attributedHashes {
		if h == nil || h.Sign() <= 0 {
			continue
		}
		key := h.Text(16)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		dSum.Add(dSum, new(big.Int).Quo(two256, h))
	}
	return Standing{DSum: dSum, N: len(seen)}
}
