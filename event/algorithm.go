package event

import (
	"crypto/sha256"
	"fmt"

	"golang.org/x/crypto/scrypt"
)

// Algorithm is a fully-specified proof-of-work function from the NIP-SN Algorithm
// Registry. The entry fixes everything a verifier needs to be deterministic and
// self-describing: the digest over the hashed artifact, the digest→integer
// orientation for the core compare, whether identity is committed inside the
// hashed artifact, and whether the artifact is a foreign-chain block header
// (header-class) rather than the §Preimage Serialization record.
type Algorithm struct {
	// ID is the lowercase wire name (e.g. "sha256d").
	ID string
	// CommitsIdentity reports whether the minter's identity is committed inside
	// the hashed artifact. It defaults true for generic algorithms (fail-closed,
	// NIP-SN §Algorithm Registry) and is false only for an explicitly
	// header-class entry.
	CommitsIdentity bool
	// HeaderClass is true iff the hashed artifact is a foreign-chain block header
	// (SNP-10) rather than the §Preimage Serialization record.
	HeaderClass bool
	// LittleEndian is the digest→integer orientation: generic entries compare
	// big-endian; header-class chain entries compare in the chain's own
	// little-endian orientation.
	LittleEndian bool

	hash func([]byte) ([]byte, error)
}

// Hash returns H = algorithm.hash(artifact): the 32-byte proof hash over the
// given bytes (the §Preimage Serialization record for a generic algorithm, or
// the raw block header for a header-class one).
func (a Algorithm) Hash(artifact []byte) ([]byte, error) {
	return a.hash(artifact)
}

func sha256d(b []byte) ([]byte, error) {
	first := sha256.Sum256(b)
	second := sha256.Sum256(first[:])
	return second[:], nil
}

func scryptHash(n int) func([]byte) ([]byte, error) {
	return func(b []byte) ([]byte, error) {
		// NIP-SN scrypt entries hash the artifact with salt = the artifact
		// itself, N, r=1, p=1, dkLen=32 (matches vectors/check.py).
		return scrypt.Key(b, b, n, 1, 1, 32)
	}
}

// registry is the Sharenote Algorithm Registry. Generic entries hash the
// §Preimage Serialization record, orient big-endian, and commit identity;
// header-class entries (SNP-10) hash the raw chain header and orient
// little-endian.
var registry = map[string]Algorithm{
	"sha256d":     {ID: "sha256d", CommitsIdentity: true, HeaderClass: false, hash: sha256d},
	"scrypt-1024": {ID: "scrypt-1024", CommitsIdentity: true, HeaderClass: false, hash: scryptHash(1024)},
	"scrypt-2048": {ID: "scrypt-2048", CommitsIdentity: true, HeaderClass: false, hash: scryptHash(2048)},
	// Header-class entries (SNP-10). Both hash the raw header with double-SHA256
	// and compare little-endian (the chain's own orientation).
	"sha256d-btcheader":    {ID: "sha256d-btcheader", CommitsIdentity: false, HeaderClass: true, LittleEndian: true, hash: sha256d},
	"sha256d-btcheader-id": {ID: "sha256d-btcheader-id", CommitsIdentity: true, HeaderClass: true, LittleEndian: true, hash: sha256d},
}

// LookupAlgorithm returns the registry entry for a lowercase algorithm id. The
// second result is false for an unregistered id — which a verifier treats as
// SKIP (cannot evaluate), never reject-as-fraud (NIP-SN A1).
func LookupAlgorithm(id string) (Algorithm, bool) {
	a, ok := registry[id]
	return a, ok
}

// ProofHash recomputes H = algorithm.hash(artifact) for the named algorithm. It
// errors (SKIP-worthy) when the algorithm id is unknown.
func ProofHash(algorithmID string, artifact []byte) ([]byte, error) {
	a, ok := registry[algorithmID]
	if !ok {
		return nil, fmt.Errorf("event: unknown algorithm %q (SKIP)", algorithmID)
	}
	return a.Hash(artifact)
}
