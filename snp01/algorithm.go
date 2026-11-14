package snp01

import (
	"fmt"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/soprinter/go-sharenote/v2/internal/pow"
)

// Registry ids of SNP-01 version 1.
const (
	AlgSHA256D = "sha256d"
	AlgScrypt  = "scrypt"
)

// Algorithm is an entry of the algorithm registry: an id and how a record proves work in it.
type Algorithm interface {
	// ID is the registry id, lowercase ASCII.
	ID() string
	// Work sets h to the proof hash H of rec, a record that passed checks 1–4 (raw is its bytes). It returns an error
	// when the record carries no proof that can be evaluated — the verdict is then REJECT. Comparing H with the
	// target is the caller's (check 5). Work must not retain raw.
	Work(h *[32]byte, rec *Record, raw []byte) error
}

// SHA256d writes SHA-256(SHA-256(data)) to dst without allocating.
func SHA256d(dst *[32]byte, data []byte) { pow.Sha256d(dst, data) }

// Scrypt writes scrypt(data, salt = data, N = 1024, r = 1, p = 1, 32 bytes) to dst without allocating.
func Scrypt(dst *[32]byte, data []byte) { pow.Scrypt(dst, data) }

// hashAlgorithm is a base algorithm: H is a hash of the whole record, read big-endian.
type hashAlgorithm struct {
	id   string
	hash func(*[32]byte, []byte)
}

func (a hashAlgorithm) ID() string { return a.id }

func (a hashAlgorithm) Work(h *[32]byte, _ *Record, raw []byte) error {
	a.hash(h, raw)
	return nil
}

var (
	registry   atomic.Pointer[map[string]Algorithm]
	registryMu sync.Mutex
)

func init() {
	m := map[string]Algorithm{
		AlgSHA256D: hashAlgorithm{AlgSHA256D, pow.Sha256d},
		AlgScrypt:  hashAlgorithm{AlgScrypt, pow.Scrypt},
	}
	registry.Store(&m)
}

// Register adds an algorithm to the registry — the hook through which SNP-02 adds `sha256d-aux` and `scrypt-aux`.
// It panics when the id is not lowercase ASCII or is already registered, like database/sql.Register. Lookups never
// lock: the registry is replaced, not mutated.
func Register(a Algorithm) {
	id := a.ID()
	if !ValidAlgorithmID(id) || id == "" {
		panic(fmt.Sprintf("snp01: invalid algorithm id %q", id))
	}
	registryMu.Lock()
	defer registryMu.Unlock()
	old := *registry.Load()
	if _, dup := old[id]; dup {
		panic(fmt.Sprintf("snp01: algorithm %q registered twice", id))
	}
	m := make(map[string]Algorithm, len(old)+1)
	for k, v := range old {
		m[k] = v
	}
	m[id] = a
	registry.Store(&m)
}

// Lookup returns the registered algorithm with the given id.
func Lookup(id string) (Algorithm, bool) {
	a, ok := (*registry.Load())[id]
	return a, ok
}

// lookupBytes is Lookup on the record's bytes; the map index on string(b) does not allocate.
func lookupBytes(id []byte) (Algorithm, bool) {
	a, ok := (*registry.Load())[string(id)]
	return a, ok
}

// Algorithms returns the registered ids, sorted.
func Algorithms() []string {
	m := *registry.Load()
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// ValidAlgorithmID reports whether id is lowercase ASCII as check 3 reads it: visible ASCII (0x21–0x7E) with no
// uppercase letter. The empty id is lowercase ASCII but in no registry.
func ValidAlgorithmID(id string) bool {
	for i := 0; i < len(id); i++ {
		if !lowerASCII(id[i]) {
			return false
		}
	}
	return true
}

func lowerASCII(c byte) bool { return c >= 0x21 && c <= 0x7e && !(c >= 'A' && c <= 'Z') }
