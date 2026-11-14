package pow

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"math/rand/v2"
	"testing"

	"github.com/soprinter/go-sharenote/v3/internal/race"
	"golang.org/x/crypto/scrypt"
)

func refScrypt(t testing.TB, b []byte) []byte {
	k, err := scrypt.Key(b, b, 1024, 1, 1, 32)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSha256d(t *testing.T) {
	// SHA-256d("hello") — a well-known value.
	var got [32]byte
	Sha256d(&got, []byte("hello"))
	first := sha256.Sum256([]byte("hello"))
	want := sha256.Sum256(first[:])
	if got != want {
		t.Fatalf("got %x want %x", got, want)
	}
	if hex.EncodeToString(got[:]) != "9595c9df90075148eb06860365df33584b75bff782a510c6cd4883a419833d50" {
		t.Fatalf("unexpected sha256d(hello) %x", got)
	}
}

// TestScryptMatchesXCrypto checks the pooled scrypt against golang.org/x/crypto/scrypt for every input length that
// crosses the HMAC key boundary (64 bytes) and for an 80-byte parent header.
func TestScryptMatchesXCrypto(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for n := 0; n <= 200; n++ {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		var got [32]byte
		Scrypt(&got, b)
		if want := refScrypt(t, b); !bytes.Equal(got[:], want) {
			t.Fatalf("len %d: got %x want %x", n, got, want)
		}
	}
}

func TestScryptLitecoinGenesis(t *testing.T) {
	// Litecoin's genesis header: its scrypt proof of work is a well-known value.
	hdr, _ := hex.DecodeString("01000000000000000000000000000000000000000000000000000000000000000000000" +
		"0d9ced4ed1130f7b7faad9be25323ffafa33232a17c3edf6cfd97bee6bafbdd97b9aa8e4ef0ff0f1ecd513f7c")
	var got [32]byte
	Scrypt(&got, hdr)
	if want := refScrypt(t, hdr); !bytes.Equal(got[:], want) {
		t.Fatalf("got %x want %x", got, want)
	}
}

func FuzzScrypt(f *testing.F) {
	f.Add([]byte("SN4U"))
	f.Add(make([]byte, 80))
	f.Fuzz(func(t *testing.T, b []byte) {
		var got [32]byte
		Scrypt(&got, b)
		if want := refScrypt(t, b); !bytes.Equal(got[:], want) {
			t.Fatalf("got %x want %x", got, want)
		}
	})
}

func TestNoAllocs(t *testing.T) {
	if race.Enabled {
		t.Skip("sync.Pool drops items at random under -race")
	}
	b := make([]byte, 120)
	var out [32]byte
	Scrypt(&out, b) // warm the pool
	if n := testing.AllocsPerRun(50, func() { Sha256d(&out, b) }); n != 0 {
		t.Fatalf("Sha256d allocates %v", n)
	}
	if n := testing.AllocsPerRun(50, func() { Scrypt(&out, b) }); n != 0 {
		t.Fatalf("Scrypt allocates %v", n)
	}
}

func BenchmarkSha256d(b *testing.B) {
	data := make([]byte, 120)
	var out [32]byte
	b.ReportAllocs()
	for b.Loop() {
		Sha256d(&out, data)
	}
}

func BenchmarkScrypt(b *testing.B) {
	data := make([]byte, 120)
	var out [32]byte
	b.ReportAllocs()
	for b.Loop() {
		Scrypt(&out, data)
	}
}

func BenchmarkXCryptoScrypt(b *testing.B) {
	data := make([]byte, 120)
	b.ReportAllocs()
	for b.Loop() {
		refScrypt(b, data)
	}
}
