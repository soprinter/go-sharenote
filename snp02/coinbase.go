package snp02

import (
	"encoding/binary"
	"errors"
)

// Coinbase parsing errors (SNP-02 §Commitment).
var (
	ErrCoinbaseTruncated = errors.New("snp02: coinbase ends early")
	ErrCoinbaseTrailing  = errors.New("snp02: bytes left over after the coinbase's lock time")
	ErrCoinbaseNoInputs  = errors.New("snp02: coinbase has no input (or a segwit marker)")
	ErrCompactSize       = errors.New("snp02: compact size not minimally encoded")
)

// TxOut is one coinbase output.
type TxOut struct {
	Value  uint64
	Script []byte
}

// Coinbase is a parsed coinbase transaction (serialized without witness data). Its slices alias the parsed bytes.
type Coinbase struct {
	Version     uint32
	FirstScript []byte // the first input's script: where the commitment and extra-nonce sit
	Inputs      int
	Outputs     []TxOut
	LockTime    uint32
}

// ParseCoinbase parses a coinbase as SNP-02 §Commitment defines it: version, at least one input, outputs, lock time,
// compact sizes minimally encoded and nothing left over.
func ParseCoinbase(b []byte) (Coinbase, error) {
	var cb Coinbase
	err := walkCoinbase(b, &cb, func(v uint64, s []byte) { cb.Outputs = append(cb.Outputs, TxOut{v, s}) })
	return cb, err
}

// CoinbaseScript parses b like ParseCoinbase and returns only the first input's script, without allocating.
func CoinbaseScript(b []byte) ([]byte, error) {
	var cb Coinbase
	err := walkCoinbase(b, &cb, nil)
	return cb.FirstScript, err
}

// SplitCoinbase reads a coinbase (as ParseCoinbase, without witness data) from the start of b, where more data may
// follow it — as in an AuxPoW proof — and returns it and the bytes after it. Both alias b.
func SplitCoinbase(b []byte) (coinbase, rest []byte, err error) {
	var cb Coinbase
	n, err := walkPrefix(b, &cb, nil)
	if err != nil {
		return nil, nil, err
	}
	return b[:n:n], b[n:], nil
}

func walkCoinbase(b []byte, cb *Coinbase, out func(uint64, []byte)) error {
	n, err := walkPrefix(b, cb, out)
	if err == nil && n != len(b) {
		return ErrCoinbaseTrailing
	}
	return err
}

// walkPrefix parses a coinbase from the start of b and returns its length.
func walkPrefix(b []byte, cb *Coinbase, out func(uint64, []byte)) (int, error) {
	r := reader{b: b}
	v, ok := r.u32le()
	if !ok {
		return 0, ErrCoinbaseTruncated
	}
	cb.Version = v
	nin, err := r.compact()
	if err != nil {
		return 0, err
	}
	if nin == 0 {
		return 0, ErrCoinbaseNoInputs
	}
	for i := uint64(0); i < nin; i++ {
		if !r.skip(36) {
			return 0, ErrCoinbaseTruncated
		}
		s, err := r.script()
		if err != nil {
			return 0, err
		}
		if i == 0 {
			cb.FirstScript = s
		}
		if !r.skip(4) {
			return 0, ErrCoinbaseTruncated
		}
	}
	cb.Inputs = int(nin)
	nout, err := r.compact()
	if err != nil {
		return 0, err
	}
	for i := uint64(0); i < nout; i++ {
		value, ok := r.u64le()
		if !ok {
			return 0, ErrCoinbaseTruncated
		}
		s, err := r.script()
		if err != nil {
			return 0, err
		}
		if out != nil {
			out(value, s)
		}
	}
	if cb.LockTime, ok = r.u32le(); !ok {
		return 0, ErrCoinbaseTruncated
	}
	return r.i, nil
}

type reader struct {
	b []byte
	i int
}

func (r *reader) left() int { return len(r.b) - r.i }

func (r *reader) skip(n uint64) bool {
	if uint64(r.left()) < n {
		return false
	}
	r.i += int(n)
	return true
}

func (r *reader) u32le() (uint32, bool) {
	if r.left() < 4 {
		return 0, false
	}
	v := binary.LittleEndian.Uint32(r.b[r.i:])
	r.i += 4
	return v, true
}

func (r *reader) u64le() (uint64, bool) {
	if r.left() < 8 {
		return 0, false
	}
	v := binary.LittleEndian.Uint64(r.b[r.i:])
	r.i += 8
	return v, true
}

// compact reads a minimally encoded compact size.
func (r *reader) compact() (uint64, error) {
	if r.left() < 1 {
		return 0, ErrCoinbaseTruncated
	}
	p := r.b[r.i]
	r.i++
	var n int
	var floor uint64
	switch p {
	case 0xfd:
		n, floor = 2, 0xfd
	case 0xfe:
		n, floor = 4, 0x10000
	case 0xff:
		n, floor = 8, 0x100000000
	default:
		return uint64(p), nil
	}
	if r.left() < n {
		return 0, ErrCoinbaseTruncated
	}
	var v uint64
	for k := n - 1; k >= 0; k-- {
		v = v<<8 | uint64(r.b[r.i+k])
	}
	r.i += n
	if v < floor {
		return 0, ErrCompactSize
	}
	return v, nil
}

func (r *reader) script() ([]byte, error) {
	n, err := r.compact()
	if err != nil {
		return nil, err
	}
	if uint64(r.left()) < n {
		return nil, ErrCoinbaseTruncated
	}
	s := r.b[r.i : r.i+int(n) : r.i+int(n)]
	r.i += int(n)
	return s, nil
}

// AppendCompactSize appends n as a minimally encoded compact size.
func AppendCompactSize(dst []byte, n uint64) []byte {
	switch {
	case n < 0xfd:
		return append(dst, byte(n))
	case n <= 0xffff:
		return binary.LittleEndian.AppendUint16(append(dst, 0xfd), uint16(n))
	case n <= 0xffffffff:
		return binary.LittleEndian.AppendUint32(append(dst, 0xfe), uint32(n))
	}
	return binary.LittleEndian.AppendUint64(append(dst, 0xff), n)
}
