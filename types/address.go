package types

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/soprinter/go-sharenote/v3/internal/pow"
	"github.com/soprinter/go-sharenote/v3/snp02"
)

// Payout script types (N-11): single-key hashes anyone can read.
const (
	P2PKHScriptSize  = 25 // OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG
	P2WPKHScriptSize = 22 // OP_0 <20>
)

// Address and payout-script errors. ParseAddress and CheckPayoutScript wrap one of them with the reason.
var (
	ErrAddress       = errors.New("types: not an address of this chain")
	ErrAddressType   = errors.New("types: address type not accepted for payouts (P2PKH, or P2WPKH where the chain has segwit)")
	ErrPayoutScript  = errors.New("types: payout script is not P2PKH, or P2WPKH on a chain with segwit")
	ErrMarkerPayload = errors.New("types: payout script contains FA BE 6D 6D")
)

// maxAddressLen bounds the input of ParseAddress (a P2WPKH address is at most 90 characters).
const maxAddressLen = 90

// ParseAddress returns the payout script of a P2PKH address of c, or of a P2WPKH address when c has segwit (N-6,
// N-11). Anything else is refused with the reason: another chain's address, a P2SH, P2WSH or taproot address,
// segwit on a chain without it, a bad checksum, a hash holding FA BE 6D 6D (ErrMarkerPayload: the script it gives is
// one CheckPayoutScript refuses, so it is refused here, at configuration time, not when a template is built).
func (c *Chain) ParseAddress(s string) ([]byte, error) {
	script, err := c.parseAddress(s)
	if err != nil {
		return nil, err
	}
	if err := c.CheckPayoutScript(script); err != nil {
		return nil, err
	}
	return script, nil
}

func (c *Chain) parseAddress(s string) ([]byte, error) {
	if len(s) == 0 || len(s) > maxAddressLen {
		return nil, fmt.Errorf("%w: %d characters", ErrAddress, len(s))
	}
	if hrp, ver, prog, err := segwitDecode(s); err == nil {
		return c.segwitScript(hrp, ver, prog)
	}
	payload, err := base58CheckDecode(s)
	if err != nil {
		if hrp := c.Addresses.SegwitHRP; hrp != "" && len(s) > len(hrp) && strings.EqualFold(s[:len(hrp)+1], hrp+"1") {
			_, _, _, err = segwitDecode(s) // it reads as this chain's segwit address: say why it is not one
		}
		return nil, fmt.Errorf("%w: %v", ErrAddress, err)
	}
	switch v := payload[0]; {
	case len(payload) != 21:
		return nil, fmt.Errorf("%w: base58 payload of %d bytes", ErrAddress, len(payload))
	case v == c.Addresses.P2PKH:
		return p2pkhScript(payload[1:]), nil
	case bytes.IndexByte(c.Addresses.P2SHVersions, v) >= 0:
		return nil, fmt.Errorf("%w: a P2SH address (a script hash can hide spend paths)", ErrAddressType)
	default:
		return nil, fmt.Errorf("%w: version 0x%02x is not %s's P2PKH (0x%02x, a %s… address)", ErrAddress, v, c.Name, c.Addresses.P2PKH, c.p2pkhLead())
	}
}

func (c *Chain) segwitScript(hrp string, ver byte, prog []byte) ([]byte, error) {
	switch {
	case !c.Addresses.Segwit():
		return nil, fmt.Errorf("%w: a segwit address, and %s has no segwit — use a %s… address", ErrAddressType, c.Name, c.p2pkhLead())
	case hrp != c.Addresses.SegwitHRP:
		return nil, fmt.Errorf("%w: segwit prefix %q is not %s's %q", ErrAddress, hrp, c.Name, c.Addresses.SegwitHRP)
	case ver == 0 && len(prog) == 20:
		return append([]byte{0x00, 0x14}, prog...), nil
	case ver == 0:
		return nil, fmt.Errorf("%w: a P2WSH address (a script hash can hide spend paths)", ErrAddressType)
	default:
		return nil, fmt.Errorf("%w: a segwit v%d address (taproot can hide spend paths)", ErrAddressType, ver)
	}
}

// Address returns the address of a payout script c accepts (CheckPayoutScript).
func (c *Chain) Address(script []byte) (string, error) {
	if err := c.CheckPayoutScript(script); err != nil {
		return "", err
	}
	if len(script) == P2PKHScriptSize {
		return base58CheckEncode(append([]byte{c.Addresses.P2PKH}, script[3:23]...)), nil
	}
	return segwitEncode(c.Addresses.SegwitHRP, 0, script[2:])
}

// CheckPayoutScript checks a payout or fee script against N-11: P2PKH on every chain, P2WPKH only where the chain has
// segwit, and no FA BE 6D 6D in it.
func (c *Chain) CheckPayoutScript(script []byte) error {
	switch {
	case len(script) == P2PKHScriptSize && script[0] == 0x76 && script[1] == 0xa9 && script[2] == 0x14 &&
		script[23] == 0x88 && script[24] == 0xac:
	case len(script) == P2WPKHScriptSize && script[0] == 0x00 && script[1] == 0x14:
		if !c.Addresses.Segwit() {
			return fmt.Errorf("%w: %s has no segwit — use a %s… address", ErrPayoutScript, c.Name, c.p2pkhLead())
		}
	default:
		return ErrPayoutScript
	}
	if bytes.Contains(script, snp02.Marker[:]) {
		return ErrMarkerPayload
	}
	return nil
}

func p2pkhScript(hash []byte) []byte {
	s := make([]byte, 0, P2PKHScriptSize)
	s = append(s, 0x76, 0xa9, 0x14)
	s = append(s, hash...)
	return append(s, 0x88, 0xac)
}

// p2pkhLead returns the first character of c's P2PKH addresses (of the all-zero and all-0xff hashes when they agree,
// else both).
func (c *Chain) p2pkhLead() string {
	lo := base58CheckEncode(append([]byte{c.Addresses.P2PKH}, make([]byte, 20)...))
	hi := base58CheckEncode(append([]byte{c.Addresses.P2PKH}, bytes.Repeat([]byte{0xff}, 20)...))
	if lo[0] == hi[0] {
		return lo[:1]
	}
	return lo[:1] + "/" + hi[:1]
}

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

var base58Index = func() (t [256]int8) {
	for i := range t {
		t[i] = -1
	}
	for i := 0; i < len(base58Alphabet); i++ {
		t[base58Alphabet[i]] = int8(i)
	}
	return t
}()

func base58CheckEncode(payload []byte) string {
	var sum [32]byte
	pow.Sha256d(&sum, payload)
	b := append(append([]byte{}, payload...), sum[:4]...)
	n := new(big.Int).SetBytes(b)
	var out []byte
	radix, mod := big.NewInt(58), new(big.Int)
	for n.Sign() > 0 {
		n.DivMod(n, radix, mod)
		out = append(out, base58Alphabet[mod.Int64()])
	}
	for _, x := range b {
		if x != 0 {
			break
		}
		out = append(out, '1')
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}

func base58CheckDecode(s string) ([]byte, error) {
	n := new(big.Int)
	radix := big.NewInt(58)
	for i := 0; i < len(s); i++ {
		d := base58Index[s[i]]
		if d < 0 {
			return nil, fmt.Errorf("character %q is not base58", s[i])
		}
		n.Mul(n, radix).Add(n, big.NewInt(int64(d)))
	}
	zeros := 0
	for zeros < len(s) && s[zeros] == '1' {
		zeros++
	}
	b := append(make([]byte, zeros), n.Bytes()...)
	if len(b) < 5 {
		return nil, errors.New("base58 string too short")
	}
	payload, check := b[:len(b)-4], b[len(b)-4:]
	var sum [32]byte
	pow.Sha256d(&sum, payload)
	if !bytes.Equal(sum[:4], check) {
		return nil, errors.New("bad base58 checksum")
	}
	return payload, nil
}

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

func bech32Polymod(values []byte) uint32 {
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := range 5 {
			if top>>uint(i)&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

func hrpExpand(hrp string) []byte {
	out := make([]byte, 0, 2*len(hrp)+1)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]&31)
	}
	return out
}

// The BIP173 (bech32) and BIP350 (bech32m) checksum constants.
const (
	bech32Const  = 1
	bech32mConst = 0x2bc830a3
)

// segwitDecode decodes a segwit address (BIP173 for version 0, BIP350 for 1 to 16), checking the checksum variant
// against the version and the program's length.
func segwitDecode(s string) (hrp string, ver byte, prog []byte, err error) {
	if strings.ToLower(s) != s && strings.ToUpper(s) != s {
		return "", 0, nil, errors.New("mixed case")
	}
	s = strings.ToLower(s)
	pos := strings.LastIndexByte(s, '1')
	if pos < 1 || pos+7 > len(s) {
		return "", 0, nil, errors.New("no separator or too short")
	}
	hrp = s[:pos]
	data := make([]byte, 0, len(s)-pos-1)
	for i := pos + 1; i < len(s); i++ {
		d := strings.IndexByte(bech32Charset, s[i])
		if d < 0 {
			return "", 0, nil, fmt.Errorf("character %q is not bech32", s[i])
		}
		data = append(data, byte(d))
	}
	for i := 0; i < len(hrp); i++ {
		if hrp[i] < 33 || hrp[i] > 126 {
			return "", 0, nil, errors.New("bad prefix character")
		}
	}
	chk := bech32Polymod(append(hrpExpand(hrp), data...))
	data = data[:len(data)-6]
	if len(data) == 0 {
		return "", 0, nil, errors.New("no witness version")
	}
	ver = data[0]
	switch {
	case ver > 16:
		return "", 0, nil, errors.New("witness version above 16")
	case ver == 0 && chk != bech32Const, ver > 0 && chk != bech32mConst:
		return "", 0, nil, errors.New("bad bech32 checksum")
	}
	prog, err = convertBits(data[1:], 5, 8, false)
	switch {
	case err != nil:
		return "", 0, nil, err
	case len(prog) < 2 || len(prog) > 40:
		return "", 0, nil, errors.New("witness program size")
	case ver == 0 && len(prog) != 20 && len(prog) != 32:
		return "", 0, nil, errors.New("version 0 program is neither 20 nor 32 bytes")
	}
	return hrp, ver, prog, nil
}

func segwitEncode(hrp string, ver byte, prog []byte) (string, error) {
	conv, err := convertBits(prog, 8, 5, true)
	if err != nil {
		return "", err
	}
	data := append([]byte{ver}, conv...)
	k := uint32(bech32Const)
	if ver > 0 {
		k = bech32mConst
	}
	mod := bech32Polymod(append(append(hrpExpand(hrp), data...), 0, 0, 0, 0, 0, 0)) ^ k
	var sb strings.Builder
	sb.WriteString(hrp)
	sb.WriteByte('1')
	for _, d := range data {
		sb.WriteByte(bech32Charset[d])
	}
	for i := range 6 {
		sb.WriteByte(bech32Charset[mod>>uint(5*(5-i))&31])
	}
	return sb.String(), nil
}

func convertBits(data []byte, from, to uint, pad bool) ([]byte, error) {
	var acc, nbits uint
	maxv := uint(1)<<to - 1
	out := make([]byte, 0, len(data)*int(from)/int(to)+1)
	for _, v := range data {
		if uint(v)>>from != 0 {
			return nil, errors.New("bad data value")
		}
		acc = acc<<from | uint(v)
		nbits += from
		for nbits >= to {
			nbits -= to
			out = append(out, byte(acc>>nbits&maxv))
		}
	}
	switch {
	case pad && nbits > 0:
		out = append(out, byte(acc<<(to-nbits)&maxv))
	case !pad && (nbits >= from || acc<<(to-nbits)&maxv != 0):
		return nil, errors.New("bad padding")
	}
	return out, nil
}
