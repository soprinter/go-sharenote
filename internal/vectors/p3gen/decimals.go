package main

import "strings"

// P3F11-1 (SNP-01 §Decimals): every decimal is at most 20 digits unless its SNP names another bound, refused by its
// length before it is converted. The vectors put each decimal at its bound, one digit past it, and at longDigits —
// past CPython's 4300-digit int() limit — so no SDK converts a long text and all three give the same refusal.
const longDigits = 4400

// digits is a decimal of n digits without a leading zero: 1 then n − 1 zeros.
func digits(n int) string { return "1" + strings.Repeat("0", n-1) }

// nines is the largest decimal of n digits.
func nines(n int) string { return strings.Repeat("9", n) }
