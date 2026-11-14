// Package uts46 maps a host name to its IDNA A-label form as SNP-09 pins it: UTS #46 non-transitional processing
// with CheckHyphens, CheckBidi, CheckJoiners, UseSTD3ASCIIRules and VerifyDnsLength, and IDNA2008 validity — code
// points UTS #46 marks NV8 or XV8 are refused.
//
// golang.org/x/net/idna does the processing. Two checks it lacks are added here: its VerifyDNSLength lets empty
// labels at the end of the name pass (UTS #46 conformance data refuses them, a trailing root dot included), and it
// treats NV8 and XV8 as valid. The NV8/XV8 ranges (idna2008.go) are generated from the Unicode IdnaMappingTable.txt
// by ./gen.
package uts46

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"golang.org/x/net/idna"
)

// ErrHost wraps every refusal of ToASCII.
var ErrHost = errors.New("uts46: host refused")

var profile = idna.New(
	idna.MapForLookup(),
	idna.Transitional(false),
	idna.CheckHyphens(true),
	idna.BidiRule(),
	idna.CheckJoiners(true),
	idna.StrictDomainName(true),
	idna.VerifyDNSLength(true),
)

// ToASCII returns host as lowercase A-labels, or an error wrapping ErrHost.
func ToASCII(host string) (string, error) {
	a, err := profile.ToASCII(host)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrHost, err)
	}
	if len(a) > 253 {
		return "", fmt.Errorf("%w: longer than 253 octets", ErrHost)
	}
	for _, label := range strings.Split(a, ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", fmt.Errorf("%w: a label is empty or longer than 63 octets", ErrHost)
		}
		if !strings.HasPrefix(label, "xn--") {
			continue
		}
		u, err := idna.Punycode.ToUnicode(label)
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrHost, err)
		}
		for _, r := range u {
			if IDNA2008Excluded(r) {
				return "", fmt.Errorf("%w: %U is not valid under IDNA2008 (NV8/XV8)", ErrHost, r)
			}
		}
	}
	return a, nil
}

// IDNA2008Excluded reports whether UTS #46 marks r NV8 or XV8: valid under UTS #46, not under IDNA2008.
func IDNA2008Excluded(r rune) bool {
	i := sort.Search(len(idna2008Excluded), func(i int) bool { return idna2008Excluded[i][1] >= r })
	return i < len(idna2008Excluded) && idna2008Excluded[i][0] <= r
}
