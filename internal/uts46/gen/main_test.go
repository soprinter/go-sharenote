package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestGenerate(t *testing.T) {
	in := `# IdnaMappingTable.txt
# Version: 99.0.0
0000..002C    ; disallowed_STD3_valid                  # 1.1  <control-0000>..COMMA
002D..002E    ; valid                                  # 1.1  HYPHEN-MINUS..FULL STOP
0030..0039    ; valid                                  # 1.1  DIGIT ZERO..DIGIT NINE
0041          ; mapped                 ; 0061          # 1.1  LATIN CAPITAL LETTER A
00A0          ; disallowed_STD3_mapped ; 0020          # 1.1  NO-BREAK SPACE
00AD          ; ignored                                # 1.1  SOFT HYPHEN
00DF          ; deviation              ; 0073 0073     # 1.1  LATIN SMALL LETTER SHARP S
00E0          ; valid                                  # 1.1  LATIN SMALL LETTER A WITH GRAVE
19DA          ; valid                  ;      ; XV8    # 5.2  NEW TAI LUE THAM DIGIT ONE
2600..2613    ; valid                  ;      ; NV8    # 1.1  BLACK SUN WITH RAYS..SALTIRE
2614..2615    ; valid                  ;      ; NV8    # 4.0  UMBRELLA WITH RAIN DROPS..HOT BEVERAGE
1F100         ; disallowed                             # 5.2  DIGIT ZERO FULL STOP
1F101         ; mapped                 ; 0030 002C     # 5.2  DIGIT ZERO COMMA
`
	var out bytes.Buffer
	if err := generate(strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`UnicodeVersion = "99.0.0"`,
		"{0x002D, 0x002E, Valid, \"\"},\n\t{0x0030, 0x0039, Valid, \"\"},\n\t{0x0041, 0x0041, Mapped, \"a\"},\n" +
			"\t{0x00AD, 0x00AD, Ignored, \"\"},\n\t{0x00DF, 0x00E0, Valid, \"\"},\n\t{0x19DA, 0x19DA, Excluded, \"\"},\n" +
			"\t{0x2600, 0x2615, Excluded, \"\"},\n\t{0x1F101, 0x1F101, Mapped, \"0,\"},\n}",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in\n%s", want, out.String())
		}
	}
	for _, bad := range []string{"not a table\n", "# Version: 1\n0041 ; mapped\n", "# Version: 1\n0041 ; odd\n",
		"# Version: 1\n0042 ; valid\n0041 ; valid\n", "# Version: 1\nZZ ; valid\n"} {
		if err := generate(strings.NewReader(bad), &out); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}
