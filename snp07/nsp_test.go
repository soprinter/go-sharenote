package snp07

import (
	"testing"

	"github.com/soprinter/go-sharenote/v3/internal/vectors"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type nspFile struct {
	NSP struct {
		Streams []struct {
			Stream    int
			Templates []string
		}
		Templates   map[string]jsonTemplate
		Submissions []struct {
			Case       string
			TemplateID string `json:"template_id"`
			Record     string
			Served     []string
			Expect     string
			Block      *string
			Share      *bool
		}
	} `json:"nsp"`
}

// An NSP answering the vector's submissions in order: ParseBlock, then a block it already submitted answers its
// earlier result whatever its template; then the template lookup (NOT_FOUND); then Template.CheckSubmission
// (INVALID_ARGUMENT); else it submits the block (R2-A-01, -02, -03).
func TestVectorNSPSubmissions(t *testing.T) {
	var v nspFile
	vectors.Load(t, "snp07.json", &v)
	if len(v.NSP.Submissions) == 0 {
		t.Fatal("no nsp submissions")
	}
	seen := map[string]bool{}
	for _, s := range v.NSP.Streams {
		for _, id := range s.Templates {
			if seen[id] {
				t.Fatalf("template id %s served on two streams", id)
			}
			seen[id] = true
		}
	}
	submitted := map[[32]byte]bool{}
	sawNoShare := false
	for _, c := range v.NSP.Submissions {
		answer, block, share := "", "", false
		b, err := ParseBlock(unhex(t, c.Record))
		switch {
		case err != nil:
			answer = codeName(t, err)
		case submitted[b.ID]:
			answer, block, share = "earlier", BlockIDToDisplay(b.ID), b.Share()
		default:
			jt, ok := v.NSP.Templates[c.TemplateID]
			if !ok || !contains(c.Served, c.TemplateID) {
				answer = codeName(t, TemplateNotFound(c.TemplateID))
				break
			}
			tpl, err := FromProto(jt.proto(t))
			if err != nil {
				t.Fatal(c.Case, err)
			}
			if b, err = tpl.CheckSubmission(unhex(t, c.Record)); err != nil {
				answer = codeName(t, err)
				break
			}
			submitted[b.ID] = true
			answer, block, share = "submit", BlockIDToDisplay(b.ID), b.Share()
		}
		if answer != c.Expect {
			t.Errorf("%s: %s, want %s", c.Case, answer, c.Expect)
			continue
		}
		if c.Block != nil && (block != *c.Block || share != *c.Share) {
			t.Errorf("%s: block %s share %v, want %s %v", c.Case, block, share, *c.Block, *c.Share)
		}
		if answer == "submit" && !share {
			sawNoShare = true
			if _, ok := b.Note(); ok {
				t.Errorf("%s: a block that is no share is no note", c.Case)
			}
		}
	}
	if !sawNoShare {
		t.Fatal("no block that is no share was submitted")
	}
}

func codeName(t *testing.T, err error) string {
	t.Helper()
	if c := status.Code(err); c == codes.InvalidArgument || c == codes.NotFound {
		return map[codes.Code]string{codes.InvalidArgument: "INVALID_ARGUMENT", codes.NotFound: "NOT_FOUND"}[c]
	}
	t.Fatalf("unexpected error %v", err)
	return ""
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}
