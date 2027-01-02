// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v6/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v6/internal/review"
)

// decisions records what a session asked to decide.
type decisions struct {
	calls []string
	fail  func(c Choice) error
}

func (d *decisions) decide(c Choice) (string, error) {
	d.calls = append(d.calls, fmt.Sprintf("%s %s as=%s name=%s only=%v", c.Decision, c.ID, c.As, c.WrittenAs, c.Only))
	if d.fail != nil {
		if err := d.fail(c); err != nil {
			return "", err
		}
	}
	return c.Decision + "d " + c.ID + "\n", nil
}

// A session offers the proposals most pressing first, each once, asks what
// a merge and a name need, and ends at q with what was done.
func TestReviewNextStepsThroughTheRanking(t *testing.T) {
	j := rankedJournal(t)
	ranked, _, err := rankPending(j, nil)
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, len(ranked))
	for i, x := range ranked {
		ids[i] = x.rec.id
	}

	var d decisions
	var out bytes.Buffer
	in := strings.NewReader(strings.Join([]string{
		"a", "affiliate", // how the merge's two organizations relate
		"r",      // the scope expansion
		"x", "s", // an answer that is not one, then a skip
		"a", "", // the unsure relation, with the answer that fits best
		"a", "o", // the name, as an organization's
		"q",
	}, "\n") + "\n")
	if err := reviewNext(j, nil, "jeff", d.decide, in, &out); err != nil {
		t.Fatal(err)
	}

	want := []string{
		"approve " + ids[0] + " as=affiliate name= only=false",
		"reject " + ids[1] + " as= name= only=false",
		"approve " + ids[3] + " as=part name= only=false",
		"approve " + ids[4] + " as=organization name= only=false",
	}
	if strings.Join(d.calls, "\n") != strings.Join(want, "\n") {
		t.Errorf("decisions:\n%s\nwant:\n%s", strings.Join(d.calls, "\n"), strings.Join(want, "\n"))
	}
	text := out.String()
	for _, w := range []string{"6 left · merge · settles which organization is which", "5 left · scope_expansion",
		"Approving merges the duplicate", "Declining rejects the proposal", "3 approved, 1 rejected, 1 skipped."} {
		if !strings.Contains(text, w) {
			t.Errorf("the session lacks %q:\n%s", w, text)
		}
	}
}

// A person whose name the rules cannot split is asked how it is written,
// as typed.
func TestReviewNextAsksHowANameIsWritten(t *testing.T) {
	j := rankedJournal(t)
	d := decisions{fail: func(c Choice) error {
		if review.IsNameKindProposal(c.ID) && c.As == review.NameKindPerson && c.WrittenAs == "" {
			return fmt.Errorf("record x: %w", oamrepo.ErrNotAPersonName)
		}
		return nil
	}}
	var out bytes.Buffer
	in := strings.NewReader("s\ns\ns\ns\na\np\nHelp Desk\nq\n")
	if err := reviewNext(j, nil, "jeff", d.decide, in, &out); err != nil {
		t.Fatal(err)
	}
	if len(d.calls) != 2 || !strings.HasSuffix(d.calls[1], "as=person name=Help Desk only=false") {
		t.Errorf("decisions = %q", d.calls)
	}
	if !strings.Contains(out.String(), "1 approved, 0 rejected, 4 skipped.") {
		t.Errorf("session:\n%s", out.String())
	}
}

// A question about two organizations can be answered with another one.
func TestReviewNextTakesAnotherOrganization(t *testing.T) {
	var got Choice
	d := decisions{fail: func(c Choice) error {
		got = c
		return nil
	}}
	in := strings.NewReader("a\nother\nCampus Library\n\nq\n")
	if err := reviewNext(rankedJournal(t), nil, "jeff", d.decide, in, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if got.Under != "Campus Library" || got.As != "part" || got.Only {
		t.Errorf("decided %+v", got)
	}
}

// A session needs a reviewer, ends quietly when its input does, and says
// when nothing is left.
func TestReviewNextEnds(t *testing.T) {
	j := rankedJournal(t)
	var d decisions
	if err := reviewNext(j, nil, "", d.decide, strings.NewReader(""), &bytes.Buffer{}); err == nil {
		t.Error("a session without a reviewer was started")
	}

	var out bytes.Buffer
	if err := reviewNext(j, nil, "jeff", d.decide, strings.NewReader("s\n"), &out); err != nil ||
		!strings.Contains(out.String(), "0 approved, 0 rejected, 1 skipped.") {
		t.Errorf("an input that ends: %v\n%s", err, out.String())
	}

	out.Reset()
	empty := &review.Journal{Path: filepath.Join(t.TempDir(), "review.jsonl")}
	if err := os.WriteFile(empty.Path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reviewNext(empty, nil, "jeff", d.decide, strings.NewReader(""), &out); err != nil ||
		!strings.Contains(out.String(), "Nothing more awaits a decision.") {
		t.Errorf("an empty journal: %v\n%s", err, out.String())
	}
	if len(d.calls) != 0 {
		t.Errorf("decisions were made: %q", d.calls)
	}
}
