// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import "testing"

func TestNameKindOf(t *testing.T) {
	for _, tc := range []struct {
		raw   string
		clues NameClues
		want  NameKind
	}{
		{"John Smith", NameClues{First: "John", Last: "Smith"}, NameKindPerson},
		{"OWASP Foundation", NameClues{First: "OWASP", Last: "University"}, NameKindOrganization},
		{"MarkMonitor, Inc.", NameClues{First: "Inc.", Last: "MarkMonitor"}, NameKindOrganization},
		{"Trustees of OWASP", NameClues{First: "Trustees", Last: "OWASP"}, NameKindOrganization},
		{"Domain Administrator", NameClues{First: "Domain", Last: "Administrator"}, NameKindRole},
		{"Sarah Church", NameClues{First: "Sarah", Last: "Church"}, NameKindUncertain},
		{"Sarah Church", NameClues{First: "Sarah", Last: "Church", Emails: []string{"schurch@example.com"}},
			NameKindPerson},
		// a name that matches the record's organization, or one stored
		{"Taylor Wessing", NameClues{First: "Taylor", Last: "Wessing", OrgNames: []string{"TAYLOR WESSING LLP"}},
			NameKindOrganization},
		{"Morgan Stanley", NameClues{First: "Morgan", Last: "Stanley", StoredOrg: true}, NameKindOrganization},
		// organization and person evidence together
		{"Morgan Stanley", NameClues{First: "Morgan", Last: "Stanley", StoredOrg: true,
			Emails: []string{"morgan.stanley@example.com"}}, NameKindUncertain},
		{"Dr. Morgan Stanley", NameClues{First: "Morgan", Last: "Stanley", StoredOrg: true}, NameKindUncertain},
		// offices and services, even when a mailbox spells them, and text with digits
		{"Writing Center", NameClues{First: "Writing", Last: "Center", Emails: []string{"wcenter@example.edu"}},
			NameKindRole},
		{"Computer User Services", NameClues{First: "Computer", Middle: "User", Last: "Services"}, NameKindRole},
		{"Social Science and Management", NameClues{First: "Social", Last: "Management"}, NameKindRole},
		{"1st April 2009 Edition", NameClues{First: "1st", Middle: "April 2009", Last: "Edition"}, NameKindRole},
		// what software fills in when no one is named, and pieces of web addresses
		{"Microsoft account", NameClues{First: "Microsoft", Last: "account"}, NameKindRole},
		{"Windows User", NameClues{First: "Windows", Last: "User"}, NameKindRole},
		{"Valued Customer", NameClues{First: "Valued", Last: "Customer"}, NameKindRole},
		{"Example,com", NameClues{First: "com", Last: "Example"}, NameKindRole},
		{"Jane Doe", NameClues{First: "Jane", Last: "Doe", Emails: []string{"jdoe@example.edu"}}, NameKindPerson},
		{"Microsoft", NameClues{}, NameKindUncertain},
		{"", NameClues{}, NameKindUncertain},
	} {
		if got, why := NameKindOf(tc.raw, tc.clues); got != tc.want {
			t.Errorf("%q %+v: %s %v, want %s", tc.raw, tc.clues, got, why, tc.want)
		}
	}
}

func TestSpellsName(t *testing.T) {
	for _, u := range []string{"jsmith", "JSmith", "john.smith", "smith_j", "smithjohn", "j-smith", "johns"} {
		if !SpellsName(u, "John", "Smith") {
			t.Errorf("%q spells John Smith", u)
		}
	}
	for _, u := range []string{"smith", "john", "jsmith2", "jdoe", "admin", "j+smith"} {
		if SpellsName(u, "John", "Smith") {
			t.Errorf("%q does not spell John Smith", u)
		}
	}
	if SpellsName("o.brien", "Mary", "") {
		t.Error("no family name, no match")
	}
	if !SpellsName("mobrien", "Mary", "O'Brien") {
		t.Error("punctuation in a name is dropped")
	}
	if !SpellsName("élópez", "Élodie", "López") {
		t.Error("an initial is a letter, not a byte")
	}
}

func TestUnreadableNamesAreNoOne(t *testing.T) {
	for _, raw := range []string{"o{\u0085të\u0080âÅ\u008bÆ\u0089Ú", "íx¢nª¸\u0098\u0098+Òbbc", "#$%& 12!"} {
		if kind, _ := NameKindOf(raw, NameClues{}); kind != NameKindRole {
			t.Errorf("%q is %s, want role (no one)", raw, kind)
		}
	}
	if kind, _ := NameKindOf("José Núñez", NameClues{First: "José", Last: "Núñez"}); kind != NameKindPerson {
		t.Errorf("an accented name is %s", kind)
	}
}

func TestParsePersonNameTightComma(t *testing.T) {
	name, ok := ParsePersonName("Doe,Jane")
	if !ok || name.First != "Jane" || name.Last != "Doe" {
		t.Errorf("Doe,Jane parsed as %+v (%v)", name, ok)
	}
	if _, ok := ParsePersonName("Doe"); ok {
		t.Error("a single word parsed as a name")
	}
}

// A lone initial before a surname is the first name's initial, though the
// parser reads "M." as a title (Monsieur); a real title stays a title.
func TestParsePersonNameInitial(t *testing.T) {
	for raw, want := range map[string][2]string{"J Doe": {"J", "Doe"}, "J. Doe": {"J.", "Doe"},
		"M Smith": {"M", "Smith"}, "M. Smith": {"M.", "Smith"}} {
		name, ok := ParsePersonName(raw)
		if !ok || name.First != want[0] || name.Last != want[1] {
			t.Errorf("%q parsed as %+v (%v)", raw, name, ok)
		}
	}
	if name, ok := ParsePersonName("Dr. Jane Doe"); !ok || name.First != "Jane" || name.Full != "Dr. Jane Doe" {
		t.Errorf("Dr. Jane Doe parsed as %+v (%v)", name, ok)
	}
}

func TestGivenNamesAloneAreNoOne(t *testing.T) {
	for _, raw := range []string{"Alice", "alice", "Alice;Bob", "..", "Anon", "Anonymous"} {
		if kind, why := NameKindOf(raw, NameClues{}); kind != NameKindRole {
			t.Errorf("%q is %s %v, want role (no one)", raw, kind, why)
		}
	}
	// a given name with a family name, or with organization evidence, is still weighed
	if kind, _ := NameKindOf("Alice Smith", NameClues{First: "Alice", Last: "Smith"}); kind != NameKindPerson {
		t.Errorf("Alice Smith is %s, want person", kind)
	}
	if kind, _ := NameKindOf("Alice", NameClues{StoredOrg: true}); kind != NameKindOrganization {
		t.Errorf("an organization stored as Alice is %s, want organization", kind)
	}
}

func TestOfficeWordsInOtherLanguagesAreNoOne(t *testing.T) {
	for _, raw := range []string{"DIRECCION", "Dirección", "Secretaría", "Sekretariat", "Secrétariat"} {
		if kind, why := NameKindOf(raw, NameClues{}); kind != NameKindRole {
			t.Errorf("%q is %s %v, want role (an office)", raw, kind, why)
		}
	}
}

func TestSplitJoinedName(t *testing.T) {
	for raw, want := range map[string]string{"JDoe": "J. Doe", "DoeJa": "Doe, Ja", "DoeJ": "Doe, J"} {
		if got, ok := SplitJoinedName(raw); !ok || got != want {
			t.Errorf("%q splits as %q %v, want %q", raw, got, ok, want)
		}
		if _, ok := ParsePersonName(want); !ok {
			t.Errorf("%q, the way %q is written apart, does not parse as a person's name", want, raw)
		}
	}
	for _, raw := range []string{"PowerPoint", "YouTube", "WordPress", "GitHub", "PhD", "iOS", "Doe", "J Doe", "ACME"} {
		if got, ok := SplitJoinedName(raw); ok {
			t.Errorf("%q is not a joined name, split as %q", raw, got)
		}
	}
	kind, why := NameKindOf("JDoe", NameClues{})
	if kind != NameKindUncertain || len(why) == 0 || why[0] != "it reads as the joined name J. Doe" {
		t.Errorf("JDoe is %s %v, want uncertain with how it splits", kind, why)
	}
}
