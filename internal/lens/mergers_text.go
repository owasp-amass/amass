// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"cmp"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/owasp-amass/amass/v5/internal/graph"
)

// mergersWidth is the widest line of the report's text.
const mergersWidth = 100

// wrapped writes text in lines of up to mergersWidth, the first starting
// with first and the others with rest.
func wrapped(b *strings.Builder, first, rest, text string) {
	line, begun := first, false
	for _, word := range strings.Fields(text) {
		if begun && utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) > mergersWidth {
			b.WriteString(line + "\n")
			line, begun = rest, false
		}
		if begun {
			line += " "
		}
		line += word
		begun = true
	}
	b.WriteString(line + "\n")
}

// label names an airport: its code, name and city.
func (a AirportLandings) label() string {
	parts := []string{a.Code}
	for _, p := range []string{a.Name, a.City} {
		if p != "" {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, ", ")
}

// counts is an airport with its landings as plain counts.
func (a AirportLandings) counts() string {
	return a.label() + ": " + counted(a.Landings, "landing", "landings") + " by " +
		counted(len(a.Aircraft), "aircraft", "aircraft") + " in " + counted(len(a.Months), "month", "months")
}

// Text implements Report.
func (r MergersReport) Text() string {
	rules := loadMergersRules()
	var b strings.Builder
	subject := graph.AssetLabel(r.Root)
	if len(r.Owners) > 0 {
		subject += " and " + strings.Join(r.Owners, ", ")
	}
	wrapped(&b, "", "", fmt.Sprintf("Aircraft, visits and merger filings of %s: %s, %s, %s worth a look (%s).", subject,
		counted(len(r.Aircraft), "aircraft", "aircraft"), counted(len(r.Filings), "filing", "filings"),
		counted(len(r.Visits), "visit", "visits"), counted(r.Reads, "read", "reads")))

	r.aircraftText(&b, rules)
	r.filingsText(&b, rules)
	// the notes are there when any landing record is
	if len(r.Notes) > 0 {
		r.visitsText(&b, rules)
		b.WriteString("\nBefore reading anything into a visit:\n")
		for _, n := range r.Notes {
			wrapped(&b, "  - ", "    ", n)
		}
	}
	b.WriteString("\n")
	wrapped(&b, "", "", "These are stored records, not a live feed."+r.partialNote())
	return b.String()
}

// aircraftText lists the aircraft, or says what would find them.
func (r MergersReport) aircraftText(b *strings.Builder, rules mergersRules) {
	b.WriteString("\n")
	switch {
	case len(r.Aircraft)+r.LeftOut == 0:
		wrapped(b, "", "", "No aircraft is stored. Two sources, both off by default, store them: turn on "+
			rules.AircraftSource+" for the aircraft registered to it, and "+rules.VisitsSource+
			" for the airports they land at.")
		return
	case len(r.Aircraft) == 0:
		b.WriteString("No aircraft is registered to it by the last registry record.\n")
	default:
		b.WriteString("Aircraft:\n")
	}
	for i, a := range r.Aircraft {
		if i == rules.TextRows {
			fmt.Fprintf(b, "  and %d more\n", len(r.Aircraft)-i)
			break
		}
		text := cmp.Or(a.Model, "model not stored") + ", registered to " + a.Registrant
		if a.Since != "" {
			text += " since " + a.Since
		}
		wrapped(b, "  "+a.Registration+": ", "    ", text+"; "+a.monthsText(r.Recent[len(r.Recent)-1]))
	}
	if r.LeftOut > 0 {
		wrapped(b, "", "", "Left out: "+counted(r.LeftOut, "other aircraft", "other aircraft")+", stored for it but not "+
			"registered to it by the last registry record, or without such a record.")
	}
	if r.formerOwners() {
		wrapped(b, "", "", "The months up to the one an aircraft was registered to it in are not counted: they may hold "+
			"another company's landings.")
	}

	switch {
	case len(r.Aircraft) == 0 || len(r.Notes) > 0:
	case r.formerOwners():
		b.WriteString("\nNo month of landings counts yet, so there is nothing to compare.\n")
	default:
		b.WriteString("\n")
		wrapped(b, "", "", "No landing is stored for them. The source of landings is off by default: turn on "+
			rules.VisitsSource+". It has none of an aircraft that is hidden on request.")
	}
}

// monthsText says how many months of an aircraft's landings count, and of how
// many when some up to the last closed one are missing.
func (a StoredAircraft) monthsText(last string) string {
	one, many := "month", "months"
	if a.NotCounted > 0 {
		one, many = "later month", "later months"
	}
	if a.Months == 0 {
		return "no " + one + " of landings stored"
	}
	span := a.First
	if a.First != last {
		span += " to " + last
	}
	if all := monthsFrom(a.First, last) + 1; a.Months < all {
		return fmt.Sprintf("%d of the %s stored, %s", a.Months, counted(all, one, many), span)
	}
	return counted(a.Months, one, many) + " stored, " + span
}

// filingsText lists the merger filings, the latest first. The SEC lists what a
// company filed and what others filed about it together.
func (r MergersReport) filingsText(b *strings.Builder, rules mergersRules) {
	b.WriteString("\n")
	if len(r.Filings) == 0 {
		b.WriteString("No merger filing is stored. They are looked for by the company's name in the SEC's list of filers.\n")
		return
	}

	b.WriteString("Merger filings by it or about it, the latest first:\n")
	said := map[string]bool{}
	for i, f := range r.Filings {
		if i == rules.TextRows {
			fmt.Fprintf(b, "  and %d more\n", len(r.Filings)-i)
			break
		}
		text := f.Form
		if f.Company != graph.AssetLabel(r.Root) {
			text += " (" + f.Company + ")"
		}
		// one deal can bring many filings of a form: what it is for is said once
		if f.About != "" && !said[f.Form] {
			text += ": " + f.About
			said[f.Form] = true
		}
		wrapped(b, "  "+f.Date+" ", "    ", text)
		if f.URL != "" {
			b.WriteString("    " + f.URL + "\n")
		}
	}
}

// visitsText says where the aircraft landed: what is worth a look and the
// regular airports, or the plain counts when no aircraft has enough history.
func (r MergersReport) visitsText(b *strings.Builder, rules mergersRules) {
	b.WriteString("\n")
	if len(r.NoRecord) > 0 {
		wrapped(b, "", "", "No landing record of "+strings.Join(r.NoRecord, " or ")+
			" counts, so a visit then would not show here.")
		b.WriteString("\n")
	}
	few := fmt.Sprintf("fewer than %d months that count before %s", rules.MinHistoryMonths, r.Recent[0])
	if r.TooShort {
		wrapped(b, "", "", "Too little history to call an airport new: every aircraft has "+few+
			". No visit is called worth a look. Every landing counted:")
		if len(r.Landings) == 0 {
			b.WriteString("  none\n")
		}
		airportsText(b, r.Landings, rules.TextRows)
		return
	}

	who := "none of its aircraft"
	if r.Compared < len(r.Aircraft) {
		who = "none of the aircraft compared"
		wrapped(b, "", "", fmt.Sprintf("Compared with earlier months: %d of %d aircraft. The rest have %s, so an airport "+
			"that is new here may be one they often land at.", r.Compared, len(r.Aircraft), few))
		b.WriteString("\n")
	}
	recent := strings.Join(r.Recent, " or ")
	if len(r.Visits) == 0 {
		wrapped(b, "", "", "No visit is worth a look: "+who+" has a landing counted in "+recent+
			" at an airport with none before that is away from its known addresses.")
	} else {
		wrapped(b, "", "", "Visits worth a look, at airports with a landing counted in "+recent+" and none before:")
	}
	for _, v := range r.Visits {
		wrapped(b, "  ", "    ", v.label()+" ("+strings.Join(v.Aircraft, ", ")+"; "+strings.Join(v.Months, ", ")+")")
		for _, reason := range v.Reasons {
			wrapped(b, "    - ", "      ", reason)
		}
	}
	if r.NearOwn > 0 {
		wrapped(b, "", "", fmt.Sprintf("Set aside: %s with no earlier landing counted, within %g km of one of its addresses.",
			counted(r.NearOwn, "airport", "airports"), rules.NearKm))
	}
	if r.NotJudged > 0 {
		wrapped(b, "", "", "Not judged: "+counted(r.NotJudged, "airport", "airports")+
			" with no earlier landing counted, where only aircraft with too little history landed.")
	}

	if len(r.Regular) > 0 {
		b.WriteString("\nRegular airports, the most visited first:\n")
		airportsText(b, r.Regular, rules.TextRows)
	}
}

// airportsText lists airports with their landings as plain counts.
func airportsText(b *strings.Builder, airports []AirportLandings, most int) {
	for i, a := range airports {
		if i == most {
			fmt.Fprintf(b, "  and %d more\n", len(airports)-i)
			break
		}
		wrapped(b, "  ", "    ", a.counts())
	}
}

// Facts implements Report. A company an airport points to is in none of
// them: it is no finding about the subject.
func (r MergersReport) Facts() []string {
	var out []string
	for _, a := range r.Aircraft {
		out = append(out, "aircraft "+a.Registration)
	}
	for _, f := range r.Filings {
		out = append(out, "merger filing "+f.Form+" "+f.Date)
	}
	for _, v := range r.Visits {
		out = append(out, "new airport "+v.Code)
	}
	return out
}
