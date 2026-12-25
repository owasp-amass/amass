// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// LensVisits asks for leads to a possible merger, which would change an
// organization's attack surface: its aircraft, the airports they newly landed
// at and its merger filings. Each is a stored record for a person to look
// into. The company an airport points to is a guess about the airport: it is
// never an asset, an owned organization or a thing to scan, so it is in no
// fact, and nothing is written.
const LensVisits = "visits"

var visitsLens = SubjectLens{
	Name:        LensVisits,
	Command:     "visits",
	Description: "Leads to a possible merger: its aircraft, the airports they newly landed at, and its merger filings",
	Examples: []string{"Are there signs that <organization> may buy a company?",
		"Where have <organization>'s aircraft landed lately?",
		"What merger filings does <organization> have?"},
	Find: func(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
		opts Options) (Report, error) {
		return FindVisits(ctx, g, schema, root, opts.Limits)
	},
}

// StoredAircraft is an aircraft registered to the subject now, by the last
// registry record of it.
type StoredAircraft struct {
	// ID is the registration's Identifier asset.
	ID           string `json:"id"`
	Registration string `json:"registration"`
	Model        string `json:"model,omitempty"`
	Registrant   string `json:"registrant,omitempty"`
	// Since is when it was registered to the subject, when the registry says.
	Since string `json:"since,omitempty"`
	// Months is how many months of its landings count, from First to Last
	// ("2026-10"), and Earlier how many of them are before the recent ones.
	Months  int    `json:"months"`
	Earlier int    `json:"earlier_months"`
	First   string `json:"first,omitempty"`
	Last    string `json:"last,omitempty"`
	// NotCounted is how many stored months are left out as those up to the
	// one Since is in: the aircraft may have flown for a former owner then.
	NotCounted int `json:"months_not_counted,omitempty"`
}

// StoredFiling is a merger filing and the organization it is stored for.
type StoredFiling struct {
	graph.MergerFiling
	Company string `json:"company"`
}

// AirportLandings are the landings of the subject's aircraft at an airport,
// all of them together.
type AirportLandings struct {
	Code     string   `json:"code"`
	Name     string   `json:"name,omitempty"`
	City     string   `json:"city,omitempty"`
	Landings int      `json:"landings"`
	Aircraft []string `json:"aircraft"` // registrations
	Months   []string `json:"months"`
	at       position
}

// AirportVisit is an airport worth a look: landed at in the recent months
// and in none of the earlier ones that count, by an aircraft with enough of
// those to tell.
type AirportVisit struct {
	AirportLandings
	// PointsTo is the one large company the airport points to, if any. It is
	// not part of the subject, and is empty when it is the subject itself.
	PointsTo string `json:"points_to,omitempty"`
	// Reasons say in plain words why the visit is listed.
	Reasons []string `json:"reasons"`
}

// VisitsReport is the result of the visits lens.
type VisitsReport struct {
	lensBase
	Aircraft []StoredAircraft `json:"aircraft"`
	// LeftOut is how many other aircraft are stored for the subject that the
	// last registry record does not give to it, or that have none.
	LeftOut int            `json:"aircraft_left_out,omitempty"`
	Filings []StoredFiling `json:"filings"`
	// Recent are the months a visit is recent in, and NoRecord those of them
	// no aircraft has a month of landings that counts for.
	Recent   []string `json:"recent_months"`
	NoRecord []string `json:"recent_without_record,omitempty"`
	// Compared is how many aircraft have enough earlier months to tell an
	// airport that is new to them. TooShort is set when none has: Landings
	// then has every airport, and Visits and Regular are empty.
	Compared int               `json:"aircraft_compared"`
	TooShort bool              `json:"history_too_short,omitempty"`
	Visits   []AirportVisit    `json:"visits,omitempty"`
	Regular  []AirportLandings `json:"regular,omitempty"`
	Landings []AirportLandings `json:"landings,omitempty"`
	// NearOwn is how many airports with no earlier landing were set aside as
	// near one of the subject's own places, and NotJudged how many others only
	// aircraft that are not compared landed at.
	NearOwn   int `json:"near_own_places,omitempty"`
	NotJudged int `json:"airports_not_judged,omitempty"`
	// Notes go with every report that has landings, and TurnOn are the
	// sources that would store what is missing.
	Notes  []string `json:"notes,omitempty"`
	TurnOn []string `json:"turn_on,omitempty"`
}

var visitsJSON = semantics.File("visits.json")

type visitsRules struct {
	License          string   `json:"_license"`
	About            string   `json:"_about"`
	RecentMonths     int      `json:"recent_months"`
	MinHistoryMonths int      `json:"min_history_months"`
	NearKm           float64  `json:"near_km"`
	RegularAirports  int      `json:"regular_airports"`
	TextRows         int      `json:"text_rows"`
	CIKType          string   `json:"cik_id_type"`
	AircraftSource   string   `json:"aircraft_source"`
	VisitsSource     string   `json:"visits_source"`
	Notes            []string `json:"notes"`
}

var loadVisitsRules = sync.OnceValue(func() visitsRules {
	var r visitsRules
	if err := graph.DecodeStrict(visitsJSON, &r); err != nil {
		panic("visits.json: " + err.Error())
	}
	if r.RecentMonths < 1 || r.MinHistoryMonths < 1 || r.NearKm <= 0 || r.RegularAirports < 1 || r.TextRows < 1 {
		panic("visits.json: recent_months, min_history_months, near_km, regular_airports and text_rows must be positive")
	}
	if r.CIKType == "" || r.AircraftSource == "" || r.VisitsSource == "" || len(r.Notes) == 0 {
		panic("visits.json: cik_id_type, aircraft_source, visits_source and notes are required")
	}

	return r
})

// visitsNow is the clock that says which months are closed; tests replace
// it.
var visitsNow = time.Now

// monthLayout is how a stored month is written.
const monthLayout = "2006-01"

// closedMonths are the last n months that are over, the earliest first.
func closedMonths(now time.Time, n int) []string {
	now = now.UTC()
	first := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	out := make([]string, 0, n)
	for i := n; i > 0; i-- {
		out = append(out, first.AddDate(0, -i, 0).Format(monthLayout))
	}
	return out
}

// landingTally counts landings by airport code.
type landingTally map[string]*AirportLandings

func (t landingTally) add(registration, month string, v graph.AirportVisits) {
	code := strings.ToUpper(strings.TrimSpace(v.Code))
	if code == "" || v.Arrivals < 1 {
		return
	}
	a := t[code]
	if a == nil {
		a = &AirportLandings{Code: code}
		t[code] = a
	}
	a.Name, a.City = cmp.Or(a.Name, v.Name), cmp.Or(a.City, v.City)
	a.at = cmp.Or(a.at, position{v.Lat, v.Lon})
	a.Landings += v.Arrivals
	graph.AddUnique(&a.Aircraft, registration)
	graph.AddUnique(&a.Months, month)
}

// list is the airports, the most visited first.
func (t landingTally) list() []AirportLandings {
	out := make([]AirportLandings, 0, len(t))
	for _, a := range t {
		slices.Sort(a.Aircraft)
		slices.Sort(a.Months)
		out = append(out, *a)
	}
	slices.SortFunc(out, func(a, b AirportLandings) int {
		return cmp.Or(cmp.Compare(b.Landings, a.Landings), cmp.Compare(a.Code, b.Code))
	})
	return out
}

// monthsFrom is how many months there are from first up to and without end.
func monthsFrom(first, end string) int {
	a, errA := time.Parse(monthLayout, first)
	b, errB := time.Parse(monthLayout, end)
	if errA != nil || errB != nil {
		return 0
	}
	return 12*(b.Year()-a.Year()) + int(b.Month()) - int(a.Month())
}

// landingRecord is the landings that count, of all the subject's aircraft
// together.
type landingRecord struct {
	recent []string // the recent months
	// all, earlier and lately are the landings of every closed month, of
	// those before the recent ones and of the recent ones.
	all, earlier, lately landingTally
	// months are those that count for any aircraft.
	months map[string]bool
}

// add counts a month of an aircraft that is over and began after the
// aircraft was registered to the subject.
func (l *landingRecord) add(a *StoredAircraft, m graph.VisitMonth) {
	if _, err := time.Parse(monthLayout, m.Month); err != nil || m.Month > l.recent[len(l.recent)-1] {
		return
	}
	if a.Since != "" && m.Month <= a.Since[:len(monthLayout)] {
		a.NotCounted++
		return
	}

	a.Months++
	a.First, a.Last = cmp.Or(a.First, m.Month), m.Month
	part := l.lately
	if m.Month < l.recent[0] {
		a.Earlier++
		part = l.earlier
	}
	l.months[m.Month] = true
	for _, v := range m.Airports {
		l.all.add(a.Registration, m.Month, v)
		part.add(a.Registration, m.Month, v)
	}
}

// FindVisits lists the aircraft registered to a domain's organizations or to
// an organization, the airports they landed at lately and not before, and
// the merger filings of its SEC identifiers. It reads only.
func FindVisits(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits LensLimits) (VisitsReport, error) {
	g = graph.Cached(g)
	rules := loadVisitsRules()
	out := VisitsReport{Recent: closedMonths(visitsNow(), rules.RecentMonths)}
	s, err := newOwnerScope(ctx, g, schema, root, limits, LensVisits)
	if err != nil {
		return out, err
	}

	subjects := append([]graph.Asset(nil), s.owners...)
	if root.Type == "Organization" {
		subjects = append(subjects, root)
	}

	l := landingRecord{recent: out.Recent, all: landingTally{}, earlier: landingTally{}, lately: landingTally{},
		months: map[string]bool{}}
	var places []position
	var names []string
	held, seen := map[string]bool{}, map[string]bool{}
	for _, org := range subjects {
		if s.spent() {
			break
		}
		ids, err := s.forwardOfType(org, "Identifier")
		if err != nil {
			return out, err
		}
		known := subjectNames(org, ids)
		names = append(names, known...)
		for _, id := range ids {
			if s.spent() {
				break
			}
			switch graph.ContentString(id, "id_type") {
			case graph.AircraftIdentifier:
				// one sold by an owner of the domain to another hangs off both
				if held[id.ID] {
					continue
				}
				if held[id.ID], err = s.readAircraft(id, known, &out, &l); err != nil {
					return out, err
				}
			case rules.CIKType:
				if seen[id.ID] {
					continue
				}
				seen[id.ID] = true
				if err := s.readFilings(id, org, &out); err != nil {
					return out, err
				}
			}
		}

		own, err := s.ownPlaces(org)
		if err != nil {
			return out, err
		}
		places = append(places, own...)
	}

	out.LeftOut = len(held) - len(out.Aircraft)
	slices.SortFunc(out.Aircraft, func(a, b StoredAircraft) int { return cmp.Compare(a.Registration, b.Registration) })
	slices.SortStableFunc(out.Filings, func(a, b StoredFiling) int { return cmp.Compare(b.Date, a.Date) })
	out.judge(l, names, places, rules)
	out.lensBase = s.base()
	return out, nil
}

// subjectNames are the names an organization is stored under: its name, its
// legal name and those among its identifiers.
func subjectNames(org graph.Asset, ids []graph.Asset) []string {
	out := []string{graph.ContentString(org, "name"), graph.ContentString(org, "legal_name")}
	for _, id := range ids {
		if slices.Contains(nameIdentifiers, strings.ToLower(graph.ContentString(id, "id_type"))) {
			out = append(out, graph.ContentString(id, "id"))
		}
	}
	return slices.DeleteFunc(out, func(n string) bool { return n == "" })
}

// readAircraft adds an aircraft and its landings, and reports true, when it is
// registered to the organization with the names. One it sold stays stored for
// it, and where that lands says nothing of it.
func (s *scope) readAircraft(id graph.Asset, names []string, out *VisitsReport, l *landingRecord) (bool, error) {
	s.report.Reads++
	info, held, err := graph.AircraftOf(s.w.ctx, s.w.graph, id.ID, func(registrant string) bool {
		key := semantics.OrgNameKey(registrant)
		return key != "" && slices.ContainsFunc(names, func(n string) bool { return semantics.OrgNameKey(n) == key })
	})
	if err != nil || !held {
		return false, err
	}
	months, err := graph.VisitMonths(s.w.ctx, s.w.graph, id.ID)
	if err != nil {
		return false, err
	}

	a := StoredAircraft{ID: id.ID, Registration: cmp.Or(graph.ContentString(id, "id"), info.Registration),
		Model: info.Model, Registrant: info.Registrant}
	if _, err := time.Parse(time.DateOnly, info.Since); err == nil {
		a.Since = info.Since
	}
	for _, m := range months {
		l.add(&a, m)
	}
	out.Aircraft = append(out.Aircraft, a)
	return true, nil
}

// readFilings adds the merger filings stored on an SEC identifier. A filing
// two companies are part of is stored on both, and listed once.
func (s *scope) readFilings(id, org graph.Asset, out *VisitsReport) error {
	s.report.Reads++
	filings, err := graph.MergerFilings(s.w.ctx, s.w.graph, id.ID)
	if err != nil {
		return err
	}
	for _, f := range filings {
		if f.Accession != "" && slices.ContainsFunc(out.Filings, func(x StoredFiling) bool {
			return x.Accession == f.Accession
		}) {
			continue
		}
		out.Filings = append(out.Filings, StoredFiling{MergerFiling: f, Company: graph.AssetLabel(org)})
	}
	return nil
}

// placePositions bounds the positions read of one address.
const placePositions = 20

// ownPlaces are the positions stored for an organization's own places: its
// headquarters and its own addresses.
func (s *scope) ownPlaces(org graph.Asset) ([]position, error) {
	points, err := s.forwardOfType(org, "GeoLocation")
	if err != nil {
		return nil, err
	}
	addresses, err := s.forwardOfType(org, "StreetAddress")
	if err != nil {
		return nil, err
	}
	for _, a := range addresses {
		if s.spent() {
			break
		}
		// only its position is read: many parties can share an address
		s.report.Reads++
		edges, _, err := s.w.bounded.EdgesLimited(s.w.ctx, a.ID, "out", "geolocation", time.Time{}, placePositions)
		if err != nil {
			return nil, err
		}
		for _, e := range edges {
			p, err := s.w.asset(e.ToID)
			if err != nil {
				return nil, err
			}
			points = append(points, p)
		}
	}

	var out []position
	for _, p := range points {
		if at := (position{contentFloat(p, "latitude"), contentFloat(p, "longitude")}); at.known() {
			out = append(out, at)
		}
	}
	return out, nil
}

// position is a latitude and longitude in degrees; both are 0 when it is not
// known.
type position struct{ lat, lon float64 }

func (p position) known() bool { return p != position{} }

// km is the distance to another position in a straight line, in kilometers
// (the haversine formula, on a sphere of the Earth's mean radius).
func (p position) km(q position) float64 {
	const radius = 6371.0
	rad := func(d float64) float64 { return d * math.Pi / 180 }
	dlat, dlon := math.Sin(rad(q.lat-p.lat)/2), math.Sin(rad(q.lon-p.lon)/2)
	return 2 * radius * math.Asin(math.Sqrt(dlat*dlat+math.Cos(rad(p.lat))*math.Cos(rad(q.lat))*dlon*dlon))
}

// judge says which of the landings are worth a look, or lists them all when
// no aircraft has enough history to tell.
func (r *VisitsReport) judge(l landingRecord, names []string, places []position, rules visitsRules) {
	if len(l.months) == 0 {
		switch {
		case len(r.Aircraft)+r.LeftOut == 0:
			r.TurnOn = []string{rules.AircraftSource, rules.VisitsSource}
		case len(r.Aircraft) > 0 && !r.formerOwners():
			r.TurnOn = []string{rules.VisitsSource}
		}
		return
	}

	r.Notes = rules.Notes
	for _, m := range r.Recent {
		if !l.months[m] {
			r.NoRecord = append(r.NoRecord, m)
		}
	}
	fleet := map[string]StoredAircraft{}
	compared := func(registration string) bool { return fleet[registration].Earlier >= rules.MinHistoryMonths }
	for _, a := range r.Aircraft {
		fleet[a.Registration] = a
		if compared(a.Registration) {
			r.Compared++
		}
	}
	if r.TooShort = r.Compared == 0; r.TooShort {
		r.Landings = l.all.list()
		return
	}

	for _, a := range l.lately.list() {
		switch {
		case l.earlier[a.Code] != nil: // not new, whichever of its aircraft landed there
		case a.at.known() && slices.ContainsFunc(places, func(p position) bool { return p.km(a.at) <= rules.NearKm }):
			r.NearOwn++
		case !slices.ContainsFunc(a.Aircraft, compared):
			// an aircraft just bought, or just looked up, brings its old habits
			r.NotJudged++
		default:
			r.Visits = append(r.Visits, r.visit(a, fleet, compared, names))
		}
	}
	slices.SortFunc(r.Visits, visitOrder)

	for _, a := range l.all.list() {
		if l.earlier[a.Code] != nil && len(r.Regular) < rules.RegularAirports {
			r.Regular = append(r.Regular, a)
		}
	}
}

// formerOwners reports whether any stored month was not counted as one that
// may be a former owner's.
func (r *VisitsReport) formerOwners() bool {
	return slices.ContainsFunc(r.Aircraft, func(a StoredAircraft) bool { return a.NotCounted > 0 })
}

// visit says why landings at a new airport are worth a look. The months it
// states are each aircraft's own: one that was looked up later than another,
// or whose months have a gap, was seen for less time.
func (r *VisitsReport) visit(a AirportLandings, fleet map[string]StoredAircraft, compared func(string) bool,
	names []string) AirportVisit {
	var seen, short []string
	for _, reg := range a.Aircraft {
		earlier := fleet[reg].Earlier
		switch last := monthsFrom(fleet[reg].First, r.Recent[0]); {
		case !compared(reg):
			short = append(short, reg+" ("+counted(earlier, "earlier month", "earlier months")+")")
		case earlier < last:
			seen = append(seen, fmt.Sprintf("%d of the last %d for %s", earlier, last, reg))
		default:
			seen = append(seen, fmt.Sprintf("%d for %s", earlier, reg))
		}
	}

	v := AirportVisit{AirportLandings: a, Reasons: []string{
		"no landing there in the earlier months counted: " + strings.Join(seen, ", "),
	}}
	if len(short) > 0 {
		v.Reasons = append(v.Reasons, "too little history to say the same of "+strings.Join(short, ", "))
	}
	v.Reasons = append(v.Reasons, counted(a.Landings, "landing", "landings")+" by "+
		counted(len(a.Aircraft), "aircraft", "aircraft"))
	if c, ok := semantics.CompanyAtAirport(a.Code); ok {
		if slices.ContainsFunc(names, c.Named) {
			v.Reasons = append(v.Reasons, "the airport points to the subject itself")
		} else {
			v.PointsTo = c.Company
			v.Reasons = append(v.Reasons, "the airport points to one large company: "+c.Company)
		}
	}
	return v
}

// visitOrder is the order the visits worth a look are read in: those at an
// airport that points to one company first, and within them, as within the
// rest, the most landings first, then the most months, then the airport's
// code. So repeated visits to an airport that points to one company lead. It
// is an order to read them in, not a score.
func visitOrder(a, b AirportVisit) int {
	none := func(v AirportVisit) int {
		if v.PointsTo == "" {
			return 1
		}
		return 0
	}
	return cmp.Or(cmp.Compare(none(a), none(b)), cmp.Compare(b.Landings, a.Landings),
		cmp.Compare(len(b.Months), len(a.Months)), cmp.Compare(a.Code, b.Code))
}

// counted is a number with what it counts.
func counted(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// visitsWidth is the widest line of the report's text.
const visitsWidth = 100

// wrapped writes text in lines of up to visitsWidth, the first starting
// with first and the others with rest.
func wrapped(b *strings.Builder, first, rest, text string) {
	line, begun := first, false
	for _, word := range strings.Fields(text) {
		if begun && utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) > visitsWidth {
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
func (r VisitsReport) Text() string {
	rules := loadVisitsRules()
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
func (r VisitsReport) aircraftText(b *strings.Builder, rules visitsRules) {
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
			"a former owner's landings.")
	}

	switch {
	case len(r.Aircraft) == 0 || len(r.Notes) > 0:
	case r.formerOwners():
		b.WriteString("\nNo month of landings counts yet, so there is nothing to compare.\n")
	default:
		b.WriteString("\n")
		wrapped(b, "", "", "No landing is stored for them. The source of landings is off by default: turn on "+
			rules.VisitsSource+". It has none of an aircraft hidden at its owner's request.")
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
func (r VisitsReport) filingsText(b *strings.Builder, rules visitsRules) {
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
func (r VisitsReport) visitsText(b *strings.Builder, rules visitsRules) {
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
			" at an airport with none before that is away from its own places.")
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
		wrapped(b, "", "", fmt.Sprintf("Set aside: %s with no earlier landing counted, within %g km of a place of its own.",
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
func (r VisitsReport) Facts() []string {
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
