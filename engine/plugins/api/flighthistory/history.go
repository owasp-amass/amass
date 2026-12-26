// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package flighthistory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/graph"
	amasshttp "github.com/owasp-amass/amass/v5/internal/net/http"
	"github.com/owasp-amass/amass/v5/internal/net/pacer"
)

// maxAnswer bounds an answer, which holds at most 15 flights.
const maxAnswer = 4 << 20

// The answers are read into the fields below and no others. What FlightAware
// says of a flight's route, height, speed and call sign is never read, so it
// can be neither stored nor logged.

// flightsAnswer is one page of an aircraft's past flights.
type flightsAnswer struct {
	Flights []flight `json:"flights"`
	Links   *struct {
		Next string `json:"next"`
	} `json:"links"`
}

// flight is what is read of a flight: whether it landed, when and where.
type flight struct {
	Blocked      bool          `json:"blocked"`
	Cancelled    bool          `json:"cancelled"`
	Diverted     bool          `json:"diverted"`
	PositionOnly bool          `json:"position_only"`
	Off          *time.Time    `json:"actual_off"`
	On           *time.Time    `json:"actual_on"`
	Destination  *airportCodes `json:"destination"`
}

// airportCodes are the codes of a flight's destination. Its "code" field is
// left out on purpose: for a flight without a flight plan it can hold the
// position where tracking ended instead of an airport's code.
type airportCodes struct {
	ICAO string `json:"code_icao"`
	IATA string `json:"code_iata"`
	LID  string `json:"code_lid"`
}

// blockedAnswer says whether an aircraft is hidden at its owner's request.
type blockedAnswer struct {
	Blocked *bool `json:"blocked"`
}

// landing returns when and where the flight landed, or false for one that
// does not count as a landing: a flight that was cancelled, has no landing
// time or does not name an airport.
func (f flight) landing() (time.Time, airportCodes, bool) {
	switch {
	case f.Cancelled, f.PositionOnly, f.On == nil:
		return time.Time{}, airportCodes{}, false
	case f.Diverted:
		// this record names the airport the flight was meant for; the flight
		// has another record, with the airport where it landed
		return time.Time{}, airportCodes{}, false
	case f.Off != nil && f.Off.Equal(*f.On):
		// how FlightAware writes that it does not know how the flight ended
		return time.Time{}, airportCodes{}, false
	case f.Destination == nil || *f.Destination == airportCodes{}:
		return time.Time{}, airportCodes{}, false
	}
	return *f.On, *f.Destination, true
}

// nextCursor returns the cursor of the page after this one, or "" on the last
// page. Only the cursor is taken from the link, so the key is never sent to an
// address that an answer names.
func (a flightsAnswer) nextCursor() (string, error) {
	if a.Links == nil || a.Links.Next == "" {
		return "", nil
	}
	u, err := url.Parse(a.Links.Next)
	if err != nil {
		return "", err
	}
	if c := u.Query().Get("cursor"); c != "" {
		return c, nil
	}
	return "", errors.New("the link to the next page has no cursor")
}

// window is a span of time one request asks for, its end excluded. Both times
// are in UTC, so equal windows are the same key of a map.
type window struct{ start, end time.Time }

// windows returns the spans that hold the flights that can have landed in the
// month. Flights are selected by their scheduled departure, so the spans begin
// before the month and end after it, but never reach into the current month.
func (r historyRules) windows(month, current time.Time) []window {
	start, end := month.AddDate(0, 0, -r.MarginDays), month.AddDate(0, 1, r.MarginDays)
	if end.After(current) {
		end = current
	}

	var out []window
	for start.Before(end) {
		to := start.AddDate(0, 0, r.WindowDays)
		if to.After(end) {
			to = end
		}
		out = append(out, window{start: start, end: to})
		start = to
	}
	return out
}

// stopped is an error after which nothing more is asked about the aircraft in
// this run. After any other error the other months are still asked for.
type stopped struct{ error }

func (s stopped) Unwrap() error { return s.error }

// What FlightAware says of an aircraft that it has no landings of to show. The
// aircraft counts as asked, since asking again would be billed for the same
// answer.
var (
	errHidden  = errors.New("FlightAware does not show the aircraft, at its owner's request")
	errUnknown = errors.New("FlightAware does not know the aircraft")
)

// lookup is what FlightAware is asked about one aircraft.
type lookup struct {
	p            *plugin
	e            *et.Event
	registration string
	key          string
	budget       *budget
	answers      *answers
	requests     int
	logged       slog.Attr
	// airportsFile returns the path of the airports, or "" when they could
	// not be had
	airportsFile func() string
}

// fetch asks for the months and stores each one as soon as all of it was
// answered, and reports whether there is nothing left to ask: every month is
// stored, or FlightAware has none to show.
func (l *lookup) fetch(months []time.Time) bool {
	if len(months) == 0 {
		l.budget.keep(l.registration, nil)
		return true
	}

	l.answers = l.budget.answers(l.registration)
	stored, err := l.fetchMonths(months)
	if errors.Is(err, errHidden) || errors.Is(err, errUnknown) {
		l.answers.over = err
	}
	if stored < len(months) && (l.answers.shown || l.answers.over != nil) {
		l.budget.keep(l.registration, l.answers)
	} else {
		l.budget.keep(l.registration, nil)
	}

	if l.requests > 0 {
		attrs := []any{"registration", l.registration, "requests", l.requests, "months_stored", stored,
			"months_missing", len(months) - stored, l.logged}
		if err != nil {
			attrs = append(attrs, "error", err.Error())
		}
		l.e.Session.Log().Info("FlightAware was asked where an aircraft landed", attrs...)
	}
	if stored > 0 {
		ctx, cancel := context.WithTimeout(l.e.Session.Ctx(), 20*time.Second)
		defer cancel()
		support.AddSource(ctx, l.e.Session, l.e.Entity, l.p.source)
	}
	return stored == len(months) || l.answers.over != nil
}

// fetchMonths returns how many of the months it stored, and why it stopped
// before the last one.
func (l *lookup) fetchMonths(months []time.Time) (int, error) {
	if l.answers.over != nil {
		return 0, l.answers.over
	}
	if !l.answers.shown {
		// the history of a hidden aircraft is empty, which must not be stored
		// as months without a landing
		blocked, err := l.blocked()
		if err != nil {
			return 0, err
		}
		if blocked {
			return 0, errHidden
		}
		l.answers.shown = true
	}

	var stored int
	for _, month := range months {
		landed, err := l.landings(month)
		if err == nil {
			err = l.store(month, landed)
		}
		var stop stopped
		if errors.As(err, &stop) {
			return stored, err
		}
		if err != nil {
			l.e.Session.Log().Info("a month of an aircraft's landings was left for the next run",
				"registration", l.registration, "month", month.Format(monthFormat), "error", err.Error(), l.logged)
			continue
		}
		delete(l.answers.months, month.Format(monthFormat))
		stored++
	}
	return stored, nil
}

// blocked reports whether FlightAware hides the aircraft at its owner's
// request.
func (l *lookup) blocked() (bool, error) {
	var a blockedAnswer
	if err := l.get("/aircraft/"+url.PathEscape(l.registration)+"/blocked", nil, &a); err != nil {
		return false, err
	}
	if a.Blocked == nil {
		return false, errors.New("the answer does not say whether the aircraft is blocked")
	}
	return *a.Blocked, nil
}

// landings returns how often the aircraft landed at each airport in the
// month. It fails when any request for the month does, since a part of a month
// would read as a whole one with fewer landings.
func (l *lookup) landings(month time.Time) (map[airportCodes]int, error) {
	name := month.Format(monthFormat)
	landed := map[airportCodes]int{}
	for _, w := range l.p.rules.windows(month, l.p.currentMonth()) {
		read := l.answers.months[name][w]
		if read == nil || (!read.done && l.p.now().Sub(read.given) > l.p.rules.cursorLife()) {
			// nothing is read yet, or the next page can no longer be asked for
			read = &pages{landed: map[airportCodes]int{}}
		}
		for !read.done {
			if err := l.page(month, w, read); err != nil {
				return nil, err
			}
			l.answers.keep(name, w, read)
		}
		for codes, n := range read.landed {
			landed[codes] += n
		}
	}
	return landed, nil
}

// cursorLife is how long the next page can be asked for.
func (r historyRules) cursorLife() time.Duration { return time.Duration(r.CursorMinutes) * time.Minute }

// page asks for the next page of a window and adds the landings of the month
// to what was read of it. It changes nothing when it fails.
func (l *lookup) page(month time.Time, w window, read *pages) error {
	q := url.Values{
		"ident_type": {"registration"},
		"start":      {w.start.Format(time.RFC3339)},
		"end":        {w.end.Format(time.RFC3339)},
		// each page is billed, so each is a request the limit counts
		"max_pages": {"1"},
	}
	if read.cursor != "" {
		q.Set("cursor", read.cursor)
	}
	var a flightsAnswer
	if err := l.get("/history/flights/"+url.PathEscape(l.registration), q, &a); err != nil {
		return err
	}
	if a.Flights == nil {
		return errors.New("the answer holds no list of flights")
	}
	if slices.ContainsFunc(a.Flights, func(f flight) bool { return f.Blocked }) {
		// what is hidden cannot be counted, and the rest would read as all
		return stopped{errHidden}
	}
	cursor, err := a.nextCursor()
	if err != nil {
		return err
	}
	if cursor != "" && cursor == read.cursor {
		return errors.New("the next page is the same page")
	}

	next := month.AddDate(0, 1, 0)
	for _, f := range a.Flights {
		if at, codes, ok := f.landing(); ok && !at.Before(month) && at.Before(next) {
			read.landed[codes]++
		}
	}
	read.done, read.cursor, read.given = cursor == "", cursor, l.p.now()
	return nil
}

// take counts a request before it is made, and reports whether it may be made.
func (l *lookup) take() bool {
	b := l.budget
	b.mu.Lock()
	spent := b.requests >= l.p.rules.MaxRequests
	ok := !b.closed && !spent
	if ok {
		b.requests++
		l.requests++
	}
	b.mu.Unlock()

	if spent && b.close() {
		l.e.Session.Log().Warn("the session's limit of requests to FlightAware is reached: the months still "+
			"missing are left for the next run", "limit", l.p.rules.MaxRequests, l.logged)
	}
	return ok
}

// giveBack takes back a counted request that was never sent.
func (l *lookup) giveBack() {
	l.budget.mu.Lock()
	defer l.budget.mu.Unlock()
	l.budget.requests--
	l.requests--
}

// get makes one request and reads its answer into out.
func (l *lookup) get(path string, q url.Values, out any) error {
	sess := l.e.Session
	if err := support.WaitLimit(sess.Ctx(), l.p.rlimit); err != nil {
		return stopped{err}
	}
	if !l.take() {
		return stopped{errors.New("no more requests are made in this session")}
	}
	sess.NetSem().Acquire()
	defer sess.NetSem().Release()

	ctx, cancel := context.WithTimeout(sess.Ctx(), time.Minute)
	defer cancel()

	u := l.p.rules.APIURL + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	resp, err := amasshttp.RequestWebPage(ctx, sess.Clients().General, &amasshttp.Request{
		URL:      u,
		Header:   amasshttp.Header{"x-apikey": {l.key}},
		MaxBytes: maxAnswer,
	})
	if err != nil {
		var off *pacer.PutOff
		if errors.As(err, &off) {
			// not sent; the engine calls the handler again when the source
			// can be asked
			l.giveBack()
			return stopped{err}
		}
		return err
	}

	switch code := resp.StatusCode; {
	case code == http.StatusOK:
		if json.Unmarshal([]byte(resp.Body), out) != nil {
			// the decoder's error quotes the answer, which has a flight's
			// times, and errors are logged
			return errors.New("the answer is not in the form expected")
		}
		return nil
	case code == http.StatusUnauthorized, code == http.StatusPaymentRequired, code == http.StatusForbidden:
		err := statusError(resp)
		if l.budget.close() {
			sess.Log().Warn("FlightAware refused the key, so it is asked nothing more in this session; historical "+
				"flights need the Standard or Premium tier", "error", err.Error(), l.logged)
		}
		return stopped{err}
	case code == http.StatusNotFound:
		return stopped{errUnknown}
	case code >= 400 && code < 500:
		// a 429 asks for no more for now, and the clients' pacer spaces the
		// requests for the next aircraft; any other of these is billed, and
		// would be the answer for the other months too
		return stopped{statusError(resp)}
	default:
		return statusError(resp)
	}
}

// statusError is the error for an answer that is not a 200, with what
// FlightAware says of it.
func statusError(resp *amasshttp.Response) error {
	var a struct {
		Detail string `json:"detail"`
	}
	if json.Unmarshal([]byte(resp.Body), &a) == nil && a.Detail != "" {
		return fmt.Errorf("status %d: %s", resp.StatusCode, a.Detail)
	}
	return fmt.Errorf("status %d", resp.StatusCode)
}

// store records the month on the registration.
func (l *lookup) store(month time.Time, landed map[airportCodes]int) error {
	value, err := graph.EncodeProperty(graph.VisitMonth{Month: month.Format(monthFormat),
		Airports: l.visits(landed), Source: l.p.name})
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(l.e.Session.Ctx(), 20*time.Second)
	defer cancel()
	if support.AddProperty(ctx, l.e.Session, l.e.Entity, graph.VisitsProperty, value, l.p.source) == "" {
		return errors.New("the month could not be stored")
	}
	return nil
}
