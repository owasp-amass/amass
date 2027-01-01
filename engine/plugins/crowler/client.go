// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crowler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The CROWler's General API, as its integration contract for Amass gives it
// (github.com/pzaino/thecrowler-amass-integration): a site is handed over as
// a Source, its crawl is followed by the Source's status, the pages it read
// are fetched a page of results at a time, and what it kept of each page
// (the page as the browser built it, the answers the browser got) is read
// from the Source's web objects. Adding and removing a Source and reading
// its pages need a bearer token, which an account's name and password are
// exchanged for.
const (
	pathReady  = "/v1/ready"
	pathLogin  = "/v1/auth/login"
	pathAdd    = "/v1/source/add"
	pathStatus = "/v1/source/status"
	// every Source whose URL holds what is asked by
	pathStatuses = "/v1/source/statuses/filter"
	pathRemove   = "/v1/source/remove"
	pathPages    = "/v1/console/source/pages"
	pathObjects  = "/v1/search/webobjects_by_source"
)

// pagesLimit is how many pages one request for a Source's pages asks for,
// the most the API gives.
const pagesLimit = 500

// The API gives 10 rows of a list that is asked for without a number, and any
// number that is asked for. rowsLimit is how many statuses one request asks
// for: as many as Sources of one domain are likely to be, so that a round is
// one request and one moment's view. A var for the tests.
var rowsLimit = 5000

// errOldCROWler is a CROWler that keeps its browser's own error page as a
// site's, takes a removal by GET alone, or does not say whether there is more
// of a list.
var errOldCROWler = errors.New("the CROWler is older than version 2.3.4, the first that Amass can use")

// maxAnswer bounds how much of an answer that is read whole is read, and
// callTimeout how long one may take.
const (
	maxAnswer   = 32 << 20
	callTimeout = 45 * time.Second
)

// createdBy marks, in a Source's own configuration, the Sources Amass
// added, so that it removes no other.
const createdBy = "owasp-amass"

// The states of a Source the API reports. Any other state is a crawl still
// to come or under way.
var (
	// a Source in a queued state waits its turn in the CROWler's own queue
	queuedStates = []string{"new", "pending"}
	doneStates   = []string{"completed"}
	failedStates = []string{"error", "failed", "cancelled", "canceled", "exhausted", "disabled"}
)

// pollEvery is how often the Sources waited for are asked after. A var for
// the tests.
var pollEvery = 15 * time.Second

// errStatus is an answer with a status the request did not expect.
type errStatus struct {
	Status int
	Body   string
}

func (e *errStatus) Error() string {
	if e.Body == "" {
		return "status " + strconv.Itoa(e.Status)
	}
	return "status " + strconv.Itoa(e.Status) + ": " + e.Body
}

// Client asks one CROWler's General API as one account.
type Client struct {
	base string
	user string
	pass string
	http *http.Client

	mu      sync.Mutex
	token   string
	expires time.Time

	// board asks after the Sources that are waited for, together (Watch)
	board board
}

// NewClient returns a client of the General API at base (no trailing slash)
// for the account. Each request is bounded by its context, not by hc, so hc
// should have no Timeout of its own: a Source's web objects take as long to
// read as they take to store. A nil hc is a plain client that follows no
// redirect.
func NewClient(base, user, pass string, hc *http.Client) *Client {
	if hc == nil {
		hc = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
	}
	return &Client{base: strings.TrimRight(base, "/"), user: user, pass: pass, http: hc}
}

// Source is a Source as its status reports it.
type Source struct {
	ID        uint64
	URL       string
	State     string // in lower case
	LastError string
	Ours      bool // Amass added it
}

// Queued reports whether the CROWler has not begun the Source's crawl; Done
// whether the crawl finished; Failed whether it ended without finishing.
func (s Source) Queued() bool { return slices.Contains(queuedStates, s.State) }

func (s Source) Done() bool { return slices.Contains(doneStates, s.State) }

func (s Source) Failed() bool { return slices.Contains(failedStates, s.State) }

// Page is one page a Source's crawl read.
type Page struct {
	URL   string
	Title string
	Type  string
	Links []string
}

// Ready reports whether the API answers and takes the account: nil when it
// is ready for sites.
func (c *Client) Ready(ctx context.Context) error {
	if _, err := c.sendAs(ctx, http.MethodGet, pathReady, nil, nil, ""); err != nil {
		return fmt.Errorf("the CROWler is not ready: %w", err)
	}
	// The API does not say its version. What tells an older one is its
	// answer to a HEAD of the route that removes a Source: it takes any
	// method there and misses the site, where a newer one refuses the method.
	// Neither removes anything.
	_, err := c.call(ctx, http.MethodHead, pathRemove, nil, nil)
	var st *errStatus
	switch {
	case !errors.As(err, &st):
		return err
	case st.Status == http.StatusBadRequest:
		return errOldCROWler
	}
	return nil
}

// bearer returns the account's token, signing in when there is none, it is
// about to expire, or fresh asks for a new one.
func (c *Client) bearer(ctx context.Context, fresh bool) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !fresh && c.token != "" && time.Until(c.expires) > time.Minute {
		return c.token, nil
	}

	body, _ := json.Marshal(map[string]string{"username": c.user, "password": c.pass})
	raw, err := c.sendAs(ctx, http.MethodPost, pathLogin, nil, body, "")
	if err != nil {
		var st *errStatus
		if errors.As(err, &st) && (st.Status == http.StatusUnauthorized || st.Status == http.StatusForbidden) {
			return "", errors.New("the CROWler refused the account (CROWler username and password)")
		}
		return "", fmt.Errorf("signing in to the CROWler: %w", err)
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.AccessToken == "" {
		return "", errors.New("signing in to the CROWler gave no token")
	}
	c.token = out.AccessToken
	c.expires = time.Now().Add(time.Hour)
	if out.ExpiresIn > 0 {
		c.expires = time.Now().Add(time.Duration(out.ExpiresIn) * time.Second)
	}
	return c.token, nil
}

// call sends a request as the account, signing in again once when the token
// is refused.
func (c *Client) call(ctx context.Context, method, path string, q url.Values, body []byte) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		token, err := c.bearer(ctx, attempt > 0)
		if err != nil {
			return nil, err
		}
		raw, err := c.sendAs(ctx, method, path, q, body, token)
		var st *errStatus
		if attempt == 0 && errors.As(err, &st) && st.Status == http.StatusUnauthorized {
			continue
		}
		return raw, err
	}
}

// sendAs sends one request and returns the answer's body when its status is
// 2xx, within callTimeout. An error never holds the address's query or the
// request's body.
func (c *Client) sendAs(ctx context.Context, method, path string, q url.Values, body []byte, token string) ([]byte,
	error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	resp, err := c.open(ctx, method, path, q, body, token)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	return raw, nil
}

// open sends one request and returns its answer, for the caller to read and
// close, when the answer's status is 2xx.
func (c *Client) open(ctx context.Context, method, path string, q url.Values, body []byte, token string) (
	*http.Response, error) {
	target := c.base + path
	if len(q) > 0 {
		target += "?" + q.Encode()
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, rd)
	if err != nil {
		return nil, errors.New("the request could not be made for " + path)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%s %s: %w", method, path, &errStatus{Status: resp.StatusCode, Body: apiError(raw)})
	}
	return resp, nil
}

// apiError is what an error answer says, cut short.
func apiError(raw []byte) string {
	var e struct {
		Err     string `json:"error"`
		Message string `json:"message"`
	}
	msg := ""
	if json.Unmarshal(raw, &e) == nil {
		msg = strings.TrimSpace(e.Err)
		if msg == "" {
			msg = strings.TrimSpace(e.Message)
		}
	}
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return msg
}

// Add hands site, the URL of a host's home page, to the CROWler as a
// Source that stays on the host and keeps to its robots.txt, and returns the
// Source's ID.
func (c *Client) Add(ctx context.Context, site, name string) (uint64, error) {
	body, _ := json.Marshal(map[string]any{
		"url": site,
		// the URL and what is under it on the same host
		"restricted": 1,
		"config": map[string]any{
			"version":        "1.0.0",
			"format_version": "1.0.0",
			"source_name":    name,
			"crawling_config": map[string]any{
				"site":                    site,
				"source_type":             "website",
				"check_for_robots":        true,
				"enforce_final_url_scope": true,
				// as the built-in crawler reads a site, whatever its certificate
				"accept_insecure_certs": true,
			},
			"custom": map[string]any{"created_by": createdBy},
		},
	})
	raw, err := c.call(ctx, http.MethodPost, pathAdd, nil, body)
	if err != nil {
		return 0, err
	}
	var out struct {
		SourceID uint64 `json:"source_id"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.SourceID == 0 {
		return 0, errors.New("the CROWler added the site but named no source")
	}
	return out.SourceID, nil
}

// Sources returns the Sources whose URL holds site, as their status reports
// them. The API matches a URL by what it holds, so the caller picks its own
// by ID (after Add) or by URL (SameSite).
func (c *Client) Sources(ctx context.Context, site string) ([]Source, error) {
	return c.statuses(ctx, pathStatus, site)
}

// Statuses returns every Source whose URL holds what is given, as its status
// reports it: all the sites of a domain.
func (c *Client) Statuses(ctx context.Context, holds string) ([]Source, error) {
	return c.statuses(ctx, pathStatuses, holds)
}

// statuses reads all the Sources a status route of the API has for q.
func (c *Client) statuses(ctx context.Context, path, q string) ([]Source, error) {
	var srcs []Source
	for {
		batch, more, err := c.statusRows(ctx, path, q, len(srcs))
		if err != nil {
			return nil, err
		}
		srcs = append(srcs, batch...)
		if !more || len(batch) == 0 {
			return srcs, nil
		}
	}
}

// statusRows reads the Sources a status route has for q from offset on, and
// whether there are more.
func (c *Client) statusRows(ctx context.Context, path, q string, offset int) ([]Source, bool, error) {
	raw, err := c.call(ctx, http.MethodGet, path, url.Values{"q": {q}, "limit": {strconv.Itoa(rowsLimit)},
		"offset": {strconv.Itoa(offset)}}, nil)
	if err != nil {
		return nil, false, err
	}
	var out struct {
		Items []struct {
			SourceID  uint64  `json:"source_id"`
			URL       sqlText `json:"url"`
			Status    sqlText `json:"status"`
			LastError sqlText `json:"last_error"`
			Config    struct {
				Custom map[string]any `json:"custom"`
			} `json:"config"`
		} `json:"items"`
		HasMore *bool `json:"has_more"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, false, errors.New("the CROWler's status answer could not be read")
	}
	if out.HasMore == nil {
		return nil, false, errOldCROWler
	}
	srcs := make([]Source, 0, len(out.Items))
	for _, it := range out.Items {
		by, _ := it.Config.Custom["created_by"].(string)
		srcs = append(srcs, Source{ID: it.SourceID, URL: string(it.URL),
			State: strings.ToLower(strings.TrimSpace(string(it.Status))), LastError: string(it.LastError),
			Ours: by == createdBy})
	}
	return srcs, *out.HasMore, nil
}

// SameSite reports whether two Source URLs name the same site: the same
// text, the case of the scheme and host and a trailing slash aside.
func SameSite(a, b string) bool {
	norm := func(s string) string {
		s = strings.TrimSpace(s)
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			u.Scheme, u.Host = strings.ToLower(u.Scheme), strings.ToLower(u.Host)
			s = u.String()
		}
		return strings.TrimRight(s, "/")
	}
	return norm(a) == norm(b)
}

// sqlText reads a text column the API gives either as a string or, as Go's
// database/sql writes one that may be null, as {"String": ..., "Valid": ...}.
type sqlText string

func (t *sqlText) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*t = sqlText(s)
		return nil
	}
	var n struct {
		String string
		Valid  bool
	}
	if err := json.Unmarshal(b, &n); err != nil {
		// neither: read as nothing, so one odd column does not lose the row
		*t = ""
		return nil
	}
	if n.Valid {
		*t = sqlText(n.String)
	} else {
		*t = ""
	}
	return nil
}

// Pages returns the pages of a Source from offset on, at most pagesLimit of
// them, and whether there are more.
func (c *Client) Pages(ctx context.Context, id uint64, offset int) ([]Page, bool, error) {
	q := url.Values{"source_id": {strconv.FormatUint(id, 10)}, "limit": {strconv.Itoa(pagesLimit)},
		"offset": {strconv.Itoa(offset)}}
	raw, err := c.call(ctx, http.MethodGet, pathPages, q, nil)
	if err != nil {
		return nil, false, err
	}
	var out struct {
		Items []struct {
			PageURL      string   `json:"page_url"`
			Title        *string  `json:"title"`
			DetectedType *string  `json:"detected_type"`
			Links        []string `json:"links"`
		} `json:"items"`
		Pagination struct {
			HasMore bool `json:"has_more"`
		} `json:"pagination"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, false, errors.New("the CROWler's pages answer could not be read")
	}
	pages := make([]Page, 0, len(out.Items))
	for _, it := range out.Items {
		p := Page{URL: it.PageURL, Links: it.Links}
		if it.Title != nil {
			p.Title = *it.Title
		}
		if it.DetectedType != nil {
			p.Type = *it.DetectedType
		}
		pages = append(pages, p)
	}
	return pages, out.Pagination.HasMore && len(out.Items) > 0, nil
}

// Remove removes the Source of site and what the CROWler holds of it.
func (c *Client) Remove(ctx context.Context, site string) error {
	body, _ := json.Marshal(map[string]any{"url": site})
	_, err := c.call(ctx, http.MethodPost, pathRemove, nil, body)
	return err
}
