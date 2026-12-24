// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crowler

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
)

// maxObjects bounds how much of a Source's web objects is read, and
// objectsLimit how many one request asks for: each holds its page's HTML and
// the browser's network log, so an answer of many is large. They are read one
// at a time and never held in memory together. Vars for the tests.
var (
	maxObjects   int64 = 1 << 30
	objectsLimit       = 50
)

// Answer is an answer the browser got for a document while it read a page.
type Answer struct {
	URL string
	// Status is the answer's status, or 0 when the CROWler did not keep it.
	Status int
	// Type is the media type the browser read the answer as.
	Type    string
	Headers map[string][]string
}

// Object is what the CROWler kept of one page it read.
type Object struct {
	// Page is the page's URL.
	Page string
	// HTML is the page as the browser built it, when the CROWler keeps it
	// (crawler.collect_html).
	HTML string
	// Links are the URLs the CROWler found the page linking to.
	Links []string
	// Documents are the answers the browser got for documents, the page's
	// own and those of its frames, in the order it got them, when the
	// CROWler keeps the browser's network log (crawler.collect_events).
	Documents []Answer
	// Calls are the addresses the page asked for data while the browser ran
	// it (the answers of type XHR and Fetch in the network log), and Scripts
	// the scripts the browser loaded for it, each once and at most maxAsked.
	Calls   []string
	Scripts []string
	// Libraries are the client-side libraries the CROWler's detection rules
	// found running in the page with a version read from it, in the order
	// of their names and at most maxAsked.
	Libraries []Detected
	// Requests counts the requests the CROWler kept of the page with their
	// bodies (crawler.collect_xhr), and BodyBytes the size of the response
	// bodies kept, by kind of content (bodyKind). Amass reads none of the
	// bodies yet; the sizes say what keeping them costs.
	Requests  int
	BodyBytes map[string]int64
	// NoAnswer says that the browser got no answer for the page, and why when
	// that is known ("tls"): what the web object holds is then the browser's
	// own error page.
	NoAnswer string
	// Odd names the first value of the web object that was of another JSON
	// type than is read ("details.links is a string"), "" when there was
	// none. Such a value is left out, and the rest of the object is read.
	Odd string
}

// Detected is something a detection rule of the CROWler's found in a page
// together with a version: the rule's object name and the version its
// plugin read in the running page.
type Detected struct {
	Name    string
	Version string
}

// looseInt is a whole number that is read whether it was written as a JSON
// number or as text: the CROWler stores the numbers of a web object's
// details as text ("200"). Anything else is 0.
type looseInt int

func (n *looseInt) UnmarshalJSON(raw []byte) error {
	v, err := strconv.Atoi(strings.Trim(string(raw), `"`))
	if err != nil {
		v = 0
	}
	*n = looseInt(v)
	return nil
}

// objectRow is a web object as the API gives one.
type objectRow struct {
	PageURL string `json:"page_url"`
	HTML    string `json:"html"`
	Details struct {
		Links []string `json:"links"`
		// the requests kept with their bodies, when the CROWler keeps them
		ScrapedData struct {
			XHR []struct {
				ResponseBody json.RawMessage `json:"response_body"`
				ResponseType string          `json:"response_content_type"`
			} `json:"xhr"`
		} `json:"scraped_data"`
		// what the detection rules found, by the rule's object name; read
		// apart (detected), so that a value of another shape costs no more
		// than itself
		DetectedTech json.RawMessage `json:"detected_tech"`
		// what came of the browser asking for the page
		Outcome struct {
			Status   looseInt `json:"http_status"`
			Failure  string   `json:"transport_failure"`
			Evidence string   `json:"evidence"`
		} `json:"document_outcome"`
		Performance struct {
			LogEntries []struct {
				Message struct {
					Method string `json:"method"`
					Params struct {
						Type     string `json:"type"`
						Response struct {
							URL      string         `json:"url"`
							Status   looseInt       `json:"status"`
							MimeType string         `json:"mimeType"`
							Headers  map[string]any `json:"headers"`
						} `json:"response"`
					} `json:"params"`
				} `json:"message"`
			} `json:"log_entries"`
		} `json:"performance"`
	} `json:"details"`
}

// responseReceived is the browser's network event for an answer's status
// and headers; documentType the type of an answer that is a page or frame,
// the others those of what a page's scripts ask for and of a script.
const (
	responseReceived = "Network.responseReceived"
	documentType     = "Document"
	xhrType          = "XHR"
	fetchType        = "Fetch"
	scriptType       = "Script"
)

// noDocument is the CROWler's evidence for a page that no answer in the
// browser's network log is of.
const noDocument = "performance_log_no_document_response"

// maxAsked bounds the calls, and the scripts, kept of one page.
const maxAsked = 500

// detected returns the libraries among what the detection rules found: the
// detections whose plugin gave a version and where it read it, which is
// what the plugin for a library's version returns. odd names what was of
// another shape than a detection has.
func detected(raw json.RawMessage) (found []Detected, odd string) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, ""
	}
	var byName map[string]json.RawMessage
	if json.Unmarshal(raw, &byName) != nil {
		return nil, "details.detected_tech is not an object"
	}
	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		var d struct {
			PluginResult map[string]any `json:"plugin_result"`
		}
		if json.Unmarshal(byName[name], &d) != nil {
			odd = cmp.Or(odd, "details.detected_tech."+name+" is not a detection")
			continue
		}
		version, _ := d.PluginResult["version"].(string)
		from, _ := d.PluginResult["read_from"].(string)
		if version != "" && from != "" && len(found) < maxAsked {
			found = append(found, Detected{Name: name, Version: version})
		}
	}
	return found, odd
}

// bodyKind names the kind of content a kept response body is, by its media
// type: json, script, page, style or other.
func bodyKind(mediaType string) string {
	t := strings.ToLower(mediaType)
	for _, k := range [][2]string{{"json", "json"}, {"javascript", "script"}, {"ecmascript", "script"},
		{"html", "page"}, {"css", "style"}} {
		if strings.Contains(t, k[0]) {
			return k[1]
		}
	}
	return "other"
}

func (r *objectRow) object() Object {
	o := Object{Page: r.PageURL, HTML: r.HTML, Links: r.Details.Links}
	o.Libraries, o.Odd = detected(r.Details.DetectedTech)
	for _, x := range r.Details.ScrapedData.XHR {
		o.Requests++
		// a body that is empty, or was left out, weighs nothing
		if n := int64(len(x.ResponseBody)); n > 2 && string(x.ResponseBody) != "null" {
			if o.BodyBytes == nil {
				o.BodyBytes = map[string]int64{}
			}
			o.BodyBytes[bodyKind(x.ResponseType)] += n
		}
	}
	if out := r.Details.Outcome; out.Status == 0 {
		if o.NoAnswer = out.Failure; o.NoAnswer == "" && out.Evidence == noDocument {
			o.NoAnswer = "unknown"
		}
	}
	seen := map[string]bool{}
	asked := func(to []string, u string) []string {
		if seen[u] || len(to) >= maxAsked {
			return to
		}
		seen[u] = true
		return append(to, u)
	}
	for _, en := range r.Details.Performance.LogEntries {
		m, resp := en.Message, en.Message.Params.Response
		if m.Method != responseReceived || resp.URL == "" {
			continue
		}
		switch kind := m.Params.Type; {
		case strings.EqualFold(kind, xhrType), strings.EqualFold(kind, fetchType):
			o.Calls = asked(o.Calls, resp.URL)
			continue
		case strings.EqualFold(kind, scriptType):
			o.Scripts = asked(o.Scripts, resp.URL)
			continue
		case !strings.EqualFold(kind, documentType):
			continue
		}
		a := Answer{URL: resp.URL, Status: int(resp.Status), Type: resp.MimeType, Headers: map[string][]string{}}
		if a.Status < 100 || a.Status > 599 {
			a.Status = 0
		}
		// the browser joins a header sent more than once with newlines; a
		// header whose value is not text is none the browser gave
		for name, v := range resp.Headers {
			if text, ok := v.(string); ok {
				name = http.CanonicalHeaderKey(name)
				a.Headers[name] = append(a.Headers[name], strings.Split(text, "\n")...)
			}
		}
		o.Documents = append(o.Documents, a)
	}
	return o
}

// errObjects is a web objects answer that could not be read to its end.
var errObjects = errors.New("the CROWler's web objects could not be read in full")

// Objects reads what the CROWler kept of each page of a Source, calling
// each with one page's at a time, in the order the API gives them (the
// newest first), and returns how many it read. An error from each ends the
// reading and is returned. What was read before an error
// was given to each all the same.
//
// They are asked for objectsLimit at a time. The API sends an answer within
// its own write deadline, however slowly it is read, so each is first taken
// off the wire into a temporary file in dir (the system's own when dir is
// ""), which is removed before the next is asked for, and read from there.
func (c *Client) Objects(ctx context.Context, id uint64, dir string, each func(Object) error) (int, error) {
	read, left := 0, maxObjects
	for {
		n, size, more, err := c.objectRows(ctx, id, read, left, dir, each)
		read += n
		left -= size
		if err != nil || !more || n == 0 {
			return read, err
		}
	}
}

// objectRows reads the web objects of one answer, those from offset on and
// at most limit bytes of them, and returns how many it read, the answer's size
// and whether there are more.
func (c *Client) objectRows(ctx context.Context, id uint64, offset int, limit int64, dir string,
	each func(Object) error) (n int, size int64, more bool, err error) {
	q := url.Values{"source_id": {strconv.FormatUint(id, 10)}, "limit": {strconv.Itoa(objectsLimit)},
		"offset": {strconv.Itoa(offset)}}
	var resp *http.Response
	for attempt := 0; resp == nil; attempt++ {
		token, err := c.bearer(ctx, attempt > 0)
		if err != nil {
			return 0, 0, false, err
		}
		r, err := c.open(ctx, http.MethodGet, pathObjects, q, nil, token)
		var st *errStatus
		if attempt == 0 && errors.As(err, &st) && st.Status == http.StatusUnauthorized {
			continue
		}
		if err != nil {
			return 0, 0, false, err
		}
		resp = r
	}
	defer func() { _ = resp.Body.Close() }()

	f, err := os.CreateTemp(dir, "crowler-objects-*.json")
	if err != nil {
		return 0, 0, false, errors.New("no temporary file could be made for the CROWler's web objects")
	}
	defer func() {
		_ = f.Close()
		_ = os.Remove(f.Name())
	}()
	// an answer cut short is read as far as it came
	size, cut := io.Copy(f, io.LimitReader(resp.Body, limit))
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, size, false, errObjects
	}
	n, more, err = readObjects(bufio.NewReaderSize(f, 1<<20), each)
	if err == nil && cut != nil {
		err = errObjects
	}
	return n, size, more, err
}

// readObjects reads the items of a web objects answer one at a time, and
// returns how many it read and whether the answer says there are more. A
// value of an item that is of another type than is read is left out and named
// in the item's Odd.
func readObjects(r io.Reader, each func(Object) error) (n int, more bool, err error) {
	dec := json.NewDecoder(r)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return 0, false, errObjects
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return n, false, errObjects
		}
		if key == "queries" {
			var queries struct {
				HasMore *bool `json:"has_more"`
			}
			if err := dec.Decode(&queries); err != nil {
				return n, false, errObjects
			}
			if queries.HasMore == nil {
				return n, false, errOldCROWler
			}
			more = *queries.HasMore
			continue
		}
		if key != "items" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return n, false, errObjects
			}
			continue
		}
		tok, err := dec.Token()
		if err != nil {
			return n, false, errObjects
		}
		if tok != json.Delim('[') {
			// null: the Source has no web objects
			continue
		}
		for dec.More() {
			var row objectRow
			var odd string
			if err := dec.Decode(&row); err != nil {
				// a value of another type than is read is left out, and the
				// rest of the object was read all the same
				var te *json.UnmarshalTypeError
				if !errors.As(err, &te) {
					return n, false, errObjects
				}
				odd = cmp.Or(te.Field, "a value") + " is a JSON " + te.Value
			}
			n++
			o := row.object()
			o.Odd, odd = cmp.Or(odd, o.Odd), ""
			if err := each(o); err != nil {
				return n, false, err
			}
		}
		if _, err := dec.Token(); err != nil {
			return n, false, errObjects
		}
	}
	return n, more, nil
}
