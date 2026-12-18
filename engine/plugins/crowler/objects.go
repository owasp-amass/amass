// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crowler

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// maxObjects bounds how much of a Source's web objects is read. The API
// gives them all in one answer, each with its page's HTML and the browser's
// network log, so they are read one at a time and never held in memory
// together. A var for the tests.
var maxObjects int64 = 1 << 30

// Answer is an answer the browser got for a document while it read a page.
type Answer struct {
	URL string
	// Status is the answer's status, or 0 when the CROWler did not keep it.
	Status int
	// Type is the media type the browser read the answer as.
	Type    string
	Headers map[string][]string
}

// Object is what the CROWler kept of one page it read. It does not name the
// page: the documents the browser was answered with while it read the page
// do, when the CROWler keeps the browser's network log.
type Object struct {
	// HTML is the page as the browser built it, when the CROWler keeps it
	// (crawler.collect_html).
	HTML string
	// Links are the URLs the CROWler found the page linking to.
	Links []string
	// Documents are the answers the browser got for documents, the page's
	// own and those of its frames, in the order it got them, when the
	// CROWler keeps the browser's network log (crawler.collect_events).
	Documents []Answer
}

// objectRow is a web object as the API gives one. The browser names an
// answer's status "status"; the CROWler has stored it as "statusCode".
type objectRow struct {
	HTML    string `json:"html"`
	Details struct {
		Links       []string `json:"links"`
		Performance struct {
			LogEntries []struct {
				Message struct {
					Method string `json:"method"`
					Params struct {
						Type     string `json:"type"`
						Response struct {
							URL        string            `json:"url"`
							Status     int               `json:"status"`
							StatusCode int               `json:"statusCode"`
							MimeType   string            `json:"mimeType"`
							Headers    map[string]string `json:"headers"`
						} `json:"response"`
					} `json:"params"`
				} `json:"message"`
			} `json:"log_entries"`
		} `json:"performance"`
	} `json:"details"`
}

// responseReceived is the browser's network event for an answer's status
// and headers; documentType the type of an answer that is a page or frame.
const (
	responseReceived = "Network.responseReceived"
	documentType     = "Document"
)

func (r *objectRow) object() Object {
	o := Object{HTML: r.HTML, Links: r.Details.Links}
	for _, en := range r.Details.Performance.LogEntries {
		m, resp := en.Message, en.Message.Params.Response
		if m.Method != responseReceived || !strings.EqualFold(m.Params.Type, documentType) || resp.URL == "" {
			continue
		}
		a := Answer{URL: resp.URL, Status: resp.Status, Type: resp.MimeType, Headers: map[string][]string{}}
		if a.Status == 0 {
			a.Status = resp.StatusCode
		}
		if a.Status < 100 || a.Status > 599 {
			a.Status = 0
		}
		// the browser joins a header sent more than once with newlines
		for name, v := range resp.Headers {
			name = http.CanonicalHeaderKey(name)
			a.Headers[name] = append(a.Headers[name], strings.Split(v, "\n")...)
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
// reading and is returned. What was read before an error was given to each
// all the same.
//
// The API sends the whole answer within its own write deadline, however
// slowly it is read, so the answer is first taken off the wire into a
// temporary file in dir (the system's own when dir is ""), which is removed
// before Objects returns, and then read from there.
func (c *Client) Objects(ctx context.Context, id uint64, dir string, each func(Object) error) (int, error) {
	q := url.Values{"source_id": {strconv.FormatUint(id, 10)}}
	var resp *http.Response
	for attempt := 0; resp == nil; attempt++ {
		token, err := c.bearer(ctx, attempt > 0)
		if err != nil {
			return 0, err
		}
		r, err := c.open(ctx, http.MethodGet, pathObjects, q, nil, token)
		var st *errStatus
		if attempt == 0 && errors.As(err, &st) && st.Status == http.StatusUnauthorized {
			continue
		}
		if err != nil {
			return 0, err
		}
		resp = r
	}
	defer func() { _ = resp.Body.Close() }()

	f, err := os.CreateTemp(dir, "crowler-objects-*.json")
	if err != nil {
		return 0, errors.New("no temporary file could be made for the CROWler's web objects")
	}
	defer func() {
		_ = f.Close()
		_ = os.Remove(f.Name())
	}()
	// an answer cut short is read as far as it came
	_, cut := io.Copy(f, io.LimitReader(resp.Body, maxObjects))
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, errObjects
	}
	n, err := readObjects(bufio.NewReaderSize(f, 1<<20), each)
	if err == nil && cut != nil {
		err = errObjects
	}
	return n, err
}

// readObjects reads the items of a web objects answer one at a time. An
// item of another shape is left out.
func readObjects(r io.Reader, each func(Object) error) (int, error) {
	dec := json.NewDecoder(r)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return 0, errObjects
	}
	n := 0
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return n, errObjects
		}
		if key != "items" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return n, errObjects
			}
			continue
		}
		tok, err := dec.Token()
		if err != nil {
			return n, errObjects
		}
		if tok != json.Delim('[') {
			// null: the Source has no web objects
			continue
		}
		for dec.More() {
			var row objectRow
			if err := dec.Decode(&row); err != nil {
				var te *json.UnmarshalTypeError
				if errors.As(err, &te) {
					continue
				}
				return n, errObjects
			}
			n++
			if err := each(row.object()); err != nil {
				return n, err
			}
		}
		if _, err := dec.Token(); err != nil {
			return n, errObjects
		}
	}
	return n, nil
}
