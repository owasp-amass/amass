// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package taxii adds STIX objects to a collection of a TAXII 2.1 server:
// how a threat intelligence platform is given a bundle without a file. It
// only adds: it reads no object back and deletes none.
package taxii

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
)

// Name names a TAXII server in -to, and its settings in the configuration
// (options.export.taxii).
const Name = "taxii"

// CredentialSource is the name its credentials are stored under: amass
// secrets set -set export TAXII apikey (a token, sent as a bearer token),
// or username and password (sent as HTTP Basic, which every TAXII 2.1
// client must be able to do).
const CredentialSource = "TAXII"

// MediaType is the media type of TAXII 2.1, asked for and sent.
const MediaType = "application/taxii+json;version=2.1"

const (
	// requestTimeout bounds one request.
	requestTimeout = 60 * time.Second
	// defaultLength is the most one request carries when the server does
	// not say what it takes (its API root's max_content_length).
	defaultLength = 2 << 20
	// maxReply is how much of an answer is read, and maxRefusal how much
	// of a refusal is reported.
	maxReply   = 1 << 20
	maxRefusal = 500
	// maxReasons is how many refusals of single objects are kept.
	maxReasons = 5
)

// Settings names the settings of options.export.taxii: where the API
// root is and which of its collections objects are added to. Neither is a
// secret.
func Settings() []string { return []string{"url", "collection"} }

// Credentials are what the server knows the sender by: a token, or a user
// name and a password.
type Credentials struct {
	Token, Username, Password string
}

// Client adds objects to one collection.
type Client struct {
	root, collection, authorization string
	// HTTP makes the requests; nil is a client with a timeout.
	HTTP *http.Client
}

// Result says what became of the objects sent.
type Result struct {
	// Sent is how many objects were sent, in Requests requests.
	Sent, Requests int
	// Stored, Pending and Refused are what the server said of them, and
	// Unreported how many it said nothing of.
	Stored, Pending, Refused, Unreported int
	// Reasons are why the first few refused objects were refused.
	Reasons []string
}

// New checks the settings and the credentials and makes the client. The
// address must be https, so that a credential is never sent in the clear;
// only this machine itself may be http.
func New(settings map[string]string, cred Credentials) (*Client, error) {
	root := strings.TrimRight(strings.TrimSpace(settings["url"]), "/")
	collection := strings.TrimSpace(settings["collection"])
	var missing []string
	if root == "" {
		missing = append(missing, "url")
	}
	if collection == "" {
		missing = append(missing, "collection")
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("options.export.%s lacks %s: the address of the server's API root and the ID of "+
			"the collection objects are added to", Name, strings.Join(missing, " and "))
	}
	if err := export.SafeAddress(root); err != nil {
		return nil, fmt.Errorf("options.export.%s url: %w", Name, err)
	}
	c := &Client{root: root, collection: collection}
	switch {
	case cred.Token != "":
		c.authorization = "Bearer " + cred.Token
	case cred.Username != "" && cred.Password != "":
		c.authorization = "Basic " + base64.StdEncoding.EncodeToString([]byte(cred.Username+":"+cred.Password))
	default:
		return nil, fmt.Errorf("no credentials for the TAXII server: store a token with amass secrets set -set %s "+
			"%s apikey, or a user name and a password as its username and password", export.CredentialSet,
			CredentialSource)
	}
	return c, nil
}

// Add adds the objects to the collection, in as many requests as the
// server's limit on a request's size asks for, and says what the server
// said became of them. An object too large for one request is an error
// before anything is sent.
func (c *Client) Add(ctx context.Context, objects []json.RawMessage) (Result, error) {
	var res Result
	if len(objects) == 0 {
		return res, nil
	}
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: requestTimeout}
	}
	limit, err := c.maxLength(ctx, client)
	if err != nil {
		return res, err
	}
	bodies, counts, err := envelopes(objects, limit)
	if err != nil {
		return res, err
	}

	address := c.root + "/collections/" + url.PathEscape(c.collection) + "/objects/"
	for i, body := range bodies {
		reply, err := c.do(ctx, client, http.MethodPost, address, body)
		if err != nil {
			if res.Sent > 0 {
				err = fmt.Errorf("%w (%d of %d objects were sent before it)", err, res.Sent, len(objects))
			}
			return res, err
		}
		res.Sent += counts[i]
		res.Requests++
		res.add(reply, counts[i])
	}
	return res, nil
}

// add reads the status the server answered an addition with. An answer
// that is not a status, or counts nothing, leaves the objects unreported:
// taken, with nothing said of them.
func (r *Result) add(reply []byte, sent int) {
	var status struct {
		Success  int `json:"success_count"`
		Failure  int `json:"failure_count"`
		Pending  int `json:"pending_count"`
		Failures []struct {
			ID      string `json:"id"`
			Message string `json:"message"`
		} `json:"failures"`
	}
	if err := json.Unmarshal(reply, &status); err != nil ||
		status.Success+status.Failure+status.Pending == 0 {
		r.Unreported += sent
		return
	}
	r.Stored += status.Success
	r.Pending += status.Pending
	r.Refused += status.Failure
	for _, f := range status.Failures {
		if len(r.Reasons) < maxReasons {
			r.Reasons = append(r.Reasons, clip(f.ID+": "+f.Message))
		}
	}
}

// maxLength asks the API root for the most a request may carry. A server
// that refuses the credentials is an error; one that does not say, or has
// no API root to ask, is given requests of defaultLength.
func (c *Client) maxLength(ctx context.Context, client *http.Client) (int, error) {
	reply, err := c.do(ctx, client, http.MethodGet, c.root+"/", nil)
	if err != nil {
		var refused *refusal
		if errors.As(err, &refused) && refused.status != http.StatusUnauthorized &&
			refused.status != http.StatusForbidden {
			return defaultLength, nil
		}
		return 0, err
	}
	var root struct {
		MaxContentLength int `json:"max_content_length"`
	}
	if json.Unmarshal(reply, &root) != nil || root.MaxContentLength <= 0 {
		return defaultLength, nil
	}
	return root.MaxContentLength, nil
}

// envelopes packs the objects into TAXII envelopes, each no longer than
// limit, and says how many objects each carries.
func envelopes(objects []json.RawMessage, limit int) ([][]byte, []int, error) {
	const open, shut = `{"objects":[`, `]}`
	var bodies [][]byte
	var counts []int
	var cur bytes.Buffer
	n := 0
	flush := func() {
		if n > 0 {
			cur.WriteString(shut)
			bodies, counts = append(bodies, append([]byte{}, cur.Bytes()...)), append(counts, n)
		}
		cur.Reset()
		n = 0
	}
	for _, o := range objects {
		if len(open)+len(o)+len(shut) > limit {
			return nil, nil, fmt.Errorf("an object of %d bytes is more than the server takes in one request (%d)",
				len(o), limit)
		}
		if n > 0 && cur.Len()+1+len(o)+len(shut) > limit {
			flush()
		}
		if n == 0 {
			cur.WriteString(open)
		} else {
			cur.WriteByte(',')
		}
		cur.Write(o)
		n++
	}
	flush()
	return bodies, counts, nil
}

// refusal is an answer that is not a success.
type refusal struct {
	status int
	text   string
}

func (r *refusal) Error() string { return r.text }

// do makes one request and returns what the server answered. An answer
// that is not a success is an error carrying its status and the start of
// what it says, never the request's authorization.
func (c *Client) do(ctx context.Context, client *http.Client, method, address string, body []byte) ([]byte, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, address, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", MediaType)
	req.Header.Set("User-Agent", "amass-export")
	req.Header.Set("Authorization", c.authorization)
	if body != nil {
		req.Header.Set("Content-Type", MediaType)
	}
	resp, err := client.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			// the address names a collection; the host says enough
			return nil, fmt.Errorf("%s did not answer: %w", req.URL.Host, uerr.Err)
		}
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, maxReply))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, &refusal{status: resp.StatusCode,
			text: fmt.Sprintf("%s answered %s: %s", req.URL.Host, resp.Status, clip(string(reply)))}
	}
	return reply, nil
}

// clip is the start of what a server said, on one line.
func clip(said string) string {
	said = strings.Join(strings.Fields(said), " ")
	if len(said) > maxRefusal {
		said = said[:maxRefusal] + "…"
	}
	return said
}

// Check asks the API root for what it is, with the credentials: it adds
// nothing.
func (c *Client) Check(ctx context.Context) error {
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: requestTimeout}
	}
	_, err := c.do(ctx, client, http.MethodGet, c.root+"/", nil)
	return err
}
