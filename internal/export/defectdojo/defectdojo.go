// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package defectdojo gives a SARIF log to DefectDojo, which keeps its
// findings from one export to the next: a log of the same subject is
// imported again into the same test. Unless the settings say otherwise it
// only adds findings and updates them: it creates no product or
// engagement, and closes nothing.
package defectdojo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
)

// Name names DefectDojo in -to, and its settings in the configuration
// (options.export.defectdojo).
const Name = "defectdojo"

// CredentialSource is the name its API key is stored under: amass secrets
// set -set export DefectDojo apikey.
const CredentialSource = "DefectDojo"

const (
	// scanType is the importer DefectDojo reads the log with.
	scanType = "SARIF"
	// testPrefix begins the title of the test a subject's findings are
	// kept in; the subject ends it, so that two subjects never share one.
	testPrefix = "OWASP Amass: "
	// requestTimeout bounds one request: DefectDojo reads the whole log
	// before it answers.
	requestTimeout = 5 * time.Minute
	// maxReply is how much of an answer is read, and maxRefusal how much
	// of a refusal is reported.
	maxReply   = 1 << 20
	maxRefusal = 500
)

// Settings names the settings of options.export.defectdojo: where
// DefectDojo is, and the product and the engagement findings are kept in,
// by name; then the optional ones: the product type and the environment,
// by name, and create and close, which are "true" to let an import create
// the product and engagement when they are missing, and close the
// findings a log no longer has. None is a secret.
func Settings() []string {
	return []string{"url", "product", "engagement", "product_type", "environment", "create", "close"}
}

// Client imports logs into one engagement.
type Client struct {
	root, token string
	fields      map[string]string
	create      bool
	close       bool
	// HTTP makes the requests; nil is a client with a timeout.
	HTTP *http.Client
}

// Result says what an import did.
type Result struct {
	// Test, Engagement and Product are the IDs of where the findings are.
	Test, Engagement, Product int
	// NewTest reports that the test did not exist and was made.
	NewTest bool
	// Counted reports that DefectDojo said what the import changed:
	// Created, Closed, Reactivated and Untouched are then how many
	// findings it made, closed, opened again and left as they were, and
	// Active how many are open in the test now.
	Counted                                         bool
	Created, Closed, Reactivated, Untouched, Active int
}

// New checks the settings and the key and makes the client. The address
// must be https, so that the key is never sent in the clear; only this
// machine itself may be http.
func New(settings map[string]string, token string) (*Client, error) {
	get := func(name string) string { return strings.TrimSpace(settings[name]) }
	var missing []string
	for _, name := range []string{"url", "product", "engagement"} {
		if get(name) == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("options.export.%s lacks %s: where DefectDojo is, and the names of the product and "+
			"the engagement the findings are kept in", Name, strings.Join(missing, ", "))
	}
	root := strings.TrimRight(get("url"), "/")
	if err := export.SafeAddress(root); err != nil {
		return nil, fmt.Errorf("options.export.%s url: %w", Name, err)
	}
	c := &Client{root: root, token: token, fields: map[string]string{"scan_type": scanType,
		"product_name": get("product"), "engagement_name": get("engagement")}}
	if v := get("product_type"); v != "" {
		c.fields["product_type_name"] = v
	}
	if v := get("environment"); v != "" {
		c.fields["environment"] = v
	}
	for name, to := range map[string]*bool{"create": &c.create, "close": &c.close} {
		if v := get(name); v != "" {
			on, err := strconv.ParseBool(v)
			if err != nil {
				return nil, fmt.Errorf("options.export.%s %s is \"true\" or \"false\", not %q", Name, name, v)
			}
			*to = on
		}
	}
	if token == "" {
		return nil, fmt.Errorf("no API key for DefectDojo: store one with amass secrets set -set %s %s apikey",
			export.CredentialSet, CredentialSource)
	}
	return c, nil
}

// Import gives DefectDojo a subject's log. The log is imported again into
// the subject's test, which updates the findings it holds; when the test
// does not exist yet, the log is imported into the engagement as a new
// test. Findings the log no longer has are closed only when the settings
// say close, and a missing product or engagement is created only when
// they say create: without it, a missing one is an error.
func (c *Client) Import(ctx context.Context, report []byte, subject string) (Result, error) {
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: requestTimeout}
	}
	fields := map[string]string{"test_title": testPrefix + subject}
	for k, v := range c.fields {
		fields[k] = v
	}
	// DefectDojo closes what a log lacks unless it is told not to
	fields["close_old_findings"] = strconv.FormatBool(c.close)
	if c.create {
		fields["auto_create_context"] = "true"
	}

	reply, err := c.post(ctx, client, "/api/v2/reimport-scan/", fields, report)
	var refused *refusal
	made := false
	if errors.As(err, &refused) && refused.status == http.StatusNotFound && !c.create {
		// no test yet: a first import makes it, in an engagement that
		// must be there, and has nothing to close
		fields["close_old_findings"] = "false"
		reply, err = c.post(ctx, client, "/api/v2/import-scan/", fields, report)
		made = true
	}
	if err != nil {
		return Result{}, err
	}
	res := readResult(reply)
	res.NewTest = made || res.NewTest
	return res, nil
}

// readResult reads what DefectDojo answered an import with. An answer
// without counts leaves Counted false: the log was taken, and nothing is
// known of what it changed.
func readResult(reply []byte) Result {
	type counts struct {
		Total struct {
			Active int `json:"active"`
			Total  int `json:"total"`
		} `json:"total"`
	}
	var answer struct {
		Test       int `json:"test_id"`
		Engagement int `json:"engagement_id"`
		Product    int `json:"product_id"`
		Statistics struct {
			Before *counts `json:"before"`
			Delta  *struct {
				Created     counts `json:"created"`
				Closed      counts `json:"closed"`
				Reactivated counts `json:"reactivated"`
				Untouched   counts `json:"untouched"`
			} `json:"delta"`
			After *counts `json:"after"`
		} `json:"statistics"`
	}
	if json.Unmarshal(reply, &answer) != nil {
		return Result{}
	}
	res := Result{Test: answer.Test, Engagement: answer.Engagement, Product: answer.Product}
	s := answer.Statistics
	if s.After != nil {
		res.Counted, res.Active = true, s.After.Total.Active
		// a test that had nothing before was made by this import
		res.NewTest = s.Before == nil
		if s.Delta != nil {
			res.Created, res.Closed = s.Delta.Created.Total.Total, s.Delta.Closed.Total.Total
			res.Reactivated, res.Untouched = s.Delta.Reactivated.Total.Total, s.Delta.Untouched.Total.Total
		} else {
			res.Created = s.After.Total.Total
		}
	}
	return res
}

// refusal is an answer that is not a success.
type refusal struct {
	status int
	text   string
}

func (r *refusal) Error() string { return r.text }

// post sends the fields and the log as a form and returns what
// DefectDojo answered. An answer that is not a success is an error
// carrying its status and the start of what it says, never the key.
func (c *Client) post(ctx context.Context, client *http.Client, path string, fields map[string]string,
	report []byte) ([]byte, error) {
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	for name, value := range fields {
		if err := form.WriteField(name, value); err != nil {
			return nil, err
		}
	}
	file, err := form.CreateFormFile("file", "amass.sarif")
	if err != nil {
		return nil, err
	}
	if _, err := file.Write(report); err != nil {
		return nil, err
	}
	if err := form.Close(); err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.root+path, &body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", form.FormDataContentType())
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "amass-export")
	req.Header.Set("Authorization", "Token "+c.token)
	resp, err := client.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			return nil, fmt.Errorf("%s did not answer: %w", req.URL.Host, uerr.Err)
		}
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, maxReply))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		said := strings.Join(strings.Fields(string(reply)), " ")
		if len(said) > maxRefusal {
			said = said[:maxRefusal] + "…"
		}
		return nil, &refusal{status: resp.StatusCode,
			text: fmt.Sprintf("%s answered %s: %s", req.URL.Host, resp.Status, said)}
	}
	return reply, nil
}
