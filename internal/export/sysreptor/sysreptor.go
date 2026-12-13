// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package sysreptor writes a subject's findings as the findings of a
// SysReptor pentest report, one for each kind of finding and each known
// vulnerability, listing the assets it affects: as the JSON SysReptor's
// own command line reads (reptor finding), and into a project over
// SysReptor's API. Into a project it only adds: a finding the project
// already holds is left as it is, whatever was changed there, and
// nothing is updated, moved or deleted.
//
// A finding carries a severity and no CVSS vector: Amass has none, and
// does not make one up. A project whose design rates findings by CVSS
// shows these as informational until a tester scores them.
package sysreptor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/ticket"
)

// Name names SysReptor in -to, and its settings in the configuration
// (options.export.sysreptor).
const Name = "sysreptor"

// CredentialSource is the name its API token is stored under: amass
// secrets set -set export SysReptor apikey.
const CredentialSource = "SysReptor"

const (
	// status is the review status a finding is created with: a tester
	// has yet to look at it.
	status = "in-progress"
	// keyLabel begins the last line of a finding's description, which
	// carries its key.
	keyLabel = "Amass key: "
	// requestTimeout bounds one request, maxReply how much of an answer
	// is read, and maxRefusal how much of a refusal is reported.
	requestTimeout = time.Minute
	maxReply       = 16 << 20
	maxRefusal     = 500
)

// keyIn finds the keys of findings in what a project holds.
var keyIn = regexp.MustCompile(regexp.QuoteMeta(ticket.KeyPrefix) + `[0-9a-f]{16}`)

// projectID is what a project's ID looks like: the last part of the
// project's address in SysReptor.
var projectID = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)

// Settings names the settings of options.export.sysreptor: where
// SysReptor is, and the ID of the project findings are added to.
// Neither is a secret.
func Settings() []string { return []string{"url", "project"} }

// Finding is one finding as SysReptor takes it.
type Finding struct {
	Status string `json:"status"`
	Data   Data   `json:"data"`
	// Key tells the finding from every other: the same for the same kind
	// of finding and subject in every export. It is the last line of the
	// description, and is not a field of its own.
	Key string `json:"-"`
}

// Data holds the fields of a finding, by the IDs SysReptor's predefined
// finding fields have. A project's design decides which of them it
// shows; one it does not have is dropped by SysReptor.
type Data struct {
	Title              string   `json:"title"`
	Severity           string   `json:"severity"`
	Summary            string   `json:"summary"`
	Description        string   `json:"description"`
	Recommendation     string   `json:"recommendation"`
	AffectedComponents []string `json:"affected_components"`
	References         []string `json:"references"`
}

// plain keeps collected text from being read as markup in a field
// SysReptor renders.
var plain = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// Build makes a finding of each ticket: each kind of finding of a
// subject, or known vulnerability, with the assets it affects.
func Build(tickets []ticket.Ticket) []Finding {
	out := make([]Finding, 0, len(tickets))
	for _, t := range tickets {
		title := t.Title
		if t.Vulnerability != "" {
			title = t.Vulnerability + ": " + t.Title
		}
		d := Data{Title: plain.Replace(title), Severity: t.Severity,
			Summary: fmt.Sprintf("OWASP Amass reports this for %s from what can be seen from outside. It was not "+
				"tested. %s", plain.Replace(t.Subject), t.Affected()),
			Recommendation: plain.Replace(t.Fix), AffectedComponents: components(t), References: []string{}}
		var parts []string
		if t.Detail != "" {
			parts = append(parts, plain.Replace(t.Detail))
		}
		if t.AttackStep != "" {
			parts = append(parts, "**Attack step:** "+plain.Replace(t.AttackStep))
		}
		if attack := strings.Join(t.Techniques, ", "); t.Tactic != "" || attack != "" {
			parts = append(parts, "**MITRE ATT&amp;CK:** "+plain.Replace(strings.TrimSuffix(t.Tactic+": "+attack, ": ")))
		}
		parts = append(parts, keyLabel+t.Key)
		d.Description = strings.Join(parts, "\n\n")
		if u := export.VulnerabilityURL(t.Vulnerability); u != "" {
			d.References = append(d.References, u)
		}
		for _, technique := range t.Techniques {
			if u := export.TechniqueURL(technique); u != "" {
				d.References = append(d.References, u)
			}
		}
		out = append(out, Finding{Status: status, Data: d, Key: t.Key})
	}
	return out
}

// components are what a finding affects, as a report lists it: the
// assets named, then how many more are not; and the subject itself for a
// finding about no asset, since a finding affects something.
func components(t ticket.Ticket) []string {
	out := make([]string, 0, len(t.Assets)+1)
	for _, asset := range t.Listed() {
		out = append(out, plain.Replace(asset))
	}
	switch {
	case t.Unnamed > 0 && len(out) > 0:
		out = append(out, fmt.Sprintf("and %d more that are not named", t.Unnamed))
	case t.Unnamed > 0:
		out = append(out, fmt.Sprintf("%d, counted and not named", t.Unnamed))
	case len(out) == 0:
		out = append(out, plain.Replace(t.Subject))
	}
	return out
}

// Write writes the findings as the JSON list SysReptor's command line
// reads from standard input (reptor finding).
func Write(w io.Writer, findings []Finding) error {
	if findings == nil {
		findings = []Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(findings)
}

// Client adds findings to one project.
type Client struct {
	root, project, token string
	// HTTP makes the requests; nil is a client with a timeout.
	HTTP *http.Client
}

// New checks the settings and the token and makes the client. The
// address must be https, so that the token is never sent in the clear;
// only this machine itself may be http.
func New(settings map[string]string, token string) (*Client, error) {
	root := strings.TrimRight(strings.TrimSpace(settings["url"]), "/")
	project := strings.TrimSpace(settings["project"])
	if root == "" || project == "" {
		return nil, fmt.Errorf("options.export.%s needs url and project: where SysReptor is, and the ID of the "+
			"project findings are added to", Name)
	}
	if err := export.SafeAddress(root); err != nil {
		return nil, fmt.Errorf("options.export.%s url: %w", Name, err)
	}
	if !projectID.MatchString(project) {
		return nil, fmt.Errorf("options.export.%s project %q is not a project's ID: it is the last part of the "+
			"project's address in SysReptor, such as 3fae023a-2632-4c88-a0ea-97ab5eb64c94", Name, project)
	}
	if token == "" {
		return nil, fmt.Errorf("no API token for SysReptor: store one with amass secrets set -set %s %s apikey",
			export.CredentialSet, CredentialSource)
	}
	return &Client{root: root, project: strings.ToLower(project), token: token}, nil
}

// Label says where the findings go.
func (c *Client) Label() string { return "SysReptor project " + c.project }

// Held is a finding of Amass's that the project already holds.
type Held struct {
	ID, Title  string
	Components []string
}

// Held reads the project's findings and gives those that carry a key of
// Amass's, by that key. It changes nothing.
func (c *Client) Held(ctx context.Context) (map[string]Held, error) {
	reply, err := c.do(ctx, http.MethodGet, nil)
	if err != nil {
		return nil, err
	}
	var findings []struct {
		ID   string          `json:"id"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(reply, &findings); err != nil {
		return nil, fmt.Errorf("%s did not answer with its findings: %w", c.Label(), err)
	}
	out := map[string]Held{}
	for _, f := range findings {
		key := keyIn.Find(f.Data)
		if key == nil {
			continue
		}
		var data struct {
			Title      string   `json:"title"`
			Components []string `json:"affected_components"`
		}
		// a design may hold the fields as it likes: what cannot be read
		// is left empty, and the finding is still one the project holds
		_ = json.Unmarshal(f.Data, &data)
		out[string(key)] = Held{ID: f.ID, Title: data.Title, Components: data.Components}
	}
	return out, nil
}

// Create adds a finding to the project and returns its ID there.
func (c *Client) Create(ctx context.Context, f Finding) (string, error) {
	body, err := json.Marshal(f)
	if err != nil {
		return "", err
	}
	reply, err := c.do(ctx, http.MethodPost, body)
	if err != nil {
		return "", err
	}
	var made struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(reply, &made) != nil || made.ID == "" {
		return "", fmt.Errorf("%s took the finding and did not say what it is now called", c.Label())
	}
	return made.ID, nil
}

// do asks the project's findings for what method asks and returns what
// SysReptor answered. An answer that is not a success is an error with
// its status and the start of what it says, never the token.
func (c *Client) do(ctx context.Context, method string, body []byte) ([]byte, error) {
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: requestTimeout}
	}
	var send io.Reader
	if body != nil {
		send = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.root+"/api/v1/pentestprojects/"+c.project+"/findings/", send)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "amass-export")
	req.Header.Set("Authorization", "Bearer "+c.token)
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
		return nil, fmt.Errorf("%s answered %s: %s", req.URL.Host, resp.Status, said)
	}
	return reply, nil
}
