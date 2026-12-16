// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package opencti gives a STIX 2.1 bundle to an OpenCTI platform, the way
// OpenCTI's own connectors do: Amass registers as an external import
// connector, then pushes the bundle's objects, a part at a time, to the
// platform's queue, where its workers ingest them. Every object's ID is
// the same from one run to the next, so a second push updates what the
// first created. It only adds: it reads nothing back and deletes nothing.
package opencti

import (
	"bytes"
	"context"
	"crypto/rand"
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
	"github.com/owasp-amass/amass/v5/internal/export/taxii"
)

// Name names OpenCTI in -to, and its settings in the configuration
// (options.export.opencti).
const Name = "opencti"

// CredentialSource is the name its API token is stored under: amass
// secrets set -set export OpenCTI apikey.
const CredentialSource = "OpenCTI"

// DefaultConnectorID is the ID Amass registers as when the settings name
// none: the same on every machine, so that OpenCTI shows one connector.
const DefaultConnectorID = "6f1c2a7e-3b0d-4c55-9a8e-0a2d5b1e7c41"

// connectorName is the name the connector is shown under in OpenCTI.
const connectorName = "OWASP Amass"

const (
	// perPush is the most objects one push carries.
	perPush = 1000
	// requestTimeout bounds one request.
	requestTimeout = 2 * time.Minute
	maxAnswer      = 8 << 20
	maxRefusal     = 500
)

// Settings are the settings of options.export.opencti: where the platform
// is, and the ID Amass registers as.
func Settings() []string { return []string{"url", "connector_id"} }

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Client pushes to one platform.
type Client struct {
	endpoint, token, connector string
	registered                 bool
	// HTTP makes the requests; nil is a client with a timeout.
	HTTP *http.Client
}

// New checks the settings and the token and makes the client. The address
// must be https, so that the token is never sent in the clear; only this
// machine itself may be http.
func New(settings map[string]string, token string) (*Client, error) {
	base := strings.TrimRight(strings.TrimSpace(settings["url"]), "/")
	if base == "" {
		return nil, fmt.Errorf("options.export.%s lacks url: the platform's address", Name)
	}
	if err := export.SafeAddress(base); err != nil {
		return nil, fmt.Errorf("options.export.%s url: %w", Name, err)
	}
	if token = strings.TrimSpace(token); token == "" {
		return nil, fmt.Errorf("no API token for OpenCTI: store one with amass secrets set -set %s %s apikey",
			export.CredentialSet, CredentialSource)
	}
	connector := strings.ToLower(strings.TrimSpace(settings["connector_id"]))
	if connector == "" {
		connector = DefaultConnectorID
	}
	if !uuidPattern.MatchString(connector) {
		return nil, fmt.Errorf("options.export.%s connector_id %q is not a UUID", Name, connector)
	}
	return &Client{endpoint: strings.TrimSuffix(base, "/graphql") + "/graphql", token: token,
		connector: connector}, nil
}

const registerMutation = `mutation RegisterConnector($input: RegisterConnectorInput) {
  registerConnector(input: $input) { id }
}`

const pushMutation = `mutation StixBundlePush($connectorId: String!, $bundle: String!) {
  stixBundlePush(connectorId: $connectorId, bundle: $bundle)
}`

// Add registers Amass as a connector, once, and pushes the objects in
// bundles of a thousand. OpenCTI's workers ingest them after the push
// returns, so every object pushed is pending: the platform says nothing
// more of them here.
func (c *Client) Add(ctx context.Context, objects []json.RawMessage) (taxii.Result, error) {
	var res taxii.Result
	if len(objects) == 0 {
		return res, nil
	}
	if !c.registered {
		input := map[string]any{"id": c.connector, "name": connectorName, "type": "EXTERNAL_IMPORT",
			"scope": []string{"Amass"}, "auto": false, "only_contextual": false}
		if err := c.call(ctx, registerMutation, map[string]any{"input": input}, nil); err != nil {
			return res, fmt.Errorf("registering Amass as a connector in OpenCTI: %w", err)
		}
		c.registered = true
	}
	for start := 0; start < len(objects); start += perPush {
		end := min(start+perPush, len(objects))
		bundle, err := json.Marshal(map[string]any{"type": "bundle", "id": "bundle--" + newUUID(),
			"objects": objects[start:end]})
		if err != nil {
			return res, err
		}
		var pushed struct {
			Push *bool `json:"stixBundlePush"`
		}
		res.Requests++
		if err := c.call(ctx, pushMutation, map[string]any{"connectorId": c.connector, "bundle": string(bundle)},
			&pushed); err != nil {
			return res, fmt.Errorf("pushing %d objects to OpenCTI: %w", end-start, err)
		}
		res.Sent += end - start
		res.Pending += end - start
	}
	return res, nil
}

// call makes one GraphQL request and decodes its data. OpenCTI answers a
// refused request with 200 and errors, so both are refusals; neither
// carries the token.
func (c *Client) call(ctx context.Context, query string, variables map[string]any, into any) error {
	body, err := json.Marshal(map[string]any{"query": query, "variables": variables})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "amass-export")
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: requestTimeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			return fmt.Errorf("OpenCTI (%s) did not answer: %w", req.URL.Host, uerr.Err)
		}
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	var reply struct {
		Data   json.RawMessage `json:"data"`
		Errors []struct {
			Message    string `json:"message"`
			Extensions struct {
				Code string `json:"code"`
			} `json:"extensions"`
		} `json:"errors"`
	}
	decoded := json.Unmarshal(answer, &reply) == nil
	if resp.StatusCode < 200 || resp.StatusCode > 299 || !decoded || len(reply.Errors) > 0 {
		said := strings.Join(strings.Fields(string(answer)), " ")
		if decoded && len(reply.Errors) > 0 {
			var parts []string
			for _, e := range reply.Errors {
				parts = append(parts, strings.TrimSpace(e.Extensions.Code+" "+e.Message))
			}
			said = strings.Join(parts, "; ")
		}
		if len(said) > maxRefusal {
			said = said[:maxRefusal] + "…"
		}
		return fmt.Errorf("OpenCTI answered %s: %s", resp.Status, said)
	}
	if into == nil {
		return nil
	}
	return json.Unmarshal(reply.Data, into)
}

// newUUID is a random (version 4) UUID, for a bundle's own ID.
func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// Check asks OpenCTI who the token is: it registers and pushes nothing.
func (c *Client) Check(ctx context.Context) error {
	var me struct {
		Me *struct {
			ID string `json:"id"`
		} `json:"me"`
	}
	if err := c.call(ctx, "query Me { me { id } }", map[string]any{}, &me); err != nil {
		return err
	}
	if me.Me == nil || me.Me.ID == "" {
		return errors.New("OpenCTI did not say whose the token is")
	}
	return nil
}
