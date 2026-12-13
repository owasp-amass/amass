// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package pagerduty sends a subject's new findings to PagerDuty as
// events of its Events API v2: one event a finding, under the finding's
// fingerprint, so that PagerDuty keeps one alert for it however often it
// is told.
package pagerduty

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/alert"
)

// Name names PagerDuty in -to, and its settings in the configuration
// (options.export.pagerduty).
const Name = "pagerduty"

// CredentialSource is the name the integration's routing key is stored
// under: amass secrets set -set export PagerDuty apikey.
const CredentialSource = "PagerDuty"

// DefaultURL is where events are sent unless the settings name another
// (an account in PagerDuty's EU region has its own).
const DefaultURL = "https://events.pagerduty.com/v2/enqueue"

// maxSummary is the most PagerDuty takes as an event's summary.
const maxSummary = 1024

// Settings names the settings of options.export.pagerduty, both
// optional: url, where events are sent, and resolve, which is "true" to
// let a finding that is gone resolve its alert. Neither is a secret.
func Settings() []string { return []string{"url", "resolve"} }

// Client sends events to one integration.
type Client struct {
	address, key string
	resolve      bool
	// HTTP makes the requests; nil is a client with a timeout.
	HTTP *http.Client
}

// New checks the settings and the routing key and makes the client.
func New(settings map[string]string, key string) (*Client, error) {
	c := &Client{address: DefaultURL, key: strings.TrimSpace(key)}
	if v := strings.TrimSpace(settings["url"]); v != "" {
		if err := export.SafeAddress(v); err != nil {
			return nil, fmt.Errorf("options.export.%s url: %w", Name, err)
		}
		c.address = v
	}
	if v := strings.TrimSpace(settings["resolve"]); v != "" {
		on, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("options.export.%s resolve is \"true\" or \"false\", not %q", Name, v)
		}
		c.resolve = on
	}
	if c.key == "" {
		return nil, fmt.Errorf("no routing key for PagerDuty: store the integration's key with amass secrets set "+
			"-set %s %s apikey", export.CredentialSet, CredentialSource)
	}
	return c, nil
}

// Send triggers an event for each item and returns how many were taken:
// all of them, or those before one that failed.
func (c *Client) Send(ctx context.Context, subject string, items []alert.Item) (int, error) {
	for i, it := range items {
		summary := it.Headline() + " (" + subject + ")"
		if len(summary) > maxSummary {
			// a cut may fall inside a character: what is left of it is dropped
			summary = strings.ToValidUTF8(summary[:maxSummary], "")
		}
		source := it.Asset
		if source == "" {
			source = subject
		}
		details := map[string]any{"subject": subject, "rule": it.Rule, "severity": it.Severity}
		for name, value := range map[string]string{"via": it.Via, "detail": it.Detail, "fix": it.Fix,
			"vulnerability": it.Vulnerability} {
			if value != "" {
				details[name] = value
			}
		}
		event := map[string]any{"routing_key": c.key, "event_action": "trigger", "dedup_key": it.Fingerprint,
			"client": "OWASP Amass", "payload": map[string]any{"summary": summary, "source": source,
				"severity": severity(it.Severity), "class": it.Rule, "custom_details": details}}
		if _, err := alert.Post(ctx, c.HTTP, c.address, event); err != nil {
			return i, err
		}
	}
	return len(items), nil
}

// Resolve resolves the alerts of findings that are gone, by their
// fingerprints, when the settings allow it; otherwise it does nothing.
// It returns how many were resolved.
func (c *Client) Resolve(ctx context.Context, _ string, prints []string) (int, error) {
	if !c.resolve {
		return 0, nil
	}
	for i, fp := range prints {
		event := map[string]any{"routing_key": c.key, "event_action": "resolve", "dedup_key": fp}
		if _, err := alert.Post(ctx, c.HTTP, c.address, event); err != nil {
			return i, err
		}
	}
	return len(prints), nil
}

// severity is PagerDuty's severity for one of Amass's. Critical is left
// to PagerDuty's own rules: Amass rates nothing above high.
func severity(amass string) string {
	switch amass {
	case export.SeverityHigh:
		return "error"
	case export.SeverityMedium:
		return "warning"
	}
	return "info"
}
