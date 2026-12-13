// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package teams posts a subject's new findings to a Microsoft Teams
// channel through a Workflows webhook, as an Adaptive Card. The older
// connector webhooks, which took another format, no longer work.
package teams

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/alert"
)

// Name names Teams in -to.
const Name = "teams"

// CredentialSource is the name the webhook's address is stored under:
// amass secrets set -set export Teams secret. The address lets anyone
// who has it post to the channel, so it is kept as a secret and not in
// the configuration.
const CredentialSource = "Teams"

// perMessage is how many findings one card lists: well inside the size
// Teams takes in one card.
const perMessage = 20

// Client posts to one channel.
type Client struct {
	webhook string
	// HTTP makes the requests; nil is a client with a timeout.
	HTTP *http.Client
}

// New makes the client of a webhook. The address must be https, so that
// it is not read on the way; only this machine itself may be http.
func New(webhook string) (*Client, error) {
	webhook = strings.TrimSpace(webhook)
	if webhook == "" {
		return nil, fmt.Errorf("no webhook for Teams: store its address with amass secrets set -set %s %s secret",
			export.CredentialSet, CredentialSource)
	}
	if err := export.SafeAddress(webhook); err != nil {
		return nil, errors.New("the Teams webhook's address must be https")
	}
	return &Client{webhook: webhook}, nil
}

// Send posts the items, a card for each perMessage of them, and returns
// how many were posted: all of them, or those of the cards that went
// before one failed.
func (c *Client) Send(ctx context.Context, subject string, items []alert.Item) (int, error) {
	sent := 0
	for _, chunk := range alert.Chunks(items, perMessage) {
		body := []map[string]any{{"type": "TextBlock", "weight": "Bolder", "size": "Medium", "wrap": true,
			"text": escape(alert.Heading(subject, len(chunk)))}}
		for _, it := range chunk {
			body = append(body, map[string]any{"type": "TextBlock", "wrap": true,
				"text": "**" + escape(it.Severity) + "** " + escape(it.Headline())})
		}
		card := map[string]any{"type": "message", "attachments": []map[string]any{{
			"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": nil,
			"content": map[string]any{"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
				"type": "AdaptiveCard", "version": "1.4", "body": body}}}}
		if _, err := alert.Post(ctx, c.HTTP, c.webhook, card); err != nil {
			return sent, err
		}
		sent += len(chunk)
	}
	return sent, nil
}

// Resolve does nothing: a channel is told what is new, and has nothing to
// resolve.
func (c *Client) Resolve(context.Context, string, []string) (int, error) { return 0, nil }

// escape writes text so that a card shows it as it is: a card reads a
// little Markdown, so the characters that begin its markup are escaped
// and nothing collected can make a link.
func escape(text string) string {
	var b strings.Builder
	for _, r := range strings.Join(strings.Fields(text), " ") {
		if strings.ContainsRune("\\*_[]()`~", r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}
