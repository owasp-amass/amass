// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package slack posts a subject's new findings to a Slack channel
// through an incoming webhook.
package slack

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/alert"
)

// Name names Slack in -to.
const Name = "slack"

// CredentialSource is the name the webhook's address is stored under:
// amass secrets set -set export Slack secret. The address lets anyone
// who has it post to the channel, so it is kept as a secret and not in
// the configuration.
const CredentialSource = "Slack"

// perMessage is how many findings one message lists: well inside what
// Slack takes in one block of text.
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
		return nil, fmt.Errorf("no webhook for Slack: store its address with amass secrets set -set %s %s secret",
			export.CredentialSet, CredentialSource)
	}
	if err := export.SafeAddress(webhook); err != nil {
		return nil, errors.New("the Slack webhook's address must be https")
	}
	return &Client{webhook: webhook}, nil
}

// Send posts the items, a message for each perMessage of them, and
// returns how many were posted: all of them, or those of the messages
// that went before one failed.
func (c *Client) Send(ctx context.Context, subject string, items []alert.Item) (int, error) {
	sent := 0
	for _, chunk := range alert.Chunks(items, perMessage) {
		heading := alert.Heading(subject, len(chunk))
		lines := make([]string, 0, len(chunk)+1)
		lines = append(lines, "*"+escape(heading)+"*")
		for _, it := range chunk {
			lines = append(lines, "• *"+escape(it.Severity)+"* "+escape(it.Headline()))
		}
		text := strings.Join(lines, "\n")
		body := map[string]any{"text": escape(heading), "blocks": []map[string]any{{"type": "section",
			"text": map[string]string{"type": "mrkdwn", "text": text}}}}
		if _, err := alert.Post(ctx, c.HTTP, c.webhook, body); err != nil {
			return sent, err
		}
		sent += len(chunk)
	}
	return sent, nil
}

// Resolve does nothing: a channel is told what is new, and has nothing to
// resolve.
func (c *Client) Resolve(context.Context, string, []string) (int, error) { return 0, nil }

// escape writes text so that Slack shows it as it is: the three
// characters that begin its own markup are written as entities, so that
// nothing collected can mention a channel or link somewhere.
func escape(text string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(strings.Join(strings.Fields(text), " "))
}
