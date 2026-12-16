// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package webhook sends alerts to a webhook as JSON that any automation
// platform (a SOAR such as Tines, Torq or Shuffle, or a workflow of one's
// own) can act on, signed so that the receiver can tell they came from
// Amass and were not replayed: each request carries the time it was made
// and an HMAC-SHA256 of that time and the body, keyed with a secret the
// two share.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/alert"
)

// Name names the webhook in -to, and its settings in the configuration
// (options.export.webhook).
const Name = "webhook"

// CredentialSource is the name its secrets are stored under: amass secrets
// set -set export Webhook secret (the address, which is often itself a
// secret) and apikey (the key the requests are signed with).
const CredentialSource = "Webhook"

// Schema is the schema of what is sent.
const Schema = "amass.alert/1"

// The headers a request carries.
const (
	// HeaderTimestamp is when the request was made, in Unix seconds.
	HeaderTimestamp = "X-Amass-Timestamp"
	// HeaderSignature is sha256= and the hex of HMAC-SHA256(key,
	// timestamp + "." + body).
	HeaderSignature = "X-Amass-Signature"
	// HeaderEvent is what the request says: findings or resolved.
	HeaderEvent = "X-Amass-Event"
	// HeaderDelivery is what the request tells of, as an ID: the same
	// for the same findings of the same subject, so that a receiver can
	// drop what it already took.
	HeaderDelivery = "X-Amass-Delivery"
)

// minKey is the shortest signing key taken.
const minKey = 16

const (
	// perRequest is the most findings one request carries.
	perRequest = 50
	timeout    = 30 * time.Second
	maxReply   = 1 << 16
	maxRefusal = 300
)

// Client sends to one webhook.
type Client struct {
	address string
	key     []byte
	// HTTP makes the requests; nil is a client with a timeout.
	HTTP *http.Client
	now  func() time.Time
}

// New makes a client for a webhook's address with the key requests are
// signed with. The address must be https, so that what is sent and its
// signature are not read on the way; only this machine itself may be
// http.
func New(address, key string) (*Client, error) {
	address = strings.TrimSpace(address)
	if address == "" {
		return nil, fmt.Errorf("no webhook: store its address with amass secrets set -set %s %s secret",
			export.CredentialSet, CredentialSource)
	}
	if err := export.SafeAddress(address); err != nil {
		return nil, errors.New("the webhook's address must be https")
	}
	if key = strings.TrimSpace(key); len(key) < minKey {
		return nil, fmt.Errorf("the webhook needs a signing key of at least %d characters: store one with amass "+
			"secrets set -set %s %s apikey", minKey, export.CredentialSet, CredentialSource)
	}
	return &Client{address: address, key: []byte(key), now: time.Now}, nil
}

// Finding is a finding as the webhook is told of it.
type Finding struct {
	Fingerprint   string `json:"fingerprint"`
	Severity      string `json:"severity"`
	Headline      string `json:"headline"`
	Title         string `json:"title"`
	Asset         string `json:"asset,omitempty"`
	Via           string `json:"via,omitempty"`
	Rule          string `json:"rule,omitempty"`
	Vulnerability string `json:"vulnerability,omitempty"`
	Detail        string `json:"detail,omitempty"`
	Fix           string `json:"fix,omitempty"`
	Count         int    `json:"count,omitempty"`
}

// Message is what one request carries: the findings newly found, or the
// fingerprints of those no longer found.
type Message struct {
	Schema   string    `json:"schema"`
	Event    string    `json:"event"`
	Subject  string    `json:"subject"`
	SentAt   string    `json:"sent_at"`
	Findings []Finding `json:"findings,omitempty"`
	Resolved []string  `json:"resolved,omitempty"`
}

// Send tells the webhook of new findings, fifty a request.
func (c *Client) Send(ctx context.Context, subject string, items []alert.Item) (int, error) {
	sent := 0
	for _, chunk := range alert.Chunks(items, perRequest) {
		m := Message{Schema: Schema, Event: "findings", Subject: subject}
		for _, it := range chunk {
			m.Findings = append(m.Findings, Finding{Fingerprint: it.Fingerprint, Severity: it.Severity,
				Headline: it.Headline(), Title: it.Title, Asset: it.Asset, Via: it.Via, Rule: it.Rule,
				Vulnerability: it.Vulnerability, Detail: it.Detail, Fix: it.Fix, Count: it.Count})
		}
		if err := c.post(ctx, m); err != nil {
			return sent, err
		}
		sent += len(chunk)
	}
	return sent, nil
}

// Resolve tells the webhook of the findings no longer found, by their
// fingerprints, so that a workflow can close what it opened for them.
func (c *Client) Resolve(ctx context.Context, subject string, prints []string) (int, error) {
	done := 0
	for start := 0; start < len(prints); start += perRequest {
		end := min(start+perRequest, len(prints))
		if err := c.post(ctx, Message{Schema: Schema, Event: "resolved", Subject: subject,
			Resolved: prints[start:end]}); err != nil {
			return done, err
		}
		done += end - start
	}
	return done, nil
}

// Sign is the signature of a body sent at a time, as HeaderSignature
// carries it: a receiver computes it the same way, compares it in
// constant time, and refuses a timestamp more than a few minutes old.
func Sign(key []byte, timestamp string, body []byte) string {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write([]byte(timestamp + "."))
	_, _ = m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

// post signs and sends one message. The address is never repeated in an
// error, since it is often itself a secret.
func (c *Client) post(ctx context.Context, m Message) error {
	at := c.now().UTC()
	m.SentAt = at.Format(time.RFC3339)
	body, err := json.Marshal(m)
	if err != nil {
		return err
	}
	stamp := strconv.FormatInt(at.Unix(), 10)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.address, bytes.NewReader(body))
	if err != nil {
		return errors.New("the webhook's address is not one a request can be sent to")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "amass-export")
	req.Header.Set(HeaderTimestamp, stamp)
	req.Header.Set(HeaderSignature, Sign(c.key, stamp, body))
	req.Header.Set(HeaderEvent, m.Event)
	req.Header.Set(HeaderDelivery, delivery(m))
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			return fmt.Errorf("the webhook (%s) did not answer: %w", req.URL.Host, uerr.Err)
		}
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, maxReply))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		said := strings.Join(strings.Fields(string(reply)), " ")
		if len(said) > maxRefusal {
			said = said[:maxRefusal] + "…"
		}
		return fmt.Errorf("the webhook (%s) answered %s: %s", req.URL.Host, resp.Status, said)
	}
	return nil
}

// delivery is the ID of what a message tells of: its event, its subject
// and its findings' fingerprints.
func delivery(m Message) string {
	h := sha256.New()
	_, _ = io.WriteString(h, m.Event+"\x00"+m.Subject)
	for _, f := range m.Findings {
		_, _ = io.WriteString(h, "\x00"+f.Fingerprint)
	}
	for _, p := range m.Resolved {
		_, _ = io.WriteString(h, "\x00"+p)
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}
