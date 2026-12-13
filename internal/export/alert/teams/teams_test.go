// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package teams

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/export/alert"
)

// New findings are posted as Adaptive Cards of at most twenty, in the
// envelope a Workflows webhook takes, with nothing collected able to
// make a link.
func TestSend(t *testing.T) {
	var bodies [][]byte
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		bodies = append(bodies, raw)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer ts.Close()

	c, err := New(ts.URL + "/workflows/s3cret")
	if err != nil {
		t.Fatal(err)
	}
	list := make([]alert.Item, 21)
	for i := range list {
		list[i] = alert.Item{Fingerprint: string(rune('a' + i)), Severity: "high",
			Title: "Remote access open to the Internet", Asset: "vpn.acme.example"}
	}
	list[0].Asset = "[click](https://evil.acme.example) *now*"
	sent, err := c.Send(context.Background(), "Acme Example", list)
	if err != nil || sent != 21 || len(bodies) != 2 {
		t.Fatalf("%d sent in %d cards, %v", sent, len(bodies), err)
	}
	var msg struct {
		Type        string `json:"type"`
		Attachments []struct {
			ContentType string `json:"contentType"`
			Content     struct {
				Type, Version string
				Body          []struct {
					Type, Text string
					Wrap       bool
				}
			} `json:"content"`
		} `json:"attachments"`
	}
	if err := json.Unmarshal(bodies[0], &msg); err != nil {
		t.Fatal(err)
	}
	if msg.Type != "message" || len(msg.Attachments) != 1 ||
		msg.Attachments[0].ContentType != "application/vnd.microsoft.card.adaptive" {
		t.Fatalf("the envelope: %s", bodies[0])
	}
	card := msg.Attachments[0].Content
	if card.Type != "AdaptiveCard" || len(card.Body) != 21 ||
		card.Body[0].Text != "OWASP Amass: 20 new findings for Acme Example" || !card.Body[1].Wrap ||
		card.Body[1].Text != `**high** Remote access open to the Internet: \[click\]\(https://evil.acme.example\) \*now\*` {
		t.Errorf("the card: %+v", card.Body[:2])
	}
	if len(bodies[0]) > 20000 {
		t.Errorf("a card of %d bytes", len(bodies[0]))
	}
	if n, err := c.Resolve(context.Background(), "Acme Example", []string{"a"}); n != 0 || err != nil {
		t.Errorf("a channel resolved %d, %v", n, err)
	}
	if _, err := New(" "); err == nil || !strings.Contains(err.Error(), "amass secrets set -set export Teams secret") {
		t.Errorf("no webhook: %v", err)
	}
	if _, err := New("http://teams.acme.example/workflows/s3cret"); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("a webhook in the clear: %v", err)
	}
}
