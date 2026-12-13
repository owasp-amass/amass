// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package slack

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

func items(n int) []alert.Item {
	out := make([]alert.Item, n)
	for i := range out {
		out[i] = alert.Item{Fingerprint: string(rune('a' + i)), Severity: "high", Title: "Remote access open to the Internet",
			Asset: "vpn.acme.example"}
	}
	return out
}

// New findings are posted as messages of at most twenty, with nothing
// collected able to mention a channel or make a link, and a failure says
// how many went before it.
func TestSend(t *testing.T) {
	var bodies []string
	fail := false
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if fail && len(bodies) == 1 {
			http.Error(w, "channel_is_archived", http.StatusGone)
			return
		}
		bodies = append(bodies, string(raw))
		_, _ = w.Write([]byte("ok"))
	}))
	defer ts.Close()

	c, err := New(ts.URL + "/services/T0/B0/s3cret")
	if err != nil {
		t.Fatal(err)
	}
	list := items(21)
	list[0].Asset = "<!channel> <https://evil.acme.example|click> & more"
	sent, err := c.Send(context.Background(), "Acme <Example>", list)
	if err != nil || sent != 21 || len(bodies) != 2 {
		t.Fatalf("%d sent in %d messages, %v", sent, len(bodies), err)
	}
	var msg struct {
		Text   string `json:"text"`
		Blocks []struct {
			Type string `json:"type"`
			Text struct {
				Type, Text string
			} `json:"text"`
		} `json:"blocks"`
	}
	if err := json.Unmarshal([]byte(bodies[0]), &msg); err != nil {
		t.Fatal(err)
	}
	text := msg.Blocks[0].Text.Text
	if msg.Text != "OWASP Amass: 20 new findings for Acme &lt;Example&gt;" || msg.Blocks[0].Type != "section" ||
		msg.Blocks[0].Text.Type != "mrkdwn" || strings.Count(text, "\n") != 20 || len(text) > 3000 ||
		!strings.Contains(text, "• *high* Remote access open to the Internet: &lt;!channel&gt; "+
			"&lt;https://evil.acme.example|click&gt; &amp; more") || strings.Contains(text, "<") {
		t.Errorf("the message: %q\n%s", msg.Text, text)
	}
	if !strings.Contains(bodies[1], "1 new finding for") {
		t.Errorf("the second message: %s", bodies[1])
	}

	bodies, fail = nil, true
	sent, err = c.Send(context.Background(), "Acme Example", items(45))
	if err == nil || sent != 20 || !strings.Contains(err.Error(), "channel_is_archived") ||
		strings.Contains(err.Error(), "s3cret") {
		t.Errorf("a failure after one message: %d sent, %v", sent, err)
	}
	if n, err := c.Resolve(context.Background(), "Acme Example", []string{"a"}); n != 0 || err != nil {
		t.Errorf("a channel resolved %d, %v", n, err)
	}

	if _, err := New(""); err == nil || !strings.Contains(err.Error(), "amass secrets set -set export Slack secret") {
		t.Errorf("no webhook: %v", err)
	}
	if _, err := New("http://hooks.acme.example/services/s3cret"); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("a webhook in the clear: %v", err)
	}
}
