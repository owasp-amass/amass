// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package webhook

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export/alert"
)

const testKey = "not-a-real-signing-key"

// receiver checks each request as a workflow should: the signature over
// the timestamp and the body, and the timestamp's age.
type receiver struct {
	mu       sync.Mutex
	messages []Message
	headers  []http.Header
	now      time.Time
}

func (r *receiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	stamp := req.Header.Get(HeaderTimestamp)
	sec, err := strconv.ParseInt(stamp, 10, 64)
	if err != nil || r.now.Sub(time.Unix(sec, 0)) > 5*time.Minute ||
		!hmac.Equal([]byte(req.Header.Get(HeaderSignature)), []byte(Sign([]byte(testKey), stamp, body))) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprint(w, "bad signature")
		return
	}
	var m Message
	_ = json.Unmarshal(body, &m)
	r.mu.Lock()
	r.messages = append(r.messages, m)
	r.headers = append(r.headers, req.Header.Clone())
	r.mu.Unlock()
	w.WriteHeader(http.StatusAccepted)
}

func items(n int) []alert.Item {
	out := make([]alert.Item, n)
	for i := range out {
		out[i] = alert.Item{Fingerprint: fmt.Sprintf("fp%03d", i), Severity: "high", Title: "Remote access is exposed",
			Asset: fmt.Sprintf("h%d.owasp.org", i), Rule: "remote_access"}
	}
	return out
}

func testClient(t *testing.T, key string, at time.Time) (*Client, *receiver) {
	t.Helper()
	r := &receiver{now: time.Date(2026, 12, 15, 12, 0, 30, 0, time.UTC)}
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	c, err := New(srv.URL+"/hook/secret-path", key)
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP = srv.Client()
	c.now = func() time.Time { return at }
	return c, r
}

func TestSendSignsEachRequest(t *testing.T) {
	at := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	c, r := testClient(t, testKey, at)
	n, err := c.Send(context.Background(), "owasp.org", items(120))
	if err != nil || n != 120 {
		t.Fatalf("%d %v", n, err)
	}
	if len(r.messages) != 3 || len(r.messages[0].Findings) != 50 || len(r.messages[2].Findings) != 20 {
		t.Fatalf("messages %d", len(r.messages))
	}
	m := r.messages[0]
	f := m.Findings[0]
	if m.Schema != Schema || m.Event != "findings" || m.Subject != "owasp.org" || m.SentAt != "2026-12-15T12:00:00Z" ||
		f.Fingerprint != "fp000" || f.Headline != "Remote access is exposed: h0.owasp.org" {
		t.Errorf("%+v", m)
	}
	h := r.headers[0]
	if h.Get(HeaderEvent) != "findings" || h.Get(HeaderTimestamp) != strconv.FormatInt(at.Unix(), 10) ||
		len(h.Get(HeaderDelivery)) != 32 || h.Get(HeaderDelivery) == r.headers[1].Get(HeaderDelivery) {
		t.Errorf("headers %v", h)
	}
	// the same findings again are the same delivery
	_, _ = c.Send(context.Background(), "owasp.org", items(120))
	if r.headers[3].Get(HeaderDelivery) != h.Get(HeaderDelivery) {
		t.Error("the same findings were a new delivery")
	}

	n, err = c.Resolve(context.Background(), "owasp.org", []string{"fp001", "fp002"})
	last := r.messages[len(r.messages)-1]
	if err != nil || n != 2 || last.Event != "resolved" || strings.Join(last.Resolved, ",") != "fp001,fp002" ||
		len(last.Findings) != 0 {
		t.Errorf("%d %v %+v", n, err, last)
	}
}

// A request signed with another key, or made too long ago, is refused,
// and the refusal never repeats the address.
func TestRefusals(t *testing.T) {
	c, _ := testClient(t, "another-signing-key-x", time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC))
	_, err := c.Send(context.Background(), "owasp.org", items(1))
	if err == nil || !strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "secret-path") {
		t.Errorf("%v", err)
	}
	c, _ = testClient(t, testKey, time.Date(2026, 12, 15, 11, 0, 0, 0, time.UTC))
	if _, err := c.Send(context.Background(), "owasp.org", items(1)); err == nil {
		t.Error("an old request was taken")
	}
	for name, args := range map[string][2]string{
		"no address":    {"", testKey},
		"in the clear":  {"http://hooks.acme.example/x", testKey},
		"a short key":   {"https://hooks.acme.example/x", "short"},
		"no key at all": {"https://hooks.acme.example/x", ""},
	} {
		if _, err := New(args[0], args[1]); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}
