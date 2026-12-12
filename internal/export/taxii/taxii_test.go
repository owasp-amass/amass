// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package taxii

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// server is a TAXII server that takes objects into one collection and
// answers each addition with a status.
type server struct {
	mu            sync.Mutex
	authorization string
	maxLength     int
	noRoot        bool
	refuse        map[string]string
	plain         bool
	added         []string
	bodies        []int
	problems      []string
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	problem := func(format string, args ...any) { s.problems = append(s.problems, fmt.Sprintf(format, args...)) }
	if r.Header.Get("Authorization") != s.authorization {
		http.Error(w, `{"title":"who are you"}`, http.StatusUnauthorized)
		return
	}
	if r.Header.Get("Accept") != MediaType {
		problem("Accept: %q", r.Header.Get("Accept"))
	}
	w.Header().Set("Content-Type", MediaType)
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/taxii2/root/":
		if s.noRoot {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"title": "test", "versions": []string{MediaType},
			"max_content_length": s.maxLength})
	case r.Method == http.MethodPost && r.URL.Path == "/taxii2/root/collections/c 1/objects/":
		if r.Header.Get("Content-Type") != MediaType {
			problem("Content-Type: %q", r.Header.Get("Content-Type"))
		}
		body, _ := io.ReadAll(r.Body)
		if s.maxLength > 0 && len(body) > s.maxLength {
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
			return
		}
		var envelope struct {
			Objects []struct {
				ID string `json:"id"`
			} `json:"objects"`
		}
		if err := json.Unmarshal(body, &envelope); err != nil || len(envelope.Objects) == 0 {
			problem("an envelope that does not read: %v", err)
		}
		s.bodies = append(s.bodies, len(body))
		status := map[string]any{"id": "s", "status": "complete", "total_count": len(envelope.Objects)}
		stored, failures := 0, []map[string]string{}
		for _, o := range envelope.Objects {
			if why, no := s.refuse[o.ID]; no {
				failures = append(failures, map[string]string{"id": o.ID, "message": why})
				continue
			}
			stored++
			s.added = append(s.added, o.ID)
		}
		status["success_count"], status["failure_count"], status["failures"] = stored, len(failures), failures
		w.WriteHeader(http.StatusAccepted)
		if s.plain {
			_, _ = io.WriteString(w, "ok")
			return
		}
		_ = json.NewEncoder(w).Encode(status)
	default:
		problem("%s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	}
}

func objects(n int) []json.RawMessage {
	out := make([]json.RawMessage, n)
	for i := range out {
		out[i] = json.RawMessage(fmt.Sprintf(`{"type":"domain-name","id":"domain-name--%04d","value":"h%d.acme.example"}`,
			i, i))
	}
	return out
}

// Objects are added to the collection in envelopes no larger than the
// server takes, with a bearer token or a user name and password, and what
// the server said of them is counted.
func TestAdd(t *testing.T) {
	s := &server{authorization: "Bearer t0ken", maxLength: 400,
		refuse: map[string]string{"domain-name--0003": "not wanted"}}
	ts := httptest.NewServer(s)
	defer ts.Close()
	settings := map[string]string{"url": ts.URL + "/taxii2/root/", "collection": "c 1"}

	c, err := New(settings, Credentials{Token: "t0ken"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Add(context.Background(), objects(10))
	if err != nil {
		t.Fatal(err)
	}
	if res.Sent != 10 || res.Stored != 9 || res.Refused != 1 || res.Pending != 0 || res.Unreported != 0 ||
		res.Requests < 2 || len(res.Reasons) != 1 || !strings.Contains(res.Reasons[0], "not wanted") {
		t.Errorf("result %+v", res)
	}
	if len(s.added) != 9 || len(s.problems) > 0 {
		t.Errorf("the server took %d objects; problems: %v", len(s.added), s.problems)
	}
	for _, n := range s.bodies {
		if n > 400 {
			t.Errorf("a request of %d bytes to a server that takes 400", n)
		}
	}
	if res, err := c.Add(context.Background(), nil); err != nil || res.Requests != 0 {
		t.Errorf("nothing to add: %+v, %v", res, err)
	}

	// a user name and a password, a server with no API root to ask, and
	// an answer that is not a status
	s.authorization, s.noRoot, s.plain, s.added, s.bodies, s.maxLength = "Basic dTpw", true, true, nil, nil, 0
	c, err = New(settings, Credentials{Username: "u", Password: "p"})
	if err != nil {
		t.Fatal(err)
	}
	res, err = c.Add(context.Background(), objects(10))
	if err != nil || res.Sent != 10 || res.Unreported != 10 || res.Requests != 1 || res.Stored != 0 {
		t.Errorf("result %+v, %v", res, err)
	}
	if len(s.problems) > 0 {
		t.Errorf("problems: %v", s.problems)
	}
}

// What cannot be sent is refused, and a refusal never repeats the
// credentials.
func TestAddRefused(t *testing.T) {
	s := &server{authorization: "Bearer t0ken", maxLength: 120}
	ts := httptest.NewServer(s)
	defer ts.Close()
	settings := map[string]string{"url": ts.URL + "/taxii2/root", "collection": "c 1"}

	wrong, err := New(settings, Credentials{Token: "s3cret-wrong"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrong.Add(context.Background(), objects(1)); err == nil || !strings.Contains(err.Error(), "401") ||
		strings.Contains(err.Error(), "s3cret") {
		t.Errorf("wrong credentials: %v", err)
	}
	right, _ := New(settings, Credentials{Token: "t0ken"})
	large := []json.RawMessage{json.RawMessage(`{"type":"note","id":"note--1","content":"` + strings.Repeat("x", 200) +
		`"}`)}
	if _, err := right.Add(context.Background(), large); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("an object larger than a request: %v", err)
	}
	if len(s.added) != 0 {
		t.Errorf("%d objects were added", len(s.added))
	}

	for name, err := range map[string]error{
		"no settings":    newError(nil, Credentials{Token: "t"}),
		"no collection":  newError(map[string]string{"url": "https://taxii.acme.example/root"}, Credentials{Token: "t"}),
		"no credentials": newError(settings, Credentials{}),
		"half of a pair": newError(settings, Credentials{Username: "u"}),
		"in the clear": newError(map[string]string{"url": "http://taxii.acme.example/root", "collection": "c"},
			Credentials{Token: "t"}),
	} {
		if err == nil {
			t.Errorf("%s was not refused", name)
		}
	}
	if err := newError(nil, Credentials{Token: "t"}); err == nil || !strings.Contains(err.Error(), "url and collection") {
		t.Errorf("no settings: %v", err)
	}
	if err := newError(settings, Credentials{}); err == nil ||
		!strings.Contains(err.Error(), "amass secrets set -set export TAXII apikey") {
		t.Errorf("no credentials: %v", err)
	}
}

func newError(settings map[string]string, cred Credentials) error {
	_, err := New(settings, cred)
	return err
}
