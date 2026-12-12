// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package export

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// The systems findings are sent to, as -to names them and as their
// settings are named in the credential store.
const (
	Splunk   = "splunk"
	Elastic  = "elastic"
	Sentinel = "sentinel"
)

// Destinations lists the systems findings can be sent to.
func Destinations() []string { return []string{Elastic, Sentinel, Splunk} }

// CredentialSet is the credential set a destination's secret is stored in,
// apart from the data sources' credentials an enumeration is given.
const CredentialSet = "export"

// CredentialSource is the name a destination's secret is stored under:
// amass secrets set -set export Splunk apikey.
func CredentialSource(destination string) string {
	switch destination {
	case Splunk:
		return "Splunk"
	case Elastic:
		return "Elastic"
	case Sentinel:
		return "Sentinel"
	}
	return ""
}

// settingNames are each destination's settings in the configuration: those
// it needs, those it can do without, and the one that says where records
// of a kind go. Findings go where that setting says; each other kind has
// the setting under its own name (changes_index), so that kinds are kept
// apart.
var settingNames = map[string][3][]string{
	Splunk:   {{"url"}, {"index"}, {"sourcetype"}},
	Elastic:  {{"url"}, nil, {"index"}},
	Sentinel: {{"endpoint", "rule", "tenant", "client_id"}, {"authority", "scope"}, {"stream"}},
}

// otherKinds are the kinds of record other than findings.
var otherKinds = []string{Change{}.name(), Difference{}.name(), Asset{}.name()}

// Settings names a destination's settings (options.export.<destination> in
// the configuration): required, then optional. None of them is a secret.
func Settings(destination string) (required, optional []string) {
	n := settingNames[destination]
	if n[0] == nil {
		return nil, nil
	}
	required = append(required, n[0]...)
	optional = append(optional, n[1]...)
	for _, perKind := range n[2] {
		// Sentinel has no place for findings unless one is named
		if destination == Sentinel {
			required = append(required, perKind)
		} else {
			optional = append(optional, perKind)
		}
		for _, kind := range otherKinds {
			optional = append(optional, kind+"s_"+perKind)
		}
	}
	return required, optional
}

// CredentialField is the credential field a destination's one secret is
// stored in: Splunk's collector token and Elastic's API key in apikey, the
// client secret of Sentinel's application in secret.
func CredentialField(destination string) string {
	switch destination {
	case Splunk, Elastic:
		return "apikey"
	case Sentinel:
		return "secret"
	}
	return ""
}

const (
	// sendBatch is how many findings one request carries: well inside
	// every destination's request size limit.
	sendBatch = 200
	// sendTimeout bounds one request.
	sendTimeout = 30 * time.Second
	// maxReply is how much of an answer is read, and maxRefusal how much of
	// a refusal is reported.
	maxReply   = 1 << 20
	maxRefusal = 500

	// a record's kind ends the Splunk source type, and its plural the
	// Elastic index, unless the settings name others
	defaultSourcetype = "amass:"
	defaultIndex      = "amass-"
	defaultAuthority  = "https://login.microsoftonline.com"
	sentinelAPI       = "2023-01-01"
	sentinelScope     = "https://monitor.azure.com/.default"
)

// Sender sends records to one system.
type Sender struct {
	destination string
	settings    map[string]string
	secret      string
	// Client makes the requests; nil is a client with a timeout.
	Client *http.Client
}

// NewSender checks a destination's settings and its secret and makes its
// sender. Every address must be https, so that a token is never sent in
// the clear; only this machine itself may be http (a forwarder or a test
// listening on it).
func NewSender(destination string, settings map[string]string, secret string) (*Sender, error) {
	required, optional := Settings(destination)
	if required == nil {
		return nil, fmt.Errorf("no destination %q: use %s", destination, strings.Join(Destinations(), ", "))
	}
	clean := map[string]string{}
	var missing []string
	for _, name := range required {
		if clean[name] = strings.TrimSpace(settings[name]); clean[name] == "" {
			missing = append(missing, name)
		}
	}
	for _, name := range optional {
		clean[name] = strings.TrimSpace(settings[name])
	}
	for name := range settings {
		if _, known := clean[name]; !known {
			return nil, fmt.Errorf("options.export.%s accepts %s, not %s", destination,
				strings.Join(append(append([]string{}, required...), optional...), ", "), name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, fmt.Errorf("%s is not set up: the configuration's options.export.%s lacks %s",
			destination, destination, strings.Join(missing, ", "))
	}
	if secret = strings.TrimSpace(secret); secret == "" {
		return nil, fmt.Errorf("%s is not set up: store its %s with amass secrets set -set %s %s %s",
			destination, CredentialField(destination), CredentialSet, CredentialSource(destination),
			CredentialField(destination))
	}
	for _, name := range []string{"url", "endpoint", "authority"} {
		if v := clean[name]; v != "" {
			if err := SafeAddress(v); err != nil {
				return nil, fmt.Errorf("%s %s: %w", destination, name, err)
			}
			clean[name] = strings.TrimRight(v, "/")
		}
	}
	return &Sender{destination: destination, settings: clean, secret: secret}, nil
}

// SafeAddress accepts an https address, or an http one on this machine: an
// address a token may be sent to without being read on the way.
func SafeAddress(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("not an address (https://host...)")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if ip := net.ParseIP(host); host == "localhost" || (ip != nil && ip.IsLoopback()) {
			return nil
		}
	}
	return errors.New("the address must be https, so the token is not sent in the clear")
}

// setting is the setting records of a kind are sent with: findings with
// the setting named, any other kind with its own (changes_<name>).
func (s *Sender) setting(kind, name string) string {
	if kind != (Finding{}).name() {
		return s.settings[kind+"s_"+name]
	}
	return s.settings[name]
}

// Send sends records of one kind, a batch at a time, and reports how many
// the system took. It stops at the first batch refused.
func (s *Sender) Send(ctx context.Context, findings []Record) (int, error) {
	if len(findings) == 0 {
		return 0, nil
	}
	kind := findings[0].name()
	if s.destination == Sentinel && s.setting(kind, "stream") == "" {
		// a stream feeds one table, whose columns are one kind's
		return 0, fmt.Errorf("%s is not set up for %ss: the configuration's options.export.%s lacks %ss_stream",
			s.destination, kind, s.destination, kind)
	}
	client := s.Client
	if client == nil {
		client = &http.Client{Timeout: sendTimeout}
	}
	bearer := ""
	if s.destination == Sentinel {
		token, err := s.sentinelToken(ctx, client)
		if err != nil {
			return 0, err
		}
		bearer = token
	}

	sent := 0
	for start := 0; start < len(findings); start += sendBatch {
		batch := findings[start:min(start+sendBatch, len(findings))]
		var err error
		switch s.destination {
		case Splunk:
			err = s.sendSplunk(ctx, client, kind, batch)
		case Elastic:
			err = s.sendElastic(ctx, client, kind, batch)
		case Sentinel:
			err = s.sendSentinel(ctx, client, bearer, kind, batch)
		}
		if err != nil {
			return sent, fmt.Errorf("%s took %d of %d %ss: %w", s.destination, sent, len(findings), kind, err)
		}
		sent += len(batch)
	}
	return sent, nil
}

// sendSplunk posts events to the HTTP Event Collector: event objects one
// after another, each with its time.
func (s *Sender) sendSplunk(ctx context.Context, client *http.Client, kind string, batch []Record) error {
	address := s.settings["url"]
	if !strings.Contains(address, "/services/collector") {
		address += "/services/collector/event"
	}
	sourcetype := s.setting(kind, "sourcetype")
	if sourcetype == "" {
		sourcetype = defaultSourcetype + kind
	}
	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	enc.SetEscapeHTML(false)
	for _, f := range batch {
		event := map[string]any{"source": "amass", "sourcetype": sourcetype, "event": f}
		if at, err := time.Parse(time.RFC3339, f.stamp()); err == nil {
			event["time"] = at.Unix()
		}
		if index := s.settings["index"]; index != "" {
			event["index"] = index
		}
		if err := enc.Encode(event); err != nil {
			return err
		}
	}
	_, err := post(ctx, client, address, "application/json", "Splunk "+s.secret, &body)
	return err
}

// sendElastic posts documents to the bulk API, each after its action.
func (s *Sender) sendElastic(ctx context.Context, client *http.Client, kind string, batch []Record) error {
	index := s.setting(kind, "index")
	if index == "" {
		index = defaultIndex + kind + "s"
	}
	var body bytes.Buffer
	for _, f := range batch {
		body.WriteString("{\"create\":{}}\n")
		doc, err := stamped(f, "@timestamp")
		if err != nil {
			return err
		}
		body.Write(doc)
		body.WriteByte('\n')
	}
	reply, err := post(ctx, client, s.settings["url"]+"/"+url.PathEscape(index)+"/_bulk?filter_path=errors,items.*.error",
		"application/x-ndjson",
		"ApiKey "+s.secret, &body)
	if err != nil {
		return err
	}
	// the bulk API answers 200 and says in its answer what it refused
	var result struct {
		Errors bool `json:"errors"`
		Items  []map[string]struct {
			Error *struct {
				Type   string `json:"type"`
				Reason string `json:"reason"`
			} `json:"error"`
		} `json:"items"`
	}
	if err := json.Unmarshal(reply, &result); err != nil {
		return errors.New("the answer could not be read, so what was taken is not known")
	}
	if result.Errors {
		for _, item := range result.Items {
			for _, action := range item {
				if action.Error != nil {
					return fmt.Errorf("a document was refused: %s: %s", action.Error.Type, action.Error.Reason)
				}
			}
		}
		return errors.New("documents were refused")
	}
	return nil
}

// stamped is a record as JSON with its time in one more field, first: the
// field Elastic (@timestamp) or Azure Monitor (TimeGenerated) reads.
func stamped(r Record, field string) ([]byte, error) {
	var doc bytes.Buffer
	enc := json.NewEncoder(&doc)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		return nil, err
	}
	body := bytes.TrimSpace(doc.Bytes())
	at, err := json.Marshal(r.stamp())
	if err != nil || len(body) < 2 || body[0] != '{' {
		return nil, errors.New("a record that is not a JSON object")
	}
	out := append([]byte(`{"`+field+`":`), at...)
	if len(body) > 2 {
		out = append(out, ',')
	}
	return append(out, body[1:]...), nil
}

// sentinelToken asks Microsoft Entra for a token for Azure Monitor, as the
// application whose client ID and secret are stored.
func (s *Sender) sentinelToken(ctx context.Context, client *http.Client) (string, error) {
	authority := s.settings["authority"]
	if authority == "" {
		authority = defaultAuthority
	}
	// another cloud than Azure's public one signs in elsewhere, for a
	// token with another audience
	scope := s.settings["scope"]
	if scope == "" {
		scope = sentinelScope
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {s.settings["client_id"]},
		"client_secret": {s.secret}, "scope": {scope}}
	reply, err := post(ctx, client, authority+"/"+url.PathEscape(s.settings["tenant"])+"/oauth2/v2.0/token",
		"application/x-www-form-urlencoded", "", strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("sentinel sign-in: %w", err)
	}
	var token struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(reply, &token); err != nil || token.AccessToken == "" {
		return "", errors.New("sentinel sign-in: the answer holds no token")
	}
	return token.AccessToken, nil
}

// sendSentinel posts a JSON array to the Logs Ingestion API, for the
// stream of the data collection rule.
func (s *Sender) sendSentinel(ctx context.Context, client *http.Client, bearer, kind string, batch []Record) error {
	var body bytes.Buffer
	body.WriteByte('[')
	for i, f := range batch {
		row, err := stamped(f, "TimeGenerated")
		if err != nil {
			return err
		}
		if i > 0 {
			body.WriteByte(',')
		}
		body.Write(row)
	}
	body.WriteByte(']')
	address := s.settings["endpoint"] + "/dataCollectionRules/" + url.PathEscape(s.settings["rule"]) + "/streams/" +
		url.PathEscape(s.setting(kind, "stream")) + "?api-version=" + sentinelAPI
	_, err := post(ctx, client, address, "application/json", "Bearer "+bearer, &body)
	return err
}

// post sends a body and returns the answer. An answer that is not a
// success is an error carrying its status and the start of what it says,
// never the request's authorization.
func post(ctx context.Context, client *http.Client, address, contentType, authorization string,
	body io.Reader) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "amass-export")
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	resp, err := client.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			// the address may carry a path that names a rule or a tenant;
			// the host says enough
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
