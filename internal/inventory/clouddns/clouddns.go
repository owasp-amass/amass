// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package clouddns reads the public managed zones of a Google Cloud
// project and the record sets in them, so that what the project
// publishes can be compared with what Amass found. It signs in as a
// service account with its JSON key and asks only for read-only access
// to Cloud DNS. Private zones answer only inside a network, so they are
// counted and left out.
package clouddns

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	dnsEndpoint = "https://dns.googleapis.com/dns/v1"
	tokenURI    = "https://oauth2.googleapis.com/token"
	readOnly    = "https://www.googleapis.com/auth/ndev.clouddns.readonly"
	// maxPages bounds the pages one list reads.
	maxPages       = 10_000
	requestTimeout = 60 * time.Second
	maxAnswer      = 64 << 20
	maxRefusal     = 500
)

// Key is a service account's JSON key, as Google Cloud gives it.
type Key struct {
	Type         string `json:"type"`
	ProjectID    string `json:"project_id"`
	PrivateKeyID string `json:"private_key_id"`
	PrivateKey   string `json:"private_key"`
	ClientEmail  string `json:"client_email"`
}

// ParseKey reads a service account's JSON key.
func ParseKey(data []byte) (Key, error) {
	var k Key
	if err := json.Unmarshal(data, &k); err != nil {
		return k, errors.New("google-dns: the key is not a service account's JSON key")
	}
	if k.Type != "service_account" || k.ClientEmail == "" || k.PrivateKey == "" {
		return k, fmt.Errorf("google-dns: the key is not a service account's (its type is %q)", k.Type)
	}
	return k, nil
}

// Client reads one project.
type Client struct {
	api, tokenURI string
	project       string
	email, keyID  string
	signer        *rsa.PrivateKey
	token         string
	now           func() time.Time
	// HTTP makes the requests; nil is a client with a timeout.
	HTTP *http.Client
}

// New makes a client from a key, for a project: the one named, or else
// the key's own.
func New(k Key, project string) (*Client, error) {
	if project = strings.TrimSpace(project); project == "" {
		project = k.ProjectID
	}
	if project == "" || strings.ContainsAny(project, "/?#%") {
		return nil, fmt.Errorf("google-dns: %q is not a project ID; name it in options.export.google-dns.project",
			project)
	}
	block, _ := pem.Decode([]byte(k.PrivateKey))
	if block == nil {
		return nil, errors.New("google-dns: the key's private_key is not PEM")
	}
	var signer *rsa.PrivateKey
	if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rsaKey, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("google-dns: the key's private_key is not an RSA key")
		}
		signer = rsaKey
	} else if signer, err = x509.ParsePKCS1PrivateKey(block.Bytes); err != nil {
		return nil, errors.New("google-dns: the key's private_key cannot be read")
	}
	return &Client{api: dnsEndpoint, tokenURI: tokenURI, project: project, email: k.ClientEmail,
		keyID: k.PrivateKeyID, signer: signer, now: time.Now}, nil
}

// Zone is a managed zone: its name in the project and the domain it
// holds.
type Zone struct {
	ID, Name string
	Private  bool
}

// Record is a record set: its name, type and values.
type Record struct {
	Name, Type string
	Values     []string
}

// Snapshot is what a project publishes: its public zones and their
// records, and how many private zones were left out.
type Snapshot struct {
	Zones   []Zone
	Records []Record
	Private int
}

// Read reads the project's public zones and their records. only, when
// not empty, names the zones read, by the domain each holds.
func (c *Client) Read(ctx context.Context, only []string) (*Snapshot, error) {
	zones, err := c.Zones(ctx)
	if err != nil {
		return nil, err
	}
	wanted := map[string]bool{}
	for _, z := range only {
		if z = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(z), ".")); z != "" {
			wanted[z] = true
		}
	}
	s := &Snapshot{}
	for _, z := range zones {
		if len(wanted) > 0 && !wanted[z.Name] {
			continue
		}
		if z.Private {
			s.Private++
			continue
		}
		records, err := c.Records(ctx, z.ID)
		if err != nil {
			return nil, fmt.Errorf("google-dns zone %s: %w", z.Name, err)
		}
		s.Zones = append(s.Zones, z)
		s.Records = append(s.Records, records...)
	}
	return s, nil
}

// Zones lists the project's managed zones.
func (c *Client) Zones(ctx context.Context) ([]Zone, error) {
	var out []Zone
	err := c.list(ctx, "/projects/"+url.PathEscape(c.project)+"/managedZones", "managedZones",
		func(raw json.RawMessage) error {
			var page []struct {
				Name       string `json:"name"`
				DNSName    string `json:"dnsName"`
				Visibility string `json:"visibility"`
			}
			if err := json.Unmarshal(raw, &page); err != nil {
				return err
			}
			for _, z := range page {
				out = append(out, Zone{ID: z.Name, Name: strings.ToLower(strings.TrimSuffix(z.DNSName, ".")),
					Private: strings.EqualFold(z.Visibility, "private")})
			}
			return nil
		})
	return out, err
}

// Records lists the record sets of a managed zone, by its name in the
// project.
func (c *Client) Records(ctx context.Context, zone string) ([]Record, error) {
	var out []Record
	path := "/projects/" + url.PathEscape(c.project) + "/managedZones/" + url.PathEscape(zone) + "/rrsets"
	err := c.list(ctx, path, "rrsets", func(raw json.RawMessage) error {
		var page []struct {
			Name    string   `json:"name"`
			Type    string   `json:"type"`
			RRDatas []string `json:"rrdatas"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		for _, r := range page {
			out = append(out, Record{Name: strings.ToLower(strings.TrimSuffix(r.Name, ".")),
				Type: strings.ToUpper(r.Type), Values: r.RRDatas})
		}
		return nil
	})
	return out, err
}

// list reads every page of a list, by the page token each page gives.
func (c *Client) list(ctx context.Context, path, field string, add func(json.RawMessage) error) error {
	token := ""
	for page := 0; page < maxPages; page++ {
		address := c.api + path
		if token != "" {
			address += "?" + url.Values{"pageToken": {token}}.Encode()
		}
		var answer map[string]json.RawMessage
		if err := c.get(ctx, address, &answer); err != nil {
			return err
		}
		if raw, ok := answer[field]; ok {
			if err := add(raw); err != nil {
				return fmt.Errorf("google's answer to %s is not a list: %w", path, err)
			}
		}
		var next string
		if raw, ok := answer["nextPageToken"]; ok {
			_ = json.Unmarshal(raw, &next)
		}
		if next == "" || next == token {
			return nil
		}
		token = next
	}
	return fmt.Errorf("google-dns: %s has more than %d pages; it is read in part", path, maxPages)
}

// assertion is the signed statement a token is asked for with: the
// service account, the read-only scope, and an hour's life.
func (c *Client) assertion() (string, error) {
	enc := base64.RawURLEncoding
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": c.keyID})
	at := c.now().Unix()
	claims, _ := json.Marshal(map[string]any{"iss": c.email, "scope": readOnly, "aud": c.tokenURI,
		"iat": at, "exp": at + 3600})
	unsigned := enc.EncodeToString(header) + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(unsigned))
	sig, err := rsa.SignPKCS1v15(rand.Reader, c.signer, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return unsigned + "." + enc.EncodeToString(sig), nil
}

// signIn gets an access token, once.
func (c *Client) signIn(ctx context.Context) error {
	if c.token != "" {
		return nil
	}
	jwt, err := c.assertion()
	if err != nil {
		return err
	}
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {jwt}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.tokenURI, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var answer struct {
		AccessToken string `json:"access_token"`
	}
	if err := c.do(req, &answer); err != nil {
		return fmt.Errorf("signing in to google cloud: %w", err)
	}
	if answer.AccessToken == "" {
		return errors.New("signing in to google cloud: no access token was given")
	}
	c.token = answer.AccessToken
	return nil
}

func (c *Client) get(ctx context.Context, address string, into any) error {
	if err := c.signIn(ctx); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	return c.do(req, into)
}

// do makes a request and decodes its answer. A refusal is an error with
// its status and what Google says, never the key or a token.
func (c *Client) do(req *http.Request, into any) error {
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "amass-reconcile")
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: requestTimeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			return fmt.Errorf("google (%s) did not answer: %w", req.URL.Host, uerr.Err)
		}
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// the API says {"error": {"code", "message", "status"}}, and the
		// sign-in {"error": "<code>", "error_description"}
		var refusal struct {
			Error       json.RawMessage `json:"error"`
			Description string          `json:"error_description"`
		}
		var api struct {
			Message string `json:"message"`
			Status  string `json:"status"`
		}
		said := strings.Join(strings.Fields(string(answer)), " ")
		if json.Unmarshal(answer, &refusal) == nil {
			switch {
			case json.Unmarshal(refusal.Error, &api) == nil && api.Message != "":
				said = strings.TrimSpace(api.Status + " " + api.Message)
			case refusal.Description != "":
				said = refusal.Description
			}
		}
		if len(said) > maxRefusal {
			said = said[:maxRefusal] + "…"
		}
		return fmt.Errorf("google answered %s to %s: %s", resp.Status, req.URL.Path, said)
	}
	return json.Unmarshal(answer, into)
}
