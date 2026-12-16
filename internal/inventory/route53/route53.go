// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package route53 reads the public hosted zones of an Amazon Route 53
// account and the records published in them, so that what the account
// publishes can be compared with what Amass found. It only reads: it
// asks for nothing but lists, and a read-only key is all it needs.
// Private hosted zones answer only inside a network, so they are counted
// and left out.
package route53

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/awsauth"
)

const (
	// endpoint is where the Route 53 API is; it is global, and signed for
	// us-east-1.
	endpoint = "https://route53.amazonaws.com"
	region   = "us-east-1"
	service  = "route53"
	version  = "/2013-04-01"
	// zonePage and recordPage are the most one request lists.
	zonePage   = 100
	recordPage = 300
	// maxRequests bounds the requests one read makes.
	maxRequests = 100_000
	// pace is the least time between two requests: Route 53 allows five a
	// second for an account.
	pace           = 250 * time.Millisecond
	requestTimeout = 60 * time.Second
	maxAnswer      = 32 << 20
	maxRefusal     = 500
)

// Client reads one account.
type Client struct {
	base string
	key  awsauth.Credentials
	// HTTP makes the requests; nil is a client with a timeout.
	HTTP *http.Client
	// now gives the time a request is signed at.
	now func() time.Time
	// wait is the least time between two requests.
	wait time.Duration
	last time.Time
	made int
}

// New makes a client with an access key.
func New(key awsauth.Credentials) (*Client, error) {
	if !key.Complete() {
		return nil, errors.New("route53 is not set up: store an access key's ID with amass secrets set -set export " +
			"Route53 apikey and its secret with amass secrets set -set export Route53 secret, or set " +
			awsauth.EnvAccessKeyID + " and " + awsauth.EnvSecretAccessKey)
	}
	return &Client{base: endpoint, key: key, now: time.Now, wait: pace}, nil
}

// Zone is a hosted zone.
type Zone struct {
	ID, Name string
	Private  bool
}

// Record is a record set: its name, type and values, or for an alias,
// the name of the resource it points at.
type Record struct {
	Name, Type string
	Values     []string
	Alias      string
}

// Snapshot is what an account publishes: its public zones and their
// records, and how many private zones were left out.
type Snapshot struct {
	Zones   []Zone
	Records []Record
	Private int
}

// Read reads the account's public zones and their records. only, when
// not empty, names the zones read, by name; the rest are left out.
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
			return nil, fmt.Errorf("route53 zone %s: %w", z.Name, err)
		}
		s.Zones = append(s.Zones, z)
		s.Records = append(s.Records, records...)
	}
	return s, nil
}

// Zones lists the account's hosted zones.
func (c *Client) Zones(ctx context.Context) ([]Zone, error) {
	var out []Zone
	marker := ""
	for {
		q := url.Values{"maxitems": {strconv.Itoa(zonePage)}}
		if marker != "" {
			q.Set("marker", marker)
		}
		var page struct {
			HostedZones []struct {
				ID     string `xml:"Id"`
				Name   string `xml:"Name"`
				Config struct {
					PrivateZone bool `xml:"PrivateZone"`
				} `xml:"Config"`
			} `xml:"HostedZones>HostedZone"`
			IsTruncated bool   `xml:"IsTruncated"`
			NextMarker  string `xml:"NextMarker"`
		}
		if err := c.get(ctx, version+"/hostedzone", q, &page); err != nil {
			return nil, err
		}
		for _, z := range page.HostedZones {
			out = append(out, Zone{ID: strings.TrimPrefix(z.ID, "/hostedzone/"), Name: Name(z.Name),
				Private: z.Config.PrivateZone})
		}
		if !page.IsTruncated || page.NextMarker == "" || page.NextMarker == marker {
			return out, nil
		}
		marker = page.NextMarker
	}
}

// Records lists the record sets of a hosted zone.
func (c *Client) Records(ctx context.Context, zoneID string) ([]Record, error) {
	var out []Record
	next := url.Values{}
	for {
		q := url.Values{"maxitems": {strconv.Itoa(recordPage)}}
		for k, v := range next {
			q[k] = v
		}
		var page struct {
			Sets []struct {
				Name    string   `xml:"Name"`
				Type    string   `xml:"Type"`
				Values  []string `xml:"ResourceRecords>ResourceRecord>Value"`
				DNSName string   `xml:"AliasTarget>DNSName"`
			} `xml:"ResourceRecordSets>ResourceRecordSet"`
			IsTruncated          bool   `xml:"IsTruncated"`
			NextRecordName       string `xml:"NextRecordName"`
			NextRecordType       string `xml:"NextRecordType"`
			NextRecordIdentifier string `xml:"NextRecordIdentifier"`
		}
		if err := c.get(ctx, version+"/hostedzone/"+url.PathEscape(zoneID)+"/rrset", q, &page); err != nil {
			return nil, err
		}
		for _, s := range page.Sets {
			r := Record{Name: Name(s.Name), Type: strings.ToUpper(s.Type), Values: s.Values}
			if s.DNSName != "" {
				r.Alias = Name(s.DNSName)
			}
			out = append(out, r)
		}
		if !page.IsTruncated || page.NextRecordName == "" {
			return out, nil
		}
		was := next.Encode()
		next = url.Values{"name": {page.NextRecordName}, "type": {page.NextRecordType}}
		if page.NextRecordIdentifier != "" {
			next.Set("identifier", page.NextRecordIdentifier)
		}
		if next.Encode() == was {
			return out, nil
		}
	}
}

// get makes one signed request and decodes its XML answer. A refusal is
// an error with its status and what Route 53 says, never the key.
func (c *Client) get(ctx context.Context, path string, q url.Values, into any) error {
	if c.made++; c.made > maxRequests {
		return fmt.Errorf("route53: more than %d requests; the account is read in part", maxRequests)
	}
	if wait := c.wait - time.Since(c.last); wait > 0 && !c.last.IsZero() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
	c.last = time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path+"?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "amass-reconcile")
	if err := awsauth.Sign(req, c.key, region, service, c.now()); err != nil {
		return err
	}
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: requestTimeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			return fmt.Errorf("route53 (%s) did not answer: %w", req.URL.Host, uerr.Err)
		}
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var refusal struct {
			Code    string `xml:"Error>Code"`
			Message string `xml:"Error>Message"`
		}
		said := strings.Join(strings.Fields(string(answer)), " ")
		if xml.Unmarshal(answer, &refusal) == nil && refusal.Code != "" {
			said = refusal.Code + ": " + refusal.Message
		}
		if len(said) > maxRefusal {
			said = said[:maxRefusal] + "…"
		}
		return fmt.Errorf("route53 answered %s to %s: %s", resp.Status, req.URL.Path, said)
	}
	if err := xml.Unmarshal(answer, into); err != nil {
		return fmt.Errorf("route53's answer to %s is not what it lists: %w", req.URL.Path, err)
	}
	return nil
}

// Name is a name as Route 53 writes it, read: without the final dot, in
// lower case, with the octal escapes it writes some characters as
// (\052 for *) turned back into the characters.
func Name(s string) string {
	s = strings.TrimSuffix(strings.TrimSpace(s), ".")
	if !strings.Contains(s, `\`) {
		return strings.ToLower(s)
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return strings.ToLower(b.String())
}

// Check lists one hosted zone, with the key: it changes nothing.
func (c *Client) Check(ctx context.Context) error {
	var page struct {
		IsTruncated bool `xml:"IsTruncated"`
	}
	return c.get(ctx, version+"/hostedzone", url.Values{"maxitems": {"1"}}, &page)
}
