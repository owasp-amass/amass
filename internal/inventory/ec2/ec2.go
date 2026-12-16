// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package ec2 reads the public IP addresses of an AWS account in every
// region it uses: its Elastic IPs, and the public addresses of its
// network interfaces, which instances, load balancers and NAT gateways
// are reached through. It only reads: a key allowed ec2:DescribeRegions,
// ec2:DescribeAddresses and ec2:DescribeNetworkInterfaces is all it
// needs.
package ec2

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
	service    = "ec2"
	apiVersion = "2016-11-15"
	// home is the region the regions are listed from.
	home = "us-east-1"
	// interfacePage is the most interfaces one request lists.
	interfacePage = 1000
	// maxRequests bounds the requests one read makes.
	maxRequests    = 100_000
	pace           = 100 * time.Millisecond
	requestTimeout = 60 * time.Second
	maxAnswer      = 64 << 20
	maxRefusal     = 500
)

// Client reads one account.
type Client struct {
	key awsauth.Credentials
	// endpoint gives a region's API address.
	endpoint func(region string) string
	// HTTP makes the requests; nil is a client with a timeout.
	HTTP *http.Client
	now  func() time.Time
	wait time.Duration
	last time.Time
	made int
}

// New makes a client with an access key.
func New(key awsauth.Credentials) (*Client, error) {
	if !key.Complete() {
		return nil, errors.New("aws-ips is not set up: store an access key's ID with amass secrets set -set export " +
			"Route53 apikey and its secret with amass secrets set -set export Route53 secret, or set " +
			awsauth.EnvAccessKeyID + " and " + awsauth.EnvSecretAccessKey)
	}
	return &Client{key: key, now: time.Now, wait: pace,
		endpoint: func(region string) string { return "https://ec2." + region + ".amazonaws.com" }}, nil
}

// Address is a public address of the account: the address, the region
// it is in, what holds it (an Elastic IP's allocation, or a network
// interface), and whether an Elastic IP is attached to anything.
type Address struct {
	Address, Region, Holder, Kind string
	Attached                      bool
}

// The kinds of holder an address has.
const (
	KindElasticIP = "elastic-ip"
	KindInterface = "interface"
)

// Read reads the account's public addresses in the regions named, or in
// every region the account has enabled when none are.
func (c *Client) Read(ctx context.Context, regions []string) ([]Address, error) {
	if len(regions) == 0 {
		var err error
		if regions, err = c.Regions(ctx); err != nil {
			return nil, err
		}
	}
	var out []Address
	seen := map[string]bool{}
	for _, region := range regions {
		region = strings.TrimSpace(region)
		if !validRegion(region) {
			return nil, fmt.Errorf("aws-ips: %q is not a region", region)
		}
		found, err := c.regionAddresses(ctx, region)
		if err != nil {
			return nil, fmt.Errorf("aws-ips region %s: %w", region, err)
		}
		for _, a := range found {
			// an Elastic IP that is attached is also an interface's
			if !seen[a.Address] {
				seen[a.Address] = true
				out = append(out, a)
			}
		}
	}
	return out, nil
}

// validRegion reports whether a region's name can be put in a host name.
func validRegion(r string) bool {
	if r == "" || len(r) > 40 {
		return false
	}
	for _, ch := range r {
		if (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '-' {
			return false
		}
	}
	return true
}

// Regions lists the regions the account has enabled.
func (c *Client) Regions(ctx context.Context) ([]string, error) {
	var answer struct {
		Regions []string `xml:"regionInfo>item>regionName"`
	}
	if err := c.call(ctx, home, url.Values{"Action": {"DescribeRegions"}}, &answer); err != nil {
		return nil, err
	}
	return answer.Regions, nil
}

func (c *Client) regionAddresses(ctx context.Context, region string) ([]Address, error) {
	var out []Address
	var eips struct {
		Items []struct {
			PublicIP     string `xml:"publicIp"`
			AllocationID string `xml:"allocationId"`
			Association  string `xml:"associationId"`
			Interface    string `xml:"networkInterfaceId"`
		} `xml:"addressesSet>item"`
	}
	if err := c.call(ctx, region, url.Values{"Action": {"DescribeAddresses"}}, &eips); err != nil {
		return nil, err
	}
	for _, e := range eips.Items {
		if e.PublicIP != "" {
			out = append(out, Address{Address: e.PublicIP, Region: region, Holder: e.AllocationID, Kind: KindElasticIP,
				Attached: e.Association != "" || e.Interface != ""})
		}
	}

	token := ""
	for {
		q := url.Values{"Action": {"DescribeNetworkInterfaces"}, "MaxResults": {strconv.Itoa(interfacePage)}}
		if token != "" {
			q.Set("NextToken", token)
		}
		var page struct {
			Items []struct {
				ID          string `xml:"networkInterfaceId"`
				Association struct {
					PublicIP string `xml:"publicIp"`
				} `xml:"association"`
				Private []struct {
					PublicIP string `xml:"association>publicIp"`
				} `xml:"privateIpAddressesSet>item"`
				IPv6 []string `xml:"ipv6AddressesSet>item>ipv6Address"`
			} `xml:"networkInterfaceSet>item"`
			NextToken string `xml:"nextToken"`
		}
		if err := c.call(ctx, region, q, &page); err != nil {
			return nil, err
		}
		for _, n := range page.Items {
			addrs := []string{n.Association.PublicIP}
			for _, p := range n.Private {
				addrs = append(addrs, p.PublicIP)
			}
			addrs = append(addrs, n.IPv6...)
			for _, a := range addrs {
				if a != "" {
					out = append(out, Address{Address: a, Region: region, Holder: n.ID, Kind: KindInterface,
						Attached: true})
				}
			}
		}
		if page.NextToken == "" || page.NextToken == token {
			return out, nil
		}
		token = page.NextToken
	}
}

// call makes one signed request of a region's API and decodes its XML
// answer. A refusal is an error with its status and what EC2 says, never
// the key.
func (c *Client) call(ctx context.Context, region string, q url.Values, into any) error {
	if c.made++; c.made > maxRequests {
		return fmt.Errorf("more than %d requests; the account is read in part", maxRequests)
	}
	if wait := c.wait - time.Since(c.last); wait > 0 && !c.last.IsZero() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
	c.last = time.Now()
	q.Set("Version", apiVersion)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint(region)+"/?"+q.Encode(), nil)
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
			return fmt.Errorf("ec2 (%s) did not answer: %w", req.URL.Host, uerr.Err)
		}
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var refusal struct {
			Code    string `xml:"Errors>Error>Code"`
			Message string `xml:"Errors>Error>Message"`
		}
		said := strings.Join(strings.Fields(string(answer)), " ")
		if xml.Unmarshal(answer, &refusal) == nil && refusal.Code != "" {
			said = refusal.Code + ": " + refusal.Message
		}
		if len(said) > maxRefusal {
			said = said[:maxRefusal] + "…"
		}
		return fmt.Errorf("ec2 answered %s to %s: %s", resp.Status, q.Get("Action"), said)
	}
	if err := xml.Unmarshal(answer, into); err != nil {
		return fmt.Errorf("ec2's answer to %s is not what it lists: %w", q.Get("Action"), err)
	}
	return nil
}

// Check lists the regions the account has enabled, with the key: it
// changes nothing.
func (c *Client) Check(ctx context.Context) error {
	regions, err := c.Regions(ctx)
	if err == nil && len(regions) == 0 {
		err = errors.New("ec2 listed no region the account has enabled")
	}
	return err
}
