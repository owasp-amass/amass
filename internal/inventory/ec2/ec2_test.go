// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package ec2

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/awsauth"
)

var testKey = awsauth.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "not-a-real-secret"}

// fakeEC2 answers as EC2 does in two regions; the region a request was
// signed for is the one answered.
func fakeEC2(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	region := ""
	for _, name := range []string{"us-east-1", "eu-west-1"} {
		if strings.Contains(auth, "/"+name+"/ec2/aws4_request") {
			region = name
		}
	}
	q := r.URL.Query()
	if region == "" || q.Get("Version") != apiVersion {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprint(w, `<Response><Errors><Error><Code>AuthFailure</Code><Message>not signed</Message></Error></Errors></Response>`)
		return
	}
	switch q.Get("Action") + " " + region {
	case "DescribeRegions us-east-1":
		_, _ = fmt.Fprint(w, `<DescribeRegionsResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><regionInfo>
<item><regionName>us-east-1</regionName></item><item><regionName>eu-west-1</regionName></item></regionInfo></DescribeRegionsResponse>`)
	case "DescribeAddresses us-east-1":
		_, _ = fmt.Fprint(w, `<DescribeAddressesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><addressesSet>
<item><publicIp>198.51.100.40</publicIp><allocationId>eipalloc-1</allocationId><associationId>eipassoc-1</associationId><networkInterfaceId>eni-1</networkInterfaceId></item>
<item><publicIp>198.51.100.41</publicIp><allocationId>eipalloc-2</allocationId></item>
</addressesSet></DescribeAddressesResponse>`)
	case "DescribeNetworkInterfaces us-east-1":
		if q.Get("NextToken") == "" {
			_, _ = fmt.Fprint(w, `<DescribeNetworkInterfacesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><networkInterfaceSet>
<item><networkInterfaceId>eni-1</networkInterfaceId><association><publicIp>198.51.100.40</publicIp></association>
<privateIpAddressesSet><item><privateIpAddress>10.0.0.4</privateIpAddress><association><publicIp>198.51.100.40</publicIp></association></item></privateIpAddressesSet></item>
</networkInterfaceSet><nextToken>t2</nextToken></DescribeNetworkInterfacesResponse>`)
			return
		}
		_, _ = fmt.Fprint(w, `<DescribeNetworkInterfacesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><networkInterfaceSet>
<item><networkInterfaceId>eni-2</networkInterfaceId><association><publicIp>198.51.100.42</publicIp></association>
<ipv6AddressesSet><item><ipv6Address>2001:db8::42</ipv6Address></item></ipv6AddressesSet></item>
<item><networkInterfaceId>eni-3</networkInterfaceId><privateIpAddress>10.0.0.9</privateIpAddress></item>
</networkInterfaceSet></DescribeNetworkInterfacesResponse>`)
	case "DescribeAddresses eu-west-1":
		_, _ = fmt.Fprint(w, `<DescribeAddressesResponse><addressesSet/></DescribeAddressesResponse>`)
	case "DescribeNetworkInterfaces eu-west-1":
		_, _ = fmt.Fprint(w, `<DescribeNetworkInterfacesResponse><networkInterfaceSet>
<item><networkInterfaceId>eni-9</networkInterfaceId><association><publicIp>203.0.113.40</publicIp></association></item>
</networkInterfaceSet></DescribeNetworkInterfacesResponse>`)
	default:
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprint(w, `<Response><Errors><Error><Code>InvalidAction</Code><Message>no</Message></Error></Errors></Response>`)
	}
}

func testClient(t *testing.T) (*Client, *[]string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(fakeEC2))
	t.Cleanup(srv.Close)
	c, err := New(testKey)
	if err != nil {
		t.Fatal(err)
	}
	var hosts []string
	c.endpoint = func(region string) string { hosts = append(hosts, region); return srv.URL }
	c.HTTP, c.wait = srv.Client(), 0
	c.now = func() time.Time { return time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC) }
	return c, &hosts
}

func TestReadEveryEnabledRegion(t *testing.T) {
	c, _ := testClient(t)
	got, err := c.Read(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, a := range got {
		lines = append(lines, fmt.Sprintf("%s %s %s %s %v", a.Region, a.Kind, a.Holder, a.Address, a.Attached))
	}
	sort.Strings(lines)
	want := []string{
		"eu-west-1 interface eni-9 203.0.113.40 true",
		"us-east-1 elastic-ip eipalloc-1 198.51.100.40 true",
		"us-east-1 elastic-ip eipalloc-2 198.51.100.41 false",
		"us-east-1 interface eni-2 198.51.100.42 true",
		"us-east-1 interface eni-2 2001:db8::42 true",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("addresses\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}

func TestReadOnlyTheRegionsNamed(t *testing.T) {
	c, hosts := testClient(t)
	got, err := c.Read(context.Background(), []string{"eu-west-1"})
	if err != nil || len(got) != 1 || got[0].Address != "203.0.113.40" {
		t.Fatalf("%v %+v", err, got)
	}
	for _, h := range *hosts {
		if h != "eu-west-1" {
			t.Errorf("asked %s", h)
		}
	}
	if _, err := c.Read(context.Background(), []string{"eu-west-1.evil"}); err == nil {
		t.Error("a region that is not a name was asked")
	}
}

func TestRefusalSaysWhatEC2Said(t *testing.T) {
	c, _ := testClient(t)
	_, err := c.Read(context.Background(), []string{"ap-south-1"})
	if err == nil || !strings.Contains(err.Error(), "AuthFailure: not signed") || strings.Contains(err.Error(),
		"not-a-real-secret") {
		t.Errorf("%v", err)
	}
	if _, err := New(awsauth.Credentials{}); err == nil || !strings.Contains(err.Error(), "Route53 apikey") {
		t.Errorf("%v", err)
	}
}

func TestCheck(t *testing.T) {
	c, hosts := testClient(t)
	if err := c.Check(context.Background()); err != nil || len(*hosts) != 1 || (*hosts)[0] != home {
		t.Errorf("%v %v", err, *hosts)
	}
}
