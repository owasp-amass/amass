// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package route53

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/awsauth"
)

var testKey = awsauth.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "not-a-real-secret"}

// fakeRoute53 answers as Route 53 does, a page at a time, and remembers
// the requests.
type fakeRoute53 struct {
	mu       sync.Mutex
	requests []*http.Request
}

func (f *fakeRoute53) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r)
	f.mu.Unlock()
	if r.Method != http.MethodGet || !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
		http.Error(w, "unsigned", http.StatusForbidden)
		return
	}
	q := r.URL.Query()
	switch r.URL.Path {
	case "/2013-04-01/hostedzone":
		if q.Get("marker") == "" {
			_, _ = fmt.Fprint(w, `<ListHostedZonesResponse><HostedZones>
<HostedZone><Id>/hostedzone/Z1</Id><Name>acme.example.</Name><Config><PrivateZone>false</PrivateZone></Config></HostedZone>
</HostedZones><IsTruncated>true</IsTruncated><NextMarker>Z2</NextMarker></ListHostedZonesResponse>`)
			return
		}
		_, _ = fmt.Fprint(w, `<ListHostedZonesResponse><HostedZones>
<HostedZone><Id>/hostedzone/Z2</Id><Name>internal.acme.example.</Name><Config><PrivateZone>true</PrivateZone></Config></HostedZone>
<HostedZone><Id>/hostedzone/Z3</Id><Name>owasp.org.</Name><Config><PrivateZone>false</PrivateZone></Config></HostedZone>
</HostedZones><IsTruncated>false</IsTruncated></ListHostedZonesResponse>`)
	case "/2013-04-01/hostedzone/Z1/rrset":
		if q.Get("name") == "" {
			_, _ = fmt.Fprint(w, `<ListResourceRecordSetsResponse><ResourceRecordSets>
<ResourceRecordSet><Name>acme.example.</Name><Type>NS</Type><ResourceRecords><ResourceRecord><Value>ns1.acme.example.</Value></ResourceRecord></ResourceRecords></ResourceRecordSet>
<ResourceRecordSet><Name>www.acme.example.</Name><Type>A</Type><ResourceRecords><ResourceRecord><Value>198.51.100.7</Value></ResourceRecord><ResourceRecord><Value>198.51.100.8</Value></ResourceRecord></ResourceRecords></ResourceRecordSet>
</ResourceRecordSets><IsTruncated>true</IsTruncated><NextRecordName>\052.acme.example.</NextRecordName><NextRecordType>CNAME</NextRecordType></ListResourceRecordSetsResponse>`)
			return
		}
		if q.Get("name") != `\052.acme.example.` || q.Get("type") != "CNAME" {
			http.Error(w, "<ErrorResponse><Error><Code>InvalidInput</Code><Message>bad start</Message></Error></ErrorResponse>",
				http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprint(w, `<ListResourceRecordSetsResponse><ResourceRecordSets>
<ResourceRecordSet><Name>\052.acme.example.</Name><Type>CNAME</Type><ResourceRecords><ResourceRecord><Value>www.acme.example</Value></ResourceRecord></ResourceRecords></ResourceRecordSet>
<ResourceRecordSet><Name>shop.acme.example.</Name><Type>A</Type><AliasTarget><HostedZoneId>Z9</HostedZoneId><DNSName>shop-lb.acme.example.</DNSName></AliasTarget></ResourceRecordSet>
</ResourceRecordSets><IsTruncated>false</IsTruncated></ListResourceRecordSetsResponse>`)
	case "/2013-04-01/hostedzone/Z3/rrset":
		_, _ = fmt.Fprint(w, `<ListResourceRecordSetsResponse><ResourceRecordSets>
<ResourceRecordSet><Name>www.owasp.org.</Name><Type>AAAA</Type><ResourceRecords><ResourceRecord><Value>2001:db8::7</Value></ResourceRecord></ResourceRecords></ResourceRecordSet>
</ResourceRecordSets><IsTruncated>false</IsTruncated></ListResourceRecordSetsResponse>`)
	default:
		http.Error(w, "<ErrorResponse><Error><Code>NoSuchHostedZone</Code><Message>none</Message></Error></ErrorResponse>",
			http.StatusNotFound)
	}
}

func testClient(t *testing.T, h http.Handler) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c, err := New(testKey)
	if err != nil {
		t.Fatal(err)
	}
	c.base, c.HTTP, c.wait = srv.URL, srv.Client(), 0
	c.now = func() time.Time { return time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC) }
	return c
}

func TestReadListsPublicZonesAndTheirRecords(t *testing.T) {
	f := &fakeRoute53{}
	s, err := testClient(t, f).Read(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Zones) != 2 || s.Zones[0].Name != "acme.example" || s.Zones[1].Name != "owasp.org" || s.Private != 1 {
		t.Fatalf("zones %+v, private %d", s.Zones, s.Private)
	}
	var got []string
	for _, r := range s.Records {
		got = append(got, fmt.Sprintf("%s %s %s %s", r.Name, r.Type, strings.Join(r.Values, ","), r.Alias))
	}
	want := []string{
		"acme.example NS ns1.acme.example. ",
		"www.acme.example A 198.51.100.7,198.51.100.8 ",
		"*.acme.example CNAME www.acme.example ",
		"shop.acme.example A  shop-lb.acme.example",
		"www.owasp.org AAAA 2001:db8::7 ",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("records\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, r := range f.requests {
		if !strings.Contains(r.Header.Get("Authorization"), "Credential=AKIDEXAMPLE/20261215/us-east-1/route53/") {
			t.Errorf("signed as %s", r.Header.Get("Authorization"))
		}
		if strings.Contains(r.URL.String(), "not-a-real-secret") || strings.Contains(r.Header.Get("Authorization"),
			"not-a-real-secret") {
			t.Error("the secret was sent")
		}
	}
}

func TestReadOnlyTheZonesNamed(t *testing.T) {
	s, err := testClient(t, &fakeRoute53{}).Read(context.Background(), []string{"OWASP.org."})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Zones) != 1 || s.Zones[0].Name != "owasp.org" || len(s.Records) != 1 || s.Private != 0 {
		t.Errorf("%+v", s)
	}
}

func TestRefusalSaysWhatRoute53Said(t *testing.T) {
	_, err := testClient(t, &fakeRoute53{}).Records(context.Background(), "Z404")
	if err == nil || !strings.Contains(err.Error(), "NoSuchHostedZone: none") || strings.Contains(err.Error(),
		"not-a-real-secret") {
		t.Errorf("%v", err)
	}
}

func TestNewNeedsAWholeKey(t *testing.T) {
	if _, err := New(awsauth.Credentials{AccessKeyID: "AKIDEXAMPLE"}); err == nil ||
		!strings.Contains(err.Error(), "amass secrets set") {
		t.Errorf("%v", err)
	}
}

func TestName(t *testing.T) {
	for in, want := range map[string]string{`\052.Acme.Example.`: "*.acme.example", "www.acme.example": "www.acme.example",
		`a\100b.acme.example.`: "a@b.acme.example", `trailing\05`: `trailing\05`} {
		if got := Name(in); got != want {
			t.Errorf("Name(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCheck(t *testing.T) {
	f := &fakeRoute53{}
	if err := testClient(t, f).Check(context.Background()); err != nil || len(f.requests) != 1 ||
		f.requests[0].URL.Query().Get("maxitems") != "1" {
		t.Errorf("%v %d", err, len(f.requests))
	}
}
