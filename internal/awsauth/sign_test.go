// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package awsauth

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// The published Signature Version 4 test suite's get-vanilla case, with
// its documentation key.
var (
	suiteKey  = Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}
	suiteTime = time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
)

func TestSignMatchesTheTestSuite(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/", nil)
	if err := Sign(req, suiteKey, "us-east-1", "service", suiteTime); err != nil {
		t.Fatal(err)
	}
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, " +
		"SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	if got := req.Header.Get("Authorization"); got != want {
		t.Errorf("Authorization\n got %s\nwant %s", got, want)
	}
	if got := req.Header.Get("X-Amz-Date"); got != "20150830T123600Z" {
		t.Errorf("X-Amz-Date %s", got)
	}
}

func TestSignQueryAndSessionToken(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/?Param2=value2&Param1=value1", nil)
	key := suiteKey
	key.SessionToken = "token"
	if err := Sign(req, key, "us-east-1", "service", suiteTime); err != nil {
		t.Fatal(err)
	}
	if got := req.Header.Get("X-Amz-Security-Token"); got != "token" {
		t.Errorf("session token %q", got)
	}
	if !strings.Contains(req.Header.Get("Authorization"), "SignedHeaders=host;x-amz-date;x-amz-security-token,") {
		t.Errorf("the token is not signed: %s", req.Header.Get("Authorization"))
	}
	if got := canonicalQuery(req.URL); got != "Param1=value1&Param2=value2" {
		t.Errorf("query %s", got)
	}
}

func TestSignRefusesHalfAKey(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/", nil)
	if err := Sign(req, Credentials{AccessKeyID: "AKIDEXAMPLE"}, "us-east-1", "service", suiteTime); err == nil {
		t.Error("a key with no secret was used")
	}
}

func TestEscape(t *testing.T) {
	if got := escape("a b/c*~"); got != "a%20b%2Fc%2A~" {
		t.Errorf("escape: %s", got)
	}
	if got := canonicalPath(mustURL(t, "https://example.amazonaws.com/2013-04-01/hostedzone/Z1/rrset").URL); got !=
		"/2013-04-01/hostedzone/Z1/rrset" {
		t.Errorf("path: %s", got)
	}
}

func TestFromEnvironment(t *testing.T) {
	env := map[string]string{EnvAccessKeyID: "AKIDEXAMPLE", EnvSecretAccessKey: "s"}
	c := FromEnvironment(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	if !c.Complete() || c.SessionToken != "" {
		t.Errorf("%+v", c)
	}
}

func mustURL(t *testing.T, s string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, s, nil)
	if err != nil {
		t.Fatal(err)
	}
	return req
}
