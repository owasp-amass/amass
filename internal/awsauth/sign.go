// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package awsauth signs requests to Amazon Web Services APIs with
// Signature Version 4, from an access key, so that Amass reads an account
// without taking in an SDK. It signs a request's method, path, query,
// host and body; it never logs or returns a secret.
package awsauth

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Credentials are an access key: its ID, its secret and, for temporary
// credentials, the session token that goes with them.
type Credentials struct {
	AccessKeyID, SecretAccessKey, SessionToken string
}

// Environment variables the AWS tools read credentials from, which are
// read when no credentials are stored.
const (
	EnvAccessKeyID     = "AWS_ACCESS_KEY_ID"
	EnvSecretAccessKey = "AWS_SECRET_ACCESS_KEY"
	EnvSessionToken    = "AWS_SESSION_TOKEN"
)

// FromEnvironment reads credentials from the variables the AWS tools
// use; lookup is os.LookupEnv or a stand-in.
func FromEnvironment(lookup func(string) (string, bool)) Credentials {
	var c Credentials
	c.AccessKeyID, _ = lookup(EnvAccessKeyID)
	c.SecretAccessKey, _ = lookup(EnvSecretAccessKey)
	c.SessionToken, _ = lookup(EnvSessionToken)
	return c
}

// Complete reports whether both halves of the key are there.
func (c Credentials) Complete() bool {
	return strings.TrimSpace(c.AccessKeyID) != "" && strings.TrimSpace(c.SecretAccessKey) != ""
}

const (
	algorithm  = "AWS4-HMAC-SHA256"
	timeFormat = "20060102T150405Z"
	dayFormat  = "20060102"
)

// Sign signs req for a service in a region at a time, adding the
// X-Amz-Date, X-Amz-Security-Token (when there is a session token) and
// Authorization headers. The body, if any, is read and put back.
func Sign(req *http.Request, c Credentials, region, service string, at time.Time) error {
	if !c.Complete() {
		return errors.New("an AWS access key needs both its ID and its secret")
	}
	var body []byte
	if req.Body != nil {
		var err error
		if body, err = io.ReadAll(req.Body); err != nil {
			return err
		}
		_ = req.Body.Close()
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	sum := sha256.Sum256(body)
	payload := hex.EncodeToString(sum[:])
	at = at.UTC()
	req.Header.Set("X-Amz-Date", at.Format(timeFormat))
	if c.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", c.SessionToken)
	}

	signed, headers := canonicalHeaders(req)
	canonical := strings.Join([]string{req.Method, canonicalPath(req.URL), canonicalQuery(req.URL), headers,
		signed, payload}, "\n")
	scope := at.Format(dayFormat) + "/" + region + "/" + service + "/aws4_request"
	hashed := sha256.Sum256([]byte(canonical))
	toSign := strings.Join([]string{algorithm, at.Format(timeFormat), scope, hex.EncodeToString(hashed[:])}, "\n")

	key := hmacOf([]byte("AWS4"+c.SecretAccessKey), at.Format(dayFormat))
	for _, part := range []string{region, service, "aws4_request"} {
		key = hmacOf(key, part)
	}
	signature := hex.EncodeToString(hmacOf(key, toSign))
	req.Header.Set("Authorization", fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s", algorithm,
		c.AccessKeyID, scope, signed, signature))
	return nil
}

func hmacOf(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write([]byte(data))
	return m.Sum(nil)
}

// canonicalHeaders are the host and every header that is set, by lower
// case name in order, as the signature covers them, and their names.
func canonicalHeaders(req *http.Request) (signed, canonical string) {
	values := map[string]string{"host": hostOf(req)}
	for name, vs := range req.Header {
		n := strings.ToLower(name)
		if n == "authorization" || n == "user-agent" {
			continue
		}
		trimmed := make([]string, len(vs))
		for i, v := range vs {
			trimmed[i] = strings.Join(strings.Fields(v), " ")
		}
		values[n] = strings.Join(trimmed, ",")
	}
	names := make([]string, 0, len(values))
	for n := range values {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		b.WriteString(n + ":" + values[n] + "\n")
	}
	return strings.Join(names, ";"), b.String()
}

func hostOf(req *http.Request) string {
	if req.Host != "" {
		return req.Host
	}
	return req.URL.Host
}

// canonicalPath is the path with each segment escaped as the signature
// wants it: once, keeping the slashes.
func canonicalPath(u *url.URL) string {
	p := u.EscapedPath()
	if p == "" {
		return "/"
	}
	segments := strings.Split(p, "/")
	for i, s := range segments {
		if raw, err := url.PathUnescape(s); err == nil {
			segments[i] = escape(raw)
		}
	}
	return strings.Join(segments, "/")
}

// canonicalQuery is the query by escaped name, then value, in order.
func canonicalQuery(u *url.URL) string {
	q := u.Query()
	type pair struct{ name, value string }
	pairs := make([]pair, 0, len(q))
	for name, vs := range q {
		for _, v := range vs {
			pairs = append(pairs, pair{escape(name), escape(v)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].name != pairs[j].name {
			return pairs[i].name < pairs[j].name
		}
		return pairs[i].value < pairs[j].value
	})
	out := make([]string, len(pairs))
	for i, p := range pairs {
		out[i] = p.name + "=" + p.value
	}
	return strings.Join(out, "&")
}

// escape escapes every byte but the unreserved characters of RFC 3986.
func escape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' ||
			c == '.' || c == '~' {
			b.WriteByte(c)
			continue
		}
		_, _ = fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}
