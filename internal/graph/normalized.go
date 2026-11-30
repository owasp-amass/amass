// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Normalized values the collectors store beside what they come from, as
// simple properties, so the signals that compare part of a record find the
// assets sharing one with an exact value search and take their hub limits
// from the database's value histograms (internal/hubs).
const (
	// CAAAccountProperty on an FQDN is the accounturi of one of its CAA
	// issue or issuewild records (RFC 8657).
	CAAAccountProperty = "caa_account"
	// DKIMKeyProperty on a <selector>._domainkey name is DKIMKeyDigest of the
	// public key its DKIM TXT record publishes.
	DKIMKeyProperty = "dkim_key"
	// EmailDomainProperty on an email Identifier is the registered domain of
	// its address.
	EmailDomainProperty = "email_domain"
)

// MinDKIMKey is the shortest DKIM public key compared: a shorter one is not a
// real key, or is a revoked empty one.
const MinDKIMKey = 40

// CAAAccountURI returns the accounturi parameter of an issue or issuewild CAA
// record rendered as `<flags> <tag> "<value>"`, or "".
func CAAAccountURI(rec string) string {
	fields := strings.SplitN(strings.TrimSpace(rec), " ", 3)
	if len(fields) != 3 {
		return ""
	}
	if tag := strings.ToLower(fields[1]); tag != "issue" && tag != "issuewild" {
		return ""
	}

	value := strings.Trim(strings.TrimSpace(fields[2]), `"`)
	params := strings.Split(value, ";")
	for _, p := range params[1:] {
		k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "accounturi") {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// DKIMPublicKey returns the base64 public key of a DKIM TXT record (the p=
// tag of a v=DKIM1 record), or "".
func DKIMPublicKey(txt string) string {
	txt = strings.TrimSpace(strings.Trim(txt, `"`))
	if len(txt) < len("v=DKIM1") || !strings.EqualFold(txt[:len("v=DKIM1")], "v=DKIM1") {
		return ""
	}
	for _, part := range strings.Split(txt, ";") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(part), "p="); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// DKIMKeyDigest returns the hex SHA-256 of a DKIM public key with its spaces
// removed, the value DKIMKeyProperty holds.
func DKIMKeyDigest(key string) string {
	sum := sha256.Sum256([]byte(strings.Join(strings.Fields(key), "")))
	return hex.EncodeToString(sum[:])
}

// EmailDomain returns the registered domain of an email address, or "".
func EmailDomain(email string) string {
	_, dom, ok := strings.Cut(strings.ToLower(strings.TrimSpace(email)), "@")
	if !ok || dom == "" {
		return ""
	}
	return RegisteredDomain(dom)
}
