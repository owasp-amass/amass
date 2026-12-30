// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// dmarcTag returns one tag's value of a DMARC record (RFC 7489 section 6.4).
func dmarcTag(record, tag string) string {
	for _, part := range strings.Split(record, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), tag) {
			return strings.ToLower(strings.TrimSpace(v))
		}
	}

	return ""
}

// spfAll returns the all mechanism of an SPF record with its qualifier, or
// "" when it has none (it may end in a redirect instead).
func spfAll(record string) string {
	for _, term := range strings.Fields(strings.ToLower(record)) {
		if strings.TrimLeft(term, "+-~?") == "all" {
			return term
		}
	}

	return ""
}

func emailFindings(m MailDomain, rules emailRules) []EmailFinding {
	var out []EmailFinding
	add := func(kind, detail, source string) {
		out = append(out, EmailFinding{Kind: kind, Domain: m.Domain, Detail: detail, Source: rules.Sources[source]})
	}

	all := spfAll(m.SPF)
	switch {
	case m.SPF == "":
		add(EmailNoSPF, "no SPF record is stored, so receivers cannot tell forged mail from it", "spf")
	case slices.Contains(rules.PermissiveAll, all):
		add(EmailSPFPermissive, fmt.Sprintf("its SPF record ends in %s, so any server may send as it", all), "spf")
	case slices.Contains(rules.SoftfailAll, all):
		add(EmailSPFSoftfail, "its SPF record ends in "+all+", which marks forged mail but does not reject it", "spf")
	}

	if n := m.SPFLookups; n > spfDNSLookupMechanisms {
		add(EmailSPFManyLookups, fmt.Sprintf("its SPF record and the records it includes use %d DNS-lookup "+
			"mechanisms, over the limit of %d, so receivers return permerror and ignore it", n,
			spfDNSLookupMechanisms), "spf")
	}

	switch {
	case m.DMARC == "":
		add(EmailNoDMARC,
			"no DMARC record is stored (check that its "+rules.DMARCLabel+" name was enumerated)", "dmarc")
	case slices.Contains(rules.MonitorPolicies, m.DMARCPolicy):
		add(EmailDMARCMonitor, "its DMARC policy is p="+m.DMARCPolicy+", so spoofed mail is still delivered", "dmarc")
	default:
		if pct, err := strconv.Atoi(dmarcTag(m.DMARC, "pct")); err == nil && pct < 100 {
			add(EmailDMARCPartial, fmt.Sprintf("its DMARC policy applies to %d%% of failing mail", pct), "dmarc")
		}
	}

	if len(m.MailServers) == 0 && (!strings.EqualFold(strings.TrimSpace(m.SPF), rules.NoneSPF) ||
		m.DMARCPolicy != "reject") {
		add(EmailParked, fmt.Sprintf("has no mail server stored but does not publish %q and a DMARC reject policy; "+
			"a domain that sends no mail can still be spoofed", rules.NoneSPF), "dmarc")
	}

	if m.MTASTSMode != "" && m.MTASTSMode != "enforce" {
		add(EmailMTASTSTesting, "its MTA-STS policy is mode="+m.MTASTSMode+", so it is declared but not enforced; "+
			"senders may still deliver over plaintext or to a mismatched server", "mta_sts")
	}

	for _, w := range m.DKIMWeak {
		add(EmailDKIMWeak, "its DKIM key at "+w+" is a weak RSA key under 1024 bits, which is feasible to forge",
			"dkim")
	}
	for _, sel := range m.DKIMRevoked {
		add(EmailDKIMRevoked, "its DKIM record at "+sel+"."+rules.DKIMLabel+
			" has an empty p= (a revoked key), so that selector cannot sign mail", "dkim")
	}

	return out
}

// dkimKeyHealth classifies a DKIM TXT record's public key: "revoked" when the
// p= tag is present but empty, "weak" (with the key size) when it is an RSA key
// under 1024 bits, and "" otherwise — including ed25519 keys, which are short
// but strong, and keys that cannot be parsed, which are not flagged.
func dkimKeyHealth(txt string) (string, int) {
	tags := map[string]string{}
	for _, part := range strings.Split(txt, ";") {
		if k, v, ok := strings.Cut(strings.TrimSpace(part), "="); ok {
			tags[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}

	p, ok := tags["p"]
	if ok && p == "" {
		return "revoked", 0
	}
	if kt := strings.ToLower(tags["k"]); kt != "" && kt != "rsa" {
		return "", 0
	}

	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(p), ""))
	if err != nil {
		return "", 0
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return "", 0
	}
	if key, ok := pub.(*rsa.PublicKey); ok && key.N.BitLen() < 1024 {
		return "weak", key.N.BitLen()
	}
	return "", 0
}
