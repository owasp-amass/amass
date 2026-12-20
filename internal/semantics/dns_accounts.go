// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package semantics

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"sync"
)

// The kinds of DNS record values dns_accounts.json reads.
const (
	DNSAccountCNAME        = "cname"
	DNSAccountSPFInclude   = "spf_include"
	DNSAccountDMARCMailbox = "dmarc_mailbox"
)

type dnsAccount struct {
	Provider string `json:"provider"`
	Record   string `json:"record"`
	IDType   string `json:"id_type"`
	Pattern  string `json:"pattern"`
	Source   string `json:"source,omitempty"`
	re       *regexp.Regexp
}

var loadDNSAccounts = sync.OnceValue(func() []dnsAccount {
	var c struct {
		License  string       `json:"_license"`
		About    string       `json:"_about"`
		Accounts []dnsAccount `json:"accounts"`
	}
	dec := json.NewDecoder(bytes.NewReader(File("dns_accounts.json")))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		panic("dns_accounts.json: " + err.Error())
	}
	for i, a := range c.Accounts {
		switch a.Record {
		case DNSAccountCNAME, DNSAccountSPFInclude, DNSAccountDMARCMailbox:
		default:
			panic("dns_accounts.json: unknown record kind " + a.Record)
		}
		if a.Provider == "" || a.IDType == "" {
			panic("dns_accounts.json: provider and id_type are required")
		}
		if a.Source != "" && !strings.HasPrefix(a.Source, "https://") {
			panic("dns_accounts.json: the source of " + a.Provider + " is not an https URL")
		}
		re := regexp.MustCompile("(?i)" + a.Pattern)
		if re.NumSubexp() < 1 {
			panic("dns_accounts.json: the pattern of " + a.Provider + " has no group")
		}
		c.Accounts[i].re = re
	}
	return c.Accounts
})

// DNSAccount returns the customer account a DNS record value names
// (dns_accounts.json): the Identifier type it is stored as and its value,
// the provider and the account as provider:account. record is the kind of
// value (DNSAccountCNAME and the others).
func DNSAccount(record, value string) (idType, account string, ok bool) {
	v := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	for _, a := range loadDNSAccounts() {
		if a.Record != record {
			continue
		}
		if m := a.re.FindStringSubmatch(v); m != nil && m[1] != "" {
			return a.IDType, a.Provider + ":" + strings.ToLower(m[1]), true
		}
	}
	return "", "", false
}

// DNSAccountOf returns the account a DNS record value names at provider
// alone (dns_accounts.json), without the provider: prefix, or "".
func DNSAccountOf(provider, record, value string) string {
	_, account, ok := DNSAccount(record, value)
	if !ok {
		return ""
	}
	if rest, found := strings.CutPrefix(account, provider+":"); found {
		return rest
	}
	return ""
}

// DNSAccountTypes are the Identifier types dns_accounts.json stores
// accounts as.
func DNSAccountTypes() []string {
	var out []string
	for _, a := range loadDNSAccounts() {
		found := false
		for _, t := range out {
			found = found || t == a.IDType
		}
		if !found {
			out = append(out, a.IDType)
		}
	}
	return out
}
