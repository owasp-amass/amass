// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
)

// Each matcher takes only its own parameters. SignalParams holds every
// matcher's, so decoding alone cannot tell a parameter given to the wrong
// matcher (a min_servers on a TXT token signal, a misplaced labels); the
// keys a signal gave are kept as it is decoded, and validParams refuses
// any its matcher does not take and checks those it requires. A signal
// whose matcher pivots on a shared value also takes hub (hubMatchers,
// horizontalHubMatchers).

// matcherParams are the parameters each matcher takes, besides hub.
var matcherParams = map[string][]string{
	matchDNSIntoFootprint:      {"labels", "rr_types"},
	matchHTTPRedirect:          {"headers"},
	matchNameToken:             {"min_length", "stop_words"},
	matchNameserverSet:         {"min_servers"},
	matchProviderNameserverSet: {"min_servers"},
	matchPageOrganization:      {"min_length"},
	matchParkedPage:            {"phrases"},
	matchPrivateAddress:        {"ignore_ranges", "min_shared"},
	matchEmailDomain:           {"free_mail"},
	matchReputationListed:      {"feeds"},
	matchReverseDNS:            {"labels"},
	matchFingerprint: {"asset_types", "ignore_values", "min_length", "property",
		"skip_shared_infrastructure"},
	matchCertificateField: {"attribute", "private_issuer"},
	matchTXTToken:         {"txt_prefixes"},
	matchAbbreviation:     {"min_length"},
	matchConflictingID:    {"id_types"},
	matchSharedIdentifier: {"id_types", "names_must_agree"},
	matchParentChild:      {"labels"},
}

// requiredParams checks the parameters a matcher cannot work without.
func requiredParams(matcher string, p SignalParams) error {
	switch matcher {
	case matchTXTToken:
		return need(len(p.TXTPrefixes) > 0, "txt_prefixes required")
	case matchCertificateField:
		return need(p.Attribute != "", "attribute required")
	case matchHTTPRedirect:
		return need(len(p.Headers) > 0, "headers required")
	case matchReverseDNS, matchDNSIntoFootprint, matchParentChild:
		return need(len(p.Labels) > 0, "labels required")
	case matchNameserverSet, matchProviderNameserverSet:
		return need(p.MinServers >= 2, "min_servers must be at least 2")
	case matchFingerprint:
		return need(p.Property != "", "property required")
	case matchNameToken, matchPageOrganization, matchAbbreviation:
		return need(p.MinLength >= 3, "min_length must be at least 3")
	case matchParkedPage:
		return need(len(p.Phrases) > 0, "phrases required")
	case matchReputationListed:
		return need(len(p.Feeds) > 0, "feeds required")
	case matchPrivateAddress:
		return need(p.MinShared >= 2, "min_shared must be at least 2")
	case matchConflictingID, matchSharedIdentifier:
		return need(len(p.IDTypes) > 0, "id_types required")
	}
	return nil
}

// need is ok, or the error msg.
func need(ok bool, msg string) error {
	if !ok {
		return errors.New(msg)
	}
	return nil
}

// UnmarshalJSON decodes the parameters, refusing a key no matcher takes,
// and keeps the keys given for validParams.
func (p *SignalParams) UnmarshalJSON(b []byte) error {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(b, &keys); err != nil {
		return err
	}

	type plain SignalParams
	var v plain
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		return err
	}

	*p = SignalParams(v)
	p.given = nil
	for k := range keys {
		p.given = append(p.given, k)
	}
	sort.Strings(p.given)
	return nil
}

// validParams checks that a signal gives only the parameters its matcher
// takes, and those it requires.
func validParams(s OwnershipSignal) error {
	takes := matcherParams[s.Matcher]
	hub := hubMatchers[s.Matcher] || horizontalHubMatchers[s.Matcher]
	for _, k := range s.Params.given {
		if !slices.Contains(takes, k) && (k != "hub" || !hub) {
			return fmt.Errorf("signal %s: the %s matcher does not take the parameter %q", s.ID, s.Matcher, k)
		}
	}
	if err := requiredParams(s.Matcher, s.Params); err != nil {
		return fmt.Errorf("signal %s: %w", s.ID, err)
	}
	return nil
}
