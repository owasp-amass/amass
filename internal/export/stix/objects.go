// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package stix

import (
	"bytes"
	"encoding/json"
	"io"
	"sort"
	"strconv"
)

// SpecVersion is the version of STIX written.
const SpecVersion = "2.1"

// The types of object written.
const (
	typeBundle        = "bundle"
	typeIdentity      = "identity"
	typeMarking       = "marking-definition"
	typeReport        = "report"
	typeNote          = "note"
	typeVulnerability = "vulnerability"
	typeAttackPattern = "attack-pattern"
	typeInfra         = "infrastructure"
	typeRelationship  = "relationship"
	typeDomain        = "domain-name"
	typeIPv4          = "ipv4-addr"
	typeIPv6          = "ipv6-addr"
	typeAS            = "autonomous-system"
	typeURL           = "url"
	typeCertificate   = "x509-certificate"
	typeSoftware      = "software"
	typeAccount       = "user-account"
)

// The relationships written. resolves-to, belongs-to, consists-of, has and
// targets are the standard's own for the objects they join here;
// related-to is its relationship for everything else.
const (
	relResolvesTo = "resolves-to"
	relBelongsTo  = "belongs-to"
	relConsistsOf = "consists-of"
	relHas        = "has"
	relTargets    = "targets"
	relRelatedTo  = "related-to"
)

// Object is one STIX object: the properties of every type written, each
// left out when it is not set.
type Object struct {
	Type        string `json:"type"`
	SpecVersion string `json:"spec_version,omitempty"`
	ID          string `json:"id"`
	CreatedBy   string `json:"created_by_ref,omitempty"`
	Created     string `json:"created,omitempty"`
	Modified    string `json:"modified,omitempty"`

	Name          string `json:"name,omitempty"`
	Description   string `json:"description,omitempty"`
	IdentityClass string `json:"identity_class,omitempty"`

	// an observable's value: a name, an address or a range, a web address
	Value        string `json:"value,omitempty"`
	Number       int    `json:"number,omitempty"`
	SerialNumber string `json:"serial_number,omitempty"`
	UserID       string `json:"user_id,omitempty"`

	FirstSeen string `json:"first_seen,omitempty"`
	LastSeen  string `json:"last_seen,omitempty"`

	RelationshipType string `json:"relationship_type,omitempty"`
	SourceRef        string `json:"source_ref,omitempty"`
	TargetRef        string `json:"target_ref,omitempty"`

	Published  string   `json:"published,omitempty"`
	Abstract   string   `json:"abstract,omitempty"`
	Content    string   `json:"content,omitempty"`
	ObjectRefs []string `json:"object_refs,omitempty"`

	KillChainPhases    []KillChainPhase    `json:"kill_chain_phases,omitempty"`
	ExternalReferences []ExternalReference `json:"external_references,omitempty"`
	Labels             []string            `json:"labels,omitempty"`

	DefinitionType string            `json:"definition_type,omitempty"`
	Definition     map[string]string `json:"definition,omitempty"`
	// a marking definition an extension defines says what it is here
	Extensions map[string]map[string]string `json:"extensions,omitempty"`

	ObjectMarkingRefs []string `json:"object_marking_refs,omitempty"`
}

// KillChainPhase is a phase of a kill chain an attack pattern belongs to.
type KillChainPhase struct {
	KillChainName string `json:"kill_chain_name"`
	PhaseName     string `json:"phase_name"`
}

// ExternalReference points at what an object is called elsewhere: a CVE,
// an ATT&CK technique.
type ExternalReference struct {
	SourceName string `json:"source_name"`
	ExternalID string `json:"external_id,omitempty"`
	URL        string `json:"url,omitempty"`
}

// Bundle is a STIX bundle: the objects of one export.
type Bundle struct {
	Type    string   `json:"type"`
	ID      string   `json:"id"`
	Objects []Object `json:"objects"`
}

// Counts is how many objects of each type the bundle holds.
func (b Bundle) Counts() map[string]int {
	out := map[string]int{}
	for _, o := range b.Objects {
		out[o.Type]++
	}
	return out
}

// Types lists the types of object in the bundle, in order.
func (b Bundle) Types() []string {
	counts := b.Counts()
	out := make([]string, 0, len(counts))
	for t := range counts {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// Write writes the bundle as JSON. Text is escaped as JSON requires and
// no further, so that a web address reads as it was stored.
func (b Bundle) Write(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(b)
}

// Encoded gives each object as JSON on its own, for a request that
// carries objects without their bundle.
func (b Bundle) Encoded() ([]json.RawMessage, error) {
	out := make([]json.RawMessage, 0, len(b.Objects))
	for _, o := range b.Objects {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(o); err != nil {
			return nil, err
		}
		out = append(out, bytes.TrimSpace(buf.Bytes()))
	}
	return out, nil
}

// title is what an object is called: its name, or an observable's value.
func (o Object) title() string {
	for _, v := range []string{o.Name, o.Value, o.SerialNumber, o.UserID} {
		if v != "" {
			return v
		}
	}
	if o.Number != 0 {
		return "AS" + strconv.Itoa(o.Number)
	}
	return o.ID
}

// observable reports whether a type is a cyber-observable object's: it
// carries no times and no maker of its own.
func observable(objectType string) bool {
	switch objectType {
	case typeDomain, typeIPv4, typeIPv6, typeAS, typeURL, typeCertificate, typeSoftware, typeAccount:
		return true
	}
	return false
}
