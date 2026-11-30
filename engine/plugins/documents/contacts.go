// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package documents

import (
	"regexp"
	"strings"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
)

// contactWindow is how many lines above an email address its owner's name
// is looked for: a contact block puts the name over the address.
const contactWindow = 2

// capitalizedRe finds runs of two or more capitalized words, where a
// person's name is looked for.
var capitalizedRe = regexp.MustCompile(`\p{Lu}[\p{L}'’.-]*(?:[ \t]+\p{Lu}[\p{L}'’.-]*)+`)

// contactLeads stores the people a document's text lists with their own
// contact details. A personal name on an email address's line, or on one of
// the contactWindow lines above it, whose mailbox spells the name
// (semantics.SpellsName: tflack, tamala.flack for Tamala Flack) is stored as
// a Person: File --contains--> Person, Person --id--> the email, and Person
// --phone--> each phone on the address's or the name's line. emails and
// phones are the addresses and numbers already stored from the text, by
// lower-cased address and by E.164 number.
func (d *documents) contactLeads(e *et.Event, fent *dbt.Entity, text string, emails,
	phones map[string]*dbt.Entity, region string, n *leads) {
	if len(emails) == 0 {
		return
	}

	paired := map[string]bool{}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		for _, addr := range support.ExtractEmailsFromString(line) {
			addr = strings.ToLower(addr)
			eent := emails[addr]
			box, _, _ := strings.Cut(addr, "@")
			if eent == nil || paired[addr] || n.people >= maxLeads {
				continue
			}

			for j := i; j >= max(0, i-contactWindow); j-- {
				raw := spelledName(lines[j], box)
				if raw == "" {
					continue
				}
				// the address is the clue that settles the kind of name
				kind, _, p := support.NameKind(e.Session, raw, nil, []string{addr})
				if kind != semantics.NameKindPerson || p == nil {
					break
				}
				pent, err := support.CreatePersonAsset(e.Session, fent, rel("contains"), p, d.source)
				if err != nil || pent == nil {
					break
				}

				paired[addr] = true
				d.edge(e, pent, "id", eent)
				near := line
				if j != i {
					near += "\n" + lines[j]
				}
				for _, ph := range phoneNumbers(near, region) {
					if pe := phones[ph.E164]; pe != nil {
						d.edge(e, pent, "phone", pe)
					}
				}
				d.dispatch(e, pent, p.FullName)
				n.people++
				break
			}
		}
	}
}

// spelledName returns the name on line whose given and family names the
// mailbox spells, with a middle name or initial between them, or "". A run
// of capitalized words may hold more than the name ("Registrar Tamala
// Flack"), so each word is tried as the given name.
func spelledName(line, mailbox string) string {
	for _, m := range capitalizedRe.FindAllString(line, -1) {
		words := strings.Fields(m)
		for i := range words {
			for j := i + 1; j < len(words) && j <= i+2; j++ {
				first, last := strings.Trim(words[i], ".,"), strings.Trim(words[j], ".,")
				if semantics.SpellsName(mailbox, first, last) {
					return strings.Join(words[i:j+1], " ")
				}
			}
		}
	}
	return ""
}

// authorMailboxes ties each author the document's metadata names to the
// email address in its text whose mailbox spells the author's name
// (semantics.SpellsName: apack for Adam Pack): Person --id--> the email. The
// one document names the author and gives the address, as contactLeads
// pairs a name with the address beside it. A mailbox that spells more than
// one author's name is left unpaired. emails are the addresses stored from
// the text, by lower-cased address.
func (d *documents) authorMailboxes(e *et.Event, authors []author, emails map[string]*dbt.Entity) {
	for addr, eent := range emails {
		box, _, _ := strings.Cut(addr, "@")

		var match *author
		for i, a := range authors {
			if !semantics.SpellsName(box, a.first, a.last) {
				continue
			}
			if match != nil {
				match = nil
				break
			}
			match = &authors[i]
		}
		if match != nil {
			d.edge(e, match.ent, "id", eent)
		}
	}
}
