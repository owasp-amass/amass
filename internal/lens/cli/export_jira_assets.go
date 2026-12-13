// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/inventory"
	"github.com/owasp-amass/amass/v5/internal/inventory/jiraassets"
)

// jiraAssetsName names Jira Service Management Assets in -to and -from,
// and its settings in the configuration (options.export.jira-assets).
const jiraAssetsName = "jira-assets"

// jiraAssetsSource is the name its credentials are stored under: amass
// secrets set -set export Jira-Assets username (the account's email
// address) and apikey (an API token of the account).
const jiraAssetsSource = "Jira-Assets"

// jiraAssetsSettings are the settings of options.export.jira-assets that
// are not a kind's: where the workspace's API is, the attributes that
// hold an object's status and owner, a product's version and when a
// certificate expires, and the attribute and the text that mark what
// Amass creates. Each kind adds <kind>_type, the number of the object
// type that holds it, and <kind>_attribute, the attribute that names it
// there.
var jiraAssetsSettings = []string{"url", "status_attribute", "owner_attribute", "version_attribute",
	"expires_attribute", "source_attribute", "source"}

// jiraAssetsAPI is the Assets workspace read or written (jiraassets.Client).
type jiraAssetsAPI interface {
	Read(ctx context.Context, opt jiraassets.Options) (*jiraassets.Snapshot, error)
	Apply(ctx context.Context, items []jiraassets.Create, s *jiraassets.Snapshot, opt jiraassets.Options) (int, error)
}

// jiraAssetsSystem is an Assets workspace as a system of record.
type jiraAssetsSystem struct {
	api jiraAssetsAPI
	opt jiraassets.Options
}

// newJiraAssetsSystem makes Jira Assets from its settings: a mapping for
// each kind that names an object type.
func newJiraAssetsSystem(settings map[string]string, secret secretOf, connect bool) (inventorySystem, error) {
	known := append([]string{}, jiraAssetsSettings...)
	s := jiraAssetsSystem{opt: jiraassets.Options{StatusAttribute: settings["status_attribute"],
		OwnerAttribute: settings["owner_attribute"], VersionAttribute: settings["version_attribute"],
		ExpiresAttribute: settings["expires_attribute"], SourceAttribute: settings["source_attribute"],
		Source: settings["source"]}}
	for _, kind := range inventory.Kinds() {
		known = append(known, string(kind)+"_type", string(kind)+"_attribute")
		if typeID := settings[string(kind)+"_type"]; typeID != "" {
			s.opt.Mappings = append(s.opt.Mappings, jiraassets.Mapping{Kind: kind, TypeID: typeID,
				Attribute: settings[string(kind)+"_attribute"]})
		}
	}
	if err := checkSettings(jiraAssetsName, settings, known); err != nil {
		return nil, err
	}
	if !connect {
		return s, nil
	}
	var auth jiraassets.Auth
	var err error
	if auth.Email, err = secret(jiraAssetsSource, "username"); err != nil {
		return nil, err
	}
	if auth.Token, err = secret(jiraAssetsSource, "apikey"); err != nil {
		return nil, err
	}
	client, err := jiraassets.New(settings["url"], auth)
	if err != nil {
		return nil, err
	}
	s.api = client
	return s, nil
}

func (s jiraAssetsSystem) label() string { return "Jira Assets" }

func (s jiraAssetsSystem) read(ctx context.Context) (inventory.File, error) {
	snapshot, err := s.api.Read(ctx, s.opt)
	if err != nil {
		return inventory.File{}, err
	}
	return snapshot.Inventory()
}

// writeFiles writes nothing: Assets' own importer reads the plain
// inventory file and maps its columns to attributes on its own screen.
func (s jiraAssetsSystem) writeFiles(string, inventory.Held) ([]string, []string, error) {
	return nil, nil, errors.New("jira assets imports the plain inventory file: write it with amass export " +
		"inventory -format csv -o <file>, and map its kind and asset columns in the Assets importer")
}

// push shows what the workspace holds no object for, of the kinds mapped;
// with apply it creates an object for each. It changes no object and
// deletes none.
func (s jiraAssetsSystem) push(ctx context.Context, held inventory.Held, apply bool, out io.Writer) ([]string, error) {
	snapshot, err := s.api.Read(ctx, s.opt)
	if err != nil {
		return nil, err
	}
	missing := snapshot.Missing(jiraassets.Wanted(held, s.opt))
	for _, c := range missing {
		_, _ = fmt.Fprintf(out, "  create %s %s\n", c.Kind, c.Value)
	}
	notes := s.unmapped(held)

	switch {
	case len(missing) == 0:
		_, err = fmt.Fprintln(out, "Jira Assets already holds what Amass holds of the kinds mapped.")
		return notes, err
	case !apply:
		_, err = fmt.Fprintf(out, "%d objects to create. Nothing was changed in Jira Assets: add -apply to do it.\n",
			len(missing))
		return notes, err
	}
	created, err := s.api.Apply(ctx, missing, snapshot, s.opt)
	_, _ = fmt.Fprintf(out, "Created %d objects in Jira Assets.\n", created)
	return notes, err
}

// unmapped says which kinds Amass holds assets of that no object type is
// mapped for, so they were neither compared nor created.
func (s jiraAssetsSystem) unmapped(held inventory.Held) []string {
	mapped := map[inventory.Kind]bool{}
	for _, m := range s.opt.Mappings {
		mapped[m.Kind] = true
	}
	left := map[string]bool{}
	for _, it := range held.Items {
		if !it.Derived && !mapped[it.Kind] {
			left[string(it.Kind)] = true
		}
	}
	if len(left) == 0 {
		return nil
	}
	kinds := make([]string, 0, len(left))
	for k := range left {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	return []string{fmt.Sprintf("No object type is mapped for: %s. Name one for a kind as <kind>_type in "+
		"options.export.%s to include it.", strings.Join(kinds, ", "), jiraAssetsName)}
}
