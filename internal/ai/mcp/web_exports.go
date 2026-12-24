// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
	lenscli "github.com/owasp-amass/amass/v5/internal/lens/cli"
	"github.com/owasp-amass/amass/v5/internal/secrets"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// The Exports page makes the files the export commands write and runs the
// deliveries the configuration names, and the Data sources page shows
// which sources have their credentials. A file is made for any link, as
// the export tools give theirs to any reader; what contacts another system
// or changes a key is the operator's.

// webDeliveryTimeout bounds the deliveries to every configured system.
const webDeliveryTimeout = 15 * time.Minute

type webExportMenu struct {
	Files []lenscli.ExportFile `json:"files"`
	// Deliveries are those the configuration names, for an operator's
	// link, and DeliveryError why they cannot be read.
	Deliveries    []string `json:"deliveries"`
	DeliveryError string   `json:"delivery_error,omitempty"`
	// Scope is what the files that aim other tools are held to.
	Scope string `json:"scope,omitempty"`
}

// pageConfig is the server's configuration as it is now.
func (v *VizLinks) pageConfig() (*config.Config, error) {
	if op := v.Operator; op != nil && op.Collect != nil && op.Collect.Config != nil {
		return op.Collect.Config()
	}
	cfg := config.NewConfig()
	if file := v.configFiles().Current; file != "" {
		if err := config.AcquireConfig("", file, cfg); err != nil {
			return nil, fmt.Errorf("the configuration cannot be read: %w", err)
		}
	}
	return cfg, nil
}

func (v *VizLinks) webExports(l vizLink) (webExportMenu, error) {
	out := webExportMenu{Files: lenscli.ExportFiles(), Deliveries: []string{}}
	cfg, err := v.pageConfig()
	if err != nil {
		return out, err
	}
	out.Scope = cfg.ExportScope()
	if v.webAccess(l).Operator {
		steps, err := lenscli.Deliveries(cfg)
		if err != nil {
			out.DeliveryError = err.Error()
		}
		out.Deliveries = append(out.Deliveries, steps...)
	}
	return out, nil
}

// webFile is a file made for the page to save.
type webFile struct {
	webSubject
	File    string `json:"file"`
	Type    string `json:"type"`
	Content string `json:"content"`
	// Notes are what the command says beside the file: what it holds and
	// what was left out.
	Notes []string `json:"notes"`
}

func (v *VizLinks) webExportFile(ctx context.Context, q url.Values) (webFile, error) {
	root, out, err := v.webRoot(ctx, q.Get("subject"))
	if err != nil || len(out.Candidates) > 0 {
		return webFile{webSubject: out}, err
	}
	cfg, err := v.pageConfig()
	if err != nil {
		return webFile{}, err
	}
	chosen := map[string]string{}
	for k := range q {
		if k != "name" && k != "subject" {
			chosen[k] = q.Get(k)
		}
	}
	var content, notes bytes.Buffer
	file, err := lenscli.WriteExportFile(ctx, v.Runner.Graph, cfg, root, q.Get("name"), chosen, &content, &notes)
	if err != nil {
		return webFile{}, err
	}
	return webFile{webSubject: out, File: file.File, Type: file.Type, Content: content.String(),
		Notes: linesOf(notes.String())}, nil
}

func linesOf(text string) []string {
	out := []string{}
	for line := range strings.Lines(text) {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// webConfirmed is a question with what confirms it, or what was done.
type webConfirmed struct {
	webSubject
	Question string `json:"question,omitempty"`
	Confirm  string `json:"confirm,omitempty"`
	// Log is what a preview shows or a delivery did, and Failed whether
	// some of it failed.
	Log    string `json:"log,omitempty"`
	Failed bool   `json:"failed,omitempty"`
	Done   bool   `json:"done,omitempty"`
}

// webPost reads what an operator's page posted into req, or answers why
// not.
func (v *VizLinks) webPost(w http.ResponseWriter, r *http.Request, l vizLink, req any) bool {
	if !jsonPost(w, r) {
		return false
	}
	if a := v.webAccess(l); !a.Operator {
		writeExploreError(w, http.StatusForbidden, errors.New(a.Reason))
		return false
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxWebToolArgs)).Decode(req); err != nil {
		writeExploreError(w, http.StatusBadRequest, fmt.Errorf("the request could not be read: %w", err))
		return false
	}
	return true
}

// serveDeliver runs the deliveries options.export.run names for a subject:
// {"subject", "confirm"}. Without the confirmation of these very
// deliveries it previews them, which sends nothing.
func (v *VizLinks) serveDeliver(w http.ResponseWriter, r *http.Request, l vizLink) {
	var req struct{ Subject, Confirm string }
	if !v.webPost(w, r, l, &req) {
		return
	}
	// a delivery outlives a closed page
	ctx, cancel := context.WithTimeout(lens.WithUnvetted(lens.WithAdmitted(context.WithoutCancel(r.Context()),
		v.Journal.AdmittedDomains()), v.Journal.UnvettedDomains()), webDeliveryTimeout)
	defer cancel()
	out, err := v.deliver(ctx, req.Subject, req.Confirm)
	if err != nil {
		writeExploreError(w, http.StatusUnprocessableEntity, err)
		return
	}
	_ = json.NewEncoder(w).Encode(out)
}

func (v *VizLinks) deliver(ctx context.Context, subject, confirm string) (webConfirmed, error) {
	root, about, err := v.webRoot(ctx, subject)
	if err != nil || len(about.Candidates) > 0 {
		return webConfirmed{webSubject: about}, err
	}
	cfg, err := v.pageConfig()
	if err != nil {
		return webConfirmed{}, err
	}
	steps, err := lenscli.Deliveries(cfg)
	if err != nil {
		return webConfirmed{}, err
	}
	if len(steps) == 0 {
		return webConfirmed{}, errors.New("the configuration names no deliveries (options.export.run)")
	}

	digest := confirmation(append([]string{"deliver", root.ID}, steps...)...)
	apply := confirms(confirm, digest)
	var log bytes.Buffer
	err = lenscli.Deliver(ctx, v.Runner.Graph, cfg, v.Operator.Graph.Repo, v.reviewJournal(), root, apply, &log)
	out := webConfirmed{webSubject: about, Log: strings.TrimSpace(log.String()), Failed: err != nil, Done: apply}
	if err != nil && out.Log == "" {
		return webConfirmed{}, err
	}
	if !apply {
		out.Question = fmt.Sprintf("Send what is stored for %s to your tools?", graph.AssetLabel(root))
		out.Confirm = digest
	}
	return out, nil
}

// webSource is a data source that needs credentials.
type webSource struct {
	Name  string `json:"name"`
	Finds string `json:"finds"`
	Free  bool   `json:"free,omitempty"`
	// Needs are the credentials it asks for, and From where it has them:
	// the environment and credential sets, by name.
	Needs []string `json:"needs"`
	From  []string `json:"from"`
}

type webSourceList struct {
	Sources []webSource `json:"sources"`
	// CanAdd is whether this server can store a key, and Reason why not.
	CanAdd bool   `json:"can_add"`
	Reason string `json:"reason,omitempty"`
}

// sourceNote is what data_source_keys.json says of a source.
type sourceNote struct {
	Finds string `json:"finds"`
	Free  bool   `json:"free,omitempty"`
}

func sourceNotes() (map[string]sourceNote, error) {
	var c struct {
		License string                `json:"_license"`
		About   string                `json:"_about"`
		Sources map[string]sourceNote `json:"sources"`
	}
	if err := graph.DecodeStrict(semantics.File("data_source_keys.json"), &c); err != nil {
		return nil, fmt.Errorf("data_source_keys.json: %w", err)
	}
	return c.Sources, nil
}

func (v *VizLinks) webSources(l vizLink) (webSourceList, error) {
	out := webSourceList{Sources: []webSource{}}
	access := v.webAccess(l)
	if !access.Operator {
		return out, errors.New(access.Reason)
	}
	op := v.Operator
	from, err := secrets.Sources(op.Secrets, os.Environ())
	if err != nil {
		return out, err
	}
	notes, err := sourceNotes()
	if err != nil {
		return out, err
	}
	for name, fields := range op.Keyed {
		s := webSource{Name: name, Finds: notes[name].Finds, Free: notes[name].Free, Needs: []string{}, From: []string{}}
		for _, f := range pageFields(fields) {
			s.Needs = append(s.Needs, f.Label)
		}
		s.From = append(s.From, from[secrets.SourceKey(name)]...)
		out.Sources = append(out.Sources, s)
	}
	slices.SortFunc(out.Sources, func(a, b webSource) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	if out.CanAdd = op.KeyLinks != nil; !out.CanAdd {
		out.Reason = "This server has no key to encrypt credentials with, so they can only be given in its " +
			"environment. amass secrets new-key makes one."
	}
	return out, nil
}

// serveKeyRemove takes a data source's credentials out of one credential
// set: {"source", "set", "confirm"}.
func (v *VizLinks) serveKeyRemove(w http.ResponseWriter, r *http.Request, l vizLink) {
	var req struct{ Source, Set, Confirm string }
	if !v.webPost(w, r, l, &req) {
		return
	}
	out, err := v.removeKey(req.Source, req.Set, req.Confirm)
	if err != nil {
		writeExploreError(w, http.StatusUnprocessableEntity, err)
		return
	}
	_ = json.NewEncoder(w).Encode(out)
}

func (v *VizLinks) removeKey(source, set, confirm string) (webConfirmed, error) {
	store := v.Operator.Secrets
	if _, keyed := v.Operator.Keyed[source]; store == nil || !keyed {
		return webConfirmed{}, fmt.Errorf("no credentials are stored for %q", source)
	}
	entries, err := store.List()
	if err != nil {
		return webConfirmed{}, err
	}
	entries = slices.DeleteFunc(entries, func(e secrets.Entry) bool {
		return e.Set != set || secrets.SourceKey(e.Source) != secrets.SourceKey(source)
	})
	if len(entries) == 0 {
		return webConfirmed{}, fmt.Errorf("the set %s has no credentials for %s", set, source)
	}
	digest := confirmation("remove key", source, set)
	if !confirms(confirm, digest) {
		return webConfirmed{Confirm: digest, Question: fmt.Sprintf("Remove the %s credentials from the set %s?",
			source, set)}, nil
	}
	for _, e := range entries {
		if err := store.Delete(e.Set, e.Source, e.Field, "the web interface"); err != nil {
			return webConfirmed{}, err
		}
	}
	return webConfirmed{Done: true}, nil
}
