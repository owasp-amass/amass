// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package attribution

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	orgsupport "github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	"github.com/owasp-amass/amass/v5/internal/coord"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/review"
	dbt "github.com/owasp-amass/asset-db/types"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

const (
	// defaultMergeCheck is how often the merge watcher checks whether the
	// enumeration's other work has drained.
	defaultMergeCheck = 2 * time.Second
	// mergeSettled is how many checks in a row must find the other work
	// drained before merges run.
	mergeSettled = 2
	// mergeTimeout bounds the duplicate search and its merges.
	mergeTimeout = 5 * time.Minute
	// defaultOthersWait is how long, once its own work has drained, a
	// session in auto mode waits for the engine's other sessions before it
	// records its proposals without applying them. It is well inside the
	// enum client's default 30 minutes without progress.
	defaultOthersWait = 10 * time.Minute
)

// mergeLease is the lease of the engine applying merges, so engines on one
// database do not merge the same organizations at once; mergeLeaseTTL is how
// long it lasts unless renewed.
const (
	mergeLease    = "sweep:merge-duplicates"
	mergeLeaseTTL = 2 * time.Minute
)

// watchMerges finds duplicate organizations once the session's own work
// has drained and records the merge proposals in the journal. It also
// records contradicted legal identities and each enumerated domain's
// departments for review. In auto mode it then applies the proposed merges,
// first retracting automatic ownership writes whose evidence is gone; those
// writes also wait for the engine's other sessions to drain, since merging
// earlier could delete an organization another session is still writing
// to, and one pass runs at a time. When other sessions stay busy longer
// than othersWait, the proposals are recorded without being applied, for
// review or a later run: a long enumeration elsewhere must not hold this
// session open (the enum client ends a session after its timeout without
// progress) or keep its proposals from being recorded. The watcher holds
// one unit of background work, counted by its caller, so the session is not
// reported finished before the pass runs; it releases the unit when it
// returns.
func (t *tracker) watchMerges() {
	defer t.sess.Stats().AddBackground(-1)

	settled := 0
	var drainedAt time.Time
	tick := time.NewTicker(t.p.mergeCheck)
	defer tick.Stop()
	for {
		select {
		case <-t.sess.Ctx().Done():
			return
		case <-tick.C:
		}
		if t.sess.Done() {
			return
		}
		if !t.drained() {
			settled, drainedAt = 0, time.Time{}
			continue
		}
		if drainedAt.IsZero() {
			drainedAt = time.Now()
		}

		// Only auto mode writes, so only it waits for other sessions.
		write := t.mode == config.AttributionAuto
		if write && t.p.othersBusy(t) {
			if time.Since(drainedAt) < t.p.othersWait {
				settled = 0
				continue
			}

			write = false
			t.sess.Log().Info("AI duplicate search records its merge proposals without applying them",
				"reason", "other enumerations on this engine are still writing",
				slog.Group("plugin", "name", t.p.name))
		}

		settled++
		if settled >= mergeSettled {
			t.p.mergeMu.Lock()
			release := func() {}
			if write {
				// engines on one database apply merges one at a time
				var ok bool
				if release, ok = coord.OpenLeases(t.sess.DB()).Hold(t.sess.Ctx(), mergeLease,
					mergeLeaseTTL); !ok {
					write = false
					t.sess.Log().Info("AI duplicate search records its merge proposals without applying them",
						"reason", "another engine on this database is applying merges",
						slog.Group("plugin", "name", t.p.name))
				}
			}
			t.mergeDuplicates(write)
			release()
			t.p.mergeMu.Unlock()
			return
		}
	}
}

// othersBusy reports whether any other session of this engine still has
// work besides background work, such as its own merge watcher.
func (p *plugin) othersBusy(self *tracker) bool {
	p.mu.Lock()
	others := make([]*tracker, 0, len(p.sessions))
	for _, t := range p.sessions {
		if t != self {
			others = append(others, t)
		}
	}

	p.mu.Unlock()

	for _, t := range others {
		if !t.sess.Done() && t.sess.Ctx().Err() == nil && !t.drained() {
			return true
		}
	}

	return false
}

// drained reports whether only background work remains and no attribution
// pass is pending.
func (t *tracker) drained() bool {
	if t.busy() {
		return false
	}

	return support.SessionDrained(t.sess.Stats())
}

// mergeDuplicates records the duplicate organizations as merge proposals
// and, when write is set, merges the proposed pairs that are still pending
// after retracting automatic writes whose evidence is gone.
func (t *tracker) mergeDuplicates(write bool) {
	ctx, cancel := context.WithTimeout(t.sess.Ctx(), mergeTimeout)
	defer cancel()

	adapter := oamrepo.New(t.sess.DB(), t.sess.Config())
	if write {
		t.recheck(ctx, adapter)
	}

	report, err := t.duplicateReport(ctx, adapter)
	if err != nil {
		t.sess.Log().Error("AI duplicate search failed", "error", err, slog.Group("plugin", "name", t.p.name))
		return
	}

	if _, err := t.journal.SubmitDuplicates(review.DuplicateProposals(report)); err != nil {
		t.sess.Log().Error("AI duplicate search could not record proposals", "error", err,
			slog.Group("plugin", "name", t.p.name))
		return
	}

	merged, held := 0, 0
	if write {
		state, err := t.journal.DuplicateState()
		if err != nil {
			t.sess.Log().Error("AI duplicate search could not read the journal", "error", err,
				slog.Group("plugin", "name", t.p.name))
			return
		}

		for _, c := range report.Candidates {
			id := review.DuplicateProposalID(c.Survivor, c.Duplicate)
			e, ok := state[id]
			// Only proposed pairs nobody has decided on: a rejected or undone
			// merge is never applied again.
			if !ok || c.Decision != lens.GapPropose || e.Status != review.ProposalPending {
				continue
			}
			// a contact record beside only an address shows common control,
			// not one company: a person decides
			if !lens.AutoMergeable(c.Signals) {
				held++
				continue
			}

			if _, err := review.ApplyMerge(ctx, adapter, t.journal, e.Proposal, review.AutomaticReviewer); err != nil {
				// An earlier merge in this pass can remove one of the pair.
				t.sess.Log().Info("AI duplicate merge skipped", "proposal", id, "error", err,
					slog.Group("plugin", "name", t.p.name))
				continue
			}

			merged++
			t.sess.Log().Info("AI merged a duplicate organization", "duplicate", e.Proposal.Duplicate,
				"duplicate_id", e.Proposal.DuplicateID, "survivor", e.Proposal.Survivor,
				"survivor_id", e.Proposal.SurvivorID, "proposal", id, slog.Group("plugin", "name", t.p.name))
		}
	}

	t.recordIdentityConflicts(ctx, adapter)
	t.recordFamilies(ctx, adapter)
	t.recordWebsiteUnits(ctx, adapter)
	t.recordPersonDuplicates(ctx, adapter)

	state, err := t.journal.DuplicateState()
	if err != nil {
		return
	}

	pending := 0
	for _, p := range review.DuplicateProposals(report) {
		if e, ok := state[p.ID]; ok && e.Status == review.ProposalPending {
			pending++
		}
	}
	if pending > 0 || merged > 0 {
		t.sess.Log().Info("AI duplicate search compared the organizations", "organizations", report.Organizations,
			"merged", merged, "for_review", pending, "journal", t.journal.Path, "without_registry_identifier", held,
			slog.Group("plugin", "name", t.p.name))
	}
}

// duplicateReport compares the organizations this enumeration touched — in
// scope or not, since the run created or re-touched them — against one another
// and against the others that share a name, identifier, account, website,
// phone or address with one of them, and returns the duplicate candidates. It drives
// the comparison from the touched organizations and bounded reverse lookups
// rather than a whole-database scan, so its cost tracks the enumeration's own
// size: a session that brings in a handful of organizations reads a handful of
// buckets, whatever the size of the database. The whole-database sweep remains
// available on demand as the `amass db dup-orgs` operation. A signal shared
// by more than lens.GapMaxShared organizations is too common to be meaningful,
// so that bucket is skipped, matching the sweep's handling of an over-full
// bucket and keeping the candidate set bounded.
func (t *tracker) duplicateReport(ctx context.Context, adapter oamrepo.Adapter) (lens.DuplicateReport, error) {
	t.mu.Lock()
	touched := make([]*dbt.Entity, 0, len(t.allOrgs))
	for _, o := range t.allOrgs {
		touched = append(touched, o)
	}
	t.mu.Unlock()

	return t.duplicateReportFor(ctx, adapter, touched)
}

// duplicateReportFor compares the given organizations against one another and
// against the others that share a name, identifier, platform account, website,
// phone or address with one of them, and returns the duplicate candidates. It
// is the bounded core the at-drain pass (over every touched organization) and
// the incremental pass (over the organizations touched, or better identified,
// since the last pass) both drive.
func (t *tracker) duplicateReportFor(ctx context.Context, adapter oamrepo.Adapter,
	touched []*dbt.Entity) (lens.DuplicateReport, error) {
	seedIDs := make([]string, 0, len(touched))
	candSet := make(map[string]struct{})
	for _, o := range touched {
		if o == nil || o.Asset == nil {
			continue
		}
		seedIDs = append(seedIDs, o.ID)

		var names []string
		if org, ok := o.Asset.(*oamorg.Organization); ok {
			for _, n := range []string{org.Name, org.LegalName} {
				if n != "" {
					names = append(names, n)
				}
			}
		}

		lookups := [][]*dbt.Entity{
			orgsupport.OrgsSharingName(t.sess, names),
			orgsupport.OrgsSharingIdentifier(t.sess, o),
			orgsupport.OrgsSharingAccount(t.sess, o),
			orgsupport.OrgsSharingWebsite(t.sess, o),
			orgsupport.OrgsSharingPhone(t.sess, o),
			orgsupport.OrgsSharingAddress(t.sess, o),
		}
		for _, cands := range lookups {
			if len(cands) > lens.GapMaxShared {
				continue
			}
			for _, c := range cands {
				if c != nil && c.ID != o.ID {
					candSet[c.ID] = struct{}{}
				}
			}
		}
	}

	candidateIDs := make([]string, 0, len(candSet))
	for id := range candSet {
		candidateIDs = append(candidateIDs, id)
	}

	return lens.CompareOrganizations(ctx, adapter, seedIDs, candidateIDs)
}

// incrementalProposals raises duplicate and identity proposals for the
// organizations touched since the last pass, so they accumulate for review
// while the enumeration runs rather than only at drain. It records proposals
// only: quietMerges applies the strong ones once their organizations have
// gone unwritten, and the drain pass the rest. Each organization is
// compared when it is first touched and again once more identifies it
// (reconsider), so the per-pass cost is bounded by what changed, not the
// run's total, and the de-dupe in the journal makes a proposal the drain
// pass also finds harmless.
func (t *tracker) incrementalProposals(ctx context.Context, adapter oamrepo.Adapter) {
	if t.journal == nil {
		return
	}

	t.reconsider(ctx, adapter)

	t.mu.Lock()
	var delta []*dbt.Entity
	ids := make([]string, 0)
	for id, o := range t.allOrgs {
		if _, done := t.dupProcessed[id]; done {
			continue
		}
		t.dupProcessed[id] = ""
		delta = append(delta, o)
		ids = append(ids, id)
	}
	t.mu.Unlock()
	t.noteIdentity(ctx, delta)

	if len(delta) == 0 {
		return
	}

	if report, err := t.duplicateReportFor(ctx, adapter, delta); err != nil {
		t.sess.Log().Error("AI incremental duplicate search failed", "error", err,
			slog.Group("plugin", "name", t.p.name))
	} else if added, err := t.journal.SubmitDuplicates(review.DuplicateProposals(report)); err != nil {
		t.sess.Log().Error("AI incremental duplicate search could not record proposals", "error", err,
			slog.Group("plugin", "name", t.p.name))
	} else if len(added) > 0 {
		t.sess.Log().Info("AI duplicate search raised merge proposals for review", "proposals", len(added),
			"journal", t.journal.Path, slog.Group("plugin", "name", t.p.name))
	}

	t.websiteUnits(ctx, adapter, ids)

	if report, err := lens.CheckIdentityConflicts(ctx, adapter, ids); err != nil {
		t.sess.Log().Error("AI incremental identity check failed", "error", err,
			slog.Group("plugin", "name", t.p.name))
	} else if added, err := t.journal.SubmitIdentityConflicts(report.Conflicts); err != nil {
		t.sess.Log().Error("AI incremental identity check could not record proposals", "error", err,
			slog.Group("plugin", "name", t.p.name))
	} else if len(added) > 0 {
		t.sess.Log().Info("AI identity check raised corrections for review", "corrections", len(added),
			"journal", t.journal.Path, slog.Group("plugin", "name", t.p.name))
	}
}

// personDuplicates raises review-gated person-merge proposals for the given
// seed persons, comparing each against the persons it shares an organization or
// identifier with. Record-only: a person merge is never applied automatically.
func (t *tracker) personDuplicates(ctx context.Context, adapter oamrepo.Adapter, seedIDs []string) {
	if t.journal == nil || len(seedIDs) == 0 {
		return
	}

	candSet := map[string]struct{}{}
	for _, id := range seedIDs {
		for _, c := range lens.PersonCandidates(ctx, adapter, id) {
			candSet[c] = struct{}{}
		}
	}
	candIDs := make([]string, 0, len(candSet))
	for id := range candSet {
		candIDs = append(candIDs, id)
	}

	report, err := lens.ComparePersons(ctx, adapter, seedIDs, candIDs)
	if err != nil {
		t.sess.Log().Error("AI person-duplicate search failed", "error", err, slog.Group("plugin", "name", t.p.name))
		return
	}
	if added, err := t.journal.SubmitDuplicates(review.PersonDuplicateProposals(report)); err != nil {
		t.sess.Log().Error("AI person-duplicate search could not record proposals", "error", err,
			slog.Group("plugin", "name", t.p.name))
	} else if len(added) > 0 {
		t.sess.Log().Info("AI person-duplicate search raised merge proposals for review", "proposals", len(added),
			"journal", t.journal.Path, slog.Group("plugin", "name", t.p.name))
	}
}

// incrementalPersonProposals raises person-merge proposals for the persons
// touched since the last pass, so they accumulate mid-run.
func (t *tracker) incrementalPersonProposals(ctx context.Context, adapter oamrepo.Adapter) {
	t.mu.Lock()
	var seedIDs []string
	for id := range t.allPersons {
		if _, done := t.personProcessed[id]; done {
			continue
		}
		t.personProcessed[id] = struct{}{}
		seedIDs = append(seedIDs, id)
	}
	t.mu.Unlock()

	t.personDuplicates(ctx, adapter, seedIDs)
}

// recordPersonDuplicates raises person-merge proposals for every person the run
// touched, at drain, so a run that touched persons but no in-scope organization
// (and so ran no incremental pass) still has them compared.
func (t *tracker) recordPersonDuplicates(ctx context.Context, adapter oamrepo.Adapter) {
	t.mu.Lock()
	ids := make([]string, 0, len(t.allPersons))
	for id := range t.allPersons {
		ids = append(ids, id)
	}
	t.mu.Unlock()

	t.personDuplicates(ctx, adapter, ids)
}

// recordIdentityConflicts records the organizations whose legal identity
// contradicts their own evidence. A correction is never applied
// automatically: companies do rename and relocate.
func (t *tracker) recordIdentityConflicts(ctx context.Context, adapter oamrepo.Adapter) {
	// Check only the organizations this enumeration touched, so the cost tracks
	// the run rather than the whole database. The whole-database sweep stays
	// available on demand as `amass db identity`.
	t.mu.Lock()
	ids := make([]string, 0, len(t.allOrgs))
	for id := range t.allOrgs {
		ids = append(ids, id)
	}
	t.mu.Unlock()

	report, err := lens.CheckIdentityConflicts(ctx, adapter, ids)
	if err != nil {
		t.sess.Log().Error("AI identity check failed", "error", err, slog.Group("plugin", "name", t.p.name))
		return
	}

	added, err := t.journal.SubmitIdentityConflicts(report.Conflicts)
	if err != nil {
		t.sess.Log().Error("AI identity check could not record proposals", "error", err,
			slog.Group("plugin", "name", t.p.name))
		return
	}
	if len(added) > 0 {
		t.sess.Log().Info("AI identity check found organizations whose legal identity contradicts their evidence",
			"organizations", len(added), "journal", t.journal.Path, slog.Group("plugin", "name", t.p.name))
	}
}

// websiteUnits asks how the organizations whose website is part of another
// organization's site relate to it: its library and its foundation, most
// often. Nothing is applied automatically.
func (t *tracker) websiteUnits(ctx context.Context, adapter oamrepo.Adapter, ids []string) {
	found, err := lens.FindWebsiteUnits(ctx, adapter, ids)
	if err == nil {
		var added []review.OwnershipProposal
		added, err = t.journal.SubmitOwnership(review.WebsiteUnitProposals(found))
		if len(added) > 0 {
			t.sess.Log().Info("AI search found organizations whose website is part of another's, for review",
				"proposals", len(added), "journal", t.journal.Path, slog.Group("plugin", "name", t.p.name))
		}
	}
	if err != nil {
		t.sess.Log().Error("AI search for organizations on another's website failed", "error", err,
			slog.Group("plugin", "name", t.p.name))
	}
}

// recordWebsiteUnits asks it for every organization the run touched, at its
// end, when each has its website and its address.
func (t *tracker) recordWebsiteUnits(ctx context.Context, adapter oamrepo.Adapter) {
	t.mu.Lock()
	ids := make([]string, 0, len(t.allOrgs))
	for id := range t.allOrgs {
		ids = append(ids, id)
	}
	t.mu.Unlock()
	t.websiteUnits(ctx, adapter, ids)
}

// recordFamilies records, for each enumerated domain, the departments of
// its organization family as org_unit proposals and its same-institution
// organizations as merge proposals. Neither is applied automatically.
func (t *tracker) recordFamilies(ctx context.Context, adapter oamrepo.Adapter) {
	for _, d := range t.sess.Config().Domains() {
		res, err := adapter.ResolveAsset(ctx, graph.AssetSelector{Type: "FQDN", Field: "name", Value: d}, 2)
		if err != nil || len(res.Candidates) != 1 {
			continue
		}

		r, err := lens.FindOrganizationFamily(ctx, adapter, res.Candidates[0].Asset)
		if err != nil {
			t.sess.Log().Error("AI family search failed", "domain", d, "error", err,
				slog.Group("plugin", "name", t.p.name))
			continue
		}

		units, merges, err := review.SubmitFamily(t.journal, r)
		if err != nil {
			t.sess.Log().Error("AI family search could not record proposals", "domain", d, "error", err,
				slog.Group("plugin", "name", t.p.name))
			continue
		}
		if units+merges > 0 {
			t.sess.Log().Info("AI family search left proposals for review", "domain", d, "departments", units,
				"merges", merges, "journal", t.journal.Path, slog.Group("plugin", "name", t.p.name))
		}
	}

	t.recordAdmittedFamilies(ctx, adapter)
}

// recordAdmittedFamilies reads the families of the domains the scope
// expansion admitted, as recordFamilies reads the enumerated ones, and
// records their departments and the organizations whose official website
// they are as units of the organization they were admitted for
// (review.AdmittedFamilyProposals). Nothing is applied automatically.
func (t *tracker) recordAdmittedFamilies(ctx context.Context, adapter oamrepo.Adapter) {
	applied, err := t.journal.AppliedScopeExpansions()
	if err != nil {
		return
	}
	given := map[string]bool{}
	for _, d := range t.sess.Config().Domains() {
		given[strings.ToLower(d)] = true
	}
	seen := map[string]bool{}
	for _, e := range applied {
		d := strings.ToLower(e.Asset)
		if e.Kind() != review.DefaultScopeAssetType || given[d] || seen[e.OrgID+"|"+d] {
			continue
		}
		seen[e.OrgID+"|"+d] = true

		res, err := adapter.ResolveAsset(ctx, graph.AssetSelector{Type: "FQDN", Field: "name", Value: d}, 2)
		if err != nil || len(res.Candidates) != 1 {
			continue
		}
		r, err := lens.FindOrganizationFamily(ctx, adapter, res.Candidates[0].Asset)
		if err != nil {
			continue
		}
		units, err := review.SubmitAdmittedFamily(t.journal, r, e.OrgID, e.Org)
		if err != nil {
			t.sess.Log().Error("AI family search could not record proposals", "domain", d, "error", err,
				slog.Group("plugin", "name", t.p.name))
			continue
		}
		if units > 0 {
			t.sess.Log().Info("AI family search left proposals for review", "domain", d, "admitted_for", e.Org,
				"departments", units, "journal", t.journal.Path, slog.Group("plugin", "name", t.p.name))
		}
	}
}

// recheck retracts the automatic ownership writes whose evidence is gone;
// the next pass writes them again if what remains still supports them.
func (t *tracker) recheck(ctx context.Context, adapter oamrepo.Adapter) {
	res, err := review.RecheckAttributions(ctx, adapter, adapter, t.journal)
	if err != nil {
		t.sess.Log().Error("AI attribution re-check failed", "error", err, slog.Group("plugin", "name", t.p.name))
		return
	}

	for _, p := range res.Retracted {
		t.sess.Log().Info("AI attribution retracted an ownership: its evidence is gone", "type", p.AssetType,
			"asset", p.Asset, "owner", p.Owner, "proposal", p.ID, slog.Group("plugin", "name", t.p.name))
	}

	// Reconsider horizontal scope expansions on the same cadence: an apex the
	// scored correlation added to scope is retracted when the evidence that put
	// it there is gone (the next pass re-adds it if the evidence returns).
	sres, err := review.RecheckScopeExpansions(ctx, adapter, t.journal)
	if err != nil {
		t.sess.Log().Error("AI horizontal scope re-check failed", "error", err,
			slog.Group("plugin", "name", t.p.name))
		return
	}
	for _, e := range sres.Retracted {
		t.sess.Log().Info("AI horizontal correlation retracted an asset from scope: its evidence is gone",
			"type", e.Kind(), "asset", e.Asset, "org", e.Org, slog.Group("plugin", "name", t.p.name))
	}
	for _, e := range sres.Flagged {
		t.sess.Log().Info("AI horizontal correlation reopened an asset for review: its evidence is gone",
			"type", e.Kind(), "asset", e.Asset, "org", e.Org, slog.Group("plugin", "name", t.p.name))
	}

	// and an admitted domain that has since lapsed, gone on hold, been
	// parked or been registered again waits for a person, out of scope
	benched, err := review.RecheckBenchedExpansions(ctx, adapter, t.journal)
	if err != nil {
		t.sess.Log().Error("AI benched-domain re-check failed", "error", err,
			slog.Group("plugin", "name", t.p.name))
		return
	}
	for _, b := range benched {
		t.sess.Log().Info("AI horizontal correlation reopened a benched domain for review", "domain", b.Expansion.Asset,
			"org", b.Expansion.Org, "why", b.Why, slog.Group("plugin", "name", t.p.name))
	}
}
