// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/owasp-amass/amass/v6/internal/lens"
	"github.com/owasp-amass/amass/v6/internal/review"
)

// Explanation is why a proposal was made, in the words of a person who
// knows neither the data model nor the rules: the web interface shows it
// where the listings show the record.
type Explanation struct {
	// Means says what is proposed and why a person is asked.
	Means string `json:"means"`
	// Strength is how strong the evidence is, for a proposal with a score.
	Strength *EvidenceStrength `json:"strength,omitempty"`
	Clues    []Clue            `json:"clues,omitempty"`
	Advice   *PlainAdvice      `json:"advice,omitempty"`
	// Notes are what else to know before deciding.
	Notes []string `json:"notes,omitempty"`
	// Approve and Reject say what each decision does.
	Approve string `json:"approve"`
	Reject  string `json:"reject"`
	// Asks is the question about how two organizations relate, by the names
	// the answers call them, and Answers the ways they can, for such a
	// question.
	Asks    string   `json:"asks,omitempty"`
	Answers []Answer `json:"answers,omitempty"`
	// Subject and Other are the two organizations of such a question, when
	// it is about one subject and not several.
	Subject *NamedOrg `json:"subject,omitempty"`
	Other   *NamedOrg `json:"other,omitempty"`
	// describe are the stored assets worth describing beside it, and named
	// one known by its type and name alone.
	describe []string
	named    ProposedAsset
}

// NamedOrg is a stored organization and what an explanation calls it.
type NamedOrg struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Describe gives the assets to describe with the explanation, by ID or by
// name: what the question is about, and not the organization it is asked
// for.
func (e Explanation) Describe() ([]string, ProposedAsset) { return e.describe, e.named }

// EvidenceStrength is a proposal's score as a word and out of 100.
type EvidenceStrength struct {
	Word  string `json:"word"`
	Score int    `json:"score"`
}

// The least score of strong and of fair evidence: one supporting signal
// stays below fair, and one strong signal alone below strong.
const (
	strongEvidence = 80
	fairEvidence   = 60
)

func strengthOf(score float64) *EvidenceStrength {
	s := &EvidenceStrength{Word: "weak", Score: int(math.Round(100 * score))}
	switch {
	case s.Score >= strongEvidence:
		s.Word = "strong"
	case s.Score >= fairEvidence:
		s.Word = "fair"
	}
	return s
}

// Clue is one piece of evidence: what was seen, how much it counts (the
// strength of its signal: strong, supporting or negative; empty when it is
// not a signal of a catalog) and when it can mislead.
type Clue struct {
	Says     string `json:"says"`
	Strength string `json:"strength,omitempty"`
	Doubt    string `json:"doubt,omitempty"`
}

// PlainAdvice is what a model would decide.
type PlainAdvice struct {
	Model      string `json:"model"`
	Says       string `json:"says"`
	Reason     string `json:"reason,omitempty"`
	Confidence int    `json:"confidence,omitempty"`
}

// NameOf gives a stored asset's name as the database writes it, or the name
// recorded when it is not stored or the two differ by more than case.
type NameOf func(id, recorded string) string

// explained is what a proposal's explanation reads besides the proposal.
type explained struct {
	journal *review.Journal
	name    NameOf
	// each stands for the asset of every proposal asked together
	// (ExplainAlike); empty for one proposal.
	each string
}

// asset is what the explanation calls the asset a proposal is about.
func (x explained) asset(id, recorded string) string {
	if x.each != "" {
		return x.each
	}
	return x.name(id, recorded)
}

// recordedName is the NameOf without a database.
func recordedName(_, recorded string) string { return recorded }

// sentence starts a phrase with a capital.
func sentence(s string) string { return strings.ToUpper(s[:1]) + s[1:] }

// eachBegins is sentence for a text that begins with what stands for each
// asset; a name keeps the case it is written in.
func eachBegins(s string) string {
	if strings.HasPrefix(s, "each of these ") {
		return sentence(s)
	}
	return s
}

// ExplainProposal explains one proposal by ID.
func ExplainProposal(j *review.Journal, id string, name NameOf) (Explanation, error) {
	if j == nil {
		return Explanation{}, errors.New("no review journal is configured")
	}
	if name == nil {
		name = recordedName
	}
	for _, k := range proposalKinds {
		recs, err := k.read(j)
		if err != nil {
			return Explanation{}, err
		}
		for _, r := range recs.records() {
			if r.id == id && r.explain != nil {
				return r.explain(explained{journal: j, name: name}), nil
			}
		}
	}
	return Explanation{}, fmt.Errorf("proposal %s has no explanation", id)
}

const (
	nothingRecorded = "Nothing will be recorded, and Amass will not ask about it again."
	canUndo         = " You can take it back later."
)

// lookup finds a signal in one catalog.
type lookup func(id string) (lens.OwnershipSignal, bool)

// clues are the signals with the IDs in plain words; one the catalog lacks,
// or evidence with no IDs, is told as it was recorded.
func clues(find lookup, ids, recorded []string, org, asset string) []Clue {
	var out []Clue
	for _, id := range ids {
		def, known := find(id)
		words, said := lens.WordsOf(id, org, asset)
		if known && said {
			out = append(out, Clue{Says: eachBegins(words.Says), Strength: def.Strength, Doubt: words.Doubt})
		}
	}
	if len(out) == 0 {
		return asRecorded(recorded)
	}
	return out
}

// asRecorded are findings that are sentences or phrases already.
func asRecorded(recorded []string) []Clue {
	out := make([]Clue, 0, len(recorded))
	for _, s := range recorded {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, Clue{Says: sentence(s)})
		}
	}
	return out
}

// modelName is a decider's name without the word that says it is one.
func modelName(s string) string { return strings.TrimPrefix(s, "model ") }

func explainOwnership(p review.OwnershipProposal, advice *review.OwnershipAdvice, x explained) Explanation {
	owner, asset := x.name(p.OwnerID, p.Owner), x.asset(p.AssetID, p.Asset)
	out := Explanation{Strength: strengthOf(p.Score), Reject: nothingRecorded, describe: []string{p.AssetID},
		Clues: clues(lens.LookupOwnershipSignal, p.SignalIDs, p.Signals, owner, asset)}
	switch p.Kind {
	case review.ProposalKindOrgUnit:
		out.Strength = nil
		out.Means = fmt.Sprintf("Amass found signs that %s is a part of %s, such as a department or a campus.", asset, owner)
		out.Approve = fmt.Sprintf("%s will be recorded as a part of %s.", asset, owner) + canUndo
	case review.ProposalKindSubsidiary:
		out.Strength = nil
		out.Means = fmt.Sprintf("Amass found signs that %s is a company that belongs to %s.", asset, owner)
		out.Approve = fmt.Sprintf("%s will be recorded as a subsidiary of %s.", asset, owner) + canUndo
	default:
		out.Means = fmt.Sprintf("Amass found signs that %s belongs to %s.", asset, owner)
		out.Approve = eachBegins(fmt.Sprintf("%s will be recorded as belonging to %s.", asset, owner)) + canUndo
	}
	if n := len(p.Gains); n > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("Approving also ties %d more %s to %s: %s.", n,
			plural(n, "asset", "assets"), owner, someOf(p.Gains)))
	}
	if p.ModelID != "" {
		out.Notes = append(out.Notes, fmt.Sprintf("The model for these questions, trained on decisions like this one, gives it %d out of 100.",
			int(math.Round(100*p.ModelScore))))
	}
	if advice != nil && advice.Verified {
		out.Advice = &PlainAdvice{Model: modelName(advice.Model), Says: adviceSays(advice.Recommendation), Reason: advice.Rationale}
	}
	return out
}

// adviceSays puts a model's answer as what it would do.
func adviceSays(decision string) string {
	switch strings.ToLower(decision) {
	case review.ScopeAdviceAdmit, review.AdviseApprove:
		return adviceApproves
	case review.ScopeAdviceReject:
		return adviceRejects
	}
	return adviceUnsure
}

// What a model would do with a proposal.
const (
	adviceApproves = "would approve this"
	adviceRejects  = "would reject this"
	adviceUnsure   = "is not sure"
)

// maxNamed bounds the names an explanation lists.
const maxNamed = 5

func someOf(names []string) string {
	if len(names) <= maxNamed {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:maxNamed], ", "), len(names)-maxNamed)
}

func explainMerge(p review.DuplicateProposal, x explained) Explanation {
	kept, joined := x.name(p.SurvivorID, p.Survivor), x.name(p.DuplicateID, p.Duplicate)
	what := "organization"
	if review.IsPersonMerge(p.ID) {
		what = "person"
	}
	if strings.EqualFold(kept, joined) {
		kept, joined = fmt.Sprintf("%s (record %s)", kept, p.SurvivorID), fmt.Sprintf("%s (record %s)", joined, p.DuplicateID)
	}
	out := Explanation{Strength: strengthOf(p.Score), describe: []string{p.DuplicateID, p.SurvivorID},
		Means: fmt.Sprintf("The database has two records, %s and %s, that look like the same %s.", joined, kept, what),
		Clues: clues(lens.DuplicateSignal, p.SignalIDs, p.Signals, kept, joined),
		Approve: fmt.Sprintf("The two will become one: everything linked to %s moves to %s, and the record of %s is removed.",
			joined, kept, joined) + canUndo,
		Reject: "Both records stay as they are, and Amass will not ask about it again."}
	if !review.IsPersonMerge(p.ID) {
		var more []string
		state, _ := x.journal.DuplicateState()
		for _, id := range review.InstitutionMerges(x.journal, p.SurvivorID) {
			if o := state[id]; id != p.ID && o != nil && o.Proposal.DuplicateID != p.SurvivorID {
				more = append(more, x.name(o.Proposal.DuplicateID, o.Proposal.Duplicate))
			}
		}
		if len(more) > 0 {
			out.Notes = append(out.Notes, "If they are the same, these are merged with it: "+someOf(more)+".")
		}
	}
	if p.AtRunEnd {
		out.Notes = append(out.Notes, "Amass makes this merge itself when the enumeration ends, unless you decide first.")
	}
	return out
}

func explainIdentity(p lens.IdentityConflict, x explained) Explanation {
	org := x.name(p.OrgID, p.Organization)
	legal := p.LegalName
	if p.Jurisdiction != "" {
		legal += " (" + p.Jurisdiction + ")"
	}
	return Explanation{describe: []string{p.OrgID}, Clues: asRecorded(p.Reasons),
		Means: fmt.Sprintf("The record of %s carries the company registration of %s, which seems to be another company.", org, legal),
		Approve: fmt.Sprintf("That registration, and %d %s that came with it, will be removed from %s.", len(p.EdgeIDs),
			plural(len(p.EdgeIDs), "link", "links"), org) + canUndo,
		Reject: "The record stays as it is, and Amass will not ask about it again."}
}

func explainPersonNamed(p lens.PersonNamedOrg, x explained) Explanation {
	out := Explanation{describe: []string{p.OrgID},
		Means: fmt.Sprintf("%s is stored as an organization, but looks like a person's name.", x.name(p.OrgID, p.Organization)),
		Clues: []Clue{{Says: fmt.Sprintf("The same registration also names the person %s.", x.name(p.PersonID, p.Person)),
			Doubt: "A business can be named after the person who started it."}},
		Approve: "The organization will be removed, and the person stays." + canUndo,
		Reject:  "The organization stays, and Amass will not ask about it again."}
	if len(p.Domains) > 0 {
		out.Notes = append(out.Notes, "Named in the registration of "+someOf(p.Domains)+".")
	}
	return out
}

func explainOrgNamed(p lens.OrgNamedPerson, x explained) Explanation {
	name := x.name(p.PersonID, p.Person)
	out := Explanation{describe: []string{p.PersonID}, Clues: asRecorded(p.Reasons),
		Means:   fmt.Sprintf("%s is stored as a person, but looks like an organization's name.", name),
		Approve: fmt.Sprintf("%s will become an organization, and keeps the links an organization can have.", name) + canUndo,
		Reject:  "The person stays, and Amass will not ask about it again."}
	if a := p.Advice; a != nil {
		out.Advice = &PlainAdvice{Model: modelName(a.Model), Says: "answers that it is " + kindWords(a.Kind), Confidence: a.Confidence}
	}
	return out
}

func kindWords(kind string) string {
	if kind == review.NameKindOrganization {
		return "an organization"
	}
	return "a person"
}

func explainRelation(p review.RelationProposal, x explained) Explanation {
	from, to := x.name(p.FromID, p.From), x.name(p.ToID, p.To)
	link := strings.ReplaceAll(p.Label, "_", " ")
	return Explanation{Strength: strengthOf(percent(p.Confidence)), Clues: asRecorded(p.Signals),
		describe: []string{p.FromID, p.ToID},
		Means:    fmt.Sprintf("Amass found signs that %s and %s are linked: %s has %s as its %s.", from, to, from, to, link),
		Approve:  fmt.Sprintf("The database will record %s as the %s of %s.", to, link, from) + canUndo,
		Reject:   nothingRecorded}
}

func explainNameKind(e review.NameKindEntry, x explained) Explanation {
	p := e.Proposal
	out := Explanation{describe: []string{p.RecordID}, Clues: asRecorded(p.Reasons),
		Means:   fmt.Sprintf("A stored record names %s, and Amass cannot tell whether that is a person or an organization.", p.Name),
		Approve: fmt.Sprintf("%s will be stored as what you choose, a person or an organization, and linked to the record.", p.Name) + canUndo,
		Reject:  "The name stays as it is on its record, and Amass will not ask about it again."}
	entries, _ := x.journal.NameKindEntries()
	more := 0
	for _, o := range entries {
		if o.Proposal.ID != p.ID && o.Status == review.ProposalPending && o.Proposal.Group() == p.Group() {
			more++
		}
	}
	if more > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("%d more %s this name in the same place, and %s decided with it.", more,
			plural(more, "record has", "records have"), plural(more, "is", "are")))
	}
	if a := e.Advice; a != nil {
		out.Advice = &PlainAdvice{Model: modelName(a.Model), Says: "answers that it is " + kindWords(a.Kind), Reason: a.Reason,
			Confidence: a.Confidence}
	}
	return out
}

func explainAccount(p review.AccountProposal, x explained) Explanation {
	owner := x.name(p.OwnerID, p.Owner)
	account := fmt.Sprintf("the %s account %s", p.Platform, p.Handle)
	out := Explanation{Strength: strengthOf(percent(p.Confidence)), describe: []string{p.AccountID},
		Means:   fmt.Sprintf("Amass found %s, which may be %s's.", account, owner),
		Approve: fmt.Sprintf("%s will be recorded as %s's.", sentence(account), owner) + canUndo,
		Reject:  nothingRecorded}
	if p.AccountID != "" {
		out.Clues = []Clue{{Says: fmt.Sprintf("The account uses the same name as one that %s has elsewhere.", owner),
			Doubt: "Someone else can have taken the same name there."}}
	} else {
		out.Clues = []Clue{{Says: "It was found at " + p.EvidenceURL + ".", Doubt: "A page can link to an account that belongs to someone else."}}
	}
	if p.Advice != "" {
		out.Advice = &PlainAdvice{Model: modelName(p.ModelBy), Says: "judged it: " + p.Advice, Confidence: p.ModelConfidence}
	}
	return out
}

func explainScope(e review.ScopeExpansion, x explained) Explanation {
	org, asset := x.name(e.OrgID, e.Org), x.asset("", e.Asset)
	out := Explanation{Strength: strengthOf(percent(e.Confidence)),
		Approve: fmt.Sprintf("Amass will count %s as part of %s, and the next enumerations look into it.", asset, org) + canUndo,
		Reject:  fmt.Sprintf("Amass will leave %s out of %s, and will not ask about it again.", asset, org)}

	find := lens.LookupInfrastructureSignal
	switch {
	case e.Kind() == review.ScopeGainsType:
		find = lens.LookupOwnershipSignal
		asset = x.ownedAsset(e.Ownership)
		names := make([]string, 0, len(e.Gains))
		for _, g := range e.Gains {
			names = append(names, g.Asset)
		}
		n := len(e.Gains)
		out.Means = fmt.Sprintf("%s was found to belong to %s, and %d more %s with it: %s. Should enumerations look into %s too?",
			asset, org, n, plural(n, "asset came", "assets came"), someOf(names), plural(n, "it", "them"))
		out.Approve = fmt.Sprintf("Amass will count %s as part of %s, and the next enumerations look into %s.",
			plural(n, "it", "them"), org, plural(n, "it", "them")) + canUndo
		out.Reject = fmt.Sprintf("Amass will leave %s out of what it enumerates for %s, and will not ask again.", plural(n, "it", "them"), org)
	case e.Ownership != "":
		find = lens.LookupOwnershipSignal
	case e.Kind() == review.DefaultScopeAssetType:
		find = lens.LookupHorizontalSignal
	}
	if out.Means == "" {
		out.named = ProposedAsset{Type: e.Kind(), Name: e.Asset}
		out.Means = fmt.Sprintf("Amass found signs that %s may belong to %s. It has not been counted as %s's so far.", asset, org, org)
	}

	out.Clues = clues(find, e.SignalIDs, e.Signals, org, asset)
	for _, s := range e.Signals {
		if why, ok := strings.CutPrefix(s, review.BenchedSignalPrefix); ok && len(e.SignalIDs) > 0 {
			out.Clues = append(out.Clues, Clue{Says: "Something has changed since it was found: " + why + ".",
				Strength: lens.StrengthNegative})
		}
	}
	if a := e.Advice; a != nil {
		out.Advice = &PlainAdvice{Model: modelName(a.Model), Says: adviceSays(a.Decision), Reason: a.Reason, Confidence: a.Confidence}
	}
	for _, d := range e.Elsewhere {
		out.Notes = append(out.Notes, "The same asset was "+strings.TrimSuffix(d, ".")+".")
	}
	return out
}

// ownedAsset names the asset of an ownership proposal.
func (x explained) ownedAsset(id string) string {
	entries, _ := x.journal.OwnershipEntries()
	for _, e := range entries {
		if e.Proposal.ID == id {
			return x.name(e.Proposal.AssetID, e.Proposal.Asset)
		}
	}
	return "Another asset"
}
