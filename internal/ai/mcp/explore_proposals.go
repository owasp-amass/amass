// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/owasp-amass/amass/v6/internal/ai"
	"github.com/owasp-amass/amass/v6/internal/explore"
	"github.com/owasp-amass/amass/v6/internal/graph"
	lenscli "github.com/owasp-amass/amass/v6/internal/lens/cli"
	"github.com/owasp-amass/amass/v6/internal/review"
)

// maxExploreProposals bounds the proposals the explorer overlays.
const maxExploreProposals = 300

// proposalsView is the proposals awaiting a decision, as the explorer
// overlays them: each with the stored assets it is about.
type proposalsView struct {
	Proposals []exploreProposal `json:"proposals"`
	// Together are those that ask the same of one organization on the same
	// evidence, which a page can ask at once.
	Together []proposalsAlike `json:"together,omitempty"`
	// Kinds counts the proposals by kind.
	Kinds     map[string]int `json:"kinds"`
	Total     int            `json:"total"`
	Truncated bool           `json:"truncated,omitempty"`
}

// proposalsAlike are proposals of one question and one evidence.
type proposalsAlike struct {
	IDs      []string `json:"ids"`
	Question string   `json:"question"`
	Reason   string   `json:"reason,omitempty"`
}

// alikeOf finds the proposals listed that a person can decide together, in
// the order of the first of each.
func (v *VizLinks) alikeOf(ctx context.Context, listed []lenscli.PendingRecord) []proposalsAlike {
	byKey := map[string][]lenscli.PendingRecord{}
	var keys []string
	for _, r := range listed {
		if r.Alike == "" {
			continue
		}
		if byKey[r.Alike] == nil {
			keys = append(keys, r.Alike)
		}
		byKey[r.Alike] = append(byKey[r.Alike], r)
	}

	var out []proposalsAlike
	for _, k := range keys {
		// one confirmation decides no more
		for some := range slices.Chunk(byKey[k], maxExploreDecisions) {
			if len(some) < 2 {
				continue
			}
			first := some[0]
			first.Question = first.AskAll(len(some))
			g := proposalsAlike{Question: v.askedOf(ctx, first), Reason: first.Reason}
			for _, r := range some {
				g.IDs = append(g.IDs, r.ID)
			}
			out = append(out, g)
		}
	}
	return out
}

// exploreProposal is one proposal of the overlay.
type exploreProposal struct {
	ID       string         `json:"id"`
	Kind     string         `json:"kind"`
	Heading  string         `json:"heading"`
	Reason   string         `json:"reason,omitempty"`
	Question string         `json:"question"`
	Assets   []explore.Node `json:"assets"`
	// About is the ID of the asset the question is about, one of Assets;
	// empty when it is not stored.
	About    string `json:"about,omitempty"`
	AtRunEnd bool   `json:"at_run_end,omitempty"`
	// NewUnit is the name of the organization approving would create.
	NewUnit string `json:"new_unit,omitempty"`
	// Advice is the trained name-kind classifier's answer for a name
	// proposal it is sure of.
	Advice *ai.NameKindPendingAnswer `json:"advice,omitempty"`
}

// proposalsOverlay lists the proposals awaiting a decision whose assets are
// all still stored, the most pressing first, each with why it is placed
// there.
func (v *VizLinks) proposalsOverlay(ctx context.Context) (proposalsView, error) {
	if v.Journal == nil {
		return proposalsView{}, errors.New("no review journal is configured")
	}
	recs, err := lenscli.PendingRecords(v.Journal, entityExists(ctx, v.Runner.Graph))
	if err != nil {
		return proposalsView{}, err
	}

	// a classifier that cannot be read gives no advice; the proposals are
	// still listed
	advice, _ := ai.NameKindPendingAnswers(v.Journal)
	out := proposalsView{Proposals: []exploreProposal{}, Kinds: map[string]int{}, Total: len(recs)}
	for _, r := range recs {
		if r.OrgFit {
			// whatever kind of proposal asks how two organizations relate,
			// the pages ask it in one way
			r.Kind = lenscli.OrgFitKind
		}
		out.Kinds[r.Kind]++
		if len(out.Proposals) == maxExploreProposals {
			out.Truncated = true
			continue
		}
		p := exploreProposal{ID: r.ID, Kind: r.Kind, Heading: r.Heading, Reason: r.Reason, Question: r.Question,
			Assets: v.nodesOf(ctx, r.Entities), AtRunEnd: r.AtRunEnd, NewUnit: r.NewUnit}
		if a, ok := advice[r.ID]; ok {
			p.Advice = &a
		}
		p.Question = foldNames(p.Question, p.Assets)
		p.About = r.About
		if a, ok := proposedAsset(ctx, v.Runner.Graph, r.Asset); ok {
			p.About = a.ID
			if !slices.ContainsFunc(p.Assets, func(n explore.Node) bool { return n.ID == a.ID }) {
				p.Assets = append(p.Assets, explore.NodeOf(a))
			}
		} else if p.About == "" && len(p.Assets) > 0 {
			p.About = p.Assets[0].ID
		}
		out.Proposals = append(out.Proposals, p)
	}
	out.Together = v.alikeOf(ctx, recs[:len(out.Proposals)])
	return out, nil
}

// alikeDetail explains proposals a person decides together as one.
func (v *VizLinks) alikeDetail(ctx context.Context, ids []string) (proposalDetail, error) {
	plain, err := lenscli.ExplainAlike(v.Journal, ids, writtenAs(ctx, v.Runner.Graph))
	if err != nil {
		return proposalDetail{}, err
	}
	out := proposalDetail{Status: review.ProposalPending, Plain: &plain}
	out.Parents, out.MoreParents, err = lenscli.ParentChoices(ctx, v.Runner.Graph, v.Journal, ids[0])
	return out, err
}

// proposedAsset looks up an asset a proposal knows by its type and name.
func proposedAsset(ctx context.Context, g graph.Graph, p lenscli.ProposedAsset) (graph.Asset, bool) {
	resolver, ok := g.(graph.AssetResolver)
	if !ok || p.Name == "" {
		return graph.Asset{}, false
	}
	s := graph.TargetSelector(p.Name)
	if s.Type != p.Type {
		return graph.Asset{}, false
	}
	res, err := resolver.ResolveAsset(ctx, s, 1)
	if err != nil || len(res.Candidates) == 0 {
		return graph.Asset{}, false
	}
	return res.Candidates[0].Asset, true
}

// proposalDetail is one proposal in full: Text as the user is shown it when
// asked to approve it.
type proposalDetail struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Status string `json:"status"`
	Text   string `json:"text"`
	// Plain is why it was proposed and what deciding it does, in plain
	// words, and Assets what the database holds about what it asks about,
	// while it awaits a decision.
	Plain  *lenscli.Explanation `json:"plain,omitempty"`
	Assets []proposalAsset      `json:"assets,omitempty"`
	// Parents are the organizations its unit can be recorded as a part of,
	// and MoreParents that there are more than these.
	Parents     []lenscli.ParentChoice `json:"parents,omitempty"`
	MoreParents bool                   `json:"more_parents,omitempty"`
}

// proposalAsset is a stored asset as a person deciding a proposal needs it:
// whose it is, who hosts it, what it is linked to and who found it.
type proposalAsset struct {
	explore.Node
	// Owners are the organizations recorded as its owner, and Hosts those
	// that host or run it.
	Owners []string `json:"owners,omitempty"`
	Hosts  []string `json:"hosts,omitempty"`
	// Missing says what would name an owner, when none is recorded.
	Missing string         `json:"missing,omitempty"`
	Linked  []explore.Node `json:"linked,omitempty"`
	More    bool           `json:"more,omitempty"`
	Sources []string       `json:"sources,omitempty"`
}

// maxProposalAssets bounds the assets described beside a proposal, and
// maxProposalLinks the linked assets named of each.
const (
	maxProposalAssets = 2
	maxProposalLinks  = 6
)

// plainlyLinked are the types of linked asset that tell a person something:
// the records and identifiers behind them do not.
var plainlyLinked = []string{"FQDN", "IPAddress", "Netblock", "AutonomousSystem", "Organization", "Person", "Location",
	"URL", "Account"}

// proposalAssetOf describes one stored asset.
func (v *VizLinks) proposalAssetOf(ctx context.Context, id string) (proposalAsset, bool) {
	g := v.Runner.Graph
	d, err := v.explorer().Detail(ctx, id)
	if err != nil {
		return proposalAsset{}, false
	}
	out := proposalAsset{Node: d.Asset, Missing: d.Hosting.Missing, Sources: d.Sources}
	for _, o := range d.Ownership.Owners {
		if !o.StandIn {
			out.Owners = append(out.Owners, graph.AssetLabel(o.Org))
		}
	}
	for _, h := range d.Hosting.Hosts {
		if name := graph.AssetLabel(h.Org); !slices.Contains(out.Hosts, name) {
			out.Hosts = append(out.Hosts, name)
		}
	}
	seen := map[string]bool{id: true}
	for _, dir := range []string{"out", "in"} {
		edges, more := contextEdgesOf(ctx, g, id, dir)
		out.More = out.More || more
		for _, e := range edges {
			other := e.ToID
			if dir == "in" {
				other = e.FromID
			}
			if seen[other] {
				continue
			}
			seen[other] = true
			a, err := g.GetAsset(ctx, other)
			switch {
			case err != nil || !slices.Contains(plainlyLinked, a.Type):
			case len(out.Linked) == maxProposalLinks:
				out.More = true
			default:
				out.Linked = append(out.Linked, explore.NodeOf(a))
			}
		}
	}
	return out, true
}

// writtenAs gives a stored asset's name as the database writes it, when it
// is the recorded name but for its case.
func writtenAs(ctx context.Context, g graph.Graph) lenscli.NameOf {
	return func(id, recorded string) string {
		if g == nil || id == "" {
			return recorded
		}
		if a, err := g.GetAsset(ctx, id); err == nil {
			if label := graph.AssetLabel(a); strings.EqualFold(label, recorded) {
				return label
			}
		}
		return recorded
	}
}

// foldInto writes name in text the way the database does, where text has it
// in another case.
func foldInto(text, name string) string {
	low, find := strings.ToLower(text), strings.ToLower(name)
	i := strings.Index(low, find)
	if name == "" || i < 0 || len(low) != len(text) || len(find) != len(name) {
		return text
	}
	return text[:i] + name + text[i+len(name):]
}

// foldNames is foldInto for each of the assets a question is about.
func foldNames(question string, assets []explore.Node) string {
	for _, a := range assets {
		question = foldInto(question, a.Label)
	}
	return question
}

// askedOf is a pending proposal's question, with its assets named the way
// the database writes them.
func (v *VizLinks) askedOf(ctx context.Context, r lenscli.PendingRecord) string {
	return foldNames(r.Question, v.nodesOf(ctx, r.Entities))
}

// nodesOf reads the stored assets with the IDs.
func (v *VizLinks) nodesOf(ctx context.Context, ids []string) []explore.Node {
	out := []explore.Node{}
	if v.Runner.Graph == nil {
		return out
	}
	for _, id := range ids {
		if a, err := v.Runner.Graph.GetAsset(ctx, id); err == nil {
			out = append(out, explore.NodeOf(a))
		}
	}
	return out
}

// explain adds a proposal's explanation in plain words to its detail.
func (v *VizLinks) explain(ctx context.Context, out *proposalDetail) {
	plain, err := lenscli.ExplainProposal(v.Journal, out.ID, writtenAs(ctx, v.Runner.Graph))
	if err != nil {
		return
	}
	v.withAssets(ctx, out, plain)
}

// withAssets adds an explanation to a proposal's detail, with the stored
// assets worth describing beside it.
func (v *VizLinks) withAssets(ctx context.Context, out *proposalDetail, plain lenscli.Explanation) {
	out.Plain = &plain
	if v.Runner.Graph == nil {
		return
	}
	ids, named := plain.Describe()
	if a, ok := proposedAsset(ctx, v.Runner.Graph, named); ok {
		ids = append(ids, a.ID)
	}
	for _, id := range ids {
		if len(out.Assets) == maxProposalAssets {
			return
		}
		if a, ok := v.proposalAssetOf(ctx, id); ok {
			out.Assets = append(out.Assets, a)
		}
	}
}

// proposalOverlayDetail reads one proposal in full.
func (v *VizLinks) proposalOverlayDetail(ctx context.Context, id string) (proposalDetail, error) {
	if v.Journal == nil {
		return proposalDetail{}, errors.New("no review journal is configured")
	}
	if id == "" {
		return proposalDetail{}, errors.New("a proposal ID is required")
	}
	d, plain, own, err := lenscli.OrgPairDetail(ctx, v.Runner.Graph, id, assetContext(ctx, v.Runner.Graph))
	if own && err == nil {
		out := proposalDetail{ID: id, Kind: d.Kind, Status: d.Status, Text: d.Text}
		v.withAssets(ctx, &out, plain)
		return out, nil
	}
	if !own {
		d, err = lenscli.ProposalDetailText(v.Journal, id, assetContext(ctx, v.Runner.Graph))
	}
	if err != nil {
		return proposalDetail{}, err
	}
	out := proposalDetail{ID: id, Kind: d.Kind, Status: d.Status, Text: d.Text}
	if d.Status == review.ProposalPending {
		v.explain(ctx, &out)
		out.Parents, out.MoreParents, err = lenscli.ParentChoices(ctx, v.Runner.Graph, v.Journal, id)
	}
	return out, err
}
