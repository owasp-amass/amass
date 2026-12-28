// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package buildchain holds the rules the project's GitHub workflows keep,
// so that what builds and releases Amass is what the repository says it is:
//
//   - an action is named by the commit of a release, with the release
//     beside it, and never by a tag someone else can move;
//   - a tool a step installs is a named release, never the newest;
//   - nothing is downloaded and handed to a shell;
//   - a workflow says what its token may do, and one a pull request starts
//     may only read;
//   - a checkout leaves the token behind only where a later step pushes
//     with it;
//   - Dependabot proposes newer releases of the actions and the modules,
//     against the branch the work is done on.
//
// The package's test reads this repository's workflows against the rules,
// and those of the repositories AMASS_BUILD_DIRS names.
package buildchain

import (
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// WorkBranch is the branch Dependabot proposes against.
const WorkBranch = "develop"

var (
	// owner/repository, or a path in one, at the 40 digits of a commit
	pinnedAction = regexp.MustCompile(`^[\w.-]+/[\w./-]+@[0-9a-f]{40}$`)
	// the release that commit is, as a comment beside it
	releaseNote = regexp.MustCompile(`^#\s*v\d+\.\d+\.\d+\b`)
	// a download handed to a shell: curl … | sh, and bash <(curl …)
	pipedToShell = regexp.MustCompile(`\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b`)
	shellOfFetch = regexp.MustCompile(`\b(ba|z|da)?sh\s+(-\w+\s+)*<\(\s*(curl|wget)\b`)
	newestTool   = regexp.MustCompile(`@latest\b`)
)

// CheckWorkflow returns what the workflow in data does against the rules,
// one line each, and nothing for a workflow that keeps them.
func CheckWorkflow(data []byte) []string {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return []string{"is not YAML: " + err.Error()}
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return []string{"is not a workflow"}
	}
	root := doc.Content[0]

	var problems []string
	say := func(n *yaml.Node, format string, args ...any) {
		problems = append(problems, fmt.Sprintf("line %d: ", n.Line)+fmt.Sprintf(format, args...))
	}

	triggers := triggersOf(child(root, "on"))
	if triggers["pull_request_target"] {
		say(root, "pull_request_target runs a stranger's pull request with this repository's secrets")
	}

	perms := child(root, "permissions")
	if perms == nil || perms.Kind != yaml.MappingNode {
		say(root, "no permissions: say what the workflow's token may do, by name")
	}
	writes := writesOf(perms)

	jobs := child(root, "jobs")
	for i := 0; jobs != nil && i+1 < len(jobs.Content); i += 2 {
		job := jobs.Content[i+1]
		jobWrites := append(writesOf(child(job, "permissions")), writes...)
		if p := child(job, "permissions"); p != nil && p.Kind != yaml.MappingNode {
			say(p, "permissions %q: name each one", p.Value)
		}
		if triggers["pull_request"] && len(jobWrites) > 0 {
			say(job, "a pull request starts this job, whose token may write (%s)", strings.Join(jobWrites, ", "))
		}
		if uses := child(job, "uses"); uses != nil {
			checkUses(uses, say)
		}
		steps := child(job, "steps")
		for j := 0; steps != nil && j < len(steps.Content); j++ {
			checkStep(steps.Content[j], jobWrites, say)
		}
	}
	return problems
}

func checkStep(step *yaml.Node, writes []string, say func(*yaml.Node, string, ...any)) {
	with := child(step, "with")
	if uses := child(step, "uses"); uses != nil {
		checkUses(uses, say)
		if strings.HasPrefix(uses.Value, "actions/checkout@") {
			switch keep := child(with, "persist-credentials"); {
			case keep == nil:
				say(uses, "the checkout does not say whether it leaves the token behind (persist-credentials)")
			case keep.Value != "false" && !contains(writes, "contents"):
				say(keep, "the checkout leaves a token behind that no step can push with")
			}
		}
	}
	for i := 0; with != nil && i+1 < len(with.Content); i += 2 {
		if v := with.Content[i+1]; v.Kind == yaml.ScalarNode && v.Value == "latest" {
			say(v, "%s: latest installs whatever is newest: name a release", with.Content[i].Value)
		}
	}
	if run := child(step, "run"); run != nil {
		if pipedToShell.MatchString(run.Value) || shellOfFetch.MatchString(run.Value) {
			say(run, "a download is handed to a shell")
		}
		if newestTool.MatchString(run.Value) {
			say(run, "@latest installs whatever is newest: name a release")
		}
	}
}

func checkUses(uses *yaml.Node, say func(*yaml.Node, string, ...any)) {
	switch name := uses.Value; {
	case strings.HasPrefix(name, "./"):
		// the repository's own
	case !pinnedAction.MatchString(name):
		say(uses, "%s is not named by a commit", name)
	case !releaseNote.MatchString(uses.LineComment):
		say(uses, "%s has no release beside its commit (# v1.2.3)", name)
	}
}

// CheckDependabot returns what the Dependabot file in data lacks: an entry
// for each of the ecosystems in want, every entry weekly and against the
// work branch.
func CheckDependabot(data []byte, want ...string) []string {
	var file struct {
		Updates []struct {
			Ecosystem string `yaml:"package-ecosystem"`
			Branch    string `yaml:"target-branch"`
			Schedule  struct {
				Interval string `yaml:"interval"`
			} `yaml:"schedule"`
		} `yaml:"updates"`
	}
	if err := yaml.Unmarshal(data, &file); err != nil {
		return []string{"is not YAML: " + err.Error()}
	}

	var problems []string
	have := make(map[string]bool)
	for _, u := range file.Updates {
		have[u.Ecosystem] = true
		if u.Branch != WorkBranch {
			problems = append(problems, fmt.Sprintf("%s proposes against %q, not %s", u.Ecosystem, u.Branch, WorkBranch))
		}
		if u.Schedule.Interval != "weekly" {
			problems = append(problems, fmt.Sprintf("%s is %q, not weekly", u.Ecosystem, u.Schedule.Interval))
		}
	}
	for _, eco := range want {
		if !have[eco] {
			problems = append(problems, "no entry for "+eco)
		}
	}
	return problems
}

// child returns the value of key in the mapping m, or nil.
func child(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// triggersOf returns the events of a workflow's "on", which is one event, a
// list of them, or a mapping from each to its filters.
func triggersOf(on *yaml.Node) map[string]bool {
	events := make(map[string]bool)
	switch {
	case on == nil:
	case on.Kind == yaml.ScalarNode:
		events[on.Value] = true
	case on.Kind == yaml.SequenceNode:
		for _, e := range on.Content {
			events[e.Value] = true
		}
	case on.Kind == yaml.MappingNode:
		for i := 0; i+1 < len(on.Content); i += 2 {
			events[on.Content[i].Value] = true
		}
	}
	return events
}

// writesOf returns the permissions a block grants to write. A block that is
// not a list of names (write-all) grants "all".
func writesOf(perms *yaml.Node) []string {
	var writes []string
	switch {
	case perms == nil:
	case perms.Kind == yaml.ScalarNode:
		if perms.Value != "read-all" && perms.Value != "{}" {
			writes = append(writes, "all")
		}
	case perms.Kind == yaml.MappingNode:
		for i := 0; i+1 < len(perms.Content); i += 2 {
			if perms.Content[i+1].Value == "write" {
				writes = append(writes, perms.Content[i].Value)
			}
		}
	}
	return writes
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want || s == "all" {
			return true
		}
	}
	return false
}
