// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package buildchain

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// BuildDirsEnv names more repositories to read, separated as a PATH is:
// the documentation, Compose and library repositories are read with it,
// against this repository's rules. A relative path is taken from this
// repository's root, where go test is started, and not from the package's
// directory, where the test runs.
const BuildDirsEnv = "AMASS_BUILD_DIRS"

// Every workflow of this repository, and of the repositories
// AMASS_BUILD_DIRS names, keeps the rules, and each repository has a
// Dependabot file that proposes newer actions, and newer modules where it
// has any, against the work branch.
func TestWorkflowsKeepTheRules(t *testing.T) {
	here := filepath.Join("..", "..")
	roots := []string{here}
	for _, root := range filepath.SplitList(os.Getenv(BuildDirsEnv)) {
		if root != "" && !filepath.IsAbs(root) {
			root = filepath.Join(here, root)
		}
		roots = append(roots, root)
	}

	for _, root := range roots {
		if root == "" {
			continue
		}
		dir := filepath.Join(root, ".github", "workflows")
		files, _ := filepath.Glob(filepath.Join(dir, "*.yml"))
		more, _ := filepath.Glob(filepath.Join(dir, "*.yaml"))
		if files = append(files, more...); len(files) == 0 {
			t.Errorf("%s: no workflows were found", dir)
			continue
		}
		for _, file := range files {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			for _, problem := range CheckWorkflow(data) {
				t.Errorf("%s: %s", file, problem)
			}
		}

		want := []string{"github-actions"}
		for name, eco := range map[string]string{"go.mod": "gomod", "requirements.txt": "pip"} {
			if _, err := os.Stat(filepath.Join(root, name)); err == nil {
				want = append(want, eco)
			}
		}
		file := filepath.Join(root, ".github", "dependabot.yml")
		data, err := os.ReadFile(file)
		if err != nil {
			t.Errorf("%s: no Dependabot file: %v", root, err)
			continue
		}
		for _, problem := range CheckDependabot(data, want...) {
			t.Errorf("%s: %s", file, problem)
		}
	}
}

const commit = "0123456789abcdef0123456789abcdef01234567"

// workflow builds a workflow from its trigger, its permissions and the
// lines of one job's steps.
func workflow(on, permissions string, steps ...string) string {
	return "name: example\non: " + on + "\n" + permissions + "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n" +
		strings.Join(steps, "")
}

const (
	readOnly  = "permissions:\n  contents: read\n"
	mayWrite  = "permissions:\n  contents: write\n"
	checkout  = "      - uses: actions/checkout@" + commit + " # v1.2.3\n        with:\n          persist-credentials: false\n"
	keepToken = "      - uses: actions/checkout@" + commit + " # v1.2.3\n        with:\n          persist-credentials: true\n"
)

func TestCheckWorkflow(t *testing.T) {
	for _, tc := range []struct {
		name, workflow, want string
	}{
		{"a workflow that keeps the rules", workflow("[push, pull_request]", readOnly, checkout,
			"      - run: go test ./...\n"), ""},
		{"a release that pushes with the checkout's token", workflow("\n  push:\n    tags: ['v*']", mayWrite, keepToken), ""},
		{"an action of the repository", workflow("push", readOnly, "      - uses: ./.github/actions/setup\n"), ""},

		{"an action named by a tag", workflow("push", readOnly,
			"      - uses: actions/setup-go@v7\n"), "actions/setup-go@v7 is not named by a commit"},
		{"an action named by a branch", workflow("push", readOnly,
			"      - uses: actions/setup-go@main\n"), "is not named by a commit"},
		{"a commit with no release beside it", workflow("push", readOnly,
			"      - uses: actions/setup-go@"+commit+"\n"), "has no release beside its commit"},
		{"a reusable workflow named by a tag", "on: push\n" + readOnly +
			"jobs:\n  build:\n    uses: example/workflows/.github/workflows/build.yml@v1\n", "is not named by a commit"},
		{"no permissions", workflow("push", "", checkout), "no permissions"},
		{"every permission at once", workflow("push", "permissions: write-all\n", checkout), "no permissions"},
		{"a pull request with a token that writes", workflow("[push, pull_request]", mayWrite, checkout),
			"a pull request starts this job, whose token may write (contents)"},
		{"a pull request and a job that writes", "on: pull_request\n" + readOnly +
			"jobs:\n  build:\n    runs-on: ubuntu-latest\n    permissions:\n      packages: write\n    steps:\n" + checkout,
			"whose token may write (packages)"},
		{"a stranger's pull request with secrets", workflow("pull_request_target", readOnly, checkout), "pull_request_target"},
		{"a checkout that does not say", workflow("push", readOnly,
			"      - uses: actions/checkout@"+commit+" # v1.2.3\n"), "does not say whether it leaves the token behind"},
		{"a token left behind for nothing", workflow("push", readOnly, keepToken), "no step can push with"},
		{"a script piped to a shell", workflow("push", readOnly,
			"      - run: curl -s https://example.com/install.sh | bash\n"), "a download is handed to a shell"},
		{"a script fetched for a shell", workflow("push", readOnly,
			"      - run: |\n          bash <(curl -s https://example.com/install.sh)\n"), "a download is handed to a shell"},
		{"a script piped to a shell as root", workflow("push", readOnly,
			"      - run: wget -qO- https://example.com/install.sh | sudo sh\n"), "a download is handed to a shell"},
		{"the newest of a tool", workflow("push", readOnly,
			"      - run: go install example.com/tool/cmd/tool@latest\n"), "@latest installs whatever is newest"},
		{"the newest of a tool an action installs", workflow("push", readOnly, "      - uses: example/tool-action@"+commit+
			" # v1.2.3\n        with:\n          version: latest\n"), "version: latest installs whatever is newest"},
		{"not YAML", "on: [push\n", "is not YAML"},
	} {
		got := strings.Join(CheckWorkflow([]byte(tc.workflow)), "\n")
		if tc.want == "" && got != "" {
			t.Errorf("%s: %s", tc.name, got)
		}
		if tc.want != "" && !strings.Contains(got, tc.want) {
			t.Errorf("%s: got %q, want it to say %q", tc.name, got, tc.want)
		}
	}

	// a download that is saved and not run is not a finding
	saved := workflow("push", readOnly, "      - run: curl -sSfL -o tool.tar.gz https://example.com/tool.tar.gz\n")
	if got := CheckWorkflow([]byte(saved)); len(got) != 0 {
		t.Errorf("a saved download: %v", got)
	}
}

func TestCheckDependabot(t *testing.T) {
	entry := func(eco, branch, interval string) string {
		return "  - package-ecosystem: " + eco + "\n    directory: /\n    target-branch: " + branch +
			"\n    schedule:\n      interval: " + interval + "\n"
	}
	good := "version: 2\nupdates:\n" + entry("gomod", WorkBranch, "weekly") + entry("github-actions", WorkBranch, "weekly")
	if got := CheckDependabot([]byte(good), "github-actions", "gomod"); len(got) != 0 {
		t.Errorf("a file that keeps the rules: %v", got)
	}

	for _, tc := range []struct {
		name, file, want string
	}{
		{"no actions", "version: 2\nupdates:\n" + entry("gomod", WorkBranch, "weekly"), "no entry for github-actions"},
		{"the default branch", "version: 2\nupdates:\n" + entry("github-actions", "main", "weekly"), `proposes against "main"`},
		{"no branch", "version: 2\nupdates:\n  - package-ecosystem: github-actions\n    schedule:\n      interval: weekly\n",
			`proposes against ""`},
		{"monthly", "version: 2\nupdates:\n" + entry("github-actions", WorkBranch, "monthly"), "not weekly"},
	} {
		if got := strings.Join(CheckDependabot([]byte(tc.file), "github-actions"), "\n"); !strings.Contains(got, tc.want) {
			t.Errorf("%s: got %q, want it to say %q", tc.name, got, tc.want)
		}
	}
}
