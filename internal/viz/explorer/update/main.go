// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Command update copies into the explorer's directory the releases of its
// graph libraries that package.json pins, with the licences of everything
// each bundles. package-lock.json names every package and the hash of its
// archive, so each archive is downloaded from the npm registry and checked
// against its hash; nothing of Node is needed. The 3D library is built from
// three-entry.js with esbuild, run as a Go library, so 3d-force-graph and
// the parts of three.js the 3D look uses share one copy of three.js.
//
// Run it with go generate ./internal/viz/... after changing a version in
// package.json and package-lock.json (a dependency update proposes both);
// TestExplorerLibrariesMatchPackageJSON fails until it has run.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/evanw/esbuild/pkg/api"
)

// maxArchive bounds one package's archive.
const maxArchive = 256 << 20

type lockfile struct {
	Packages map[string]struct {
		Version   string `json:"version"`
		Resolved  string `json:"resolved"`
		Integrity string `json:"integrity"`
		Dev       bool   `json:"dev"`
	} `json:"packages"`
}

type manifest struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	License any    `json:"license"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "update:", err)
		os.Exit(1)
	}
}

func run() error {
	// the explorer's directory: this command's parent
	here, err := filepath.Abs("..")
	if err != nil {
		return err
	}
	var pkg struct {
		Dependencies map[string]string `json:"dependencies"`
	}
	if err := readJSON(filepath.Join(here, "package.json"), &pkg); err != nil {
		return err
	}
	var lock lockfile
	if err := readJSON(filepath.Join(here, "package-lock.json"), &lock); err != nil {
		return err
	}
	version := func(name string) (string, error) {
		v := pkg.Dependencies[name]
		if v == "" {
			return "", fmt.Errorf("package.json pins no %s", name)
		}
		if got := lock.Packages["node_modules/"+name].Version; got != v {
			return "", fmt.Errorf("package.json pins %s %s and package-lock.json has %s: update the lock", name, v, got)
		}
		return v, nil
	}
	versions := map[string]string{}
	for _, name := range []string{"cytoscape", "3d-force-graph", "three", "echarts"} {
		if versions[name], err = version(name); err != nil {
			return err
		}
	}

	work, err := os.MkdirTemp("", "amass-explorer-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(work) }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	var dirs []string
	for key, p := range lock.Packages {
		if key == "" || p.Dev || !strings.HasPrefix(key, "node_modules/") {
			continue
		}
		if err := fetch(ctx, p.Resolved, p.Integrity, filepath.Join(work, filepath.FromSlash(key))); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		dirs = append(dirs, key)
	}
	slices.Sort(dirs)

	copies := map[string]string{
		"node_modules/cytoscape/dist/cytoscape.min.js": "cytoscape.min.js",
		"node_modules/echarts/dist/echarts.min.js":     "echarts.min.js",
	}
	for from, to := range copies {
		data, err := os.ReadFile(filepath.Join(work, filepath.FromSlash(from)))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(here, to), data, 0o644); err != nil {
			return err
		}
	}

	if err := build(work, here, versions); err != nil {
		return err
	}
	if err := licences(work, here, dirs, versions); err != nil {
		return err
	}
	fmt.Printf("explorer libraries: cytoscape %s, 3d-force-graph %s, three %s, echarts %s\n", versions["cytoscape"],
		versions["3d-force-graph"], versions["three"], versions["echarts"])
	return nil
}

// fetch downloads a package's archive, checks it against its hash, and
// unpacks it into dir.
func fetch(ctx context.Context, rawURL, integrity, dir string) error {
	if !strings.HasPrefix(rawURL, "https://registry.npmjs.org/") {
		return fmt.Errorf("%s is not on the npm registry", rawURL)
	}
	want, ok := strings.CutPrefix(integrity, "sha512-")
	if !ok {
		return fmt.Errorf("no sha512 hash: %q", integrity)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", rawURL, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxArchive+1))
	if err != nil {
		return err
	}
	if len(data) > maxArchive {
		return fmt.Errorf("%s is larger than %d bytes", rawURL, maxArchive)
	}
	sum := sha512.Sum512(data)
	if got := base64.StdEncoding.EncodeToString(sum[:]); got != want {
		return fmt.Errorf("%s does not have the hash package-lock.json gives", rawURL)
	}
	return unpack(data, dir)
}

// unpack writes the files of a package's archive into dir, without the
// archive's top folder (package/), and nothing outside dir.
func unpack(data []byte, dir string) error {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		name := path.Clean(h.Name)
		if i := strings.IndexByte(name, '/'); i >= 0 {
			name = name[i+1:]
		} else {
			continue
		}
		if name == "" || strings.HasPrefix(name, "../") || path.IsAbs(name) {
			return fmt.Errorf("the archive holds %q", h.Name)
		}
		dst := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		f, err := os.Create(dst)
		if err != nil {
			return err
		}
		_, err = io.Copy(f, io.LimitReader(tr, maxArchive))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	}
}

// build bundles three-entry.js into 3d-force-graph.min.js.
func build(work, here string, versions map[string]string) error {
	entry, err := os.ReadFile(filepath.Join(here, "three-entry.js"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(work, "entry.js"), entry, 0o644); err != nil {
		return err
	}
	res := api.Build(api.BuildOptions{
		AbsWorkingDir:     work,
		EntryPoints:       []string{"entry.js"},
		Bundle:            true,
		MinifyWhitespace:  true,
		MinifyIdentifiers: true,
		MinifySyntax:      true,
		Format:            api.FormatIIFE,
		LegalComments:     api.LegalCommentsNone,
		Banner: map[string]string{"js": "// Version " + versions["3d-force-graph"] +
			" 3d-force-graph - https://github.com/vasturiano/3d-force-graph, built with three " + versions["three"] +
			" for the Amass explorer (three-entry.js)"},
		Outfile:  filepath.Join(here, "3d-force-graph.min.js"),
		Write:    true,
		LogLevel: api.LogLevelError,
	})
	if len(res.Errors) > 0 {
		return fmt.Errorf("esbuild: %s", res.Errors[0].Text)
	}
	return nil
}

// licenceFile matches a package's licence file.
var licenceFile = regexp.MustCompile(`(?i)^(licen[cs]e|copying)`)

// licences writes LICENSES.txt: the licence of each package unpacked, the
// libraries and what they bundle.
func licences(work, here string, dirs []string, versions map[string]string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Licences of the graph libraries the Amass explorer bundles (cytoscape %s, 3d-force-graph %s, "+
		"three %s, echarts %s)\nand of the packages bundled into them.\n", versions["cytoscape"],
		versions["3d-force-graph"], versions["three"], versions["echarts"])
	for _, key := range dirs {
		dir := filepath.Join(work, filepath.FromSlash(key))
		var m manifest
		if readJSON(filepath.Join(dir, "package.json"), &m) != nil || m.Name == "" || m.Version == "" {
			continue
		}
		licence, ok := m.License.(string)
		if !ok || licence == "" {
			licence = "see below"
		}
		fmt.Fprintf(&b, "\n== %s@%s (%s) ==\n", m.Name, m.Version, licence)

		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if !e.IsDir() && licenceFile.MatchString(e.Name()) {
				text, err := os.ReadFile(filepath.Join(dir, e.Name()))
				if err != nil {
					return err
				}
				b.Write(text)
				break
			}
		}
	}
	return os.WriteFile(filepath.Join(here, "LICENSES.txt"), []byte(b.String()), 0o644)
}

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}
