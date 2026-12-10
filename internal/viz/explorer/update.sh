#!/bin/sh
# Copyright © by Jeff Foley 2017-2026. All rights reserved.
# Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
# SPDX-License-Identifier: Apache-2.0
#
# Copies the releases package.json pins of the explorer's graph libraries
# into this directory, with the licences of everything each bundles. Run it
# (go generate ./internal/viz/...) after changing a version in package.json;
# TestExplorerLibrariesMatchPackageJSON fails until it has run.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

version() {
	node -e 'process.stdout.write(require(process.argv[1]).dependencies[process.argv[2]])' "$here/package.json" "$1"
}

cyto=$(version cytoscape)
fg=$(version 3d-force-graph)

cd "$work"
npm init -y >/dev/null
npm install --no-audit --no-fund --ignore-scripts "cytoscape@$cyto" "3d-force-graph@$fg" >/dev/null

cp node_modules/cytoscape/dist/cytoscape.min.js "$here/cytoscape.min.js"
cp node_modules/3d-force-graph/dist/3d-force-graph.min.js "$here/3d-force-graph.min.js"

# the licence of each package installed: the libraries and what they bundle
out="$here/LICENSES.txt"
{
	echo "Licences of the graph libraries the Amass explorer bundles (cytoscape $cyto, 3d-force-graph $fg)"
	echo "and of the packages bundled into them."
	for dir in $(ls -d node_modules/* node_modules/@*/* 2>/dev/null | grep -v '/@[^/]*$' | sort); do
		[ -f "$dir/package.json" ] || continue
		name=$(node -e 'const p=require(process.argv[1]); if (!p.name || !p.version) process.exit(1);
			process.stdout.write(p.name+"@"+p.version+" ("+(p.license||"see below")+")")' "$work/$dir/package.json") || continue
		lic=$(ls "$dir" | grep -i -E '^(licen[cs]e|copying)' | head -1 || true)
		echo
		echo "== $name =="
		if [ -n "$lic" ]; then
			cat "$dir/$lic"
		fi
	done
} >"$out"
echo "explorer libraries: cytoscape $cyto, 3d-force-graph $fg"
