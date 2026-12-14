#!/bin/sh
# Copyright © by Jeff Foley 2017-2026. All rights reserved.
# Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
# SPDX-License-Identifier: Apache-2.0
#
# Copies the releases package.json pins of the explorer's graph libraries
# into this directory, with the licences of everything each bundles: the 3D
# library is built from three-entry.js with esbuild (its version pinned in
# devDependencies), so 3d-force-graph and the parts of three.js the 3D look
# uses share one copy of three.js. Run it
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
three=$(version three)
charts=$(version echarts)
esb=$(node -e 'process.stdout.write(require(process.argv[1]).devDependencies.esbuild)' "$here/package.json")

# the build tool is installed apart, so its licence is not listed as bundled
mkdir "$work/tools"
(cd "$work/tools" && npm init -y >/dev/null &&
	npm install --no-audit --no-fund --ignore-scripts "esbuild@$esb" >/dev/null)

cd "$work"
npm init -y >/dev/null
npm install --no-audit --no-fund --ignore-scripts "cytoscape@$cyto" "3d-force-graph@$fg" "three@$three" "echarts@$charts" >/dev/null

cp node_modules/cytoscape/dist/cytoscape.min.js "$here/cytoscape.min.js"
cp node_modules/echarts/dist/echarts.min.js "$here/echarts.min.js"
cp "$here/three-entry.js" "$work/entry.js"
"$work/tools/node_modules/.bin/esbuild" "$work/entry.js" --bundle --minify --format=iife --legal-comments=none \
	--banner:js="// Version $fg 3d-force-graph - https://github.com/vasturiano/3d-force-graph, built with three $three for the Amass explorer (three-entry.js)" \
	--outfile="$here/3d-force-graph.min.js" --log-level=error

# the licence of each package installed: the libraries and what they bundle
out="$here/LICENSES.txt"
{
	echo "Licences of the graph libraries the Amass explorer bundles (cytoscape $cyto, 3d-force-graph $fg, three $three, echarts $charts)"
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
echo "explorer libraries: cytoscape $cyto, 3d-force-graph $fg, three $three, echarts $charts"
