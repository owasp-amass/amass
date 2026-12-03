// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// A plugin that needs the entity at the far end of each of a list of edges
// ranges over amassdb.EachEdgeEnd, or reads them all with amassdb.EdgeEnds:
// both read the entities a batch at a time. FindEntityById inside a loop
// reads one entity for every turn of it, so no plugin calls it there. The
// functions allowed to are listed with the reason.
func TestPluginsDoNotReadOneEntityForEachTurnOfALoop(t *testing.T) {
	allowed := map[string]string{
		"attribution/quiet_merge.go quiet": "a handful of IDs, not edges; it stops at the first asset " +
			"that is not quiet, and reads each asset's tags and edges after the asset",
	}
	used := map[string]bool{}

	var files int
	fset := token.NewFileSet()
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		name := filepath.ToSlash(path)
		if d.IsDir() {
			if d.Name() == "plugintest" || d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}

		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		files++

		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}

			key := strings.TrimPrefix(name, "../") + " " + fn.Name.Name
			seen := map[token.Pos]bool{}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				var body *ast.BlockStmt
				switch loop := n.(type) {
				case *ast.RangeStmt:
					body = loop.Body
				case *ast.ForStmt:
					body = loop.Body
				default:
					return true
				}

				ast.Inspect(body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok || seen[call.Pos()] {
						return true
					}
					if sel, ok := call.Fun.(*ast.SelectorExpr); !ok || sel.Sel.Name != "FindEntityById" {
						return true
					}

					seen[call.Pos()] = true
					if _, ok := allowed[key]; ok {
						used[key] = true
						return true
					}
					t.Errorf("%s reads one entity for each turn of a loop: range over amassdb.EachEdgeEnd, or "+
						"read them first with amassdb.EdgeEnds or amassdb.EntitiesByIds", fset.Position(call.Pos()))
					return true
				})
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 100 {
		t.Fatalf("only %d plugin source files were read", files)
	}
	for key, why := range allowed {
		if !used[key] {
			t.Errorf("%s is allowed to read in a loop (%s) and no longer does: remove it from the list", key, why)
		}
	}
}
