// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package testpolicy

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// unguardedMark begins the comment, on the lines just above a go statement,
// that says why a panic in that goroutine is left to stop the program.
const unguardedMark = "unguarded:"

// Every go statement says what a panic in it does. Work on one item (a
// request, an answer, a document) is a function that first defers Guard,
// so that its panic fails that item. A loop the program cannot run without
// is marked unguarded, with the reason, so that its panic stops the
// program, where it is seen: stopped quietly, it would leave an engine
// that runs and does nothing. A go statement that is neither is a decision
// nobody made.
func TestGoroutinesSayWhatAPanicDoes(t *testing.T) {
	fset := token.NewFileSet()
	guards, marks := 0, 0
	for _, root := range []string{"engine", "internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join("..", "..", root), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && (d.Name() == "plugintest" || d.Name() == "testdata") {
				return filepath.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			file, err := parser.ParseFile(fset, path, nil, parser.ParseComments|parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			// the line each comment group ends on, for those with the mark
			marked := map[int]bool{}
			for _, group := range file.Comments {
				if strings.Contains(group.Text(), unguardedMark) {
					marked[fset.Position(group.End()).Line] = true
				}
			}
			ast.Inspect(file, func(n ast.Node) bool {
				stmt, ok := n.(*ast.GoStmt)
				if !ok {
					return true
				}
				switch at := fset.Position(stmt.Pos()); {
				case guarded(stmt):
					guards++
				case marked[at.Line-1]:
					marks++
				default:
					t.Errorf("%s: this goroutine neither first defers Guard nor says, in a comment above it "+
						"beginning %q, why a panic in it stops the program", at, unguardedMark)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if guards < 25 || marks < 20 {
		t.Errorf("%d guarded and %d marked go statements were found: the tree was not read", guards, marks)
	}
}

// guarded reports whether a go statement starts a function literal whose
// first statement is defer Guard(…), et.Guard(…) or support.Guard(…).
func guarded(stmt *ast.GoStmt) bool {
	lit, ok := stmt.Call.Fun.(*ast.FuncLit)
	if !ok || len(lit.Body.List) == 0 {
		return false
	}
	first, ok := lit.Body.List[0].(*ast.DeferStmt)
	if !ok {
		return false
	}
	switch fn := first.Call.Fun.(type) {
	case *ast.Ident:
		return fn.Name == "Guard"
	case *ast.SelectorExpr:
		pkg, ok := fn.X.(*ast.Ident)
		return ok && (pkg.Name == "support" || pkg.Name == "et") && fn.Sel.Name == "Guard"
	}
	return false
}
