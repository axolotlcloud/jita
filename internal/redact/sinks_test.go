package redact

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// TestEventsCarryNoErrorText guards the Kubernetes Event sink. No Event jita
// records carries error text today: each is built from catalog input. The
// test fails if an Event call gains an argument that is an error variable or
// an Error() call, so that a new one goes through this package first.
func TestEventsCarryNoErrorText(t *testing.T) {
	fset := token.NewFileSet()
	var calls int
	for _, root := range []string{"../../pkg", "../../internal", "../../cmd"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || (sel.Sel.Name != "Eventf" && sel.Sel.Name != "Event" && sel.Sel.Name != "AnnotatedEventf") {
					return true
				}
				calls++
				for _, arg := range call.Args {
					ast.Inspect(arg, func(n ast.Node) bool {
						switch x := n.(type) {
						case *ast.Ident:
							if x.Name == "err" || strings.HasSuffix(x.Name, "Err") {
								t.Errorf("%s: Event argument uses error %s", fset.Position(x.Pos()), x.Name)
							}
						case *ast.SelectorExpr:
							if x.Sel.Name == "Error" {
								t.Errorf("%s: Event argument calls Error()", fset.Position(x.Pos()))
							}
						}
						return true
					})
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if calls == 0 {
		t.Fatalf("found no Event calls; the scan is not reading the sources")
	}
}
