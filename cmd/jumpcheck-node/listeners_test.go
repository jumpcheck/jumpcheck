package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// O5: the node has no listener besides SSH. Every call in the node's code (cmd/jumpcheck-node, node/ and its
// sub-packages, tests excepted) whose name starts with Listen, or that serves HTTP, is listed with the function it is
// in, and the list must be exactly the reviewed one: the SSH listeners (listenRetry, served by Node.Serve), the
// front listeners (run, served by Node.ServeFront: SSH behind a PROXY v2 header) and the egress check that binds port
// 0 and closes at once (egressDialer), and the isolation probe's listener on 127.0.0.1 port 0 during start, which
// closes every connection unread and itself before the node serves (canary, SPEC-node-split 6.4: a separated
// network cannot reach it). The probe build's listen action is listed too: it exists only with -tags probe (the gate
// checks that a release binary holds no probe code, SR-20), and it is a call the worker's sandbox must refuse (P7).
// A new listener fails here until it is reviewed and added.
func TestNodeListensOnlyForSSH(t *testing.T) {
	want := []string{
		"cmd/jumpcheck-node/main.go listenRetry net.Listen",
		"cmd/jumpcheck-node/main.go run net.Listen",
		"node/egress.go egressDialer net.Listen",
		"node/probe_linux.go canary net.Listen",
		"node/probe_on_linux.go probeAction net.Listen",
	}
	var got []string
	fset := token.NewFileSet()
	walk := func(root string) {
		err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			f, err := parser.ParseFile(fset, p, nil, 0)
			if err != nil {
				return err
			}
			abs, _ := filepath.Abs(p)
			repo, _ := filepath.Abs("../..")
			rel, _ := filepath.Rel(repo, abs)
			rel = filepath.ToSlash(rel)
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					switch x := n.(type) {
					case *ast.CallExpr:
						if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
							name := sel.Sel.Name
							pkg := ""
							if id, ok := sel.X.(*ast.Ident); ok {
								pkg = id.Name + "."
							}
							if strings.HasPrefix(name, "Listen") || pkg+name == "http.Serve" || pkg+name == "http.ServeTLS" {
								got = append(got, rel+" "+fn.Name.Name+" "+pkg+name)
							}
						}
					case *ast.CompositeLit:
						if sel, ok := x.Type.(*ast.SelectorExpr); ok {
							if id, ok := sel.X.(*ast.Ident); ok && id.Name == "http" && sel.Sel.Name == "Server" {
								got = append(got, rel+" "+fn.Name.Name+" http.Server")
							}
						}
					}
					return true
				})
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	walk(".")
	walk("../../node")
	sort.Strings(got)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("listeners in the node's code:\n%s\nreviewed:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
