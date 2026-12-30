package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Blocker 5, the import test.
//
// Only internal/online and internal/render/web may directly import net or
// net/http. Only internal/online may import the AWS SDK or call Reveal.
// os/exec is allowed only in the browser opener.
//
// Direct imports are checked, not the whole tree: some standard and SSH
// packages pull in net indirectly. Test files are left out.

const (
	onlineDir  = "internal/online"
	webDir     = "internal/render/web"
	secretDir  = "internal/secret"
	browserGo  = "internal/render/web/browser.go"
	awsSDKPath = "github.com/aws/"
)

func inDir(file, dir string) bool { return strings.HasPrefix(file, dir+"/") }

func dialsOut(path string) bool {
	switch {
	case path == "net", path == "net/http", strings.HasPrefix(path, "net/http/"):
		return true
	case path == "net/rpc", strings.HasPrefix(path, "net/rpc/"), path == "net/smtp":
		return true
	case strings.HasPrefix(path, "golang.org/x/net"):
		return true
	}
	return false
}

// violations returns what one Go file does that the rules forbid. file is its
// path from the module root, with forward slashes.
func violations(file string, src []byte) ([]string, error) {
	f, err := parser.ParseFile(token.NewFileSet(), file, src, 0)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, imp := range f.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			return nil, err
		}
		switch {
		case dialsOut(path) && !inDir(file, onlineDir) && !inDir(file, webDir):
			out = append(out, file+" imports "+path)
		case strings.HasPrefix(path, awsSDKPath) && !inDir(file, onlineDir):
			out = append(out, file+" imports the AWS SDK")
		case path == "os/exec" && file != browserGo:
			out = append(out, file+" imports os/exec")
		}
	}
	// The other ways to start a program, which need no os/exec.
	if file != browserGo {
		ast.Inspect(f, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				switch sel.Sel.Name {
				case "StartProcess", "ForkExec", "PtraceForkExec":
					out = append(out, file+" starts a program with "+sel.Sel.Name)
				}
			}
			return true
		})
	}
	if !inDir(file, onlineDir) && !inDir(file, secretDir) {
		ast.Inspect(f, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Reveal" {
					out = append(out, file+" calls Reveal")
				}
			}
			return true
		})
	}
	return out, nil
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

func TestBlocker5Imports(t *testing.T) {
	root := moduleRoot(t)
	checked := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if path != root && (strings.HasPrefix(name, ".") || name == "testdata" || name == "dist") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		found, err := violations(filepath.ToSlash(rel), src)
		if err != nil {
			return err
		}
		for _, v := range found {
			t.Error(v)
		}
		checked++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 10 {
		t.Errorf("only %d files were checked; the walk is missing the code", checked)
	}
}

// The checker itself is tested, so that a passing blocker means something.
func TestImportRulesCatchViolations(t *testing.T) {
	cases := []struct {
		file string
		src  string
		want int
	}{
		{"internal/scan/x.go", `package x; import "net/http"; var _ = http.Get`, 1},
		{"internal/scan/x.go", `package x; import "net"; var _ net.Conn`, 1},
		{"internal/scan/x.go", `package x; import _ "net/http/httputil"`, 1},
		{"internal/scan/x.go", `package x; import n "net"; var _ n.Conn`, 1},
		{"internal/graph/x.go", `package x; import "os/exec"; var _ = exec.Command`, 1},
		{"internal/render/web/server.go", `package web; import "os/exec"; var _ = exec.Command`, 1},
		{"internal/scan/aws/x.go", `package aws; import _ "github.com/aws/aws-sdk-go-v2/service/sts"`, 1},
		{"internal/render/text/x.go", `package text; func f(s interface{ Reveal() []byte }) { _ = s.Reveal() }`, 1},
		{"cmd/credfall/main.go", `package main; import ("net"; "os/exec"); var _ net.Conn; var _ = exec.Command`, 2},

		{"internal/online/aws.go", `package online; import ("net/http"; _ "github.com/aws/aws-sdk-go-v2/service/sts"); var _ = http.Get; func f(s interface{ Reveal() []byte }) { _ = s.Reveal() }`, 0},
		{"internal/render/web/server.go", `package web; import "net/http"; var _ = http.Get`, 0},
		{"internal/render/web/browser.go", `package web; import "os/exec"; var _ = exec.Command`, 0},
		{"internal/render/web/server.go", `package web; import "os"; var _ = os.StartProcess`, 1},
		{"internal/scan/x.go", `package x; import "syscall"; var _ = syscall.ForkExec`, 1},
		{"internal/secret/secret.go", `package secret; type S struct{}; func (S) Reveal() []byte { return nil }; func f(s S) { _ = s.Reveal() }`, 0},
		{"internal/scan/x.go", `package x; import "net/url"; var _ = url.Parse`, 0},
		{"internal/scan/x.go", `package x; import "os"; var _ = os.Open`, 0},
	}
	for _, c := range cases {
		got, err := violations(c.file, []byte(c.src))
		if err != nil {
			t.Fatalf("%s: %v", c.file, err)
		}
		if len(got) != c.want {
			t.Errorf("%s: %q gave %v, want %d", c.file, c.src, got, c.want)
		}
	}
}
