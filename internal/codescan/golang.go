package codescan

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
)

// ScanGo parses a Go source file and extracts environment variable references
// made through os.Getenv, os.LookupEnv, and syscall.Getenv (including import
// aliases). Non-literal argument expressions set hasDynamic.
func ScanGo(filename string, src []byte) ([]Ref, bool, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, 0)
	if err != nil {
		return nil, false, err
	}

	// Map local package identifier -> canonical import path ("os" / "syscall").
	pkgs := make(map[string]string)
	for _, imp := range file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil || (path != "os" && path != "syscall") {
			continue
		}
		name := path
		if imp.Name != nil {
			name = imp.Name.Name
		}
		if name == "_" {
			continue
		}
		pkgs[name] = path
	}

	var (
		refs    []Ref
		dynamic bool
	)

	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		ident, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		pkgPath, ok := pkgs[ident.Name]
		if !ok {
			return true
		}
		fn := sel.Sel.Name
		switch pkgPath {
		case "os":
			if fn != "Getenv" && fn != "LookupEnv" {
				return true
			}
		case "syscall":
			if fn != "Getenv" {
				return true
			}
		default:
			return true
		}

		if len(call.Args) == 0 {
			dynamic = true
			return true
		}
		lit, ok := call.Args[0].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			dynamic = true
			return true
		}
		key, err := strconv.Unquote(lit.Value)
		if err != nil {
			dynamic = true
			return true
		}
		if key == "" {
			return true
		}
		refs = append(refs, Ref{
			Key:      key,
			File:     filename,
			Line:     fset.Position(call.Pos()).Line,
			Optional: false,
			Lang:     "go",
		})
		return true
	})

	return refs, dynamic, nil
}
