package slicereport

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/exey/archscope/internal/modules/constructs"
	"github.com/exey/archscope/internal/parser"
	"github.com/exey/archscope/internal/result"
)

func fixture(t *testing.T) *result.AnalysisResult {
	dir := t.TempDir()
	write := func(name, src string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	a := write("a.go", "package p\nfunc heavy() {}\nfunc named() {}\nfunc load() { os.ReadFile(x) }\n")
	b := write("b.go", "package p\nfunc small() {}\nfunc other() {}\nfunc main() {}\n")
	test := write("a_test.go", "package p\nfunc TestNamed(t *testing.T) { named() }\n")
	fn := func(path, name string, line int, crap float64) constructs.CrapFunc {
		return constructs.CrapFunc{Symbol: name, FilePath: path, Line: line, EndLine: line, CCN: 3, CRAP: crap, CovState: "no artifact"}
	}
	return &result.AnalysisResult{
		RootPath: dir, ProjectName: "demo",
		Files: []*parser.ParsedFile{{FilePath: a}, {FilePath: b}, {FilePath: test}},
		ModulePanels: []result.ModulePanel{{RawResult: constructs.CodeStructureReport{Crap: constructs.CrapReport{All: []constructs.CrapFunc{
			fn(a, "heavy", 2, 90), fn(a, "named", 3, 50), fn(a, "load", 4, 70),
			fn(b, "small", 2, 40), fn(b, "other", 3, 60), fn(b, "main", 4, 99),
		}}}}},
	}
}

// Without a coverage file a test mention counts as covered; entry points are not
// subjects; filesystem code is only counted; files rank by their total CRAP.
func TestCoveragePlan(t *testing.T) {
	d := Coverage{}.Build(fixture(t))
	var top, files []string
	for _, r := range d.Top {
		top = append(top, r.Name)
	}
	for _, g := range d.Groups {
		files = append(files, filepath.Base(g.Path))
	}
	if strings.Join(top, ",") != "heavy,other,small" {
		t.Errorf("top = %v", top)
	}
	if strings.Join(files, ",") != "b.go,a.go" { // b: 60+40 = 100 beats a: 90
		t.Errorf("files = %v (two functions outweigh one bigger one)", files)
	}
	if len(d.Tables) != 2 || d.Tables[0].Rows[0][0] != "filesystem / OS" || d.Tables[1].Rows[0][0] != "a.go" {
		t.Errorf("integration stats = %+v", d.Tables)
	}
	if len(d.Notes) != 1 || !strings.Contains(d.Notes[0], "Estimate for go") {
		t.Errorf("notes = %v", d.Notes)
	}
}

func TestRenderLinksOnlyTestableRows(t *testing.T) {
	res := fixture(t)
	d := Coverage{}.Build(res)
	h := RenderHTML(res, "coverage", d)
	for _, want := range []string{`data-md-src="as-slice-md"`, `data-md-file="demo-coverage.md"`, "vscode://file" + filepath.ToSlash(res.RootPath) + "/a.go:2", "as-theme-light"} {
		if !strings.Contains(h, want) {
			t.Errorf("html is missing %q", want)
		}
	}
	stats := h[strings.LastIndex(h, "<h2>Needs an integration test"):strings.Index(h, `<div class="as-foot">`)]
	if strings.Contains(stats, "<a ") {
		t.Error("the integration statistics must not be clickable")
	}
	if md := RenderMarkdown(res, d); !strings.Contains(md, "| heavy |") || !strings.Contains(md, "## By file (2)") {
		t.Errorf("markdown:\n%s", md)
	}
}
