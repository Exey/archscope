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
	d := Coverage{}.Build(fixture(t), Options{})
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
	if len(d.Cards) != 1 || d.Cards[0].Title != "Go" || d.Cards[0].Tiles[0].Hint != "1 of 4" || d.Cards[0].Tiles[3].Value != "1" {
		t.Errorf("cards = %+v", d.Cards) // 4 testable (heavy, named, small, other), 1 tested (named); load is not testable
	}
}

func TestRenderLinksOnlyTestableRows(t *testing.T) {
	res := fixture(t)
	d := Coverage{}.Build(res, Options{})
	h := RenderHTML(res, "coverage", d)
	for _, want := range []string{`data-md-src="as-slice-md"`, `data-md-file="demo-coverage.md"`, "vscode://file" + filepath.ToSlash(res.RootPath) + "/a.go:2", "as-theme-light"} {
		if !strings.Contains(h, want) {
			t.Errorf("html is missing %q", want)
		}
	}
	stats := h[strings.LastIndex(h, "<h2>Not unit-testable"):strings.LastIndex(h, `class="as-foot"`)]
	if strings.Contains(stats, "<a ") {
		t.Error("the integration statistics must not be clickable")
	}
	for _, want := range []string{`id="as-vs-path"`, `class="as-sb-data"`, "Coverage by folder", "Top 3 most problematic functions"} {
		if !strings.Contains(h, want) {
			t.Errorf("html is missing %q", want)
		}
	}
	if strings.Index(h, "<h2>By file") > strings.Index(h, "<h2>Top 3 most") {
		t.Error("By file belongs above the top list")
	}
	if strings.Index(h, "<h2>Top 3 most") > strings.LastIndex(h, "<h2>Not unit-testable") {
		t.Error("the top list belongs above the not-unit-testable statistics")
	}
	if md := RenderMarkdown(res, d); !strings.Contains(md, "| heavy |") || !strings.Contains(md, "## By file (2)") {
		t.Errorf("markdown:\n%s", md)
	}
}

func TestPlatformFilter(t *testing.T) {
	res := fixture(t)
	if d := (Coverage{}).Build(res, Options{Platforms: []string{"python"}}); len(d.Top) != 0 || len(d.Groups) != 0 {
		t.Errorf("a Python-only report must not list Go functions: %+v", d.Top)
	}
	if d := (Coverage{}).Build(res, Options{Platforms: []string{"go", "python"}}); len(d.Top) != 3 {
		t.Errorf("go + python keeps the Go functions, got %d", len(d.Top))
	}
}

// A private function a tested function calls — directly or through other private
// ones — ran with it, as under go test -cover: no test of its own is needed.
func TestCoverageThroughTestedCaller(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "a.go")
	tst := filepath.Join(dir, "a_test.go")
	os.WriteFile(src, []byte("package p\nfunc Run() { helper() }\nfunc helper() { deep() }\nfunc deep() {}\nfunc lonely() {}\n"), 0o644)
	os.WriteFile(tst, []byte("package p\nfunc TestRun(t *testing.T) { Run() }\n"), 0o644)
	fn := func(name string, line int) constructs.CrapFunc {
		return constructs.CrapFunc{Symbol: name, FilePath: src, Line: line, EndLine: line, CCN: 2, CRAP: 5, CovState: "no artifact"}
	}
	res := &result.AnalysisResult{RootPath: dir, ProjectName: "demo",
		Files: []*parser.ParsedFile{{FilePath: src}, {FilePath: tst}},
		ModulePanels: []result.ModulePanel{{RawResult: constructs.CodeStructureReport{Crap: constructs.CrapReport{All: []constructs.CrapFunc{
			fn("Run", 2), fn("helper", 3), fn("deep", 4), fn("lonely", 5)}}}}}}
	d := Coverage{}.Build(res, Options{})
	if got := d.Cards[0].Tiles[0].Hint; got != "3 of 4 · 2 through a tested caller" {
		t.Errorf("hint = %q", got)
	}
	if len(d.Top) != 1 || d.Top[0].Name != "lonely" {
		t.Errorf("top = %+v", d.Top)
	}
}
