// Package slicereport builds a focused report on one metric — a ranked, grouped
// list in the full report's look — instead of the whole analysis. A metric is a
// Slice: it says which analysis modules it needs (the pipeline runs only those)
// and turns the result into a Doc; the HTML and Markdown renderers are shared, so
// a new slice report is one file with one Build method and a Register call.
package slicereport

import (
	"encoding/json"
	"fmt"
	"html"
	"path/filepath"
	"strings"
	"time"

	"github.com/exey/archscope/internal/modules/constructs"
	"github.com/exey/archscope/internal/report"
	"github.com/exey/archscope/internal/result"
)

// Slice is one metric's report.
type Slice interface {
	ID() string        // "coverage": names the output file
	Modules() []string // analysis module IDs Build reads
	Build(*result.AnalysisResult, Options) Doc
}

// Options narrow a slice report.
type Options struct {
	Platforms []string // profile IDs ("go", "typescript"); empty = every platform
}

// Has reports whether platform id is in scope.
func (o Options) Has(id string) bool {
	if len(o.Platforms) == 0 {
		return true
	}
	for _, p := range o.Platforms {
		if p == id {
			return true
		}
	}
	return false
}

var registry = map[string]Slice{}

// Register adds a slice report; call from init().
func Register(s Slice) { registry[s.ID()] = s }

// Lookup returns the slice report with id.
func Lookup(id string) (Slice, bool) { s, ok := registry[id]; return s, ok }

// Doc is what a slice report shows, independent of the output format.
type Doc struct {
	Icon, Title, Subtitle string
	Cards                 []Card   // headline numbers, one card per platform
	Columns               []string // the metric columns after Function and Lines

	TopTitle string
	Top      []Row // flat ranking across the repository, worst first

	GroupsTitle, GroupsHint string
	Groups                  []Group // by file, worst first

	Tables []Table // statistics: plain text, never linked
}

// Card is a titled set of headline numbers.
type Card struct {
	Title   string
	Tiles   []Tile
	Tree    *Node  // sunburst: folders → files, sized by lines, colored by coverage
	Folders *Table // the same, folder by folder
}

// Node is one arc of a sunburst: a folder or a file.
type Node struct {
	Name string   `json:"n"`
	Href string   `json:"h,omitempty"` // editor link of a file
	Size float64  `json:"s"`
	Cov  float64  `json:"c"`           // 0–1; -1 = nothing to cover
	Note string   `json:"x,omitempty"` // "40 of 160 LOC": what the percentage is made of
	Info []string `json:"i,omitempty"`
	Kids []*Node  `json:"k,omitempty"`
}

// Tile is a headline number.
type Tile struct {
	Value, Label, Hint, Tone string // Tone: "good" | "warn" | "crit" | ""
}

// Row is one function (or other located item), linked into the editor.
type Row struct {
	Name, Path    string // Path is absolute
	Line, EndLine int
	Cells         []string // one per Doc.Columns
	Tooltip       string
}

// Group is one file's rows.
type Group struct {
	Path  string // absolute
	Score float64
	Meta  string
	Rows  []Row
}

// Table is a statistics table.
type Table struct {
	Title, Hint string
	Columns     []string
	Rows        [][]string
}

// groupsOpen is how many file blocks start unfolded.
const groupsOpen = 15

func relTo(root, path string) string {
	if r, err := filepath.Rel(root, path); err == nil && !strings.HasPrefix(r, "..") {
		return filepath.ToSlash(r)
	}
	return filepath.ToSlash(path)
}

func esc(s string) string { return html.EscapeString(s) }

func link(text, path string, line int) string {
	href := constructs.VSCodeHref(path, line)
	if href == "" {
		return esc(text)
	}
	return fmt.Sprintf(`<a class="as-vs" href="%s">%s</a>`, esc(href), esc(text))
}

const sliceCSS = `
.as-sb{display:flex; gap:18px; flex-wrap:wrap; align-items:flex-start; margin:10px 0 14px}
.as-sb__svg{width:min(440px,100%); height:auto; flex:none}
.as-sb__svg path{stroke:var(--bg-elev); stroke-width:1; cursor:pointer}
.as-sb__svg path:hover{stroke:var(--text); stroke-width:2}
.as-sb__svg text{fill:#fff; font-size:13px; pointer-events:none; text-anchor:middle}
.as-sb__info{flex:1; min-width:220px; font-size:12.5px; line-height:1.55}
.as-sb__info b{font-size:14px}
.as-sb__hint,.as-sb__up{color:var(--text-faint)}
.as-slice__h3{font-size:13.5px; margin:14px 0 4px}

.as-slice__file{border:1px solid var(--border); border-radius:var(--radius-sm); margin:0 0 8px; background:var(--bg-elev-2)}
.as-slice__file>summary{cursor:pointer; padding:8px 12px; font-size:13px}
.as-slice__file>summary .as-count{margin-left:8px}
.as-slice__file .as-table{margin:0}
.as-slice__scroll{overflow-x:auto}
.as-slice__note{color:var(--text-faint); font-size:12.5px; margin:6px 0}
`

// RenderHTML is the report as a standalone page; md is embedded for the ⬇ MD button.
func RenderHTML(res *result.AnalysisResult, id string, d Doc) string {
	var b strings.Builder
	b.WriteString("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">")
	b.WriteString(`<meta name="viewport" content="width=device-width,initial-scale=1">`)
	fmt.Fprintf(&b, "<title>ArchScope — %s · %s</title><style>%s%s</style></head>", esc(res.ProjectName), esc(d.Title), report.CSS, sliceCSS)
	fmt.Fprintf(&b, `<body data-root="%s"><div class="as-wrap">`, esc(res.RootPath))
	fmt.Fprintf(&b, `<div class="as-head"><div class="as-head__title"><span class="as-brand">🏛️🔭 ArchScope </span><h1>%s</h1></div><div class="as-head__actions">`, esc(res.ProjectName))
	fmt.Fprintf(&b, `<div class="as-theme-seg"><button type="button" id="as-md-global" class="as-seg-btn" data-md-src="as-slice-md" data-md-file="%s" title="Download this report as Markdown">⬇ MD</button></div>`,
		esc(fileName(res, id)+".md"))
	b.WriteString(`<div class="as-theme-seg"><button id="as-theme-dark" class="as-seg-btn as-seg-btn--active">🌙</button><button id="as-theme-light" class="as-seg-btn">☀</button></div></div></div>`)
	fmt.Fprintf(&b, `<textarea id="as-slice-md" hidden readonly>%s</textarea>`, esc(RenderMarkdown(res, d)))
	fmt.Fprintf(&b, `<div class="as-sourceline">%s</div>`, esc(res.RootPath))

	fmt.Fprintf(&b, `<div class="as-section"><div class="as-section__head"><span class="ico">%s</span> <h2>%s</h2></div>`, d.Icon, esc(d.Title))
	if d.Subtitle != "" {
		fmt.Fprintf(&b, `<p class="as-slice__note">%s</p>`, esc(d.Subtitle))
	}
	b.WriteString(`</div>`)
	writeVSPath(&b, res.RootPath)
	sbN := 0
	for _, c := range d.Cards {
		fmt.Fprintf(&b, `<div class="as-section"><div class="as-section__head"><span class="ico">🧭</span> <h2>%s</h2></div>`, esc(c.Title))
		b.WriteString(`<div class="as-cs"><div class="as-cs__minis">`)
		for _, t := range c.Tiles {
			tone := map[string]string{"good": "var(--good)", "warn": "var(--warn)", "crit": "var(--crit)"}[t.Tone]
			if tone == "" {
				tone = "var(--border-strong)"
			}
			fmt.Fprintf(&b, `<div class="as-cs__mini" style="--mini:%s"><span class="as-cs__mini-val">%s</span><span class="as-cs__mini-label">%s</span><span class="as-cs__mini-sub">%s</span></div>`,
				tone, esc(t.Value), esc(t.Label), esc(t.Hint))
		}
		b.WriteString(`</div></div>`)
		if c.Tree != nil {
			sbN++
			fmt.Fprintf(&b, `<div class="as-sb" id="as-sb-%d"><svg class="as-sb__svg" viewBox="0 0 520 520" role="img" aria-label="coverage by folder"></svg><div class="as-sb__info"><div class="as-sb__hint">Arc size = function lines, colour = coverage (red 0%% → green 100%%, grey = nothing to cover). Click a folder to zoom in, the centre to go back, a file to open it.</div></div></div>`, sbN)
			blob, _ := json.Marshal(c.Tree)
			fmt.Fprintf(&b, `<script type="application/json" class="as-sb-data" data-for="as-sb-%d">%s</script>`, sbN, blob)
		}
		if c.Folders != nil {
			writeTable(&b, *c.Folders)
		}
		b.WriteString(`</div>`)
	}

	table := func(rows []Row, withFile bool) {
		b.WriteString(`<div class="as-slice__scroll"><table class="as-table"><thead><tr><th>Function</th><th>Lines</th>`)
		for _, c := range d.Columns {
			fmt.Fprintf(&b, `<th>%s</th>`, esc(c))
		}
		b.WriteString(`</tr></thead><tbody>`)
		for _, r := range rows {
			where := fmt.Sprintf("%d–%d", r.Line, r.EndLine)
			if withFile {
				where = filepath.Base(r.Path) + ":" + where
			}
			fmt.Fprintf(&b, `<tr title="%s"><td class="mono">%s</td><td class="mono">%s <span class="as-count">%d LOC</span></td>`,
				esc(r.Tooltip), link(r.Name, r.Path, r.Line), link(where, r.Path, r.Line), r.EndLine-r.Line+1)
			for _, c := range r.Cells {
				fmt.Fprintf(&b, `<td class="mono">%s</td>`, esc(c))
			}
			b.WriteString(`</tr>`)
		}
		b.WriteString(`</tbody></table></div>`)
	}
	if len(d.Groups) > 0 {
		fmt.Fprintf(&b, `<div class="as-section"><div class="as-section__head"><span class="ico">📁</span> <h2>%s <span class="as-count">(%d)</span></h2></div>`, esc(d.GroupsTitle), len(d.Groups))
		if d.GroupsHint != "" {
			fmt.Fprintf(&b, `<p class="as-slice__note">%s</p>`, esc(d.GroupsHint))
		}
		for i, g := range d.Groups {
			open := ""
			if i < groupsOpen {
				open = " open"
			}
			fmt.Fprintf(&b, `<details class="as-slice__file"%s><summary><span class="mono">%s</span><span class="as-count">%s</span></summary>`,
				open, link(relTo(res.RootPath, g.Path), g.Path, 0), esc(g.Meta))
			table(g.Rows, false)
			b.WriteString(`</details>`)
		}
		b.WriteString(`</div>`)
	}
	if len(d.Top) > 0 {
		fmt.Fprintf(&b, `<div class="as-section"><div class="as-section__head"><span class="ico">🎯</span> <h2>%s</h2></div>`, esc(d.TopTitle))
		table(d.Top, true)
		b.WriteString(`</div>`)
	}
	for _, t := range d.Tables {
		fmt.Fprintf(&b, `<div class="as-section"><div class="as-section__head"><span class="ico">📊</span> <h2>%s</h2></div>`, esc(t.Title))
		if t.Hint != "" {
			fmt.Fprintf(&b, `<p class="as-slice__note">%s</p>`, esc(t.Hint))
		}
		b.WriteString(`<div class="as-slice__scroll"><table class="as-table"><thead><tr>`)
		for _, c := range t.Columns {
			fmt.Fprintf(&b, `<th>%s</th>`, esc(c))
		}
		b.WriteString(`</tr></thead><tbody>`)
		for _, row := range t.Rows {
			b.WriteString(`<tr>`)
			for _, c := range row {
				fmt.Fprintf(&b, `<td class="mono">%s</td>`, esc(c))
			}
			b.WriteString(`</tr>`)
		}
		b.WriteString(`</tbody></table></div></div>`)
	}
	fmt.Fprintf(&b, `<div class="as-foot">Generated by <a href="https://github.com/Exey/archscope">ArchScope</a> v%s · Exey Panteleev · %s</div>`,
		report.Version, time.Now().Format("2006-01-02 15:04"))
	fmt.Fprintf(&b, `</div><script>%s</script><script>%s</script></body></html>`, report.JS, sunburstJS)
	return b.String()
}

// writeTable renders a statistics table (plain text, never linked).
func writeTable(b *strings.Builder, t Table) {
	if t.Title != "" {
		fmt.Fprintf(b, `<h3 class="as-slice__h3">%s</h3>`, esc(t.Title))
	}
	if t.Hint != "" {
		fmt.Fprintf(b, `<p class="as-slice__note">%s</p>`, esc(t.Hint))
	}
	b.WriteString(`<div class="as-slice__scroll"><table class="as-table"><thead><tr>`)
	for _, c := range t.Columns {
		fmt.Fprintf(b, `<th>%s</th>`, esc(c))
	}
	b.WriteString(`</tr></thead><tbody>`)
	for _, row := range t.Rows {
		b.WriteString(`<tr>`)
		for _, c := range row {
			fmt.Fprintf(b, `<td class="mono">%s</td>`, esc(c))
		}
		b.WriteString(`</tr>`)
	}
	b.WriteString(`</tbody></table></div>`)
}

// RenderMarkdown is the same report as Markdown.
func RenderMarkdown(res *result.AnalysisResult, d Doc) string {
	var b strings.Builder
	cell := func(s string) string { return strings.ReplaceAll(s, "|", "\\|") }
	fmt.Fprintf(&b, "# %s — %s\n\n", res.ProjectName, d.Title)
	if d.Subtitle != "" {
		fmt.Fprintf(&b, "%s\n\n", d.Subtitle)
	}
	for _, c := range d.Cards {
		fmt.Fprintf(&b, "## %s\n\n", c.Title)
		for _, t := range c.Tiles {
			fmt.Fprintf(&b, "- **%s** %s — %s\n", t.Value, t.Label, t.Hint)
		}
		b.WriteString("\n")
		if c.Folders != nil {
			writeMDTable(&b, *c.Folders, cell)
		}
	}
	table := func(rows []Row, withFile bool) {
		b.WriteString("| Function | Lines | " + strings.Join(d.Columns, " | ") + " |\n|---|---|" + strings.Repeat("---:|", len(d.Columns)) + "\n")
		for _, r := range rows {
			where := fmt.Sprintf("%d–%d", r.Line, r.EndLine)
			if withFile {
				where = relTo(res.RootPath, r.Path) + ":" + where
			}
			fmt.Fprintf(&b, "| %s | %s (%d LOC) |", cell(r.Name), cell(where), r.EndLine-r.Line+1)
			for _, c := range r.Cells {
				fmt.Fprintf(&b, " %s |", cell(c))
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}
	if len(d.Groups) > 0 {
		fmt.Fprintf(&b, "## %s (%d)\n\n", d.GroupsTitle, len(d.Groups))
		if d.GroupsHint != "" {
			fmt.Fprintf(&b, "%s\n\n", d.GroupsHint)
		}
		for _, g := range d.Groups {
			fmt.Fprintf(&b, "### `%s` — %s\n\n", relTo(res.RootPath, g.Path), g.Meta)
			table(g.Rows, false)
		}
	}
	if len(d.Top) > 0 {
		fmt.Fprintf(&b, "## %s\n\n", d.TopTitle)
		table(d.Top, true)
	}
	for _, t := range d.Tables {
		fmt.Fprintf(&b, "## %s\n\n", t.Title)
		writeMDTable(&b, Table{Hint: t.Hint, Columns: t.Columns, Rows: t.Rows}, cell)
	}
	return b.String()
}

// writeMDTable renders a statistics table as Markdown (its title, if any, as a bold line).
func writeMDTable(b *strings.Builder, t Table, cell func(string) string) {
	if t.Title != "" {
		fmt.Fprintf(b, "**%s**\n\n", t.Title)
	}
	if t.Hint != "" {
		fmt.Fprintf(b, "%s\n\n", t.Hint)
	}
	b.WriteString("| " + strings.Join(t.Columns, " | ") + " |\n|" + strings.Repeat("---|", len(t.Columns)) + "\n")
	for _, row := range t.Rows {
		out := make([]string, len(row))
		for i, c := range row {
			out[i] = cell(c)
		}
		b.WriteString("| " + strings.Join(out, " | ") + " |\n")
	}
	b.WriteString("\n")
}

// fileName is "<project>-<slice>" without an extension.
func fileName(res *result.AnalysisResult, id string) string {
	name := strings.Map(func(r rune) rune {
		if r == '/' || r == '\\' || r == ' ' {
			return '_'
		}
		return r
	}, res.ProjectName)
	if name == "" || name == "." || name == ".." {
		name = "report"
	}
	return name + "-" + id
}

// writeVSPath draws the editable VS Code path card under the title card. It
// reuses the ids the shared report JS listens to, so "Change Path" rewrites
// every vscode:// link on the page (handy when the report is shared).
func writeVSPath(b *strings.Builder, root string) {
	if root == "" {
		return
	}
	p := esc(strings.ReplaceAll(root, "\\", "/"))
	fmt.Fprintf(b, `<div class="as-section" id="as-vs-card"><div class="as-section__head"><span class="ico">🔗</span><h3>VS Code Links</h3></div>`+
		`<p class="as-section__sub">Edit the path prefix for <code>vscode://</code> links — useful when sharing this report.</p>`+
		`<div id="as-vs-path-row" style="display:flex;gap:8px;align-items:center;margin-top:10px;flex-wrap:wrap">`+
		`<input id="as-vs-path" type="text" value="%s" data-orig="%s" style="flex:1;min-width:200px;padding:6px 10px;background:var(--bg-inset);border:1px solid var(--border);border-radius:6px;color:var(--text);font-family:var(--mono);font-size:12px;outline:none">`+
		`<button id="as-vs-btn" class="as-toggle" style="white-space:nowrap">Change Path</button>`+
		`<span id="as-vs-msg" style="font-size:12px;color:var(--text-faint)"></span></div></div>`, p, p)
}
