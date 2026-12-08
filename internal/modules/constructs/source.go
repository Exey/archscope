// Package constructs holds ArchScope's code-construct detectors — the umbrella
// for data-structure, (and, over later milestones, complexity and
// magic-constant) detection ported from ArchSwiftScope's Constructs core. Each
// detector is a self-registering report module; this file provides the shared
// source-reading helpers they build on.
package constructs

import (
	"fmt"
	"github.com/exey/archscope/internal/langprofile"
	"html"
	"os"
	"strconv"
	"strings"

	"github.com/exey/archscope/internal/parser"
	"github.com/exey/archscope/internal/security"
)

// maxSourceBytes bounds a single source read so a stray huge/minified file
// can't blow up analysis; larger files skip body-evidence gating (accept the
// name match) rather than being read.
const maxSourceBytes = 2 << 20 // 2 MiB

// fileSource is one file read once: its raw lines, its comment/string-stripped
// lines, and, per line, the raw contents of any string literals that appeared
// on it.
type fileSource struct {
	raw      []string
	stripped []string
	strings  [][]string // per-line string-literal contents (parallel to stripped)
	ok       bool
}

// sourceCache reads, comment/string-strips, and collects the string literals of
// each source file at most once per Analyze pass. Every line-level detector
// shares it so a file is never read twice. Not safe for concurrent use — one
// cache per Analyze call, used single-goroutine.
type sourceCache struct {
	files map[string]*fileSource
}

func newSourceCache() *sourceCache {
	return &sourceCache{files: map[string]*fileSource{}}
}

// get reads (or returns the cached) fileSource for filePath. A file that is
// unreadable or too large is cached as an ok=false entry.
func (c *sourceCache) get(filePath string) *fileSource {
	if s, ok := c.files[filePath]; ok {
		return s
	}
	s := &fileSource{}
	fi, err := os.Stat(filePath)
	if err == nil && fi.Size() <= maxSourceBytes {
		if data, err := os.ReadFile(filePath); err == nil {
			s.raw = strings.Split(string(data), "\n")
			// Generated code (protobuf / gRPC stubs, mocks, …) is nobody's to fix: no
			// construct module reads it, so none can report on it.
			if !langprofile.IsGenerated(filePath, s.raw) {
				s.stripped, s.strings = readSource(string(data), ext(filePath))
				s.ok = true
			}
		}
	}
	c.files[filePath] = s
	return s
}

// rawLines returns the file's original (unstripped) lines, or nil when the
// file is unreadable or too large.
func (c *sourceCache) rawLines(filePath string) []string {
	if s := c.get(filePath); s.ok {
		return s.raw
	}
	return nil
}

// lines returns the file's comment/string-stripped lines, or nil when the file
// is unreadable or too large.
func (c *sourceCache) lines(filePath string) []string {
	if s := c.get(filePath); s.ok {
		return s.stripped
	}
	return nil
}

// stringLiterals returns, per stripped line, the raw contents of the string
// literals found on that line, or nil when the file is unreadable/too large.
func (c *sourceCache) stringLiterals(filePath string) [][]string {
	if s := c.get(filePath); s.ok {
		return s.strings
	}
	return nil
}

// ext returns the lowercased file extension including the dot (".swift").
func ext(path string) string {
	if i := strings.LastIndexByte(path, '.'); i >= 0 {
		return strings.ToLower(path[i:])
	}
	return ""
}

// hashComment reports whether '#' starts a line comment in the given language.
// In Python/Ruby/shell it does; in Swift/C-family it's a directive/selector
// sigil, so stripping from '#' there would wrongly blank real code.
func hashComment(fileExt string) bool {
	switch fileExt {
	case ".py", ".rb", ".sh", ".yaml", ".yml", ".toml":
		return true
	}
	return false
}

// nestingBlockComments reports whether the given language allows /* … */ to
// nest (a /* inside an already-open block comment opens another level, so it
// takes two */ to close). Swift, Rust, and Kotlin all specify nested block
// comments; the C-family languages ArchScope parses (Go, Java, C/C++, JS/TS)
// do not — there, a stray "/*" inside a comment (e.g. commented-out code that
// itself had a block comment) is just inert text, and treating it as opening
// a new level would wrongly require a second "*/" to close.
func nestingBlockComments(fileExt string) bool {
	switch fileExt {
	case ".swift", ".rs", ".kt", ".kts":
		return true
	}
	return false
}

// readSource blanks comments and string-literal contents from source (so prose
// in a doc comment or a log message can't read as implementation evidence) and,
// in the same pass, collects each line's string-literal contents. It handles //
// and (language-appropriate) # line comments, /* */ block comments, and
// single/double/backtick string literals. Structure (braces, identifiers) is
// preserved; only comment/string *content* is removed from the stripped lines.
// Returns one stripped line and one string-literal list per input line.
//
// Block comments, triple-quoted strings ("""/”', Python/Swift docstrings),
// and backtick strings (Go raw strings, JS/TS template literals) are tracked
// as state that persists across line boundaries, since all three can
// legitimately span multiple lines — resetting at every line (as a naive
// per-line stripper does) would leak a multi-line literal's contents into
// the "code" every detector past its first line sees, letting prose or an
// embedded code sample inside it register as real implementation evidence. A
// single/double-quoted string left unterminated at end-of-line is reset
// defensively rather than carried forward — it's invalid syntax there in
// every language this stripper handles, so there's nothing legitimate to
// carry.
func readSource(src, fileExt string) (stripped []string, stringLits [][]string) {
	hashes := hashComment(fileExt)
	nests := nestingBlockComments(fileExt)
	rawLines := strings.Split(src, "\n")
	stripped = make([]string, len(rawLines))
	stringLits = make([][]string, len(rawLines))
	blockDepth := 0    // nesting depth inside a /* … */ that spans lines; >1 only reachable when nests
	pendingClose := "" // delimiter that closes a string carried over from a previous line ("`", `"""`, or `'''`); "" = not inside one
	for idx, line := range rawLines {
		var b strings.Builder
		b.Grow(len(line))
		var lits []string
		i := 0

		if pendingClose != "" {
			j := strings.Index(line, pendingClose)
			if j < 0 {
				// Still inside the multi-line string for this entire line.
				stripped[idx] = ""
				continue
			}
			b.WriteString(pendingClose)
			i = j + len(pendingClose)
			pendingClose = ""
		}

		for i < len(line) {
			c := line[i]
			if blockDepth > 0 {
				if c == '*' && i+1 < len(line) && line[i+1] == '/' {
					blockDepth--
					i += 2
					continue
				}
				if nests && c == '/' && i+1 < len(line) && line[i+1] == '*' {
					blockDepth++
					i += 2
					continue
				}
				i++
				continue
			}
			// line comments
			if c == '/' && i+1 < len(line) && line[i+1] == '/' {
				break
			}
			if hashes && c == '#' {
				break
			}
			// block comment start
			if c == '/' && i+1 < len(line) && line[i+1] == '*' {
				blockDepth = 1
				i += 2
				continue
			}
			// triple-quoted string (Python/Swift docstrings): contents are
			// never collected into stringLits even when it closes on the
			// same line — there's no single line to attribute a
			// multi-line-capable literal's contents to, so every real
			// caller of stringLits only ever needs the single-line form.
			if (c == '"' || c == '\'') && i+2 < len(line) && line[i+1] == c && line[i+2] == c {
				delim := line[i : i+3]
				if j := strings.Index(line[i+3:], delim); j >= 0 {
					b.WriteString(delim)
					i += 3 + j + len(delim)
					continue
				}
				b.WriteString(delim)
				pendingClose = delim
				i = len(line)
				continue
			}
			// backtick string — unlike single/double quotes, this can
			// legitimately span multiple lines, so it's tracked the same
			// way as a triple-quoted string rather than reset at EOL.
			if c == '`' {
				b.WriteByte(c)
				i++
				if j := strings.IndexByte(line[i:], '`'); j >= 0 {
					i += j + 1
					b.WriteByte('`')
					continue
				}
				pendingClose = "`"
				i = len(line)
				continue
			}
			// string literals — keep delimiters, blank the content in the
			// stripped line but collect the raw content for stringLits.
			if c == '"' || c == '\'' {
				b.WriteByte(c)
				i++
				contentStart := i
				for i < len(line) {
					if line[i] == '\\' && i+1 < len(line) {
						i += 2
						continue
					}
					if line[i] == c {
						break
					}
					i++
				}
				if i <= len(line) && contentStart <= len(line) {
					end := i
					if end > len(line) {
						end = len(line)
					}
					lits = append(lits, line[contentStart:end])
				}
				if i < len(line) { // closing delimiter present
					b.WriteByte(c)
					i++
				}
				continue
			}
			b.WriteByte(c)
			i++
		}
		stripped[idx] = b.String()
		stringLits[idx] = lits
	}
	return stripped, stringLits
}

// typeDeclKeywords are the leading tokens that introduce a named type across
// the languages ArchScope parses. Used to locate a type's declaration line for
// body extraction (brace-based) and evidence gating.
var typeDeclKeywords = []string{
	"class ", "struct ", "enum ", "actor ", "interface ",
	"protocol ", "trait ", "object ", "type ", "record ",
}

// declares reports whether stripped line l declares a type named exactly name
// (identifier-boundary checked), e.g. "final class Stack {" declares "Stack"
// but "class StackView" does not.
func declares(l, name string) bool {
	for _, kw := range typeDeclKeywords {
		idx := strings.Index(l, kw+name)
		if idx < 0 {
			continue
		}
		after := idx + len(kw) + len(name)
		if after >= len(l) || !isIdentByte(l[after]) {
			return true
		}
	}
	return false
}

// typeBody returns the lowercased, brace-matched body of the type named name,
// or "" when it can't be located (e.g. indentation-based languages with no
// braces). lines must already be comment/string-stripped.
func typeBody(lines []string, name string) string {
	for i, l := range lines {
		if !declares(l, name) {
			continue
		}
		depth, started := 0, false
		var body []string
		for j := i; j < len(lines); j++ {
			for k := 0; k < len(lines[j]); k++ {
				switch lines[j][k] {
				case '{':
					depth++
					started = true
				case '}':
					depth--
				}
			}
			if started {
				body = append(body, lines[j])
			}
			if started && depth <= 0 {
				return strings.ToLower(strings.Join(body, "\n"))
			}
		}
		if started {
			return strings.ToLower(strings.Join(body, "\n"))
		}
		return "" // declared but no braces (indentation language) → can't gate
	}
	return ""
}

// bodyTokens splits a lowercased body into identifier tokens (maximal runs of
// letters/digits) so evidence terms match whole words, never substrings —
// "popover" is not "pop", ".top" alignment is not "top".
func bodyTokens(body string) map[string]bool {
	set := map[string]bool{}
	start := -1
	for i := 0; i < len(body); i++ {
		c := body[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			if start < 0 {
				start = i
			}
		} else {
			if start >= 0 {
				set[body[start:i]] = true
				start = -1
			}
		}
	}
	if start >= 0 {
		set[body[start:]] = true
	}
	return set
}

func isIdentByte(b byte) bool {
	return b == '_' ||
		(b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9')
}

// baseName returns the final path segment (handling both / and \ separators).
func baseName(path string) string {
	if i := strings.LastIndexAny(path, "/\\"); i >= 0 {
		return path[i+1:]
	}
	return path
}

// vscodeHref builds a vscode:// deep link for an absolute path + line, mirroring
// the html report's own helper. Returns "" for non-absolute paths (deep links
// would be unreliable), in which case callers fall back to plain text.
func vscodeHref(absPath string, line int) string {
	if absPath == "" {
		return ""
	}
	p := strings.ReplaceAll(absPath, "\\", "/")
	if !strings.HasPrefix(p, "/") {
		return ""
	}
	h := "vscode://file" + p
	if line > 0 {
		h += ":" + strconv.Itoa(line)
	}
	return h
}

// VSCodeHref is the editor deep link of an absolute path at a line ("" when it has none).
func VSCodeHref(absPath string, line int) string { return vscodeHref(absPath, line) }

// occurrenceLink renders a symbol as a vscode deep link, or plain escaped text
// when no deep link can be built. Shared by every constructs detector's HTML.
func occurrenceLink(symbol, filePath string, line int) string {
	href := vscodeHref(filePath, line)
	if href == "" {
		return html.EscapeString(symbol)
	}
	return fmt.Sprintf(`<a class="as-vs" href="%s" title="%s:%d">%s</a>`,
		html.EscapeString(href), html.EscapeString(baseName(filePath)), line, html.EscapeString(symbol))
}

// nonTestFiles drops test, benchmark and fixture files: modules that read names
// and literals (algorithms, patterns, data structures, magic constants) would
// otherwise "find" what a test is merely named after.
func nonTestFiles(files []*parser.ParsedFile) []*parser.ParsedFile {
	out := make([]*parser.ParsedFile, 0, len(files))
	for _, f := range files {
		if !security.IsTestOrBenchPath(f.FilePath) {
			out = append(out, f)
		}
	}
	return out
}
