// memoryleaks.go is a language-agnostic reading of resource-lifecycle health:
// unclosed file/socket/DB handles, unstopped timers, unjoined threads, un-freed
// C allocations, leaked JS listeners/intervals/observers, and Swift closures
// that likely retain-cycle self — rewriting the regex-fallback layer of
// ~/ultimate_bug_scanner's per-language resource_lifecycle checks against
// ArchScope's own stripped-source line scanner (the same sourceCache
// Complexity and Code Structure use).
//
// Like those two, this is a whole-file heuristic, not real scope/AST tracking:
// each rule pairs an "acquire" call with a "release" call and flags every
// acquire site when the file's acquire count exceeds its release count (times
// an optional per-rule noise ratio/margin, mirroring UBS's own threshold-gated
// variants for especially noisy pairs like JS event listeners). A handful of
// rules (Rust's mem::forget, Swift's retain-cycle closures) have no pairing at
// all and simply flag every occurrence of a known-risky shape. Approximation,
// not proof — the same posture as every other constructs module.
//
// All rules run against sourceCache's *stripped* lines (cache.lines, not
// cache.rawLines): comments and string-literal contents are already blanked
// before any regex sees a line, so "// call open() to read config" or a log
// message like "open(\"x\") failed" cannot masquerade as a real acquire call.
// See source.go's readSource for the stripping itself.
package constructs

import (
	"fmt"
	"html"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/exey/archscope/internal/modules"
	"github.com/exey/archscope/internal/parser"
	"github.com/exey/archscope/internal/security"
)

func init() { modules.Default.Register(MemoryLeaks{}) }

// MemoryLeaks is the resource-lifecycle / leak detector.
type MemoryLeaks struct{}

// ID is the module's stable identifier, "memoryleaks", used to select and order its panel.
func (MemoryLeaks) ID() string { return "memoryleaks" }

// Title is the heading of the module's panel, "Memory Leaks".
func (MemoryLeaks) Title() string { return "Memory Leaks" }

// AppliesTo runs the module for every language that has leak rules, and for Swift.
func (MemoryLeaks) AppliesTo(languageID string) bool {
	return len(mlRulesByLang[languageID]) > 0 || languageID == "swift"
}

// MLFinding is one flagged acquire site.
type MLFinding struct {
	RuleID   string
	Label    string
	Advice   string
	Severity security.Severity
	FilePath string
	Line     int
}

// MemoryLeaksReport is the module output.
type MemoryLeaksReport struct {
	Findings []MLFinding
	High     int
	Medium   int
	Low      int
}

// HasData reports whether any potential leak was found.
func (r MemoryLeaksReport) HasData() bool { return len(r.Findings) > 0 }

// Total is the number of potential leaks.
func (r MemoryLeaksReport) Total() int { return len(r.Findings) }

// mlRule is one acquire/release resource-lifecycle check, in the style of
// ultimate_bug_scanner's per-language regex-fallback table: an "acquire" call
// (open a file, spawn a thread, start a timer, allocate memory, …) is expected
// to be matched somewhere in the same file by a "release" call.
type mlRule struct {
	id       string
	label    string
	advice   string
	severity security.Severity
	langs    []string

	acquire *regexp.Regexp
	release *regexp.Regexp // nil = every acquire match is itself a finding, no pairing

	ratio  float64 // release count is scaled by this before comparing; 0 → 1
	margin int     // acquire count must exceed (release*ratio)+margin to fire

	// skipContext: if any of these substrings appears on any of the
	// skipWindow lines ending at (and including) an acquire match, that
	// occurrence is treated as already satisfied without needing a release
	// match — e.g. Java's try-with-resources ("try (" on the same line, or up
	// to skipWindow-1 lines earlier for a multi-line declaration like
	// `try (\n    Connection c = DriverManager.getConnection(url)\n) {`), or
	// Python's with-statement guarding a call split across lines ("with" a
	// line or two before a bare `open(`). skipWindow ≤ 0 means "same line
	// only" (equivalent to the original single-line check).
	skipContext []string
	skipWindow  int

	// handled, when set, judges each acquire site on its own (is THIS resource
	// released or handed on?) and replaces the file-wide acquire/release count.
	handled func(lines []string, i int) bool
}

var mlRules = []mlRule{
	// ── Go ──
	//
	// go.file_handle, go.sql_handle, and go.sql_rows all release on a bare
	// `.Close(` — deliberately, since Go doesn't name the receiver in the
	// regex (an *os.File, *sql.DB, and *sql.Rows Close() all look the same at
	// this file-level, receiver-blind granularity). That means a single
	// `defer f.Close()` bumps the release count for all three rules at once:
	// a file with one closed *os.File and one unclosed *sql.Rows reads as
	// clean for sql_rows too, since the file's Close() alone satisfies its
	// allowed-count math. This is a false-negative bias inherent to file-wide
	// acquire/release counting rather than per-variable tracking, and it's
	// worst in exactly the multi-resource files most likely to have the bug.
	{id: "go.context_cancel", label: "context.With* cancel func never called",
		severity: security.SevHigh, langs: []string{"go"},
		acquire: regexp.MustCompile(`\bcontext\.With(?:Cancel|CancelCause|Timeout|TimeoutCause|Deadline|DeadlineCause)\s*\(`),
		handled: cancelHandled,
		advice: "A context.With{Cancel,Timeout,Deadline} whose cancel func is never called leaks the " +
			"context's internal goroutine/timer for the life of the parent context. Always `defer cancel()` " +
			"right after acquiring it."},
	{id: "go.ticker_stop", label: "time.Ticker never stopped",
		severity: security.SevMedium, langs: []string{"go"},
		acquire: regexp.MustCompile(`\btime\.NewTicker\s*\(`),
		release: regexp.MustCompile(`\.Stop\s*\(`),
		advice: "An unstopped time.Ticker keeps firing and holding its underlying timer resource for the " +
			"life of the process. Call ticker.Stop() (typically via defer) once it's no longer needed."},
	{id: "go.timer_stop", label: "time.Timer never stopped",
		severity: security.SevMedium, langs: []string{"go"},
		acquire: regexp.MustCompile(`\btime\.NewTimer\s*\(`),
		release: regexp.MustCompile(`\.Stop\s*\(`),
		advice: "An unstopped time.Timer isn't itself a hard leak, but the pattern usually means the drain/" +
			"cleanup path was forgotten too. Call timer.Stop() once the timer is no longer needed."},
	{id: "go.file_handle", label: "os file handle never closed",
		severity: security.SevMedium, langs: []string{"go"},
		acquire: regexp.MustCompile(`\bos\.(?:Open|OpenFile|Create)\s*\(`),
		release: regexp.MustCompile(`\.Close\s*\(`),
		advice: "An os.Open/OpenFile/Create result without a matching Close() leaks a file descriptor. " +
			"Add `defer f.Close()` right after the error check."},
	{id: "go.sql_handle", label: "sql.DB never closed",
		severity: security.SevMedium, langs: []string{"go"},
		acquire: regexp.MustCompile(`\bsql\.Open\s*\(`),
		release: regexp.MustCompile(`\.Close\s*\(`),
		advice: "An sql.Open() handle without Close() leaks its connection pool. Close it (typically via " +
			"defer) once the DB handle is no longer needed."},
	{id: "go.http_body", label: "HTTP response body never closed",
		severity: security.SevMedium, langs: []string{"go"},
		// Restricted to a *client-named* receiver's .Do( — a bare `\.Do\(\w+\)`
		// also matches retry.Do(operation)/backoff.Do(fn)-style libraries that
		// have nothing to do with net/http.Client, and were the dominant false
		// positive here.
		acquire: regexp.MustCompile(`\b\w*[Cc]lient\.Do\s*\(\s*\w+\s*\)|\bhttp\.(?:Get|Post|Head)\s*\(`),
		release: regexp.MustCompile(`\.Body\.Close\s*\(`),
		advice: "An HTTP response whose Body is never closed leaks the underlying connection, eventually " +
			"exhausting the client's connection pool. Add `defer resp.Body.Close()` right after the error check."},
	{id: "go.sql_rows", label: "sql.Rows never closed",
		severity: security.SevMedium, langs: []string{"go"},
		acquire: regexp.MustCompile(`\.Query\s*\(|\.QueryContext\s*\(`),
		release: regexp.MustCompile(`\.Close\s*\(`),
		advice: "A *sql.Rows result that's never closed keeps its underlying connection checked out of " +
			"the pool until the next garbage collection, eventually exhausting it under load. Add " +
			"`defer rows.Close()` right after the error check. (This doesn't apply to QueryRow, which " +
			"closes itself once Scan is called.)"},

	// ── Python ──
	{id: "py.file_handle", label: "file handle never closed",
		severity: security.SevMedium, langs: []string{"python"},
		// \b sits happily between "." and "o", so a bare \bopen\( also fires
		// on Image.open(/gzip.open(/codecs.open( — PIL-heavy code lit this up
		// constantly. Requiring the char before "open" to be neither a word
		// char nor "." (or start-of-line) excludes the attribute-access form
		// while still matching every free-function/assignment call shape
		// (`open(`, `= open(`, `return open(`, …).
		acquire: regexp.MustCompile(`(?:^|[^.\w])open\s*\(`),
		release: regexp.MustCompile(`\.close\s*\(|\bwith\s+[\w.]*open\s*\(`),
		// Covers `with (\n    open(...) as f,\n):` / `with \\\n    open(...) as f:`
		// where "with" and "open(" land on different lines, so the release
		// regex above (same-line only) can't see them together. "with" is a
		// bare identifier-word needle, so containsAny matches it at word
		// boundaries — it does not fire on "s.startswith(" three lines above
		// an unrelated open() call.
		skipContext: []string{"with"}, skipWindow: 3,
		advice: "A file opened without a `with` block or a matching .close() leaks a file descriptor. " +
			"Prefer `with open(...) as f:` so it's always released."},
	{id: "py.socket_handle", label: "socket never closed",
		severity: security.SevMedium, langs: []string{"python"},
		acquire: regexp.MustCompile(`\bsocket\.socket\s*\(`),
		release: regexp.MustCompile(`\.close\s*\(`),
		advice: "A socket without a matching .close() leaks the underlying file descriptor. Use " +
			"`with socket.socket(...) as s:` or close it explicitly in a finally block."},
	{id: "py.threading_thread", label: "threading.Thread never joined",
		severity: security.SevMedium, langs: []string{"python"},
		acquire: regexp.MustCompile(`\bthreading\.Thread\s*\(`),
		release: regexp.MustCompile(`\.join\s*\(`),
		advice: "A Thread that's never joined can outlive the caller's awareness of it — exceptions inside " +
			"it are silently swallowed and the caller has no point at which it's guaranteed to have " +
			"finished. Call .join() (or mark it as an intentionally-detached daemon thread)."},
	{id: "py.popen_handle", label: "subprocess.Popen never waited on",
		severity: security.SevMedium, langs: []string{"python"},
		acquire: regexp.MustCompile(`\bsubprocess\.Popen\s*\(`),
		release: regexp.MustCompile(`\.(?:wait|communicate|terminate|kill)\s*\(`),
		advice: "A Popen process that's never waited on or terminated can leak a zombie process and its " +
			"pipes. Call .communicate()/.wait() or use it as a context manager."},
	{id: "py.asyncio_task", label: "asyncio task never awaited/cancelled",
		severity: security.SevMedium, langs: []string{"python"},
		acquire: regexp.MustCompile(`\basyncio\.create_task\s*\(`),
		release: regexp.MustCompile(`\.cancel\s*\(|await\s+asyncio\.(?:gather|wait)\s*\(`),
		advice: "A task created with asyncio.create_task() that's never awaited or cancelled can be " +
			"silently garbage-collected mid-flight, dropping its exception. Keep a reference and await or " +
			"cancel it."},

	// ── Java ──
	{id: "java.executor_leak", label: "ExecutorService never shut down",
		severity: security.SevHigh, langs: []string{"java"},
		acquire: regexp.MustCompile(`\bExecutors\.\w+\s*\(|\bnew\s+ThreadPoolExecutor\s*\(`),
		release: regexp.MustCompile(`\.shutdown(?:Now)?\s*\(`),
		advice: "An ExecutorService that's never shut down leaks its worker threads for the life of the " +
			"JVM. Call shutdown()/shutdownNow() (typically in a finally block) once it's no longer needed."},
	{id: "java.stream_leak", label: "file stream never closed",
		severity: security.SevMedium, langs: []string{"java"},
		acquire: regexp.MustCompile(`\bnew\s+File(?:Input|Output)Stream\s*\(`),
		release: regexp.MustCompile(`\.close\s*\(`),
		advice: "A FileInputStream/FileOutputStream without a matching close() leaks a file descriptor. " +
			"Use try-with-resources."},
	{id: "java.jdbc_connection", label: "JDBC Connection never closed",
		severity: security.SevHigh, langs: []string{"java"},
		acquire:     regexp.MustCompile(`\bDriverManager\.getConnection\s*\(`),
		release:     regexp.MustCompile(`\.close\s*\(`),
		skipContext: []string{"try (", "try("}, skipWindow: 3, // multi-line try-with-resources declarations
		advice: "A JDBC Connection outside try-with-resources leaks a pooled connection if an exception " +
			"is thrown before close(). Acquire it inside `try (Connection c = ...) { ... }`."},
	{id: "java.statement_leak", label: "Statement never closed",
		severity: security.SevMedium, langs: []string{"java"},
		acquire:     regexp.MustCompile(`\.(?:createStatement|prepareStatement|prepareCall)\s*\(`),
		release:     regexp.MustCompile(`\.close\s*\(`),
		skipContext: []string{"try (", "try("}, skipWindow: 3,
		advice: "A Statement/PreparedStatement outside try-with-resources keeps its server-side cursor " +
			"(and, for prepared statements, the driver's compiled-plan handle) open until garbage " +
			"collection. Acquire it inside a try-with-resources block."},
	{id: "java.resultset_leak", label: "ResultSet never closed",
		severity: security.SevMedium, langs: []string{"java"},
		// executeQuery() is the actual call that returns a ResultSet — keying
		// off it (rather than "ResultSet x =") avoids false positives on
		// declarations like "ResultSet rs = null;" that aren't a real acquire.
		acquire:     regexp.MustCompile(`\.executeQuery\s*\(`),
		release:     regexp.MustCompile(`\.close\s*\(`),
		skipContext: []string{"try (", "try("}, skipWindow: 3,
		advice: "A ResultSet outside try-with-resources keeps its underlying database cursor open until " +
			"garbage collection. Acquire it inside a try-with-resources block."},

	// ── TypeScript / JavaScript ──
	{id: "ts.listener_leak", label: "addEventListener without a matching removeEventListener",
		severity: security.SevMedium, langs: []string{"ts"},
		acquire: regexp.MustCompile(`\.addEventListener\s*\(`),
		release: regexp.MustCompile(`\.removeEventListener\s*\(`),
		ratio:   5,
		advice: "This file registers substantially more event listeners than it removes. Listeners on " +
			"long-lived targets (window, document) keep their closures — and everything captured in them — " +
			"alive. Remove them on teardown/unmount."},
	{id: "ts.interval_leak", label: "setInterval without a matching clearInterval",
		severity: security.SevMedium, langs: []string{"ts"},
		acquire: regexp.MustCompile(`\bsetInterval\s*\(`),
		release: regexp.MustCompile(`\bclearInterval\s*\(`),
		advice: "An interval that's never cleared keeps firing — and keeps its closure alive — for the " +
			"life of the page/process. Call clearInterval() on teardown."},
	{id: "ts.timeout_leak", label: "many setTimeout calls with no clearTimeout anywhere",
		severity: security.SevLow, langs: []string{"ts"},
		acquire: regexp.MustCompile(`\bsetTimeout\s*\(`),
		release: regexp.MustCompile(`\bclearTimeout\s*\(`),
		margin:  20,
		advice: "Most one-shot setTimeout calls are fine, but at this volume with zero clearTimeout in the " +
			"file it's worth checking none of them capture long-lived state that should be released earlier."},
	{id: "ts.blob_url_leak", label: "createObjectURL without a matching revokeObjectURL",
		severity: security.SevMedium, langs: []string{"ts"},
		acquire: regexp.MustCompile(`URL\.createObjectURL\s*\(`),
		release: regexp.MustCompile(`URL\.revokeObjectURL\s*\(`),
		advice: "A Blob/File object URL that's never revoked keeps the underlying blob pinned in memory " +
			"for the life of the page. Call URL.revokeObjectURL() once the download/preview/media element " +
			"no longer needs it."},
	{id: "ts.observer_leak", label: "MutationObserver never disconnected",
		severity: security.SevMedium, langs: []string{"ts"},
		acquire: regexp.MustCompile(`new\s+MutationObserver\s*\(`),
		release: regexp.MustCompile(`\.disconnect\s*\(`),
		advice: "A MutationObserver that's never disconnected keeps observing — and keeps its callback " +
			"closure alive — after the component/feature it belongs to is gone. Call .disconnect() on " +
			"teardown."},
	{id: "ts.raf_leak", label: "requestAnimationFrame without a matching cancelAnimationFrame",
		severity: security.SevLow, langs: []string{"ts"},
		acquire: regexp.MustCompile(`\brequestAnimationFrame\s*\(`),
		release: regexp.MustCompile(`\bcancelAnimationFrame\s*\(`),
		margin:  5, // a self-rescheduling animation loop calls rAF far more often than it's ever cancelled
		advice: "An animation frame callback that's never cancelled keeps its closure alive and keeps " +
			"running after the component/page that scheduled it is gone. Store the returned id and call " +
			"cancelAnimationFrame() on teardown."},

	// ── Rust ──
	{id: "rust.thread_join", label: "thread::spawn handle never joined",
		severity: security.SevHigh, langs: []string{"rust"},
		acquire: regexp.MustCompile(`std::thread::spawn\s*\(|thread::spawn\s*\(`),
		release: regexp.MustCompile(`\.join\s*\(`),
		advice: "A spawned thread whose JoinHandle is dropped without .join() detaches it silently — any " +
			"panic or resource it holds is never observed or reclaimed at a known point. Join it, or " +
			"document the detach as deliberate."},
	// rust.tokio_task_leak was dropped: its release regex (`.await\b|.abort(`)
	// counted *any* .await in the file, and in async Rust .await appears on
	// nearly every other line — releaseCount dwarfs acquireCount in virtually
	// every file, so the rule almost never fired. Fixing it properly needs a
	// handle-shaped release (`handle.await`, tied back to the specific
	// spawn's binding) that this file-level acquire/release counter has no
	// way to express — unenforceable at this granularity, so it's removed
	// rather than kept as a rule that quietly never does anything.
	{id: "rust.mem_forget", label: "std::mem::forget leaks its argument by design",
		severity: security.SevMedium, langs: []string{"rust"},
		acquire: regexp.MustCompile(`std::mem::forget\s*\(|mem::forget\s*\(`),
		advice: "mem::forget() deliberately skips the value's Drop, leaking anything it owns (allocations, " +
			"file handles, …). Confirm this is intentional (e.g. handing ownership to FFI) — it's easy to " +
			"reach for by mistake."},

	// ── Swift / Objective-C ──
	{id: "swift.timer_invalidate", label: "Timer never invalidated",
		severity: security.SevMedium, langs: []string{"swift"},
		acquire: regexp.MustCompile(`Timer\.scheduledTimer\s*\(`),
		release: regexp.MustCompile(`\.invalidate\s*\(`),
		advice: "A Timer that's never invalidated keeps firing — and keeps its target/closure alive — even " +
			"after the owning view/controller is gone. Call .invalidate() in deinit or on teardown."},
	{id: "swift.notification_observer", label: "NotificationCenter observer never removed",
		severity: security.SevHigh, langs: []string{"swift"},
		acquire: regexp.MustCompile(`NotificationCenter\.default\.addObserver\s*\(`),
		release: regexp.MustCompile(`NotificationCenter\.default\.removeObserver\s*\(|\.removeObserver\s*\(`),
		advice: "An observer that's never removed keeps firing into (or keeps retained) a deallocated " +
			"context. Remove it in deinit, or prefer the block-based API's returned token with a matching " +
			"removeObserver."},
	{id: "objc.notification_observer", label: "NotificationCenter observer never removed",
		severity: security.SevHigh, langs: []string{"objc"},
		acquire: regexp.MustCompile(`addObserver\s*:`),
		release: regexp.MustCompile(`removeObserver\s*:`),
		advice: "An observer that's never removed keeps firing into (or retains) a deallocated object. " +
			"Remove it in dealloc."},

	// ── C / C++ ──
	{id: "c.malloc_free", label: "heap allocation never freed",
		severity: security.SevHigh, langs: []string{"c", "cpp"},
		acquire: regexp.MustCompile(`\b(?:malloc|calloc|realloc)\s*\(`),
		release: regexp.MustCompile(`\bfree\s*\(`),
		advice: "A malloc/calloc/realloc result without a matching free() leaks heap memory for the life " +
			"of the process. Every successful allocation needs exactly one free() on every code path, " +
			"including error paths."},
	{id: "c.fopen_fclose", label: "FILE* never closed",
		severity: security.SevMedium, langs: []string{"c", "cpp"},
		acquire: regexp.MustCompile(`\bfopen\s*\(`),
		release: regexp.MustCompile(`\bfclose\s*\(`),
		advice: "An fopen() result without a matching fclose() leaks a file descriptor. Close it on every " +
			"code path, including early returns on error."},
	{id: "cpp.thread_join", label: "std::thread never joined or detached",
		severity: security.SevHigh, langs: []string{"cpp"},
		// Two declaration shapes: `std::thread t(...)`/`std::thread t = ...`
		// (name follows the type) and `auto t = std::thread(...)` (the type
		// appears only on the constructor-call side). std::jthread
		// (C++20) is deliberately not matched here — it joins automatically
		// in its destructor, so an unjoined jthread is not a leak.
		acquire: regexp.MustCompile(`std::thread\s+\w+\s*[({=]|=\s*std::thread\s*\(`),
		release: regexp.MustCompile(`\.join\s*\(|\.detach\s*\(`),
		advice: "A std::thread that's never joined or detached calls std::terminate() when it's " +
			"destroyed. Always join() or explicitly detach() it before it goes out of scope."},
}

// mlRulesByLang indexes mlRules by language ID for fast per-file lookup.
var mlRulesByLang = func() map[string][]mlRule {
	m := map[string][]mlRule{}
	for _, r := range mlRules {
		for _, lang := range r.langs {
			m[lang] = append(m[lang], r)
		}
	}
	return m
}()

// reSwiftClosureDangerSite lists APIs whose closures commonly outlive the
// object that created them — ported from UBS's Swift retain-cycle trigger-site
// list (URLSession/DispatchQueue/Timer/NotificationCenter/UIView.animate/
// Combine's .sink/.onReceive).
var reSwiftClosureDangerSite = regexp.MustCompile(
	`URLSession\.|DispatchQueue\.(?:global|main)|Timer\.scheduledTimer|` +
		`NotificationCenter\.default\.addObserver|UIView\.animate|\.sink\s*\(|\.onReceive\s*\(`)
var reSwiftWeakSelf = regexp.MustCompile(`\[\s*weak\s+self\s*\]|\[\s*unowned\s+self\s*\]`)

// reSelfWord matches "self" as a whole identifier token — a plain
// strings.Contains(window, "self") also matches "selfieView"/"selfService",
// neither of which has anything to do with the closure capturing self.
var reSelfWord = regexp.MustCompile(`\bself\b`)

// maxSwiftClosureScanLines bounds how far swiftClosureBody scans looking for
// the matching close-brace, so a closure that (due to a parse quirk, or a
// stray unbalanced brace the stripper couldn't fully account for) never
// balances can't turn one danger-site match into an unbounded scan.
const maxSwiftClosureScanLines = 300

// swiftClosureBody returns the lines from start through the first balanced
// close-brace found (start's own line may open it, or an opening "{" may
// appear a line or more later, e.g. a multi-line call before the trailing
// closure). Brace counting runs over already comment/string-stripped lines
// (see cache.lines), so stray '{'/'}' inside a string literal can't throw the
// depth count off. Returns nil if no opening brace is found within the scan
// window at all.
func swiftClosureBody(lines []string, start int) []string {
	depth := 0
	foundOpen := false
	end := start
	limit := min(start+maxSwiftClosureScanLines, len(lines))
	for i := start; i < limit; i++ {
		for _, ch := range lines[i] {
			switch ch {
			case '{':
				depth++
				foundOpen = true
			case '}':
				if foundOpen {
					depth--
				}
			}
		}
		end = i
		if foundOpen && depth <= 0 {
			break
		}
	}
	if !foundOpen {
		return nil
	}
	return lines[start : end+1]
}

// swiftTypeRange is one class/struct/enum/actor declaration's brace-matched
// body extent — used to tell whether a retain-cycle candidate line sits
// inside a reference type (class/actor: self capture is a strong reference,
// a real cycle risk) or a value type (struct/enum: self capture copies the
// value, so it cannot cycle — SwiftUI views calling Timer.scheduledTimer or
// .onReceive from a struct's body are the single biggest source of this).
type swiftTypeRange struct {
	kind       parser.DeclKind
	start, end int // 1-indexed, inclusive
}

// swiftTypeRanges brace-matches every class/struct/enum/actor declaration in
// decls against lines (already comment/string-stripped) to find its body's
// line extent.
func swiftTypeRanges(lines []string, decls []parser.Declaration) []swiftTypeRange {
	var out []swiftTypeRange
	for _, d := range decls {
		switch d.Kind {
		case parser.DeclClass, parser.DeclStruct, parser.DeclEnum, parser.DeclActor:
		default:
			continue
		}
		start := d.Line - 1
		if start < 0 || start >= len(lines) {
			continue
		}
		depth, started := 0, false
		end := start
		for j := start; j < len(lines); j++ {
			for k := 0; k < len(lines[j]); k++ {
				switch lines[j][k] {
				case '{':
					depth++
					started = true
				case '}':
					depth--
				}
			}
			end = j
			if started && depth <= 0 {
				break
			}
		}
		if started {
			out = append(out, swiftTypeRange{kind: d.Kind, start: start + 1, end: end + 1})
		}
	}
	return out
}

// isInsideValueType reports whether line (1-indexed) falls within the
// innermost (smallest-range) struct/enum declaration in ranges — i.e. self
// at this line is a value-type capture (a copy) rather than a reference, so
// it structurally cannot form a retain cycle.
func isInsideValueType(ranges []swiftTypeRange, line int) bool {
	found := false
	var innermostKind parser.DeclKind
	bestSize := 1 << 30
	for _, r := range ranges {
		if line < r.start || line > r.end {
			continue
		}
		if size := r.end - r.start; size < bestSize {
			bestSize = size
			innermostKind = r.kind
			found = true
		}
	}
	return found && (innermostKind == parser.DeclStruct || innermostKind == parser.DeclEnum)
}

// detectSwiftRetainCycles flags a closure-danger call site (see above) that
// references self within the closure body without a [weak self]/[unowned
// self] capture list. The body is found via brace-matching (swiftClosureBody)
// rather than a fixed line window, so a long closure doesn't escape detection
// just because its capture list — or its first "self" reference — falls
// beyond a few lines.
func detectSwiftRetainCycles(filePath string, lines []string, decls []parser.Declaration) []MLFinding {
	ranges := swiftTypeRanges(lines, decls)
	var out []MLFinding
	for i, l := range lines {
		if !reSwiftClosureDangerSite.MatchString(l) {
			continue
		}
		if isInsideValueType(ranges, i+1) {
			continue
		}
		body := swiftClosureBody(lines, i)
		if body == nil {
			// No balanced closing brace found in the scan window (or the
			// call has no trailing closure at all, e.g. it takes a named
			// function reference) — fall back to a short fixed window so the
			// common case still gets checked rather than silently skipped.
			body = lines[i:min(i+4, len(lines))]
		}
		window := strings.Join(body, "\n")
		if reSwiftWeakSelf.MatchString(window) || !reSelfWord.MatchString(window) {
			continue
		}
		out = append(out, MLFinding{
			RuleID:   "swift.retain_cycle_self",
			Label:    "closure captures self strongly at a long-lived call site",
			Severity: security.SevMedium,
			FilePath: filePath,
			Line:     i + 1,
			Advice: "URLSession/DispatchQueue/Timer/NotificationCenter/UIView.animate/.sink/.onReceive " +
				"closures often outlive the view/controller that created them. If this closure references " +
				"self, capture it as [weak self] (or [unowned self] when self is guaranteed to outlive the " +
				"closure) and unwrap with guard.",
		})
	}
	return out
}

// detect runs one rule against a file's stripped lines.
func (r mlRule) detect(filePath string, lines []string) []MLFinding {
	window := r.skipWindow
	if window <= 0 {
		window = 1
	}
	var acquireLines []int
	releaseCount := 0
	for i, l := range lines {
		if r.acquire.MatchString(l) {
			start := max(i-window+1, 0)
			if !containsAnyInRange(lines, start, i, r.skipContext) && (r.handled == nil || !r.handled(lines, i)) {
				acquireLines = append(acquireLines, i+1)
			}
		}
		if r.release != nil && r.release.MatchString(l) {
			releaseCount++
		}
	}
	if len(acquireLines) == 0 {
		return nil
	}
	if r.release != nil && r.handled == nil {
		ratio := r.ratio
		if ratio <= 0 {
			ratio = 1
		}
		allowed := int(float64(releaseCount)*ratio) + r.margin
		if len(acquireLines) <= allowed {
			return nil
		}
	}
	out := make([]MLFinding, 0, len(acquireLines))
	for _, ln := range acquireLines {
		out = append(out, MLFinding{
			RuleID: r.id, Label: r.label, Advice: r.advice, Severity: r.severity,
			FilePath: filePath, Line: ln,
		})
	}
	return out
}

// containsAny reports whether any needle appears in line (case-insensitive).
// A needle that is a bare identifier word (letters only, e.g. "with") is
// matched at word boundaries via containsBounded — otherwise "with" would
// silently match inside "startswith(", exempting an unrelated acquire call
// three lines below a completely unrelated .startsWith() check. A needle
// containing punctuation (e.g. "try (") already carries its own boundary
// from that punctuation and is matched as a plain substring.
func containsAny(line string, needles []string) bool {
	if len(needles) == 0 {
		return false
	}
	low := strings.ToLower(line)
	for _, n := range needles {
		if isBareWord(n) {
			if containsBounded(low, n) {
				return true
			}
			continue
		}
		if strings.Contains(low, n) {
			return true
		}
	}
	return false
}

// isBareWord reports whether s consists entirely of ASCII letters.
func isBareWord(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
			return false
		}
	}
	return true
}

// containsAnyInRange reports whether any needle appears on lines[start:end+1]
// (inclusive of both ends). Used to look a few lines back from an acquire
// match for context that spans a multi-line statement (a try-with-resources
// or with-statement declaration split across lines).
func containsAnyInRange(lines []string, start, end int, needles []string) bool {
	if len(needles) == 0 {
		return false
	}
	for i := start; i <= end && i < len(lines); i++ {
		if containsAny(lines[i], needles) {
			return true
		}
	}
	return false
}

// Analyze reads each file's stripped source and runs every rule registered
// for its language, plus Swift's retain-cycle proximity check.
func (MemoryLeaks) Analyze(files []*parser.ParsedFile) any {
	cache := newSourceCache()
	var findings []MLFinding
	for _, f := range files {
		if security.IsTestOrBenchPath(f.FilePath) {
			continue
		}
		rules := mlRulesByLang[f.LanguageID]
		if len(rules) == 0 && f.LanguageID != "swift" {
			continue
		}
		lines := cache.lines(f.FilePath)
		if lines == nil {
			continue
		}
		for _, r := range rules {
			findings = append(findings, r.detect(f.FilePath, lines)...)
		}
		if f.LanguageID == "swift" {
			findings = append(findings, detectSwiftRetainCycles(f.FilePath, lines, f.Declarations)...)
		}
	}

	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].Severity != findings[j].Severity {
			return sevRank(findings[i].Severity) > sevRank(findings[j].Severity)
		}
		if findings[i].FilePath != findings[j].FilePath {
			return findings[i].FilePath < findings[j].FilePath
		}
		return findings[i].Line < findings[j].Line
	})

	var r MemoryLeaksReport
	for _, f := range findings {
		switch f.Severity {
		case security.SevHigh:
			r.High++
		case security.SevMedium:
			r.Medium++
		case security.SevLow:
			r.Low++
		}
	}
	r.Findings = findings
	return r
}

func sevRank(s security.Severity) int {
	switch s {
	case security.SevHigh:
		return 3
	case security.SevMedium:
		return 2
	default:
		return 1
	}
}

func mlSevClass(s security.Severity) string {
	switch s {
	case security.SevHigh:
		return "sev-high"
	case security.SevMedium:
		return "sev-medium"
	default:
		return "sev-low"
	}
}

// SummaryCards returns the headline figures shown in the platform card's header for this module.
func (MemoryLeaks) SummaryCards(res any) []modules.SummaryCard {
	r, ok := res.(MemoryLeaksReport)
	if !ok || !r.HasData() {
		return nil
	}
	return []modules.SummaryCard{
		{Num: strconv.Itoa(r.Total()), Label: "leak signals"},
	}
}

// mlLocation is one file:line occurrence within an mlGroup.
type mlLocation struct {
	FilePath string
	Line     int
}

// mlGroup is every MLFinding for one rule collapsed into a single row: the
// reason (Label/Advice/Severity, identical across every occurrence of the
// same rule) written once, with every occurrence's location kept in
// Locations — so "NotificationCenter observer never removed" shows up as one
// row with N locations instead of N near-identical rows repeating the same
// advice.
type mlGroup struct {
	RuleID    string
	Label     string
	Advice    string
	Severity  security.Severity
	Locations []mlLocation
}

// groupMLFindings collapses findings by RuleID, preserving each group's first
// occurrence order and sorting groups worst-first: HIGH before MEDIUM before
// LOW, and within a severity, the rule with the most occurrences first.
func groupMLFindings(findings []MLFinding) []mlGroup {
	idx := map[string]int{}
	var groups []mlGroup
	for _, f := range findings {
		if i, ok := idx[f.RuleID]; ok {
			groups[i].Locations = append(groups[i].Locations, mlLocation{f.FilePath, f.Line})
			continue
		}
		idx[f.RuleID] = len(groups)
		groups = append(groups, mlGroup{
			RuleID: f.RuleID, Label: f.Label, Advice: f.Advice, Severity: f.Severity,
			Locations: []mlLocation{{f.FilePath, f.Line}},
		})
	}
	sort.SliceStable(groups, func(i, j int) bool {
		if groups[i].Severity != groups[j].Severity {
			return sevRank(groups[i].Severity) > sevRank(groups[j].Severity)
		}
		return len(groups[i].Locations) > len(groups[j].Locations)
	})
	return groups
}

// maxMLLocationsShown caps how many file:line locations one grouped row
// renders before collapsing the rest into "+N more" — the same reason
// firing across hundreds of files shouldn't blow out a single table row.
const maxMLLocationsShown = 200

// mlCap splits items into the first max entries and an overflow count, so
// RenderHTML and RenderMarkdown apply the exact same cap (both for table rows
// and, within a row, for locations) via one shared shape.
func mlCap[T any](items []T, max int) (shown []T, extra int) {
	if len(items) <= max {
		return items, 0
	}
	return items[:max], len(items) - max
}

// mlLocationLinks renders a group's locations as vscode:// deep links,
// comma-separated, capped at maxMLLocationsShown.
func mlLocationLinks(locs []mlLocation) string {
	shown, extra := mlCap(locs, maxMLLocationsShown)
	links := make([]string, 0, len(shown))
	for _, l := range shown {
		links = append(links, occurrenceLink(fmt.Sprintf("%s:%d", baseName(l.FilePath), l.Line), l.FilePath, l.Line))
	}
	out := strings.Join(links, ", ")
	if extra > 0 {
		out += fmt.Sprintf(` <span class="as-cx__more">+%d more</span>`, extra)
	}
	return out
}

// mlLocationsMD renders a group's locations as plain "name:line" text for the
// Markdown report, same cap as mlLocationLinks.
func mlLocationsMD(locs []mlLocation) string {
	shown, extra := mlCap(locs, maxMLLocationsShown)
	parts := make([]string, 0, len(shown))
	for _, l := range shown {
		parts = append(parts, fmt.Sprintf("%s:%d", baseName(l.FilePath), l.Line))
	}
	out := strings.Join(parts, ", ")
	if extra > 0 {
		out += fmt.Sprintf(" +%d more", extra)
	}
	return out
}

// RenderMarkdown is RenderHTML's twin: the summary line and one row per rule,
// with its fix advice and every occurrence's location — or the "✅ none" line.
func (MemoryLeaks) RenderMarkdown(res any) string {
	r, ok := res.(MemoryLeaksReport)
	if !ok {
		return ""
	}
	if !r.HasData() {
		return "✅ No potential memory leaks detected in the scanned files.\n\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "💧 **%d** potential leak%s (%dH / %dM / %dL)\n\n", r.Total(), plural(r.Total(), "", "s"), r.High, r.Medium, r.Low)
	b.WriteString("| Severity | Issue | Fix | Locations |\n|----------|-------|-----|-----------|\n")
	groups, extra := mlCap(groupMLFindings(r.Findings), maxViolationsShown)
	for _, g := range groups {
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", strings.ToUpper(string(g.Severity)), mdTableCell(g.Label), mdTableCell(g.Advice), mdTableCell(mlLocationsMD(g.Locations)))
	}
	if extra > 0 {
		fmt.Fprintf(&b, "| | | | … and %d more |\n", extra)
	}
	b.WriteString("\n")
	return b.String()
}

// RenderHTML renders the summary line and one row per rule, with every
// occurrence's location listed (and linked) in that row's Location column.
func (MemoryLeaks) RenderHTML(res any) string {
	r, ok := res.(MemoryLeaksReport)
	if !ok {
		return ""
	}
	var b strings.Builder
	b.WriteString(`<div class="as-ml">`)
	if !r.HasData() {
		// Render a "clean" subcard rather than nothing at all: the ⚡
		// Performance tooltip's "💧 N Memory Leaks" line always links to this
		// panel's anchor (see cultureRow.memLeaks / perfTip), and a 0-finding
		// platform still ran every rule — that's worth a positive confirmation,
		// not a dead link.
		b.WriteString(`<div class="as-ml__summary as-ml__summary--clean">✅ No potential memory leaks detected in the scanned files.</div></div>`)
		return b.String()
	}
	fmt.Fprintf(&b, `<div class="as-ml__summary">💧 <b>%d</b> potential leak%s <span class="as-count">(%dH / %dM / %dL)</span></div>`,
		r.Total(), plural(r.Total(), "", "s"), r.High, r.Medium, r.Low)
	b.WriteString(`<table class="as-table as-ml__table"><thead><tr><th>Severity</th><th>Issue</th><th>Location</th></tr></thead><tbody>`)
	groups, extra := mlCap(groupMLFindings(r.Findings), maxViolationsShown)
	for _, g := range groups {
		fmt.Fprintf(&b, `<tr><td><span class="as-sev %s">%s</span></td><td><div class="as-ml__label">%s</div><div class="as-ml__advice">%s</div></td><td class="mono">%s</td></tr>`,
			mlSevClass(g.Severity), strings.ToUpper(string(g.Severity)), html.EscapeString(g.Label), html.EscapeString(g.Advice), mlLocationLinks(g.Locations))
	}
	if extra > 0 {
		fmt.Fprintf(&b, `<tr><td colspan="3" class="as-cx__more">… and %d more</td></tr>`, extra)
	}
	b.WriteString(`</tbody></table></div>`)
	return b.String()
}

// reCancelAssign: `ctx, cancel := context.WithX(` / `s.ctx, s.stop = context.WithX(`.
var reCancelAssign = regexp.MustCompile(`([\w.]+)\s*,\s*([\w.]+)\s*:?=\s*context\.With\w+\s*\(`)

// cancelHandled reports whether the cancel func of the context created on line i
// is dealt with: returned to the caller with the context, or mentioned again —
// called, deferred, passed on, stored — in the same function (anywhere in the
// file for a struct field). Only a discarded `_` or a never-used name leaks.
func cancelHandled(lines []string, i int) bool {
	line := strings.TrimSpace(lines[i])
	if strings.HasPrefix(line, "return ") {
		return true
	}
	if i > 0 && !strings.Contains(line, "=") {
		line = strings.TrimSpace(lines[i-1]) + " " + line
	}
	m := reCancelAssign.FindStringSubmatch(line)
	if m == nil {
		return true // not an assignment we can follow
	}
	name := m[2]
	if name == "_" {
		return false
	}
	from, to := i+1, len(lines)
	field := strings.Contains(name, ".")
	if field {
		from = 0
		name = name[strings.LastIndex(name, ".")+1:]
	}
	use := rx(`\b` + regexp.QuoteMeta(name) + `\b`)
	for j := from; j < to; j++ {
		if !field && strings.HasPrefix(lines[j], "func ") {
			break
		}
		if j != i && use.MatchString(lines[j]) {
			return true
		}
	}
	return false
}
