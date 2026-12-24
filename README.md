# 🏛️🔭 ArchScope

**Universal CLI for multi-language codebase intelligence** — one pass over Go, Python, Rust, Java, Kotlin, Swift/Objective-C, TypeScript/JavaScript, C and C++ covering architecture, security, code quality, dead and duplicate code, dependencies and git history. Produces one interactive HTML report, an LLM-ready Markdown document or a SARIF log, and reviews GitLab/GitHub merge requests. **400+ built-in checks** (220+ security rules, 30 resource-leak rules, 150 code-quality, review, mutability and OpenAPI checks).

---

## ⚡ Generate Report in 10 Seconds

```bash
cd archscope
go run ./cmd/archscope ~/code --open
```

`~/code` is any directory: a single app, a service repo, or a **parent folder** where several repositories are cloned side by side. Modules/services are auto-detected up to 3 levels deep, so `services/<svc>/`, `src/<module>/` and monorepo layouts all work. `--open` launches the finished report in your browser. `--spec api.yaml` (repeatable) adds an OpenAPI document — from anywhere on disk — that 🧱 Spec Coverage compares the code's routes against and 📜 OpenAPI lints, on top of the specs found in the tree. `--browser chrome` (or `firefox`, `safari`, `edge`, `brave`, `opera`, any app name) opens it in that browser instead of the default and implies `--open`. Use `--format md` for a Markdown report, `--format sarif` for SARIF 2.1.0, or `--format both` for HTML + SARIF together.

**Markdown from the report itself.** Every export carries what its HTML shows, because both are built from the same card table (see *Adding a card* below):
- **⬇ MD** in the header, left of the 🌙/☀ toggle — downloads the **global report** (`<project>-global.md`): summary, 🔰 Programming Culture (with how each score is computed, 📈 Evolution and priority issues), 🧰 tech stack, 📡 radar, 🛡️ Danger Index with the CWE index, ☁️ DevOps, 📜 OpenAPI, 📅 contributions and ☸️ infrastructure — no per-platform sections.
- **MD** on each platform card — shows that platform as Markdown, and **⬇ MD** next to it downloads it (`<project>-<platform>.md`).
- **⬇ Export MD** in 📈 Evolution — the comparison or timeline on screen.
- `--format md` — all of the above in one file.

![report.png](https://i.postimg.cc/vb5zbqx3/collage-4columns.png)

## 📈 Evolution — what got better, what got worse

Add `--evolution` and ArchScope also scores the code **as it was in git history**, with the exact same 🔰 Programming Culture model, and adds a **📈 Evolution** card under the Programming Culture table:

- a verdict banner (`▲ 5 better · ▼ 2 worse`) and a then → now table per platform and dimension, plus a dumbbell chart per dimension;
- **▼ What got worse, and where** — below each comparison, for every platform/dimension that dropped: the signals that moved (`Long functions 3 → 4`, `MEDIUM findings 5 → 14`, `O(N²) hotspots 8 → 54`, …), the **offenders introduced since the baseline** with `file:line` links (new findings, new O(N²) functions, new 300-line functions, deeper nesting), the ones that **grew**, and how many were **resolved**. What got better is listed too, collapsed;
- with **two or more baselines, a ⏱ Timeline tab** leads: `--evolution 1m 2w` gives three points — 1 month ago → 2 weeks ago → now — as a table (`60 → 70 → 80`), a multi-dot track per dimension, and each leg as its own step with its own what-got-worse details.

Switch views with the tabs; **⬇ Export MD** downloads the view on screen. `--format md` includes the same tables and details.

```bash
# three points on the timeline: 1 month ago -> 2 weeks ago -> now
go run ./cmd/archscope ~/code --evolution 1m 2w --open

# 2 weeks and 1 month back, plus everything since the last git tag
go run ./cmd/archscope ~/code --evolution 2w,1m,last-tag --open

# shorthand for exactly that set (last-tag is skipped quietly when the repo has no tags)
go run ./cmd/archscope ~/code --evolution auto

# since a specific commit, branch, tag or date — mix freely with the above
go run ./cmd/archscope ~/code --evolution a1b2c3d,release/1.4,2026-09-01
```

| Value | Baseline |
|-------|----------|
| `2w`, `14d`, `1m`, `3m`, `1y` | the last commit that is at least that old |
| `last-tag` | the most recent tag (the previous one when `HEAD` itself is tagged) |
| `YYYY-MM-DD` | the repository as of the end of that day |
| `<sha>` · `<branch>` · `<tag>` | exactly that commit |
| `auto` | `2w,1m,last-tag` |

Give several baselines either comma-separated (`--evolution 2w,1m,last-tag`) or space-separated (`--evolution 1m 2w`). Space-separated values are only picked up when they are unmistakably specs — a duration, a date, `last-tag`, `auto` or a commit id (7+ hex chars) that is not also an existing path — so `--evolution 1m 2w ./repo` still finds its target. Branch names, tags and `HEAD~N` go in the comma form: `--evolution 1m,release/1.4`.

### 🦊🐙 Review mode — `--review [<branch|commit>]` (GitLab and GitHub)

Reviewing a merge request? `--review` turns the 📈 Evolution card into **📈 Evolution (Review mode)**: it compares a branch with where it left its base — the merge-base, exactly what an MR diffs — and adds GitLab or GitHub links to every issue it finds (the provider is read from the `origin` remote).

**Which side is which?** ArchScope works it out locally and the report always says (`Reviewing origin/feat/x against dev (merge-base 492506d)`). The ref you name is resolved in your local repository, **also as `origin/<name>`** — so a branch someone pushed that you never checked out works:

| You run | Reviewed | Compared against |
|---|---|---|
| `--review feat/x` (any branch that is not a target) | **`feat/x`** — even if only `origin/feat/x` exists; no checkout needed | the branch you are on (merge-base) |
| `--review feat/x --against main` | `feat/x` | `main` (merge-base) |
| `--review main` / `develop` / `master` / `dev` / an ancestor of `HEAD` | what you have checked out (`HEAD`) | that target (merge-base) |
| `--review` (bare) or `--review auto` | what you have checked out | the local default branch: `origin/HEAD` → `main` → `master` → `develop` → `origin/*` |
| `--review last-commit` | what you have checked out | `HEAD~1` |
| `--review feat/x` while `feat/x` is checked out | `feat/x` | the default branch |

```bash
go run ./cmd/archscope ~/code --review feat/PHARMZAKAZ-994p2 --open    # from dev: what does this branch add?
go run ./cmd/archscope ~/code --review main --open                     # on my branch: what do I add vs main?
go run ./cmd/archscope ~/code --review feat/x --against main           # pin the base explicitly
go run ./cmd/archscope ~/code --review last-commit --open              # "Evolution since the last commit"
```

If you are checked out *on* the default branch with a bare `--review`, there is nothing to merge, so it reviews the last commit and says so. A local branch can lag its remote — if `main` is stale, pass `origin/main` after a `git fetch`. If the ref cannot be found, the card says so instead of showing the generic hint.

**What the card shows**

- **Changes: 29 files +1860 −1072** and the **file list**, files with issues first: every file is **✓ OK** (green) or **⚠ N issues** (red, expanded with the issues and their `MR ↗ L<line>` buttons) — an issue is anything the change *introduced or grew*: a new finding, an O(N²) function, a 300-line function, deeper nesting, or a new string / suspicious-code / duplicate-code / React / regex / concurrency / dead-code issue (up to 30 listed per dimension).
- The usual Evolution comparison (score table, dumbbells, what got worse / better) for the reviewed branch vs its base.
- Inputs for the 🦊 **GitLab** / 🐙 **GitHub** project path, the **host** to its right and the **MR / PR number**, at the top of the card.
- Only the **platforms the change touches are analysed** — see below.

**Only the changed platforms are analysed.** Before scanning, `--review` resolves the ref and lists the files the MR changes; every platform tab (language, or folder in folder-as-tab mode) with no changed file is dropped *before* parsing, security rules, report modules and git attribution run, and the baseline is scored on the same platforms. A one-platform change in a polyglot monorepo therefore costs one platform's analysis, and the report shows only that platform (the review card says which ones were skipped). A changed file the checkout doesn't have yet is attributed to the nearest scanned file with the same extension; docs/config changes that match no platform are ignored; if the change touches everything (or matches nothing), nothing is dropped. Repo-wide sections — git history, DevOps/Kubernetes linting, the tech tag cloud — are not filtered.

**Gets the repository ready first.** Unless you pass `--no-git-pull`, `--review` runs `git fetch --prune origin`; if the branch under review isn't the checked-out one it checks it out (creating a tracking branch when only `origin` has it) and fast-forwards it, and it fast-forwards the branch the MR goes into (`dev`, `main`, …) *without* switching to it — so the merge-base, and therefore the diff, is the MR's own, and the file links and code snippets match the reviewed code. Without `--against` it **infers the branch the MR goes into**: of `dev`, `develop`, `main`, `master`, `trunk`, `staging` and `release/*` the one with the smallest commit distance to the reviewed branch (the one it was cut from), and updates that one; failing that, the branch you were on becomes the base (as it was before the switch), and you stay on the reviewed branch afterwards (the CLI prints each step: `git: switched to feat/x (was dev)`). It never discards work: with uncommitted changes to tracked files it does not switch (it reviews the branch from its commit), every update is fast-forward only, and a failed fetch/pull is reported and ignored. Remote URLs (cloned to a temp dir) are never touched.

**Fails fast on a bad ref.** If the branch/commit (or `--against`) isn't in the repository — locally or on a remote — archscope prints that and exits with status 1 *before scanning anything*, instead of producing a report with a "review could not run" note. The same happens when the path isn't inside a git repository.

The **link inputs** hold the **project path** (`group/project` on GitLab, `owner/repo` on GitHub), the **host** on its right and the **MR / PR number**. They are prefilled — project and host from `git remote get-url origin`, the number from the merge-request / pull-request refs (GitLab `refs/merge-requests/<IID>/head`; GitHub `refs/pull/<N>/head`, also the common `refs/remotes/origin/pull/<N>` and `refs/remotes/origin/pr/<N>` mappings — local refs if you fetched them, otherwise `git ls-remote origin`; one whose head is `HEAD` wins) — editable, and remembered in your browser. A `github.com` / `gitlab.*` host picks the provider; for a self-hosted host the pull-request refs the repository holds decide (GitLab is the default). Every issue under **What got worse, and where** gets an **MR ↗ L123** (GitLab) / **PR ↗ L123** (GitHub) button that

1. copies `path/to/file#L123` to the clipboard, ready to paste into a comment, and
2. opens the line in the request:
   - **GitLab:** `https://<host>/<project>/-/merge_requests/<IID>/diffs#<file-sha1>_<old>_<new>` — GitLab's own diff-line anchor, computed from `git diff` so it lands on the line.
   - **GitHub:** `https://<host>/<owner>/<repo>/pull/<N>/files#diff-<file-sha256>R<line>` — the "Files changed" anchor (`R` = the new side).
   - With no number it opens `…/-/blob/<branch>/path#L123` (GitLab) or `…/blob/<branch>/path#L123` (GitHub) instead.

Lines that are not part of the diff fall back to the file anchor. `--review` can be combined with `--evolution` (`--review main --evolution 2w`) and works with the same scanned-inside-a-git-repo requirement.

How it works: each baseline commit is extracted with `git archive` into a temp dir (your checkout and index are never touched), analysed with the same config, scored, and diffed against the **current working tree**. Scoring runs once per distinct commit, so expect roughly one extra analysis per range (a few seconds each — about 4 s on a 100k-line repo). Specs that can't be resolved (no tags, history shorter than the range, unknown ref) are reported in the progress log and skipped. The scanned path must be inside a git repository; with a remote URL, keep full history (`--depth 0`, the default) so older commits exist.


## What the Report Contains

1. **Summary bar** — lines of code, source files, declarations, modules, **Danger rate** (0–100% scaled from the 1000-point index), and platform count. One tab per detected language.

2. **🔰 Programming Culture** — a heuristic developer-seniority read per language platform (and DevOps), leading the report as the highest-level summary:

![n8n.png](https://i.postimg.cc/FN0ZNWkg/n8n.png)

3. **🧰 Tech Stack & Modules** — repo-wide tag cloud: languages present + frameworks auto-detected from imports (SwiftUI, Combine, React, Next.js, Django, FastAPI, gRPC, GORM, …) and from config files (docker-compose, go.mod, Makefile). Below it: a package grid sized by LOC with per-language badges.

4. **📡 Technical Radar** — four cross-divided quadrants (**Tools**, **Languages & Frameworks**, **Platforms & Operations**, **Methods & Patterns**) with concentric Adopt → Trial → Assess → Hold rings. Every detected technology (plus GoF design patterns picked up repo-wide) is plotted as a labeled blip in its quadrant at its ring, with the same chips listed underneath grouped by quadrant for full legibility.

5. **☁️ DevOps** — detected CI/CD, container, and IaC tooling as chips, followed by three compliance charts: a **Security & Compliance Radar** (6-domain spider chart — Image Hygiene, Best Practices, Privilege & Isolation, Runtime Security, Resource Protection, Network Exposure), a **Defect Density by Artifact** stacked bar (non-passing checks per Dockerfile/Compose/Helm, by severity), and a severity-weighted **DevOps Health Score** gauge. Below the charts: a dependency-free static-analysis matrix (Hadolint / Dockle / KubeLinter / Checkov-style checks) for Dockerfiles, docker-compose files, and Helm charts, and a **☸️ Kubernetes** sub-card — one small card per Pod/Deployment/StatefulSet/DaemonSet/Job/CronJob found in a `kubectl -o yaml` cluster dump or plain manifest files, each showing aggregate container CPU/memory requests↔limits and a kube-linter-inspired pass/warn/fail lint summary (resource limits, security context, probes, image pinning, host access), followed by **Cluster Resources** stat cards — Networking & Exposure, Configuration & Storage, RBAC & Service Accounts, Autoscaling & Budgets, and Operators — summarizing Services/Ingresses/NetworkPolicies, ConfigMaps/PVCs/StorageClasses, ServiceAccounts/Roles/ClusterRoles (with a wildcard-rule count), HPAs/PDBs, and any Prometheus/Vault/gateway operator CRDs found in the same dump. See [Kubernetes cluster linting](#kubernetes-cluster-linting) for how to feed it a cluster dump.

6. **🛡️ Danger Index** — weighted security score (0 = hardened → 100% = critical) across **14 categories**, each with its own weight and a saturating violation-density curve. Risk band: Hardened / Minor exposure / Elevated risk / Critical exposure. Backed by **220+ security rules** across all languages plus universal cross-language checks.

7. **📅 Contribution Calendar** — GitHub-style 14-month heat-map of commit activity. One row per git repository (sorted most-active first), with month labels and a colour scale from no-activity to high-activity. Anomalous weeks (unusually high or low relative to the author's own baseline) are flagged with a dot overlay. Hover any cell to see the exact date, commit count and anomaly note.

8. **Per-platform tabs** — one tab per language (auto-expands when only 1–2 platforms detected), each containing:

   **🏛️ Architecture** — *client* languages (Swift/ObjC, Kotlin, TS/JS) get **app-architecture pattern detection**: MVC, MVVM (and variants), VIPER, VIP, RIBs, Clean, Redux, TCA, MVP, MV — scored by role conventions and weighted signals. *Backend* languages (Go, Python, Java) get a **layered architecture view**: API / Models / Services / Persistence / Auth / Config / CLI / Infra / Tests bars + detected component chips.

9. **🍱 Domain Model** *(Go · Python · Kotlin · Java)* — spectrum from **Anemic Domain Model** (DAO/DTO/Manager-heavy service layer) to **Rich Domain Model** (DDD tactical patterns). Scored across three weighted dimensions:
     - *Rich Domain Types* (40%) — Entities, Value Objects, Aggregates (×2) vs. DAO/DTO/Manager/BO/DO/PO. Detects both **Java/Kotlin-style suffixes** (`*Entity`, `*Repository`) and **Go/Python-style directory conventions** (`aggregate/`, `entity/`, `valueobject/`).
     - *Tactical DDD Patterns* (35%) — Repository, Domain Event, Domain Service, Specification, Use Case, Factory, Event Handler. 5 of 7 = full score.
     - *Layer Separation* (25%) — presence of `/domain/`, `/infrastructure/`, `/application/`, hex-arch port/adapter paths vs. anemic `/dao/` structure. Supports Go monorepo layouts (`/pkg/domain/`, `/internal/domain/`).
     - Verdict: **Strong Rich Domain Model → Leaning DDD → Transitional → Leaning Anemic → Strong Anemic → No Domain Model Detected**.
     - Gradient spectrum bar, per-category bars, metrics table with tooltips and found-type examples.

   - **⚖️ OOP vs POP** *(Swift)* — protocol-oriented vs. object-oriented signal across five categories (Type System, Abstraction, Composition, Behavior, Architecture), with a spectrum bar and per-category breakdown. Appears in place of Domain Model for Swift platforms.

10. **🧱 Spec Coverage** *(Go · Python · Java · Kotlin · TypeScript)* — measures **code→spec coverage**: what percentage of detected code routes have a matching entry in a spec file. Scans the project tree for OpenAPI / Swagger (YAML + JSON), gRPC (`.proto`), and GraphQL (`.graphql` / `.gql`) specs and cross-references them against route handlers extracted from source. *Main metric bar* — `code→spec` percentage: `(code routes with a spec entry) / (total code routes)`.

11. **🛜 Traffic** *(Go · Python · Java · Swift · Kotlin · TypeScript/JavaScript · C/C++)* — detected inbound and outbound connection signals: HTTP/gRPC/WebSocket endpoints, listener ports, external service calls, and data formats (JSON, Protobuf, …), deduplicated by URI+protocol across every module/file that registers it (all locations linked, not just the first). Shown as two tables — 📥 Inbound and 📤 Outbound — with protocol, URI/pattern, data format, source file(s), and module. Each inbound route gets a **Spec** column (✅ / ❓) when spec files are found. A **🩺 Traffic Health** score sits above the tables — RESTfulness, API versioning coverage, documentation coverage, protocol modernity, dependency health, and observability, whichever sub-scores apply to the platform — and feeds 30% of 🔰 Programming Culture's Security dimension when present. Lines that *search* text (`strings.Contains(line, "redis://")`, `re.search(…)`, `.startsWith("…")`) are not connections, so the tool does not report its own detectors; the 🧵 Concurrency topology applies the same rule and also ignores matches inside string literals.

12. **💡 Module Insights** — four sub-sections in a responsive grid:
     - **🕸️ Dependency Hotspots** — modules ranked by in-degree (how many others depend on them), with Lines & Decl. Backend tabs also include an inline **SVG dependency graph** (node radius ∝ dependents).
     - **🔧 Microservices** *(Go)* / **📦 Packages & Modules** *(other languages)* — clickable module grid with file count and LOC.
     - **🔗 Module Penetration** — modules imported by the most other modules (highest shared-dependency risk).
     - **📝 TODOs & FIXMEs** — per-module TODO and FIXME counts, sorted by total.

   - **📏 Longest Functions** — top 20 non-test functions by line count, with module and VS Code link.

13. **🧠 Programming Methods** *(all languages)* — language-agnostic code-construct detectors (ported from ArchSwiftScope), rendered as subcards grouped right after Domain Model. Each classifies declarations against a known catalog and deep-links every hit to VS Code:

   - **🔗🧬 Coupling & Cohesion** *(Coupling: all languages · Cohesion: Go · Swift · TypeScript/JavaScript · Python · C++ · Java · Rust)* — package-level **Coupling** (afferent `Ca`/efferent `Ce`, Instability `I = Ce/(Ca+Ce)`) from the same import dependency graph 🕸️ Dependency Hotspots uses, plus class-level **CBO** and **Cohesion** (`LCOM`, Normalized LCOM, `CAM`) wherever a language has a field/method/call extractor — Go's is AST-based (stdlib `go/ast`); the rest are regex/brace-depth or indentation heuristics (Rust's separately walks `struct` fields and `impl` blocks, since Rust methods live outside the struct body). Two health bars with a glossary and worst-offender tables (deep-linked to source) above them. Languages without an extractor (plain C — no member-function concept to bind fields and methods together) get Coupling only; Cohesion is reported as explicitly unsupported, never a fabricated score.

   - **🧩 Design Patterns** *(all languages)* — GoF pattern detection from naming conventions: Factory, Singleton, Builder, Observer, Strategy, Decorator, Adapter, Facade, Command, and more — grouped by Creational / Structural / Behavioral / **Concurrency** category. Two additions on top of the classic GoF set:
     - **Feature Flag** *(all languages)* — a runtime behavior-switch pattern, detected from name suffixes (`*FeatureFlag`/`*FeatureToggle`/`*FeatureGate`) and from known flagging-SDK imports (LaunchDarkly, Split, Unleash, ConfigCat, Flagsmith, Statsig, GrowthBook, Optimizely, Firebase Remote Config).
     - **Swift language-feature idioms**, ported from ArchSwiftScope's DesignPatternDetector — constructs Swift built straight into the language, rendered as a distinct, muted "language idiom" row so they don't inflate the pattern count the way a deliberate Factory/Observer/Command choice does: **Extension** (adding behavior without subclassing), **Monitor Object** (`actor` — compiler-enforced mutual exclusion), and **Lazy Initialization** (`lazy var`). Alongside them, GCD/OperationQueue concurrency idioms and other Swift-specific signals that *are* deliberate choices (not idioms): **Read–Write Lock** (`DispatchQueue` + `.barrier`), **Double-Checked Locking** (`os_unfair_lock` + repeated nil-check), **Thread Pool** (`OperationQueue` with bounded `maxConcurrentOperationCount`), **Fluent Interface** (≥2 `-> Self` methods per file), **Multiton** (static keyed-instance dictionaries), **Dependency Injection** (`import Swinject`), and **Observer** via Combine (`@Published`/`ObservableObject`/`import Combine`, folded into the same Observer count as the naming-convention signals).

   - **🌳 Data Structures** *(all languages)* — developer-implemented data structures classified against a large known catalog by type-name conventions: linked lists, stacks, queues, trees (BST, AVL, red–black, B-tree, segment/Fenwick, spatial), heaps, tries, hash-based (bloom/cuckoo filters, HyperLogLog, consistent hashing), graphs (adjacency list/matrix, union-find, DAG), and specialized structures (LRU cache, bit sets, sparse matrix, rope). Grouped by category (each with an icon), with a count and VS Code links to every declaration. Standard-library collections (Array, Set, Dictionary, Map) are excluded, UI-framework look-alikes (SwiftUI `HStack`/`VStack`) are rejected, and generic single-word names (`Stack`, `Queue`, `Tree`, …) are only accepted when the type's body carries the structure's vocabulary (`push`/`pop`, `enqueue`, `heapify`, `adjacency`, …) — so a `TelemetryStack` service is never miscounted. Ported from ArchSwiftScope's construct detectors.

   - **🔀 Algorithms** *(all languages)* — well-known algorithms classified against a known catalog from function/type-name conventions, grouped by functionality: **Sorting** (bubble, insertion, merge, quick, heap, counting, radix, …), **Searching & Selection** (binary, linear, interpolation, jump, quickselect), **Graph · Shortest Path · Flow** (Dijkstra, Bellman–Ford, Floyd–Warshall, A\*, BFS/DFS, Kruskal/Prim, Tarjan, Ford–Fulkerson), **String Matching** (KMP, Rabin–Karp, Boyer–Moore, Aho–Corasick, Manacher, Levenshtein), and **Numeric & Classic** (Euclidean GCD, Sieve of Eratosthenes, Newton–Raphson, FFT, Karatsuba, Kadane, Huffman). Each with a count and VS Code links. Detection is token-based (`quickSort` → `[quick, sort]`) so common-word names need their functionality token — `bubbleChart` is not Bubble Sort. Adapts the catalog-classification premise of algorithm-identification research (execution profiling, MOSS, tree/graph-kernel SVMs, CodeBERT) to a static, dependency-free name-signal approach.

   - **🅾️ Complexity** *(all brace languages)* — heuristic Big-O "health" read from iteration nesting: a function whose deepest simultaneous loop nesting is *N* levels (nested `for`/`while`, nested higher-order closures like `.map`/`.filter`, or a linear collection op such as `.sorted()`/`.contains(where:)` used inside a loop) is charged O(Nⁿ), and anything O(N²) or worse is surfaced as a time hotspot; collections allocated inside a loop are flagged as space hotspots. Shows time/space health scores (share of loop-bearing functions that stay O(N) or better), a collection-usage summary, and each violation's Big-O badge, symbol, reason, and VS Code link. A loop over a part of the enclosing loop's element (`for _, m := range tm.Methods`, `range groups(f.Items)`) walks one data hierarchy once, so it adds no depth; only independent collections multiply. Indentation-only sources (Python) have no braces, so they contribute nothing rather than a false reading. Ported from ArchSwiftScope's ComplexityDetector.

   - **💻 Code Structure** *(all languages; some subcards are language-specific)* — low-level code-shape health in one card. The header is a row of **minicards** — comment density, worst nesting and complexity, deeply nested and many-parameter functions, typed-function %, documented-API % (Python docstrings are read properly: multi-line signatures, decorators, one-line defs, any language of text; the Documentation subcard names every undocumented symbol with a link, and Go methods of unexported types are not counted — they are not public API), loose `any`/`object` types, preprocessor directives — and a second row with one summary minicard per findings subcard (count + HIGH · MEDIUM · LOW split). **Click a minicard to scroll to its subcard.** Every subcard groups findings by rule and lists up to 50 locations per rule, one per line, each with what is specific to that hit (an identifier, a count, the twin location of a clone). Every part below is a subcard:
     - **🔢 Many parameters** and **🪆 Deeply nested functions** — functions with 10+ parameters or nested 6+ levels deep. Go, Rust, Kotlin, Swift and JS/TS `function` declarations are read by brace; **Python is read by indentation** (a dedicated parser finds every `def`, method and class, multi-line signatures included — no Python libraries involved).
     - **🧨 CRAP risk** *(every language with a complexity reading)* — after [crapkit](https://github.com/JeanFrancoisGagne/crapkit) (Change Risk Anti-Patterns, Savoia & Evans 2007). Every function gets `risk = ccn × churn weight` (churn weight: each commit of the last 12 months counts by a logistic over its position in the log — 0.5 for the newest, near nothing for the oldest — summed over the commits that touched the file, so a complex function in a file edited every week outranks a more complex one nobody touches) and `CRAP = ccn² × (1 − cov)³ + ccn`. Coverage is read from the artifacts your tests already write — coverage.py `coverage.xml`/`coverage.json`, a Go cover profile (`cover.out`), `lcov.info`, istanbul `coverage-final.json` — found automatically in the repository or passed with `--coverage <file>` (line coverage; with none found a function counts as 0% covered, and with no git history the churn weight is 1). The card lists the **top 20 by risk** with the function, `file:start–end` and LOC as VS Code links, CCN, churn (weight · commits), coverage, CRAP, risk and whether it has a doc comment; hover a row for every number behind its score. **A function at risk ≥ 5.5 needs a doc comment**: the *Code shape* tile now reads `N/total` (risky functions without one) in place of the old comment-percentage tile, and in review mode a new function at that risk counts among the complex ones that must be documented. Coverage shows in CRAP and the tooltip; as in crapkit it does not move the ranking.
     - **🌀 Cyclomatic complexity** *(Python · Go · Rust · Kotlin · Swift · JS/TS)* — McCabe's decision-point count per function (`if`/`elif`/`for`/`while`/`case`/`catch`/`except`/`&&`/`||`/`and`/`or`/`?:`); anything over 10 is listed, worst first (11–20 moderate, 21–50 high, 50+ untestable).
     - **📐 Shape limits** — pylint's defaults applied to every supported language where the function can be found: too many `return`s (> 6), branches (> 12) or locals (> 15); for Python classes too many instance attributes (> 7), public methods (> 20) or direct bases (> 4); and modules over 1000 lines (generated files excluded).
     - **🏷️ Typing** *(Python)* — share of functions with a full annotation (every parameter plus the return), `Any` uses, and `# type: ignore` counts (TS/JS `@ts-ignore`/`@ts-nocheck`/`@ts-expect-error` count into the same ignore total), by file.
     - **📝 Documentation** — share of public functions, classes and types that carry a doc comment (docstring, godoc, JSDoc, KDoc/Javadoc, `///`) for Python, Go, TS/JS, Java, Kotlin, C#, Swift and Rust, with the worst files listed.
     - **🧹 Style & design** — rules ported from [thai-lint](https://github.com/be-wise-be-kind/thai-lint), with Go and Rust counterparts, each tuned against real repositories before shipping (precision over volume): Includes **any / `interface{}` in Go signatures** (return types always; parameters advisory; exported methods and encoding/sql hooks exempt) and **error-handling health** — OS (dropped `os.Remove/Rename/WriteFile…` errors, `os.Exit`/`log.Fatal` in libraries), HTTP (no timeout, status never checked, body not closed — Go and Python `requests`/`httpx`) and gRPC (handlers returning plain errors instead of `status.Error`). **Redis** (Go): a write whose error is dropped (`HSet`/`Set`/`XAdd`…, `Del`/`Expire` as LOW), a check-then-act race (a `Get`/`HGet`/`Exists` that decides a later write to the same key with no `SETNX`/`WATCH`/script), and an `XRead`/`XReadGroup` with `Count` done once outside a loop, which silently leaves entries behind.
       - **Comments and docstrings that describe a change** (`used to be`, `before this PR`, `раньше было`, `до этого изменения` …) — the reader of the merged file can't resolve them; atemporal wording in docs (`currently`, dates, `planned`) is listed as advisory.
       - **Suppressions without a reason** — `# noqa`, `# type: ignore`, `# pylint: disable`, `# nosec`, `//nolint`, `@ts-ignore`, `eslint-disable`; a blanket one is MEDIUM. A reason after the directive, a comment line above, or a module docstring `Suppressions:` section (thai-lint's convention) counts. `# thailint: ignore[rule]` is honoured too.
       - **Python:** stateless classes, `get_x()` that should be `@property`, look-before-you-leap (`if k in d: d[k]`, `hasattr`, exists-then-open, `len` then index, `isdigit` then `int`, zero check), filtering inside a loop (`if … continue`), print() in libraries, Manager/Helper/Util god classes, and — advisory — command/query mixing.
       - **Go:** `GetName()` getters (drop the prefix), double map lookups, `os.Stat` then open, `fmt.Print` in library packages, Manager/Helper god types.
       - **Rust:** `.unwrap()` / `.expect()`, `.clone()` inside loops, blocking `std` calls inside `async fn`.
       - **Stringly-typed** (Python · Go · TypeScript; advisory) — one value compared with three or more string literals.
     - **🧊 Mutability** — ideas from three Go linters, run lexically and extended: **constlint** (`// +const` on a struct field forbids assigning it outside a constructor; `// +const:[a,b]` above a func makes those parameters read-only inside it), **go-immutable / funky** (package-level variables mutated from functions — assigned, written into, appended to, `delete`d; plus funky's "variable reassigned after its declaration", which is *advisory*: shown in the card, never a review item or a score input), TS/JS `let` that is never reassigned (prefer `const`), and for Python `global` rebinding, module-level collections mutated inside functions and class-level mutable attributes shared by every instance.
     - **🔀 Merge & diff markers** *(all languages)* — unresolved `<<<<<<<` / `>>>>>>>` conflict markers and pasted `diff --git` / `---`/`+++` headers left in source (dodgy). HIGH, and exactly what a merge-request review should catch.
     - **🕳️ Loose `any` / `object` types** *(TypeScript/JavaScript)* — per-file counts of type annotations that switch off static typing.
     - **🐛 Suspicious code** *(Go · Python)* — bug-class checkers ported from [go-critic](https://github.com/go-critic/go-critic) (Go) and from pylint/pyflakes (Python), run lexically without a type checker or any Python library. **Python:** mutable default arguments, bare `except:` and broad `except … : pass`, `raise` without `from` inside `except`, `is` against a literal, `assert (cond, msg)`, duplicate dict keys, f-strings with no placeholder, lambdas capturing a loop variable, `return` inside `finally`, blocking calls (`time.sleep`, `requests.*`) inside `async def`, `== None`, wildcard imports, builtins reassigned, `x = x`, identical operands. **Go:** identical operands (`a == a`), impossible conditions, `x[len(x)]` and unchecked `Index()` slicing, a missing `return` after `http.Error`, bad lock/unlock pairs, `os.Exit`/`log.Fatal` in a function that defers, an inline error checked under another name, reassigned package errors, case-order mistakes in type switches.
     - **👯 Duplicate code** — **clones across and within files in every language** (blocks spanning 15+ lines of identical code, a port of pylint's similarity checker; migrations, generated and declaration files are skipped), plus, for brace languages, neighbouring `if`/`else if`/`else` branches with the same body (compared on the real text, so branches that differ only in a string literal are not duplicates) and the same `case` label listed twice.
     - **⚛️ React hooks & state** *(TypeScript/JavaScript)* — ported from the react-code-audit rule set: missing hook dependencies (honours `eslint-disable … exhaustive-deps`), `setState` in an effect with no deps (render loop), in-place state mutation, state derived from props or other state through an effect, effects used as event handlers, `ref.current` rendered in JSX, array-index keys.
     - **🧩 React components** — components over 250 lines or 7 props, JSX nested deeper than 6 levels (a chain of wrapper components that each hold nothing but the next element — the `<Provider><Router><QueryClientProvider>…<AppContent />` stack around an app root — adds no level; `<div>` nesting always does), props passed straight through to children.
     - **🗑️ Folder structure smells** — overcrowded folders, container-only folders, one-file folders.

     Findings feed 🧹 Code Quality in 🔰 Programming Culture (severity-weighted per KLOC, capped).

   - **💧 Memory Leaks** *(Go · Python · Java · TypeScript/JavaScript · Rust · Swift/Objective-C · C/C++)* — resource-lifecycle health read by pairing each language's acquire call (file/socket/DB handle, timer, thread, heap allocation, event listener, …) against its matching release call, flagging every acquire site once a file's acquire count outpaces its release count. A few shapes with no natural pairing — Rust's `mem::forget`, Swift's retain-cycle-prone closures — flag every risky occurrence directly instead. Each finding carries a severity, plain-language advice, and a VS Code link; feeds 10% of 🔰 Programming Culture's Performance dimension (🅾️ Complexity 70% · 💧 Memory Leaks 10% · 🔤🔎 Strings & Regex 5% · 🧵 Concurrency 15%; a card that doesn't apply to a platform gives its share back to Complexity). Go `context.With*` cancels are judged one by one, not counted per file: returned to the caller, called, deferred, passed on or stored in a field all count as handled; only a discarded `_` or a never-used name is flagged.

   - **🔤🔎 Strings & Regex** *(Go · Python · Java · Kotlin · Swift/Objective-C · TypeScript/JavaScript · Rust · C#/C/C++)* — one card, three subcards. **🔤 Strings**: `+=` string building inside loops (quadratic copying), `"a" + x + "b"` chains where the language has interpolation, case-insensitive comparison by lower-casing both sides, `length == 0` instead of `isEmpty`, and go-critic's Go string checks (`strings.Compare`, `Sprintf("%s", x)`, `Errorf(nonConstant)`, `Sprintf` fed to a writer, `string([]byte(s))`, …). **🔎 Regex**: a regex compiled inside a loop, patterns RE2 can't compile (found with Go's own `regexp.Compile`; `MustCompile` of one is HIGH), catastrophic-backtracking shapes like `(a+)+` in non-RE2 engines, simplifiable and suspicious patterns. **⚡ Go performance idioms**: `appendCombine`, `rangeAppendAll`, `sliceClear`, `indexAlloc`, `preferWriteByte`, `preferStringWriter`. Feeds 5% of 🔰 Programming Culture's Performance dimension.

   - **🪦 Dead Code** *(TypeScript/JavaScript · Python · plus unused symbols for Go, Java, Kotlin, Swift and Rust)* — unused imports and variables, unreachable code after `return`/`throw`/`raise`/`break`/`continue`, blocks of commented-out code, and — vulture-style — **private functions, methods and classes nothing refers to** (90% confidence: private name, no code or string literal mentions it; 60%: a public helper in a Python script with a `__main__` guard). Python is read by indentation, f-string expressions and quoted forward references count as uses, and `__init__.py` re-exports are left alone. Costs up to 10 points of Code Quality.

   - **🧵 Concurrency** *(issues: Go; topology: Python · Go · TypeScript/JavaScript · Java · Kotlin)* — go-critic's `syncMapLoadAndDelete`, `exposedSyncMutex`, `badSyncOnceFunc`, `httpNoBody`, `timeExprSimplify` and `wg.Add(-1)` feed 15% of ⚡ Performance. Beside them an inventory of the moving parts: **Celery tasks by type** (task · shared_task · periodic · retrying · bound · class-based, with queue/retry/time-limit settings and beat schedules), **atomic transactions** (`atomic`, `select_for_update`, savepoints, `on_commit`, `ATOMIC_REQUESTS`), **Redis topology** (clients, sentinels, clusters, URLs with passwords masked, pub/sub, locks, streams) and the **Redis key space** (key patterns by data type, the commands used, whether a TTL is ever set), and **MQ topology** (brokers, queues, exchanges, bindings, producers, consumers, Celery enqueues). `--inspect <file>` adds saved `celery inspect registered|scheduled` and `rabbitmqctl list_queues|list_exchanges|list_bindings` output (plain or `--json`) as live sections, and flags tasks that exist in the code but on no worker, or on a worker but not in the code.

   - **📜 OpenAPI** *(OpenAPI 3.x / Swagger 2 specs in `.yaml`/`.yml`/`.json`, found by content)* — a Go port of the rules of [vacuum](https://github.com/daveshanley/vacuum) that matter in a merge-request review, on a built-in YAML/JSON reader that keeps line numbers (ArchScope stays dependency-free): duplicate keys, missing/duplicate `operationId`, path-parameter mismatches, query strings / trailing slashes / verbs / ambiguous paths, unresolved `$ref` and keywords beside `$ref`, unused components, enum and `required` mistakes, operations without a 2xx or with a body on GET/DELETE, and the OWASP API rules — state-changing operations without `security`, undefined security schemes, HTTP Basic, credentials in the URL, outdated OAuth flows, plain-http servers and auth URLs, guessable numeric ids, unbounded strings/arrays/integers in requests. It also checks **structural validity** (required/unknown fields per OpenAPI 3.0/3.1/Swagger 2 object, response codes, path keys), **schema validity** (type/keyword/value mismatches, constraints on the wrong type, `required` naming missing properties, bad `pattern`, `readOnly`+`writeOnly`, `discriminator`, arrays without `items`) and **`allOf` conflicts** (members whose types cannot both hold). In `--review` mode only the spec files the MR changes are linted, and the changed-file list shows just the findings *this MR introduced* (the spec is linted at the base and at the reviewed side and the difference kept), each with an `MR ↗` link and a code quote.
     - **Breaking-change check** *(review mode)* — the spec at the merge-base is compared with the reviewed side. Schemas are compared by what they *mean*: `$ref`s are followed and `allOf` members merged first, so moving an inline object into a `$ref` / `allOf` is a verified **REFACTOR**, not "every property removed". Changes are **grouped by root cause** — the same change reached through several endpoints is one finding listing its places, and properties removed from one schema are one finding — so a 24-issue diff reads as "1 breaking change (now nullable) + 1 verified refactor". Each change is classed BREAKING / RISKY / REFACTOR / COMPATIBLE / DOCS, and every breaking item carries the question to settle (intentional → migration, deprecation or new version and SDK regeneration; accidental → revert). Direction-aware (request schemas must keep accepting what they accepted; response schemas must keep producing what they produced). The card shows a *Changes since the base* table — **BREAKING** (removed path/operation/success response, required parameter or body added, parameter made required, type change, response property removed or no longer guaranteed, now nullable, request enum value removed or validation tightened, authentication now required), **RISKY** (response enum value added, `operationId` renamed, request property removed, operation no longer protected, server URL removed) and **COMPATIBLE** (additions, optional parameters). Breaking changes become HIGH review items and risky ones MEDIUM, linked to the line in the spec.

   **Suppression comments are honoured everywhere** — by these review checks *and* by the security rules: `# noqa` / `# noqa: B006`, `# pylint: disable=…` (same line, `disable-next`, or an indentation-scoped block), `# nosec`, `# flake8: noqa`, `//nolint:gocritic` (also above a declaration, covering the whole function), `// eslint-disable-next-line react-hooks/exhaustive-deps` and `/* eslint-disable … */` blocks, `// NOSONAR`, `// NOLINT`, `@SuppressWarnings("unused")`, `// swiftlint:disable:next …`. A bare directive silences every rule on its line; a named one silences ours when the name is the rule's ID or a name another tool uses for the same check (pylint names, flake8/bandit codes, go-critic and ESLint rule names).

   Every finding in these cards is a **review issue**: in `--review` mode each one introduced by the branch appears in the changed-file list and under *What got worse, and where* — string issues, suspicious code, duplicate code, React and dead-code findings included, up to 30 per dimension.

   - **🪄 Magic Constants** *(all languages)* — well-known algorithms identified by the fixed literal values baked into their implementation: hash primes/offsets (FNV-1/1a), checksum polynomials (CRC-16/32/32C/64), cryptographic initialization vectors (MD5/SHA-1/SHA-256, ChaCha/Salsa `"expand 32-byte k"`), PRNG coefficients (Mersenne Twister, xorshift, SplitMix64), and non-cryptographic hashes (MurmurHash2/3, Fibonacci hashing). Grouped by family, each with a count and VS Code links to the enclosing function. Matched by numeric **value**, so `0x01000193`, `0x1000193`, and `16_777_619` all resolve to the same FNV prime; low-entropy values (`0x1021`, `0x8005`) count only when written in hex, so an ordinary decimal port or id is never misread. Ported from ArchSwiftScope's MagicConstantDetector.

14. **🐙 Git Analysis** (repo-wide):

   - **Branching model classifier** — scores Gitflow / Trunk-Based / GitHub Flow / GitLab Flow / OneFlow with confidence % and detected signals.
   - **Top contributors** — commits and files touched per author.
   - **File churn** — most-modified files across history.
   - **Tags & commits** — semver tag list, commit volume, conventional-commit hygiene.
   - **Branch inventory** — all branches with stale detection.

15. **🛡️ Danger Details** — this platform's rule violations grouped by rule, showing severity, CWE, file location, code snippet, and blame author. File links are **VS Code deep links** (`vscode://`) — click to jump to the exact line.

16. **📂 Modules & Microservices** *(opt-in via `--render-modules`)* — per-module deep-dive at the bottom of the report: project-type badge, declaration mix, and a full file inventory (lines, **estimated tokens**, declarations, decl chips) with VS Code deep links. Module chips in each platform tab link down here.

---

## 🎯 Catches What Humans & AI Miss

A single pass surfaces whole-repo signals that a manual review or an LLM skimming a diff doesn't have the context window to add up:

| Metric | Value |
| --- | --- |
| **Setup time** | zero config — point it at a folder, no `.yml` to write |
| **Speed** | ~10 seconds for a 100K-line codebase |

- **SAST** — 220+ security rules across 9 languages plus universal cross-language checks (secrets, SQL injection, weak crypto, …). Python carries bandit-style coverage — `assert` as control flow, `0.0.0.0` binds, `/tmp`, `tempfile.mktemp`, Jinja2 `autoescape=False`, paramiko `AutoAddPolicy`, `requests` without a timeout, SQL built with f-strings, telnet/FTP, `marshal`/`shelve`, CORS wildcards — plus framework rules for Django (`mark_safe`, raw SQL, `csrf_exempt`, `ALLOWED_HOSTS = ['*']`, insecure cookies) that only fire in files that actually use Django, and Celery (`pickle` serializer)
- **Architecture Review** — DDD↔Anemic spectrum, OOP↔POP, and app-architecture pattern detection (MVC/MVVM/VIPER/Clean/Redux/TCA/…) read from real naming and layering conventions
- **Coupling & Cohesion** — package-level Ca/Ce/Instability plus class-level CBO/LCOM/CAM, surfacing brittle high-fan-out modules and "does two unrelated things" classes that a diff-scoped review never adds up
- **Data Structures** — 100+ implementations classified by catalog (BST/AVL/trie/bloom filter/LRU cache/…), not just "this type has a `push` method"
- **Algorithms** — sorting/searching/graph/string/numeric algorithms identified by name-token and magic-constant signals
- **Complexity** — Big-O health from actual iteration-nesting depth, surfacing O(N²)/O(N³) hotspots across a whole function, not one diff hunk
- **Traffic Analysis** — every inbound/outbound HTTP/gRPC/WebSocket connection extracted straight from source, scored by a 🩺 Traffic Health read (RESTfulness, versioning, protocol modernity, dependency health, …)
- **Nesting & Signatures** — worst nesting depth and high-parameter-count functions flagged repo-wide via 💻 Code Structure
- **Bug-class review checks** — go-critic's suspicious-code, duplicate-code, string, regex and concurrency checkers (Go), pylint/pyflakes/mccabe/vulture-style checks for Python (mutable defaults, swallowed exceptions, cyclomatic complexity, shape limits, unused code, typing and docstring coverage), react-code-audit's hook/state/component rules and dead-code detection (TypeScript/JavaScript), cross-language clone detection, merge-conflict markers, string-building and regex-in-loop checks — all surfaced as review issues in `--review`
- **Tech Radar** — every detected technology, framework, and design pattern plotted on an Adopt → Trial → Assess → Hold radar
- **Memory Leaks** — unclosed handles, unstopped timers, un-freed allocations, and retain cycles caught by pairing each language's acquire/release calls
- **VS Code integration** — every finding, hotspot, and function is a `vscode://` deep link straight to the exact line

---

## 🌐 Languages

Each language is **one self-registering file** in `internal/lang/`. A `LanguageSpec` declares its extensions, detection markers, parse patterns, whether it is a `Client` (UI) language, and its module noun:

| Language | Security | UI scan |
| --- | --- | --- | 
| Go | ✅ language rules + universal | — | 
| Python | ✅ language rules + universal | — | 
| Java | ✅ language rules + universal | — |
| Rust | ✅ language rules + universal | — |
| C | ✅ language rules + universal | — |
| C++ | ✅ language rules + universal | — |
| TypeScript / JavaScript | ✅ language rules + universal | ✅ |
| Kotlin | ✅ language rules + universal | ✅ |
| Swift / Objective-C | ✅ language rules + universal | ✅ |

Adding a language (e.g. `rust.go`) needs no central edit — importing the package triggers its `init()`. The `Client` flag is what routes a tab to pattern detection vs. the layered backend view; the module noun/icon control how its modules are labeled.

C, C++, and Objective-C all share the `.h` extension. Since a `LanguageSpec` normally owns its extensions exclusively, `.h` is instead resolved per-file by content: each of the three specs registers a `Sniff` predicate (ObjC signals like `@interface`/`#import`, C++ signals like `class`/`namespace`/`std::`), and whichever one matches first wins — plain C is the fallback when neither matches. See `langspec.Registry.ResolveShared` and `internal/lang/{c,cpp,objc}.go`.

**Quality of the added code (review mode).** Above *Nothing got worse* the 📈 Evolution card shows how the merge request's new functions fare: the share with a doc comment (or Python docstring), the share a test file refers to by name (a heuristic, not line coverage), the share of *complex* new functions (cyclomatic > 10 or 50+ lines) that are documented, and added source vs test lines. Every complex new function without a doc comment is also a review item on its file, with an MR line link and a code quote — the rule being that a complex method always gets a doc.

**Per-language profiles (`internal/langprofile`).** One table holds, for each language (Go, Python, TypeScript, JavaScript, Java, Kotlin, Swift, Rust, C#, Dart, Ruby, PHP, C/C++), the settings the rules share: which files are *generated* (`*.pb.go`, `*-pb.gw.go`, `*_pb2.py`, `zz_generated*`, mocks, `.d.ts`, `.g.dart`, migrations, vendored dirs, or a "Code generated … DO NOT EDIT" header), which are tests, how documentation is written, and which technologies make a function an integration-test subject. Generated files are not read by any Code Structure module, not scanned by the security rules, not counted in review mode, and ignored by clone detection. Each profile also carries, per language: **comment and string syntax** (line/block comments, doc markers, raw and triple-quoted strings, interpolation), **const/var declaration syntax** with named captures for name, type and value (Go groups, Python/Ruby UPPER_SNAKE constants, TS/JS `const`/`let`, Java `static final`, Kotlin `const val`/`val`, Swift `let`, Rust `const`/`static`, C# `const`/`readonly`, Dart, PHP `const`/`define`, C `#define`/`const`), **naming and visibility rules** (Go capital, Python/Dart leading underscore, Rust `pub`, Java/Kotlin/Swift private markers), **function conventions** (entry points, constructors and dunder methods that no card counts; how tests are named), and the **thresholds** the Code Structure card applies (a unit test keeps them equal to the card's). Read from the profiles today: the generated/test checks, the untestable-technology list, comment detection in the 🧵 Concurrency topology, ignored functions in review mode, and the 🔣 new consts/vars tile (which now works in every listed language). Cards still holding their own copy of the syntax tables (source masking, per-language loop and branch keywords, the thresholds themselves) are the next to move over.
To tune a language, edit its row.

**Review by link.** `--review` also takes the address of a merge or pull request — `archscope ~/work/pz --review https://gitlab.example.com/dev/pz/-/merge_requests/13` (GitLab, with `/diffs…` or `?tab=` tails too) or `…/pull/7` (GitHub) — so there is no branch name to copy. ArchScope checks that the link belongs to the repository's `origin`, fetches `origin` and the request's own head (`refs/merge-requests/13/head`, `refs/pull/7/head`), and reviews it. It asks the host for the source and target branch (public projects answer anonymously; for a private one set `GITLAB_TOKEN` / `GITLAB_PRIVATE_TOKEN` or `GITHUB_TOKEN`); without an answer it reviews the request head and infers the target as usual. Run inside the clone, the target path can be left out. So that the analysis, the diff and the MR line links all describe the same code, the working tree is put on the request: its source branch when the host names one (as `--review <branch>` does), otherwise the request's commit, detached. With uncommitted changes it is not switched; the complex-function and risk checks are then skipped for that run, and a note under *Quality of the added code* says so.

**Unit-test plan (`--coverage-only`).** `archscope <path> --coverage-only` writes just `<project>-coverage.html` (add `--format md` for Markdown) in the full report's look, with a ⬇ MD button. It lists every **testable function that is not fully covered**, ranked by CRAP: first the top 20 across the repository, then **by file**, where a file's rank is the sum of its listed functions' CRAP — so both more untested functions and riskier ones move it up. Under each platform's numbers sits an interactive **sunburst** of the folders (arc size = function lines, colour = coverage from red to green; click a folder to zoom in, the centre to go back, a file to open it, hover for the numbers) and a **coverage-by-folder** table, worst CRAP load first. The sections run: every file, the top 20 most problematic functions, then the not-unit-testable statistics. Function names and `file:line` ranges open in VS Code, and an editable **VS Code Links** path card under the title lets you re-point every link when sharing the report; hover a row for the numbers. Coverage comes from the artifacts your tests write (found automatically, or `--coverage <file>`); for a language no artifact covers, a function counts as covered when a test file mentions its name — and, for Go, also when a tested function calls it, directly or through other private functions of its package (as `go test -cover` would run it), so a private helper needs no `_internal_test.go` of its own; the tile says how many were counted that way. Entry points and constructors are not listed. Functions that need SQL, the network, the filesystem … are **only counted**: totals per technology and the files holding most of them, without links. Only the Code Structure analysis runs, so it is quick. Bare `--coverage-only` covers every platform, one card each; name platforms to narrow it — `--coverage-only go`, `--coverage-only ts py`, `--coverage-only=typescript,python` — short or full: go, python/py, typescript/ts, javascript/js, java, kotlin/kt, swift, rust/rs, csharp/cs, dart, ruby/rb, php, c/cpp. Add a GitLab/GitHub merge/pull request link — `archscope ~/proj --coverage-only go --open --browser chrome <MR link>` — and ArchScope fetches the request, switches to its source branch (or its commit, detached) and brings it up to date, then slices that branch; `--no-git-pull` skips the git work. When the run ends — also with an error — the branch you were on before the review is checked out again (unless tracked files were changed meanwhile), so line links opened in VS Code afterwards show your branch's files. It cannot be combined with `--evolution`, `--fail-on` or a `--review` that is not a link. In code, a focused report is a `slicereport.Slice` (the modules it needs, and a `Build` returning a document); HTML, Markdown, file naming and the CLI plumbing are shared, so another metric is one file.

**Which branch is the base (review mode).** A merge request targets the *remote* branch, so a local `dev` that has fallen behind `origin/dev` is replaced by `origin/dev` (otherwise everything the target gained since would count as part of the change). With no `--against`, the base is the integration branch the reviewed branch is closest to (`dev`, `develop`, `main`, `master`, … — before falling back to the repository default), and the 📈 Evolution bar shows the merge request's identity like its GitLab page: `PHARMZAKAZ-1186 into dev · last commit 2 hours ago`.

**Read these first, and flags (review mode).** At the top of the review card: the five changed files that need the most attention, ranked by their issues (HIGH counts most; security/safety and complexity findings add a bonus; size of the change adds a little, so a small risky change outranks a big mechanical one) with the reasons. Under it, 🚩 flags with MR line links: **No test change** (production file with 10+ new lines and no changed test file in its directory or with its name), **New dependency** (a name added to `go.mod`, `package.json`, `requirements*.txt`, `pyproject.toml`, `Cargo.toml`, `Gemfile`, `pom.xml`, Gradle, `Package.swift` or `Podfile` that the base version did not mention — version bumps don't count) and **Risky migration** (in migration files: DROP TABLE/COLUMN, TRUNCATE, DELETE/UPDATE without WHERE, renames, type changes, NOT NULL without DEFAULT, CREATE INDEX without CONCURRENTLY, Django `RemoveField`/`AlterField`, Alembic `drop_*`). The quality strip also lists the **testable new functions no test mentions**, longest first with their LOC; functions that use SQL, the network, FTP/SFTP, a message broker or cache, the filesystem/OS or a cloud SDK are integration-test subjects, not unit-test ones, so they are not counted — a note says how many and which technology. Under the 🦊 GitLab / 🐙 GitHub link card a row of eight small tiles summarises the change: new / updated / deleted functions, new / removed types, new consts and vars, new files and new test functions (hover for the names).

### Adding a card (HTML and Markdown together)

The report's cards live in one table, `report.Cards` in `internal/report/cards.go`. The HTML document, the header **⬇ MD** button, each platform's MD view and `--format md` all walk that table, so a card added once shows up everywhere, in the order you place it.

1. **Add a `Card`** to `report.Cards` at the position it should appear (`Scope: report.Global` for a repo-wide card, `report.Platform` for one inside each platform card).
2. **A report module needs nothing more.** Give the `Card` its `Module` ID and the panel's `RenderHTML` / `RenderMarkdown` do the rest — `RenderMarkdown` is part of the `modules.ReportModule` interface, so a module that lacks one doesn't compile, and it must show whatever its HTML shows, including the "✅ nothing found" state.
3. **Any other card** is registered in `internal/report/html/cards.go` with **one call that takes both renderers**: `report.Add("id", renderHTML, renderMarkdown)`. Pass `nil` for a format only if the `Card` carries a `NoHTML` / `NoMarkdown` reason (the VS Code path editor is the one example). Write the Markdown next to the HTML (`cards_md_global.go`, `cards_md_platform.go`) and build both from the same row-builder, so they read the same data.
4. **Checks that keep you honest:** a `Card` nobody registered panics at the first render, naming it; `TestEveryCardIsInBothFormats` runs the real pipeline over a Go + Python + TypeScript project and fails if a card has HTML but no Markdown (or the reverse); `TestModulePanelsCarryBothFormats` does the same for module panels. If your card needs a richer fixture, extend `writeProject` in `internal/report/html/parity_test.go`.

### Adding a new language

Most of it really is "drop a file in `internal/lang/` and its `init()` self-registers" — no central dispatch table to edit. The checklist below is everything a *new* language still needs, drawn from adding C/C++ support:

1. **Add a `Platform` constant** in `internal/langspec/spec.go` (e.g. `PlatformRust`), then list it in `PlatformOrder` (tab order) and the `PlatformTitle` switch.
2. **Create `internal/lang/<lang>.go`** with an `init()` that calls `langspec.Default.Register(langspec.LanguageSpec{...})`, setting: `ID`, `DisplayName`, `Platform`, `Extensions` (no dots), `ModuleIcon`/`ModuleLabel`, `Client` (only for UI/client-side languages — see below), `VersionProbes`, `ProjectTypes`, `Modules` (marker files / container dirs), `Patterns` (import/type/func/doc-comment/TODO regexes + `DeclKindMap`), and optionally `ParseHook`.
   - If the language shares an extension with another (like `.h` across C/C++/ObjC), set `Sniff func(peekLines []string) bool` — a content-signal predicate. At most one contender for a shared extension may leave `Sniff` nil; that one is the fallback. See `internal/lang/{c,cpp,objc}.go` and `langspec.Registry.ResolveShared`.
3. **Add security rules** in a paired `internal/lang/<lang>_security.go`: package-level regexes, a `var <lang>Langs = []string{"<id>"}` language-ID list, and an `init()` registering each rule via `security.Default.RegisterRule(...)`. Build rules with the shared constructors in `internal/lang/security_helpers.go` — `reRule(id, name, category, severity, langs, pattern, desc, skip...)` for a single-pattern line match, `twoReRule(...)` for a sink+source two-pattern match, `credentialRule(id, langs, desc)` for the standard hardcoded-credential check. List the new rule IDs on the spec's `SecurityRuleIDs`.
4. **Extend `security.IsTestPath`** in `internal/security/helpers.go` with the language's test-file suffix conventions (e.g. `_test.c`, `_unittest.cc`) so test code doesn't trip false-positive security findings — both 🛡️ Danger Details and 🛜 Traffic rely on it.
5. **Wire up 🛜 Traffic** (optional, backend languages only): add the language's ID to `Module.AppliesTo` in `internal/modules/traffic/traffic.go`, and create `internal/modules/traffic/detect_<lang>.go` with `func Extract<Lang>Traffic(filePath string, lines []string) (inbound, outbound []Entry)`; call it from the spec's `ParseHook`, storing results in `pf.Extra["trafficInbound"]`/`["trafficOutbound"]`.
6. **Wire up 🔗🧬 Coupling & Cohesion** (optional, only for languages with member functions): create `internal/lang/<lang>_members.go` with `func extract<Lang>Members(lines []string) []parser.TypeMembers` — for a brace-delimited language, a `braceMembersConfig` (type/field/method-name regexes + keyword/builtin sets) fed into the shared `extractBraceMembers` helper in `internal/lang/members_common.go` is usually enough (see `swift_members.go`/`typescript_members.go`/`cpp_members.go`/`java_members.go`); indentation-delimited or non-brace-scoped-method languages (Python, Rust) need a bespoke walker instead (see `python_members.go`, `rust_members.go`). Call it from the spec's `ParseHook`, storing the result in `pf.Extra["members"]`; leave it unwired for languages with no member-function concept (plain C) rather than fabricating data.
8. **Add short-label entries** for the new platform in three places: `platformShortLabel` in `internal/scanner/scanner.go` (used by `--group-by=folder`/`gitrepo` tab names), and `platformBadges`/`shortLangLabel` in `internal/report/html/sections.go` (report-wide badges and module-card pills).
9. **Add a badge color** — a `.as-plat-<platform>{background:...; color:...}` CSS rule in `internal/report/theme.go`, alongside the existing `.as-plat-go`/`.as-plat-swift_objc`/etc.
10. **Extend `config.Default().ExcludePaths`** in `internal/config/config.go` with the language's build-output directories (e.g. CMake's `cmake-build-debug`, `cmake-build-release`, `CMakeFiles`) so build artifacts aren't scanned as source.
11. **Write `internal/lang/<lang>_security_test.go`** — package `lang_test`, blank-import `_ "github.com/exey/archscope/internal/lang"` to trigger registration, then one `_Fires`/`_Safe` pair per rule using the shared `javaDetect(t, ruleID, lines) int` helper (in `internal/lang/java_security_test.go` despite the name — it's a generic cross-language test helper).

The `Client` flag (step 2) is what routes a tab to app-architecture pattern detection (MVC/MVVM/…) instead of the layered backend view — set it only for UI/client-side languages (Swift, Objective-C, Kotlin, TypeScript/JavaScript).

---

## 🚀 Quick Start

```bash
# Analyze a local directory and open the report
go run ./cmd/archscope ~/code --open

# Write both HTML and SARIF to ./reports/
go run ./cmd/archscope ~/code --format both --output ./reports

# Write a Markdown report (no CSS/JS — ideal for wikis, CI artefacts, LLM input)
go run ./cmd/archscope ~/code --format md --output ./reports

# Monorepo: each top-level folder gets its own tab/section — the default
go run ./cmd/archscope ~/code --open

# Single-language monorepo (or just don't want the folder split): group every
# file of a language back into one platform tab
go run ./cmd/archscope ~/code --lang-platforms --open

# Analyze a remote repository (cloned to a temp dir; full history for git insights)
go run ./cmd/archscope https://github.com/owner/repo --open

# Pin a specific branch or tag when analyzing a remote repo
go run ./cmd/archscope https://github.com/owner/repo --ref main --open

# Build a binary
go build -o archscope ./cmd/archscope
./archscope ~/code --open
```

### Flags

| Flag | Meaning | Default |
|------|---------|---------|
| `--open` | open the HTML report in the browser when done | off |
| `--format` | `html` \| `sarif` \| `md` \| `both` | from config (`html`) |
| `--output`, `-o` | output directory | from config (`output/`) |
| `--config` | path to an `.archscope.json` override file | `.archscope.json` |
| `--ref` | git branch/tag/sha to check out (remote URLs only) | default branch |
| `--depth` | shallow-clone depth (remote URLs only; `0` = full history) | `0` |
| `--lang-platforms` | group all files of a language into one platform tab (shorthand for `--group-by=language`) | off |
| `--group-by` | how to group platform tabs: `language` \| `folder` \| `gitrepo` | auto-detected (see below) |
| `--render-modules` | include the Modules & Microservices section (file inventory, declarations, its graph) per platform, plus the global Architecture Graph — omitted by default | off |
| `--scan-all-files` | also scan git-submodule (third-party/vendored) directories | off — submodules are skipped by default |
| `--review` | review mode (GitLab or GitHub — only the platforms the change touches are analysed; an unknown ref stops before scanning): review a branch (works for remote-only `origin/<name>`) against the one you are on, or review your checkout against a target like `main`; changed-file list with ✓ OK / ⚠ issues and GitLab "MR with line" buttons; bare = against the local default branch; `last-commit` = `HEAD~1` — see [Review mode](#-review-mode---review-commitbranch) | off |
| `--no-git-pull` | with `--review`: don't fetch, switch to the reviewed branch or fast-forward any branch — review the repository exactly as it is | off |
| `--against` | with `--review <branch>`: compare that branch with `<ref>` instead of the branch you are on | current branch |
| `--evolution` | compare 🔰 Programming Culture against git history: `2w`, `1m`, `last-tag`, a date, a commit/branch/tag (comma- or space-separated, e.g. `1m 2w`) or `auto` — see [Evolution](#-evolution--what-got-better-what-got-worse) | off |

Outputs are written as `<project-name>.html`, `<project-name>.md`, and/or `<project-name>.sarif` inside the output directory.

#### Platform tab grouping: auto-detected, or `--group-by`

ArchScope decides how to split platform tabs from how many `.git` repositories it finds under the scanned path — no flag needed for the common cases:

- **0 or 1 repo** — this is one project, not a monorepo of independent services, even if it has several languages or subfolders (like ArchScope's own `cmd/`/`internal/` split). Tabs are grouped **by language** regardless of folder layout.
- **2+ repos** — genuinely ambiguous, so ArchScope asks interactively (when stdin is a terminal):
  1. **By Languages** — one tab per language, regardless of folder or repo (`--group-by=language`)
  2. **By first-level folders** — one tab per top-level folder (`--group-by=folder`, the long-standing default)
  3. **By folders with `.git`** — one tab per detected git repository, however deep it's nested (`--group-by=gitrepo`)

  In a non-interactive shell (CI, piped input) it skips the prompt and falls back to option 2.

Pass `--group-by` (or its `--lang-platforms` shorthand for `language`) to skip the detection/prompt entirely and pick a mode up front — useful for scripted/CI runs. With `--group-by=folder` or `gitrepo`, short language labels are used in tab names: `Go`, `Py`, `TS`, `Kt`, `Swift`. Tabs for the same folder/repo are kept visually adjacent with a separator, and the Markdown report mirrors the split — each folder/repo+language combination becomes its own `##` section. When language grouping puts every file of a language in one card regardless of folder, the card names up to 3 of the busiest top-level folders it draws from (e.g. `Swift + ObjC (Telegram, TelegramUI, …)`) so a huge monorepo card still hints at where its files live.

#### Third-party code: skipped by default, `--scan-all-files` to include it

The default exclude list covers the standard `vendor`/`node_modules`/`Pods`/`.build`/`DerivedData`/`Carthage`/`bower_components`/… directories, plus conventionally-named non-product folders even in monorepos that don't use any package manager for them — `third-party`/`ThirdParty` (vendored external libraries), `build-system`/`BuildSystem` (build tooling, code generators), `scripts`/`Scripts`, and `fastlane`. On top of that static list, ArchScope reads `.gitmodules` at the scan root and skips every git submodule it finds too — the cleanest signal for "this directory is someone else's externally-owned repository checked out inside mine," regardless of what the submodule happens to be named (catches vendored code the name-based list above doesn't anticipate). Pass `--scan-all-files` to scan git submodules too (useful if you specifically want their code included); the static exclude list is still controllable the normal way, via `excludePaths` in `.archscope.json`.

Progress is printed per stage:

```text
 → Scanning source tree…
 → Found 24 files across 5 platform(s), 4 module(s)
 → Parsing 24 files…
 → Building dependency graph…
 → Analyzing git history (4 repo(s))…
 → Running 96 security rules…
 → Attributing findings via git blame…
 → Running report modules…
HTML  → output/myproject.html
```

#### Kubernetes cluster linting

The **☁️ DevOps → ☸️ Kubernetes** sub-card lints Kubernetes workloads it finds anywhere in the scanned directory — either plain manifest files (`k8s/*.yaml`, `deploy/*.yaml`, ...) or a full `kubectl get ... -o yaml` cluster dump. To lint a live cluster, drop a dump anywhere inside the path you're about to scan:

```bash
export KUBECONFIG=kubeconfig.yaml && kubectl get $(kubectl api-resources --verbs=list -o name | tr '\n' ',' | sed 's/,$//') \
  --all-namespaces -o yaml > ~/code/full-cluster-dump.yaml

go run ./cmd/archscope ~/code --open
```

ArchScope finds the dump by content (a `kind: List` document or a plain object), not by filename, so it can be named anything and placed anywhere in the tree. Objects are deduplicated by kind/namespace/name across every dump file found in the tree, so it's safe to drop overlapping dumps (e.g. one file per resource kind *and* a catch-all full-cluster dump) in the same path without double-counting anything. Pods owned by a Deployment/StatefulSet/DaemonSet/Job are further deduplicated to their controller's pod template so each distinct workload gets exactly one card, and the biggest cluster dumps (hundreds of workloads) are capped to the ones needing the most attention.

Past the workload grid, a **Cluster Resources** section tallies everything else in the same dump: Services (flagging privileged `<1024` ports) and Ingresses (TLS ratio) and NetworkPolicies (flagged if zero) under Networking & Exposure; ConfigMaps/PVCs/StorageClasses under Configuration & Storage; ServiceAccounts/Roles/RoleBindings/ClusterRoles/ClusterRoleBindings (flagging wildcard `*` rules) under RBAC & Service Accounts; HorizontalPodAutoscalers/PodDisruptionBudgets under Autoscaling & Budgets; and one row per Prometheus/Vault/gateway-operator CRD kind found, under Operators.

---

## 🏗️ Build & Install

```bash
go run ./cmd/archscope ~/code --open     # 1) try it instantly
go build -o archscope ./cmd/archscope    # 2) build a binary
go install ./cmd/archscope               # 3) install system-wide ($GOBIN)
```
---

## ⚙️ Configuration

`config.Default()` is the baseline; `config.Load` overlays a user `.archscope.json`, so a partial file only changes the keys it sets (output format/dir, security thresholds and disabled rules, fetch depth, hotspot count).

---

## 🔐 SARIF & CI/CD Integration

ArchScope can emit a **SARIF 2.1.0** log alongside (or instead of) the HTML report. SARIF is the standard format consumed by GitHub Code Scanning, GitLab SAST, VS Code's SARIF Viewer extension, and most security dashboards.

### GitHub Actions

```yaml
- name: Run ArchScope
  run: |
    go run ./cmd/archscope . --format both --output reports

- name: Upload SARIF to GitHub Code Scanning
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: reports/${{ github.event.repository.name }}.sarif
  if: always()
```

Findings appear inline on pull requests under the **Security → Code scanning** tab.

### GitLab CI

```yaml
archscope:
  stage: test
  script:
    - go run ./cmd/archscope . --format sarif --output gl-reports
  artifacts:
    reports:
      sast: gl-reports/*.sarif
    paths:
      - gl-reports/
    when: always
```

### VS Code SARIF Viewer

1. Install the [SARIF Viewer](https://marketplace.visualstudio.com/items?itemName=MS-SarifVSCode.sarif-viewer) extension.
2. Run `archscope . --format sarif`.
3. Open `output/<project>.sarif` — findings appear in the Problems panel with file links.

### Output files

| Flag | Files written |
| --- | --- |
| `--format html` | `<output>/<project>.html` |
| `--format sarif` | `<output>/<project>.sarif` |
| `--format md` | `<output>/<project>.md` |
| `--format both` | `<output>/<project>.html` + `<output>/<project>.sarif` |

The SARIF log maps each security rule to a `reportingDescriptor`, each finding to a `result` with `physicalLocation` (file + line), and severity to SARIF levels (`error` = HIGH, `warning` = MEDIUM, `note` = LOW).

---

## 🧪 Testing

```bash
go test ./...                 # all tests
go vet ./...                  # vet
gofmt -l .                    # formatting (should print nothing)
go test ./internal/git/...    # one package
```

---

## 📁 Project Structure

```
cmd/archscope/main.go        CLI entry point — flags, progress, --open, --format, remote URL support
internal/
  config/      global config + user-override overlay
  langspec/    LanguageSpec, Platform, Registry (Client / ModuleNoun helpers)
  lang/        one file per language (+ *_security.go rule files)
  parser/      universal model + line scanner + dispatch
  scanner/     tree walk, module detection, platform bucketing
  security/    engine, 14 categories, model, helpers
    universal/   cross-language rules (secrets, private keys, SQLi)
  graph/       module dependency graph + PageRank + edges
  git/         history, blame, branching-model classifier
  openapi/     OpenAPI/Swagger linter (vacuum's rules ported), schema validity, allOf conflicts and breaking-change diff on a dependency-free YAML/JSON reader with line numbers
  evolution/   Programming Culture then-vs-now: baseline resolution (2w · last-tag · date · commit), git-archive checkout, score diff + Markdown
  fetch/       remote git-URL resolution (clone + cleanup)
  modules/     pluggable report modules
    arch/          architecture: client pattern detection + backend layered view
    constructs/    code-construct detectors — data structures, algorithms, complexity, magic constants, design patterns, memory leaks, language richness, coupling & cohesion (ported from ArchSwiftScope) and the review checks: code structure (+ bug-class, duplicate-code and React subcards), strings & regex, dead code, concurrency & API misuse (go-critic / react-code-audit ports; `srcmask.go` is the shared length-preserving source masker)
    dddmodel/      DDD vs. Anemic Domain Model analyzer (Go · Python · Kotlin · Java)
    oopvspop/      Swift-only OOP↔POP analyzer
    speccoverage/  API spec coverage: OpenAPI · gRPC · GraphQL vs. code routes (Go · Python · Java · Kotlin · TypeScript)
    traffic/       HTTP/gRPC/WebSocket route + connection detection, plus 🩺 Traffic Health scoring
  result/      AnalysisResult aggregate + pipeline (Run / RunWithProgress)
  report/      shared HTML theme + cards.go, the card table both formats are built from
    html/        HTML writer (tabs, panels, SVG dependency graph, git section) and the card registrations (cards.go: each card's HTML and Markdown side by side)
    sarif/       SARIF 2.1.0 writer
    markdown/    Markdown document composer (title, platform sections, CWE index; no CSS/JS)
testdata/      go-sample · multi (5-language) · arch-sample (MVVM + patterns)
```

---

## Requirements

- Go 1.21+
- `git` on PATH (optional; only for the git-analysis section and blame attribution)
