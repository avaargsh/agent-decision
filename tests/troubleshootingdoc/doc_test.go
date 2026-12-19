package troubleshootingdoc

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// TestTroubleshootingGuide locks docs/operations/TROUBLESHOOTING.md to this
// checkout. Source-check lines are one line each:
//
//   - **Quoted error:** `verbatim substring` in `repo/relative/file`
//   - **Quoted source:** `verbatim substring` in `repo/relative/file`
//   - **Command:** `agent-decision`
//   - **Flag:** `--port` on `cmd/agent-decision`
//   - **Env:** `DATABASE_URL`
//   - **Paths:** `go.mod`, `cmd/agent-decision/main.go`
//
// A backtick or fenced token that is only a repo-relative path must exist.
// A backtick whose whole text is an environment name, and every Env line,
// must occur in the repository outside this guide and this test. A Flag line
// must name a flag definition under that command. Markdown links
// are resolved from the guide's directory.
func TestTroubleshootingGuide(t *testing.T) {
	root := repoRoot(t)
	docPath := filepath.Join(root, "docs", "operations", "TROUBLESHOOTING.md")
	raw, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	if strings.TrimSpace(doc) == "" {
		t.Fatal("troubleshooting guide is empty")
	}
	if !strings.Contains(doc, "not a production deployment") {
		t.Fatal("guide must state that it is not a production deployment")
	}
	lower := strings.ToLower(doc)
	for _, banned := range []string{"production-ready", "production ready"} {
		if strings.Contains(lower, banned) {
			t.Fatalf("guide claims production readiness via %q", banned)
		}
	}
	if strings.Contains(doc, "`make") || strings.Contains(doc, "Makefile`") || strings.Contains(doc, "`Makefile`") {
		t.Fatal("guide must not cite a make target or Makefile path")
	}

	t.Run("sections", func(t *testing.T) { checkSections(t, doc) })
	t.Run("quoted", func(t *testing.T) { checkQuoted(t, root, doc) })
	t.Run("commands", func(t *testing.T) { checkCommands(t, root, doc) })
	t.Run("flags", func(t *testing.T) { checkFlags(t, root, doc) })
	t.Run("paths", func(t *testing.T) { checkPaths(t, root, doc) })
	t.Run("env", func(t *testing.T) { checkEnv(t, root, doc) })
	t.Run("links", func(t *testing.T) { checkLinks(t, root, docPath, doc) })
}

func TestReadmeLinksTroubleshootingGuideOnce(t *testing.T) {
	root := repoRoot(t)
	readme, err := os.ReadFile(filepath.Join(root, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	const link = "](docs/operations/TROUBLESHOOTING.md)"
	if got := strings.Count(string(readme), link); got != 1 {
		t.Fatalf("README occurrences of %s: %d", link, got)
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test source")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	mod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatalf("repo root %s: %v", root, err)
	}
	if !strings.Contains(string(mod), "module github.com/avaargsh/agent-decision\n") {
		t.Fatalf("unexpected go.mod at %s", root)
	}
	return root
}

func checkSections(t *testing.T, doc string) {
	t.Helper()
	heading := regexp.MustCompile(`(?m)^### .+$`)
	indexes := heading.FindAllStringIndex(doc, -1)
	if len(indexes) == 0 {
		t.Fatal("no ### sections")
	}
	labels := []string{"**Symptom:**", "**Likely cause:**", "**How to confirm:**", "**Fix:**"}
	for i, idx := range indexes {
		end := len(doc)
		if i+1 < len(indexes) {
			end = indexes[i+1][0]
		}
		body := doc[idx[0]:end]
		title := strings.TrimSpace(doc[idx[0]:idx[1]])
		for _, label := range labels {
			if !strings.Contains(body, label) {
				t.Errorf("%s missing %s", title, label)
			}
		}
	}
	required := []string{
		"### The go command is not on PATH",
		"### Local Go is older than go.mod",
		"### Go 1.21 downloads go1.22.0 and continues",
		"### go mod verify reports a modified module cache",
		"### go mod tidy changes go.mod or go.sum",
		"### go mod tidy stops with a checksum mismatch",
		"### The race detector requires cgo",
		"### The race build cannot find the C compiler",
		"### The listen port is already in use",
		"### The port value or extra arguments are rejected",
		"### Decision calls return 401",
		"### GET /readyz returns 404",
		"### PostgreSQL tests are skipped",
		"### PostgreSQL tests fail when DATABASE_URL is set",
		"### Catalog attestation prints only FAILED",
		"### Role audit prints only FAILED",
		"### gofmt lists files and exits 0",
		"### Information to attach to a bug report",
	}
	for _, title := range required {
		if !strings.Contains(doc, title+"\n") {
			t.Errorf("missing section %s", title)
		}
	}
}

func checkQuoted(t *testing.T, root, doc string) {
	t.Helper()
	line := regexp.MustCompile("(?m)^- \\*\\*(Quoted error|Quoted source):\\*\\* `([^`]+)` in `([^`]+)`$")
	matches := line.FindAllStringSubmatch(doc, -1)
	if len(matches) == 0 {
		t.Fatal("no quoted lines")
	}
	for _, kind := range []string{"Quoted error", "Quoted source"} {
		markers := strings.Count(doc, "- **"+kind+":**")
		parsed := 0
		for _, m := range matches {
			if m[1] == kind {
				parsed++
			}
		}
		if markers != parsed {
			t.Errorf("%s lines: %d markers, %d parsed; keep each on one line as `text` in `path`", kind, markers, parsed)
		}
	}
	errors := 0
	seen := map[string]bool{}
	for _, m := range matches {
		kind, needle, rel := m[1], m[2], m[3]
		if kind == "Quoted error" {
			errors++
			seen[needle] = true
		}
		if len(needle) < 8 {
			t.Errorf("%s string too short: %q", kind, needle)
		}
		if strings.Contains(needle, "\n") || strings.Contains(rel, "\n") {
			t.Errorf("%s spans a newline: %q", kind, needle)
		}
		clean, ok := cleanRepoPath(rel, topLevel(t, root))
		if !ok {
			t.Errorf("%s cites invalid path %q", kind, rel)
			continue
		}
		body, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(clean)))
		if err != nil {
			t.Errorf("%s source %s: %v", kind, clean, err)
			continue
		}
		if !strings.Contains(string(body), needle) {
			t.Errorf("%s %q not found in %s", kind, needle, clean)
		}
	}
	if errors == 0 {
		t.Fatal("no quoted errors")
	}
	required := []string{
		"usage: agent-decision [-port 0..65535]",
		"cannot listen on %s (choose another --port):",
		"trusted principal resolver is required",
		"DATABASE_URL is not configured; PostgreSQL integration test skipped",
		"DATABASE_URL is not configured",
		"missing DECISION_ATTEST_DATABASE_URL",
		"missing explicit DECISION_ATTEST_SCHEMA",
		"Decision catalog attestation FAILED; deployment remains blocked",
		"invalid attestation schema",
		"Decision PostgreSQL catalog integrity drift",
		"missing runtime database audit credentials or schema",
		"unknown runtime role kind",
		"Decision runtime role audit FAILED; deployment remains blocked",
		"external real ACP service acceptance only",
		"only the cross-repository actual business Run gate",
		"real source PostgreSQL integration only",
	}
	for _, needle := range required {
		if !seen[needle] {
			t.Errorf("missing quoted error %q", needle)
		}
	}
}

func checkCommands(t *testing.T, root, doc string) {
	t.Helper()
	line := regexp.MustCompile("(?m)^- \\*\\*Command:\\*\\* `([^`]+)`$")
	matches := line.FindAllStringSubmatch(doc, -1)
	if strings.Count(doc, "- **Command:**") != len(matches) {
		t.Fatal("malformed Command line")
	}
	if len(matches) == 0 {
		t.Fatal("no Command lines")
	}
	seen := map[string]bool{}
	for _, m := range matches {
		name := m[1]
		seen[name] = true
		if !commandExists(root, name) {
			t.Errorf("command %q is not a cmd/ main package", name)
		}
	}
	for _, name := range []string{"agent-decision", "decision-catalog-attest", "decision-role-audit"} {
		if !seen[name] {
			t.Errorf("guide does not cite command %s", name)
		}
	}
	for _, rel := range commandRefs(doc) {
		name := pathBaseCommand(rel)
		if name == "" || !commandExists(root, name) {
			t.Errorf("referenced command path %q is not a cmd/ main package", rel)
		}
	}
}

func checkFlags(t *testing.T, root, doc string) {
	t.Helper()
	line := regexp.MustCompile("(?m)^- \\*\\*Flag:\\*\\* `(--?[A-Za-z0-9-]+)` on `([^`]+)`$")
	matches := line.FindAllStringSubmatch(doc, -1)
	if strings.Count(doc, "- **Flag:**") != len(matches) {
		t.Fatal("malformed Flag line")
	}
	if len(matches) == 0 {
		t.Fatal("no Flag lines")
	}
	seenPort := false
	for _, m := range matches {
		flagName, rel := strings.TrimLeft(m[1], "-"), m[2]
		if flagName == "port" && rel == "cmd/agent-decision" {
			seenPort = true
		}
		if !flagDefined(t, root, rel, flagName) {
			t.Errorf("flag %q is not defined on %s", m[1], rel)
		}
	}
	if !seenPort {
		t.Error("guide does not cite --port on cmd/agent-decision")
	}
	checkCommandFlags(t, root, doc)
}

// checkCommandFlags treats a flag on a command sample as a repository flag.
// Go tool flags such as -race and -v are not attached to ./cmd/.
func checkCommandFlags(t *testing.T, root, doc string) {
	t.Helper()
	scan := func(text string) {
		t.Helper()
		fields := strings.Fields(text)
		rel := ""
		start := 0
		for i, field := range fields {
			if commandPathIn(field) == "" {
				continue
			}
			rel = commandPathIn(field)
			start = i + 1
		}
		if rel == "" {
			return
		}
		for _, field := range fields[start:] {
			if !flagToken.MatchString(field) {
				continue
			}
			name := strings.TrimLeft(field, "-")
			if name == "h" || name == "help" {
				continue
			}
			if !flagDefined(t, root, rel, name) {
				t.Errorf("flag %q on %s is not defined in that command", field, rel)
			}
		}
	}
	for _, span := range regexp.MustCompile("`([^`\n]+)`").FindAllStringSubmatch(doc, -1) {
		scan(span[1])
	}
	for _, body := range fenceBodies(doc) {
		for _, line := range strings.Split(body, "\n") {
			scan(line)
		}
	}
}

func commandPathIn(text string) string {
	m := cmdRef.FindStringSubmatch(text)
	if m == nil {
		return ""
	}
	return "cmd/" + m[1]
}

func checkPaths(t *testing.T, root, doc string) {
	t.Helper()
	tops := topLevel(t, root)
	found := map[string]bool{}
	require := func(token string) {
		t.Helper()
		rel, ok := cleanRepoPath(token, tops)
		if !ok {
			return
		}
		found[rel] = true
		info, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Errorf("referenced path %q: %v", rel, err)
			return
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			t.Errorf("referenced path %q is not a file or directory", rel)
		}
	}
	tick := regexp.MustCompile("`([^`\n]+)`")
	for _, m := range tick.FindAllStringSubmatch(doc, -1) {
		for _, token := range strings.Fields(m[1]) {
			require(token)
		}
	}
	for _, body := range fenceBodies(doc) {
		for _, token := range strings.Fields(body) {
			require(strings.Trim(token, `"'`))
		}
	}
	row := regexp.MustCompile(`(?m)^- \*\*Paths:\*\* (.+)$`)
	rows := row.FindAllStringSubmatch(doc, -1)
	if len(rows) == 0 {
		t.Fatal("no Paths lines")
	}
	if strings.Count(doc, "- **Paths:**") != len(rows) {
		t.Fatal("malformed Paths line")
	}
	for _, m := range rows {
		spans := tick.FindAllStringSubmatch(m[1], -1)
		if len(spans) == 0 {
			t.Errorf("Paths line has no paths: %s", m[0])
		}
		for _, s := range spans {
			if _, ok := cleanRepoPath(s[1], tops); !ok {
				t.Errorf("Paths entry %q is not a repo-relative path", s[1])
				continue
			}
			require(s[1])
		}
	}
	if len(found) == 0 {
		t.Fatal("no paths referenced")
	}
}

func checkEnv(t *testing.T, root, doc string) {
	t.Helper()
	line := regexp.MustCompile("(?m)^- \\*\\*Env:\\*\\* `([A-Z][A-Z0-9_]+)`$")
	matches := line.FindAllStringSubmatch(doc, -1)
	if strings.Count(doc, "- **Env:**") != len(matches) {
		t.Fatal("malformed Env line")
	}
	if len(matches) == 0 {
		t.Fatal("no Env lines")
	}
	seen := map[string]bool{}
	var names []string
	add := func(name string) {
		t.Helper()
		if seen[name] {
			return
		}
		seen[name] = true
		names = append(names, name)
	}
	for _, m := range matches {
		add(m[1])
	}
	tick := regexp.MustCompile("`([^`\n]+)`")
	for _, span := range tick.FindAllStringSubmatch(doc, -1) {
		if envToken.MatchString(span[1]) {
			add(span[1])
		}
	}
	required := []string{
		"DATABASE_URL",
		"DECISION_ATTEST_DATABASE_URL",
		"DECISION_ATTEST_SCHEMA",
		"DECISION_ROLE_DATABASE_URL",
		"DECISION_ROLE_SCHEMA",
		"DECISION_ROLE_KIND",
	}
	for _, name := range required {
		if !seen[name] {
			t.Errorf("guide does not cite environment name %s", name)
		}
	}
	corpus := repoCorpus(t, root)
	sort.Strings(names)
	for _, name := range names {
		if !strings.Contains(corpus, name) {
			t.Errorf("environment name %q is not in the repository outside the troubleshooting guide", name)
		}
	}
}

func checkLinks(t *testing.T, root, docPath, doc string) {
	t.Helper()
	link := regexp.MustCompile(`]\(([^)\s]+)\)`)
	matches := link.FindAllStringSubmatch(doc, -1)
	if len(matches) == 0 {
		t.Fatal("no markdown links")
	}
	docDir := filepath.Dir(docPath)
	for _, m := range matches {
		target := m[1]
		if strings.Contains(target, "://") || strings.HasPrefix(target, "#") {
			continue
		}
		target = strings.SplitN(target, "#", 2)[0]
		if target == "" {
			t.Errorf("empty link target in %s", m[0])
			continue
		}
		abs := filepath.Clean(filepath.Join(docDir, target))
		rel, err := filepath.Rel(root, abs)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			t.Errorf("link %q escapes the repository", target)
			continue
		}
		if _, err := os.Stat(abs); err != nil {
			t.Errorf("link %q: %v", target, err)
		}
	}
}

var (
	envToken  = regexp.MustCompile(`^[A-Z][A-Z0-9]*_[A-Z0-9_]+$`)
	flagToken = regexp.MustCompile(`^--?[A-Za-z0-9-]+$`)
	flagCall  = regexp.MustCompile(`flag\.(?:Int|Int64|Uint|Uint64|String|Bool|Duration|Float64|Func)\("([^"]+)"`)
	cmdRef    = regexp.MustCompile(`(?:\./)?cmd/([A-Za-z0-9-]+)`)
)

func commandExists(root, name string) bool {
	if !regexp.MustCompile(`^[a-z0-9-]+$`).MatchString(name) {
		return false
	}
	dir := filepath.Join(root, "cmd", name)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		body, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		if strings.Contains(string(body), "package main\n") {
			return true
		}
	}
	return false
}

func commandRefs(doc string) []string {
	seen := map[string]bool{}
	var out []string
	scan := func(text string) {
		for _, m := range cmdRef.FindAllStringSubmatch(text, -1) {
			rel := "cmd/" + m[1]
			if seen[rel] {
				continue
			}
			seen[rel] = true
			out = append(out, rel)
		}
	}
	for _, span := range regexp.MustCompile("`([^`\n]+)`").FindAllStringSubmatch(doc, -1) {
		scan(span[1])
	}
	for _, body := range fenceBodies(doc) {
		scan(body)
	}
	sort.Strings(out)
	return out
}

func pathBaseCommand(rel string) string {
	parts := strings.Split(rel, "/")
	if len(parts) < 2 || parts[0] != "cmd" {
		return ""
	}
	return parts[1]
}

func flagDefined(t *testing.T, root, rel, name string) bool {
	t.Helper()
	if name == "h" || name == "help" {
		return true
	}
	clean, ok := cleanRepoPath(rel, topLevel(t, root))
	if !ok || !strings.HasPrefix(clean, "cmd/") {
		return false
	}
	dir := filepath.Join(root, filepath.FromSlash(pathBaseCommandDir(clean)))
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		body, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		for _, m := range flagCall.FindAllStringSubmatch(string(body), -1) {
			if m[1] == name {
				return true
			}
		}
	}
	return false
}

func pathBaseCommandDir(rel string) string {
	parts := strings.Split(rel, "/")
	if len(parts) < 2 {
		return rel
	}
	return parts[0] + "/" + parts[1]
}

func fenceBodies(doc string) []string {
	var bodies []string
	rest := doc
	for {
		start := strings.Index(rest, "```")
		if start < 0 {
			break
		}
		rest = rest[start+3:]
		nl := strings.IndexByte(rest, '\n')
		if nl < 0 {
			break
		}
		rest = rest[nl+1:]
		end := strings.Index(rest, "```")
		if end < 0 {
			break
		}
		bodies = append(bodies, rest[:end])
		rest = rest[end+3:]
	}
	return bodies
}

func topLevel(t *testing.T, root string) map[string]bool {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, entry := range entries {
		if entry.Name() == ".git" {
			continue
		}
		names[entry.Name()] = true
	}
	return names
}

var pathComponent = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

func cleanRepoPath(token string, tops map[string]bool) (string, bool) {
	token = strings.Trim(token, `"'`)
	token = strings.TrimRight(token, ".,;:")
	for strings.HasPrefix(token, "./") {
		token = strings.TrimPrefix(token, "./")
	}
	if token == "" || strings.Contains(token, "..") {
		return "", false
	}
	parts := strings.Split(token, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || !pathComponent.MatchString(part) {
			return "", false
		}
	}
	// A single component is a repository path only when it is a root file.
	// Directories are cited with a slash, so a word such as `go` is not a path.
	if len(parts) == 1 {
		if !strings.Contains(token, ".") || !tops[token] {
			return "", false
		}
		return token, true
	}
	if !tops[parts[0]] {
		return "", false
	}
	return token, true
}

func repoCorpus(t *testing.T, root string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		slash := filepath.ToSlash(rel)
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "bin" || base == "vendor" {
				return filepath.SkipDir
			}
			if slash == "tests/troubleshootingdoc" {
				return filepath.SkipDir
			}
			return nil
		}
		if slash == "docs/operations/TROUBLESHOOTING.md" {
			return nil
		}
		if !corpusFile(path) {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		b.Write(body)
		b.WriteByte('\n')
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if b.Len() == 0 {
		t.Fatal("empty repository corpus")
	}
	return b.String()
}

func corpusFile(path string) bool {
	switch filepath.Ext(path) {
	case ".go", ".md", ".yml", ".yaml", ".sql", ".mod", ".sum", ".py":
		return true
	default:
		return false
	}
}
