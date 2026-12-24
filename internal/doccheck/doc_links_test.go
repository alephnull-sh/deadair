package doccheck

import (
	"html"
	"io/fs"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const (
	pagesOrigin = "https://alephnull-sh.github.io"
	pagesBase   = "/deadair"
	githubRepo  = "https://github.com/alephnull-sh/deadair"
)

func TestPublicDocumentation(t *testing.T) {
	t.Parallel()

	repo := os.DirFS("../..")
	read := func(name string) string {
		t.Helper()
		data, err := fs.ReadFile(repo, name)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	var config struct {
		URL       string
		BaseURL   string
		Permalink string
		Exclude   []string
	}
	if err := yaml.Unmarshal([]byte(read("docs/_config.yml")), &config); err != nil {
		t.Fatal(err)
	}
	if config.URL != pagesOrigin || config.BaseURL != pagesBase || config.Permalink != "pretty" {
		t.Errorf("docs/_config.yml must publish %s%s/ with pretty permalinks", pagesOrigin, pagesBase)
	}

	readme := readDocument(read("README.md"))
	docs := map[string]document{"README.md": readme}
	err := fs.WalkDir(repo, "docs", func(name string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() && (path.Ext(name) == ".md" || strings.HasPrefix(name, "docs/_layouts/")) {
			docs[name] = readDocument(read(name))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	// Preserve the paths and fragments from v0.9.0 and the review that
	// introduced the feed replay. An HTML id can keep a fragment working
	// when its heading changes.
	legacy := map[string]string{
		"README.md": `
			why-deadair quick-start replay-the-500-rule-scan how-it-works findings connect-a-siem
			ci-fleets-and-monitoring tested-backends security-model documentation contributing license`,
		"docs/architecture.md": `
			architecture data-model rule-verdicts source-health freshness-clocks expected-feeds api-usage
			commands state fleet-model backend-test-matrix security-properties requirements non-goals`,
		"docs/best-practices.md": `
			best-practices roll-out-in-this-order keep-findings-actionable route-to-the-right-owners
			monitor-and-verify-a-feed credentials fleets-and-mssps handle-artifacts-carefully
			know-what-the-result-means know-the-limits`,
		"docs/credentials/elastic.md": `
			elastic-least-privilege-credentials create-the-role create-an-api-key calls-deadair-makes`,
		"docs/credentials/opensearch.md": `
			opensearch-least-privilege-credentials roles basic-auth api-key-auth calls-deadair-makes`,
		"docs/credentials/sentinel.md": `
			microsoft-sentinel-read-only-credentials what-has-been-tested assign-the-roles
			authenticate-and-scan calls-deadair-makes coverage defender-portal-migration current-limits`,
		"docs/examples/README.md": `
			examples one-source-behind-200-failures two-firewalls-share-a-table the-command-line-was-present-but-unsearchable
			record-the-examples earlier-elastic-scan`,
		"docs/index.md": `
			read firewall-replay elastic-demo sentinel-demo when-a-field-quietly-disappears
			existing-elastic-coverage resolving-sources-and-affected-rules when-a-live-source-still-cannot-match
			ingest-lag the-check-i-got-wrong what-native-health-already-covers implementation-and-limits`,
		"docs/investigate.md": `
			investigate-a-telemetry-gap watch-one-firewall-inside-a-shared-sentinel-table which-rule-depends-on-london
			what-changed-after-the-repair check-windows-process-logs-on-elastic-or-opensearch
			set-up-a-feed-in-your-environment choose-the-clock schedule-expected-quiet-periods
			track-a-summary-pipeline follow-the-failure-through-recovery add-an-owner-and-runbook-to-a-source`,
		"docs/mssp.md": `
			mssp-deployment-guide run-the-lab-first deployment-shape fleet-config check-a-candidate-across-workspaces
			preflight one-shot-reports review-findings-per-tenant continuous-monitoring redaction alert-routing
			schedule-fleet-scans failure-modes`,
		"docs/usage.md": `
			usage-guide first-scan microsoft-sentinel what-a-sentinel-scan-assesses cross-workspace-rules
			cross-workspace-limits read-the-findings try-the-saved-reports no-matching-source all-matching-sources-stale-or-empty
			incompatible-source-configuration impaired-detections source-findings monitor-an-expected-feed
			gate-detection-changes run-a-candidate-check-in-github-actions set-the-gate-policy compare-scheduled-scans
			add-history-based-checks track-schema-drift declare-maintenance-windows scan-fleets
			run-the-exporter share-reports-safely`,
		"docs/validation.md": `
			validation-status test-coverage december-2026-live-validation sentinel-live-conformance
			current-limits microsoft-sentinel all-backends verify-a-deployment`,
	}
	routes := make(map[string]string)
	for name, doc := range docs {
		if route := prettyRoute(name); route != "" && !excludedFromPages(name, config.Exclude) {
			if doc.permalink != "" {
				route = pagesRoute(doc.permalink)
			}
			if existing := routes[route]; existing != "" {
				t.Errorf("%s and %s both publish at %s%s", existing, name, pagesBase, route)
			}
			routes[route] = name
		}
	}
	for name, fragments := range legacy {
		doc, ok := docs[name]
		if !ok {
			t.Errorf("missing public documentation path %s", name)
			continue
		}
		if expected := prettyRoute(name); expected != "" && routes[expected] != name {
			t.Errorf("%s must remain available at %s%s", name, pagesBase, expected)
		}
		for _, fragment := range strings.Fields(fragments) {
			if !doc.anchors[fragment] && (name != "docs/index.md" || !docs[doc.layoutPath()].anchors[fragment]) {
				t.Errorf("missing public fragment %s#%s", name, fragment)
			}
		}
	}

	for _, group := range []struct {
		dir, names string
		githubOnly bool
	}{
		{"docs", "investigate.html", false},
		{"docs/assets", `
			banner-dark.svg banner-light.svg check-lab.png ci.gif coverage-hero.png coverage-hero.svg
			favicon.svg lag-curve-light.svg lag-curve.svg lagsim.py mssp-lab.gif scan-lab.gif scan-lab.mp4
			scan-lab.png sentinel-lab.gif sentinel-lab.mp4 sentinel-lab.png site.css
			elastic-sysmon.cast elastic-sysmon.mp4 elastic-sysmon.png
			opensearch-sysmon.cast opensearch-sysmon.mp4 opensearch-sysmon.png
			sentinel-firewalls.cast sentinel-firewalls.mp4 sentinel-firewalls.png sentinel-recovery.png sentinel-rules.png
			scale-scan.cast scale-scan.mp4 scale-scan.png scale-source.png`, false},
		{"docs/assets", "check-lab.tape scan-lab.tape sentinel-lab.tape", true},
		{"docs/examples", "sample-report.html sample-report.json sample-scan.txt record.py", false},
		{"docs/examples/elastic", "after.json before.json events.json policy.json", false},
		{"docs/examples/opensearch", "after.json before.json events.json policy.json", false},
		{"docs/examples/scale", "scan.cast scan.json", false},
		{"docs/examples/sentinel", "after.json before.json events.json policy.json feed-policy.json report.html", false},
		// The report contract tests also check the schema IDs and repository copies.
		{"docs/schemas", "report-v1.schema.json fleet-report-v1.schema.json", false},
	} {
		for _, name := range strings.Fields(group.names) {
			file := path.Join(group.dir, name)
			info, err := statPublicPath(repo, file)
			if err != nil || !info.Mode().IsRegular() {
				t.Errorf("missing public file %s", file)
			}
			if !group.githubOnly && excludedFromPages(file, config.Exclude) {
				t.Errorf("public file %s is excluded from Pages", file)
			}
		}
	}

	for _, link := range []string{
		pagesOrigin + pagesBase + "/",
		pagesOrigin + pagesBase + "/#elastic-demo",
		pagesOrigin + pagesBase + "/#sentinel-demo",
		pagesOrigin + pagesBase + "/examples/sentinel/report.html#producers-heading",
		githubRepo + "/releases",
	} {
		if !slices.Contains(readme.links, link) {
			t.Errorf("README.md is missing public link %s", link)
		}
	}

	for _, mention := range []struct{ name, url string }{
		{"Detection Engineering Weekly", "https://www.detectionengineering.net/i/208193682/detection-engineering-gem"},
		{"tl;dr sec #341", "https://tldrsec.com/p/tldr-sec-341"},
	} {
		if !readme.hasLinkText(mention.url, mention.name) {
			t.Errorf("README.md is missing the %s link to %s", mention.name, mention.url)
		}
	}

	home := docs["docs/index.md"]
	if !slices.Contains(home.links, githubRepo) && !slices.Contains(docs[home.layoutPath()].links, githubRepo) {
		t.Errorf("docs/index.md is missing the project link to %s", githubRepo)
	}

	for name, doc := range docs {
		for _, link := range doc.links {
			target, fragment, published := localDestination(routes, name, link)
			if target == "" {
				continue
			}
			info, err := statPublicPath(repo, target)
			if err != nil || (published && (info.IsDir() || excludedFromPages(target, config.Exclude))) {
				t.Errorf("%s links to %q, missing %s", name, link, target)
				continue
			}
			if fragment == "" || info.IsDir() {
				continue
			}
			destination, ok := docs[target]
			if ext := path.Ext(target); !ok && (ext == ".md" || ext == ".html") {
				destination, ok = readDocument(read(target)), true
			}
			if ok && !destination.anchors[fragment] && (!published || !docs[destination.layoutPath()].anchors[fragment]) {
				t.Errorf("%s links to %q, missing fragment %s#%s", name, link, target, fragment)
			}
		}
	}
}

type document struct {
	anchors   map[string]bool
	links     []string
	layout    string
	permalink string
	content   string
}

func (d document) layoutPath() string {
	return "docs/_layouts/" + d.layout + ".html"
}

var (
	comment       = regexp.MustCompile(`(?s)<!--.*?-->`)
	heading       = regexp.MustCompile(`^ {0,3}#{1,6}[ \t]+(.+)`)
	headingChars  = regexp.MustCompile(`[^\pL\pN_ -]`)
	inlineCode    = regexp.MustCompile("`[^`]+?`")
	mdDestination = regexp.MustCompile(`\]\([ \t]*(?:<([^>\n]+)>|([^\s<>()]+))`)
	mdReference   = regexp.MustCompile(`^ {0,3}\[[^\]]+\]:[ \t]*(?:<([^>\n]+)>|([^\s<>()]+))`)
	htmlTag       = regexp.MustCompile(`<[A-Za-z][A-Za-z0-9:-]*(?:[^"'<>]|"[^"]*"|'[^']*')*>`)
	htmlAttribute = regexp.MustCompile(`\s+([^\s"'<>/=]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>]+))`)
	htmlLink      = regexp.MustCompile(`(?is)(<a\s(?:[^"'<>]|"[^"]*"|'[^']*')*>)(.*?)</a\s*>`)
	markdownLink  = regexp.MustCompile(`\[([^\]\n]+)\]\([ \t]*(?:<([^>\n]+)>|([^\s<>()]+))(?:[ \t]+(?:"[^"\n]*"|'[^'\n]*'|\([^)\n]*\)))?[ \t]*\)`)
	liquidURL     = regexp.MustCompile(`{{\s*['"](/[^'"]*)['"]\s*\|\s*(?:relative|absolute)_url\s*}}`)
)

// Read the link and anchor forms used in the docs without running Jekyll.
// Fenced examples, commented-out markup, and inline code do not describe
// live navigation.
func readDocument(source string) document {
	d := document{anchors: make(map[string]bool)}
	source = strings.ReplaceAll(source, "\r\n", "\n")
	if rest, ok := strings.CutPrefix(source, "---\n"); ok {
		if frontMatter, body, ok := strings.Cut(rest, "\n---\n"); ok {
			source = body
			d.layout = scalar(frontMatter, "layout")
			d.permalink = scalar(frontMatter, "permalink")
			if image := scalar(frontMatter, "hero_image"); image != "" {
				d.links = append(d.links, pagesBase+image)
			}
		}
	}
	var content strings.Builder
	var fence string
	for _, line := range strings.Split(comment.ReplaceAllString(source, ""), "\n") {
		trimmed := strings.TrimLeft(line, " ")
		if fence != "" {
			if len(line)-len(trimmed) < 4 && strings.HasPrefix(trimmed, fence) && strings.Trim(strings.TrimSpace(trimmed), fence[:1]) == "" {
				fence = ""
			}
			continue
		}
		if len(line)-len(trimmed) < 4 && (strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~")) {
			fence = trimmed[:len(trimmed)-len(strings.TrimLeft(trimmed, trimmed[:1]))]
			continue
		}
		if match := heading.FindStringSubmatch(line); match != nil {
			title := strings.TrimSpace(strings.TrimRight(match[1], " #"))
			title = strings.ToLower(html.UnescapeString(title))
			anchor := strings.ReplaceAll(headingChars.ReplaceAllString(title, ""), " ", "-")
			d.anchors[anchor] = true
		}
		line = liquidURL.ReplaceAllString(inlineCode.ReplaceAllString(line, ""), pagesBase+"$1")
		content.WriteString(line)
		content.WriteByte('\n')
		for _, pattern := range []*regexp.Regexp{mdDestination, mdReference} {
			for _, match := range pattern.FindAllStringSubmatch(line, -1) {
				d.links = append(d.links, match[1]+match[2])
			}
		}
	}
	d.content = content.String()
	for _, tag := range htmlTag.FindAllString(d.content, -1) {
		for _, match := range htmlAttribute.FindAllStringSubmatch(tag, -1) {
			value := match[2] + match[3] + match[4]
			switch strings.ToLower(match[1]) {
			case "id":
				d.anchors[html.UnescapeString(value)] = true
			case "name":
				if i := strings.IndexAny(tag, " \t\n"); i == 2 && strings.EqualFold(tag[:i], "<a") {
					d.anchors[html.UnescapeString(value)] = true
				}
			case "srcset":
				for _, candidate := range strings.Split(value, ",") {
					if fields := strings.Fields(candidate); len(fields) > 0 {
						d.links = append(d.links, fields[0])
					}
				}
			case "href", "src", "poster":
				d.links = append(d.links, value)
			}
		}
	}
	return d
}

func (d document) hasLinkText(destination, name string) bool {
	namePattern := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\b`)
	hasName := func(label string) bool {
		label = html.UnescapeString(htmlTag.ReplaceAllString(label, ""))
		return namePattern.MatchString(strings.Join(strings.Fields(label), " "))
	}
	for _, match := range markdownLink.FindAllStringSubmatch(d.content, -1) {
		if html.UnescapeString(match[2]+match[3]) == destination && hasName(match[1]) {
			return true
		}
	}
	for _, match := range htmlLink.FindAllStringSubmatch(d.content, -1) {
		if !hasName(match[2]) {
			continue
		}
		for _, attr := range htmlAttribute.FindAllStringSubmatch(match[1], -1) {
			if strings.EqualFold(attr[1], "href") && html.UnescapeString(attr[2]+attr[3]+attr[4]) == destination {
				return true
			}
		}
	}
	return false
}

func scalar(source, key string) string {
	for _, line := range strings.Split(source, "\n") {
		if value, ok := strings.CutPrefix(line, key+":"); ok {
			return strings.Trim(strings.TrimSpace(value), `"'`)
		}
	}
	return ""
}

func prettyRoute(name string) string {
	if !strings.HasPrefix(name, "docs/") || path.Ext(name) != ".md" {
		return ""
	}
	relative := strings.TrimPrefix(name, "docs")
	if path.Base(name) == "index.md" || path.Base(name) == "README.md" {
		return strings.TrimSuffix(relative, path.Base(name))
	}
	return strings.TrimSuffix(relative, ".md") + "/"
}

func pagesRoute(relative string) string {
	if strings.HasSuffix(relative, "/index.html") {
		return strings.TrimSuffix(relative, "index.html")
	}
	return relative
}

func excludedFromPages(source string, patterns []string) bool {
	relative, ok := strings.CutPrefix(source, "docs/")
	if !ok {
		return true
	}
	for item := relative; item != "."; item = path.Dir(item) {
		for _, pattern := range patterns {
			if match, _ := path.Match(strings.TrimSuffix(pattern, "/"), item); match {
				return true
			}
		}
	}
	return false
}

// GitHub and Pages match path segments case-sensitively, even when the
// filesystem running this test accepts other spellings.
func statPublicPath(repo fs.FS, name string) (fs.FileInfo, error) {
	if !fs.ValidPath(name) {
		return nil, fs.ErrInvalid
	}
	for item := name; item != "."; item = path.Dir(item) {
		siblings, err := fs.ReadDir(repo, path.Dir(item))
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(siblings, func(entry fs.DirEntry) bool {
			return entry.Name() == path.Base(item)
		}) {
			return nil, fs.ErrNotExist
		}
	}
	return fs.Stat(repo, name)
}

func localDestination(routes map[string]string, source, link string) (target, fragment string, published bool) {
	u, err := url.Parse(html.UnescapeString(link))
	if err != nil {
		return link, "", false
	}
	if strings.Contains(u.Path, "{{") {
		return "", "", false
	}
	if u.Host == "alephnull-sh.github.io" || (u.Host == "" && (u.Path == pagesBase || strings.HasPrefix(u.Path, pagesBase+"/"))) {
		relative, ok := strings.CutPrefix(u.Path, pagesBase)
		if !ok || (relative != "" && !strings.HasPrefix(relative, "/")) {
			return link, u.Fragment, true
		}
		if relative == "" {
			relative = "/"
		}
		route := pagesRoute(relative)
		if target := routes[route]; target != "" {
			return target, u.Fragment, true
		}
		if target := routes[route+"/"]; target != "" {
			return target, u.Fragment, true
		}
		if path.Clean(relative) != relative || path.Ext(relative) == ".md" || strings.HasPrefix(relative, "/_") {
			return link, u.Fragment, true
		}
		return path.Join("docs", relative), u.Fragment, true
	}
	if u.Host == "github.com" {
		for _, repo := range []string{"/alephnull-sh/deadair/", "/Big-Comfy/deadair/"} {
			if strings.TrimSuffix(u.Path, "/") == strings.TrimSuffix(repo, "/") && u.Fragment != "" {
				return "README.md", u.Fragment, false
			}
			for _, kind := range []string{"blob/main/", "tree/main/"} {
				if target, ok := strings.CutPrefix(u.Path, repo+kind); ok {
					return target, u.Fragment, false
				}
			}
			if workflow, ok := strings.CutPrefix(u.Path, repo+"actions/workflows/"); ok {
				return path.Join(".github/workflows", strings.TrimSuffix(workflow, "/badge.svg")), u.Fragment, false
			}
		}
	}
	if u.Host != "" || u.Scheme != "" {
		return "", "", false
	}
	if u.Path == "" {
		// A same-page fragment can also be supplied by the page's layout.
		return source, u.Fragment, prettyRoute(source) != ""
	}
	if strings.HasPrefix(u.Path, "/") {
		return strings.TrimPrefix(u.Path, "/"), u.Fragment, false
	}
	return path.Join(path.Dir(source), u.Path), u.Fragment, false
}

// Jekyll evaluates Liquid even inside Markdown code fences. A bare GitHub
// Actions expression becomes a single dollar sign in the published example.
func TestActionsExpressionsSurvivePages(t *testing.T) {
	t.Parallel()
	guide, err := os.ReadFile("../../docs/usage.md")
	if err != nil {
		t.Fatal(err)
	}
	outsideRaw := regexp.MustCompile(`(?s){% raw %}.*?{% endraw %}`).ReplaceAllString(string(guide), "")
	if strings.Contains(outsideRaw, "${{") {
		t.Error("wrap GitHub Actions examples in raw tags for GitHub Pages")
	}
}

func TestLocalDestination(t *testing.T) {
	t.Parallel()
	routes := map[string]string{"/": "docs/index.md", "/usage/": "docs/usage.md"}
	for _, tc := range []struct {
		link, target, fragment string
		published              bool
	}{
		{pagesOrigin + pagesBase + "?utm_source=tldrsec.com", "docs/index.md", "", true},
		{pagesBase + "/index.html#elastic-demo", "docs/index.md", "elastic-demo", true},
		{pagesBase + "/usage#read-the-findings", "docs/usage.md", "read-the-findings", true},
		{pagesBase + "/usage/index.html#read-the-findings", "docs/usage.md", "read-the-findings", true},
		{pagesBase + "/examples/sample-report.html", "docs/examples/sample-report.html", "", true},
		{pagesOrigin + "/usage/", pagesOrigin + "/usage/", "", true},
		{pagesBase + "/assets/scan-lab.mp4/", pagesBase + "/assets/scan-lab.mp4/", "", true},
		{githubRepo + "/blob/main/docs/usage.md#first%2Dscan", "docs/usage.md", "first-scan", false},
		{"https://github.com/Big-Comfy/deadair/blob/main/docs/assets/lagsim.py", "docs/assets/lagsim.py", "", false},
		{githubRepo + "/actions/workflows/ci.yml/badge.svg", ".github/workflows/ci.yml", "", false},
		{githubRepo + "/releases", "", "", false},
		{githubRepo + "#quick-start", "README.md", "quick-start", false},
		{"docs/usage.md#first-scan", "docs/usage.md", "first-scan", false},
	} {
		t.Run(tc.link, func(t *testing.T) {
			target, fragment, published := localDestination(routes, "README.md", tc.link)
			if target != tc.target || fragment != tc.fragment || published != tc.published {
				t.Errorf("got (%q, %q, %v), want (%q, %q, %v)", target, fragment, published, tc.target, tc.fragment, tc.published)
			}
		})
	}
}

func TestReadDocument(t *testing.T) {
	t.Parallel()
	doc := readDocument(`
## CI, fleets, and monitoring

<a
  name=old-fragment></a>
<figure data-caption='id="not-an-anchor"' id=elastic-demo>
  <video poster="{{ '/assets/scan-lab.png' | relative_url }}">
    <source src="{{ '/assets/scan-lab.mp4' | absolute_url }}">
  </video>
</figure>
<a href="https://example.test/issue">Featured in <em>Journal #341</em></a>
[Weekly digest](https://example.test/digest)

<!-- <a id="comment-anchor" href="missing.html"> -->
~~~~html
<a id="example-anchor" href="missing.html">
~~~~
`)
	for _, anchor := range []string{"ci-fleets-and-monitoring", "old-fragment", "elastic-demo"} {
		if !doc.anchors[anchor] {
			t.Errorf("missing anchor %q", anchor)
		}
	}
	for _, anchor := range []string{"not-an-anchor", "comment-anchor", "example-anchor"} {
		if doc.anchors[anchor] {
			t.Errorf("unexpected anchor %q", anchor)
		}
	}
	for _, link := range []string{pagesBase + "/assets/scan-lab.png", pagesBase + "/assets/scan-lab.mp4"} {
		if !slices.Contains(doc.links, link) {
			t.Errorf("missing link %q", link)
		}
	}
	if slices.Contains(doc.links, "missing.html") {
		t.Error("collected a link from a comment or fenced example")
	}
	if !doc.hasLinkText("https://example.test/issue", "Journal #341") ||
		!doc.hasLinkText("https://example.test/digest", "Weekly digest") ||
		doc.hasLinkText("https://example.test/issue", "Weekly digest") {
		t.Error("link text must match the destination")
	}
}
