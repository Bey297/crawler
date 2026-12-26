package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// HTML attribute extractor
var attrRe = regexp.MustCompile(
	`(?i)\b(?:href|src|action)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>]+))`,
)

// Extensions to skip
var skipExt = map[string]bool{
	".jpg": true, ".jpeg": true, ".png": true,
	".gif": true, ".bmp": true, ".svg": true,
	".webp": true, ".ico": true, ".tif": true,
	".tiff": true,

	".js": true, ".mjs": true, ".css": true,
	".map": true,

	".woff": true, ".woff2": true, ".ttf": true,
	".eot": true, ".otf": true,

	".pdf": true, ".zip": true, ".rar": true,
	".7z": true, ".tar": true, ".gz": true,

	".mp3": true, ".mp4": true, ".avi": true,
	".mov": true, ".webm": true, ".mkv": true,

	".doc": true, ".docx": true, ".xls": true,
	".xlsx": true, ".ppt": true, ".pptx": true,
}

// SQLi candidate parameter names
var sqliParamNames = []string{
	"id", "pid", "cid", "uid", "item", "product",
	"cat", "category", "page", "order", "sort",
	"filter", "type", "year", "month", "limit", "offset",
}

// XSS candidate parameter names
var xssParamNames = []string{
	"q", "query", "search", "s", "name", "user",
	"username", "email", "msg", "message", "text",
	"input", "value", "title", "comment", "body",
	"html", "lang", "ref", "url", "redirect",
	"next", "callback", "tag", "keyword", "k",
}

// BAC / IDOR candidate parameter names
var bacParamNames = []string{
	"id", "uid", "user_id", "userid", "account", "account_id",
	"order_id", "invoice", "doc", "doc_id", "file_id", "profile",
	"role", "org", "tenant", "project_id",
}

// SSRF candidate parameter names
var ssrfParamNames = []string{
	"url", "uri", "link", "src", "dest", "destination",
	"redirect", "redirect_uri", "next", "callback", "return_url",
	"fetch", "proxy", "host", "domain", "endpoint", "webhook",
	"feed", "target", "image_url", "avatar",
}

type CrawlItem struct {
	URL   string
	Depth int
}

type Crawler struct {
	maxDepth int
	workers  int
	timeout  time.Duration
	sameHost bool
	mode     string // "", "all", "sqli", "xss", "bac", "ssrf"
	stream   bool   // print URLs immediately as discovered

	sqliSet  map[string]bool
	xssSet   map[string]bool
	bacSet   map[string]bool
	ssrfSet  map[string]bool
	baseHost string

	client *http.Client

	mu      sync.Mutex
	outMu   sync.Mutex
	visited map[string]bool
	found   map[string]bool
}

func NewCrawler(
	maxDepth int,
	workers int,
	timeoutSec int,
	sameHost bool,
	mode string,
	stream bool,
) *Crawler {
	if maxDepth < 0 {
		maxDepth = 0
	}

	if workers < 1 {
		workers = 1
	}

	if workers > 100 {
		workers = 100
	}

	if timeoutSec < 1 {
		timeoutSec = 10
	}

	if timeoutSec > 120 {
		timeoutSec = 120
	}

	timeout := time.Duration(timeoutSec) * time.Second

	c := &Crawler{
		maxDepth: maxDepth,
		workers:  workers,
		timeout:  timeout,
		sameHost: sameHost,
		mode:     strings.ToLower(strings.TrimSpace(mode)),
		stream:   stream,

		sqliSet: make(map[string]bool),
		xssSet:  make(map[string]bool),
		bacSet:  make(map[string]bool),
		ssrfSet: make(map[string]bool),
		visited: make(map[string]bool),
		found:   make(map[string]bool),
	}

	for _, p := range sqliParamNames {
		c.sqliSet[strings.ToLower(p)] = true
	}

	for _, p := range xssParamNames {
		c.xssSet[strings.ToLower(p)] = true
	}

	for _, p := range bacParamNames {
		c.bacSet[strings.ToLower(p)] = true
	}

	for _, p := range ssrfParamNames {
		c.ssrfSet[strings.ToLower(p)] = true
	}

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: workers,
		IdleConnTimeout:     30 * time.Second,
	}

	c.client = &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(
			req *http.Request,
			via []*http.Request,
		) error {
			if len(via) >= 10 {
				return fmt.Errorf("too many redirects")
			}

			if c.sameHost && c.baseHost != "" {
				if !strings.EqualFold(
					req.URL.Hostname(),
					c.baseHost,
				) {
					return fmt.Errorf(
						"redirect outside base host",
					)
				}
			}

			return nil
		},
	}

	return c
}

// Normalize URL without re-encoding or reordering query parameters
func normalizeURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}

	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("unsupported scheme")
	}

	if u.Hostname() == "" {
		return "", fmt.Errorf("missing hostname")
	}

	u.Fragment = ""
	return u.String(), nil
}

// Check whether URL is allowed
func (c *Crawler) allowedURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}

	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}

	if u.Hostname() == "" {
		return false
	}

	if c.sameHost && c.baseHost != "" &&
		!strings.EqualFold(u.Hostname(), c.baseHost) {
		return false
	}

	if skipExt[strings.ToLower(path.Ext(u.Path))] {
		return false
	}

	return true
}

// Mark URL as visited
func (c *Crawler) tryVisit(raw string) bool {
	norm, err := normalizeURL(raw)
	if err != nil {
		return false
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.visited[norm] {
		return false
	}

	c.visited[norm] = true
	return true
}

// Add URL to results and print immediately without duplicates when streaming is active
func (c *Crawler) addFound(raw string) {
	c.mu.Lock()
	if c.found[raw] {
		c.mu.Unlock()
		return
	}
	c.found[raw] = true
	c.mu.Unlock()

	if c.stream {
		c.outMu.Lock()
		fmt.Println(raw)
		c.outMu.Unlock()
	}
}

// Get results safely
func (c *Crawler) Results() []string {
	c.mu.Lock()
	defer c.mu.Unlock()

	results := make([]string, 0, len(c.found))
	for u := range c.found {
		results = append(results, u)
	}

	sort.Strings(results)
	return results
}

// Check whether URL matches the selected mode:
// - "" (empty): all crawled URLs
// - "all": any URL with query parameters
// - "sqli": URLs with SQLi candidate query parameters
// - "xss": URLs with XSS candidate query parameters
// - "bac": URLs with BAC/IDOR candidate query parameters
// - "ssrf": URLs with SSRF candidate query parameters
func (c *Crawler) matchesMode(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}

	if c.mode == "" {
		return true
	}

	params := u.Query()
	if len(params) == 0 {
		return false
	}

	switch c.mode {
	case "all":
		return true
	case "sqli":
		for p := range params {
			if c.sqliSet[strings.ToLower(p)] {
				return true
			}
		}
		return false
	case "xss":
		for p := range params {
			if c.xssSet[strings.ToLower(p)] {
				return true
			}
		}
		return false
	case "bac":
		for p := range params {
			if c.bacSet[strings.ToLower(p)] {
				return true
			}
		}
		return false
	case "ssrf":
		for p := range params {
			if c.ssrfSet[strings.ToLower(p)] {
				return true
			}
		}
		return false
	default:
		return true
	}
}

func prepareTargetURL(raw string) (string, *url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil, fmt.Errorf("empty URL")
	}

	if !strings.Contains(trimmed, "://") {
		trimmed = "https://" + trimmed
	}

	parsedURL, err := url.Parse(trimmed)
	if err != nil {
		return "", nil, err
	}

	if parsedURL.Hostname() == "" ||
		(parsedURL.Scheme != "http" && parsedURL.Scheme != "https") {
		return "", nil, fmt.Errorf("invalid target URL")
	}

	norm, err := normalizeURL(trimmed)
	if err != nil {
		return "", nil, err
	}

	return norm, parsedURL, nil
}

// Crawl a single start URL with context cancellation support
func (c *Crawler) Crawl(ctx context.Context, startURL string) {
	if ctx.Err() != nil {
		return
	}

	normStart, parsedURL, err := prepareTargetURL(startURL)
	if err != nil {
		return
	}

	c.baseHost = strings.ToLower(parsedURL.Hostname())

	if !c.allowedURL(normStart) {
		return
	}

	if !c.tryVisit(normStart) {
		return
	}

	if c.matchesMode(normStart) {
		c.addFound(normStart)
	}

	current := []CrawlItem{
		{
			URL:   normStart,
			Depth: 0,
		},
	}

	for len(current) > 0 {
		if ctx.Err() != nil {
			return
		}

		var next []CrawlItem
		var nextMu sync.Mutex

		urlCh := make(chan CrawlItem, len(current))
		for _, item := range current {
			urlCh <- item
		}
		close(urlCh)

		var wg sync.WaitGroup

		workerCount := c.workers
		if workerCount > len(current) {
			workerCount = len(current)
		}

		for i := 0; i < workerCount; i++ {
			wg.Add(1)

			go func() {
				defer wg.Done()

				for item := range urlCh {
					if ctx.Err() != nil {
						return
					}

					links := c.fetchAndExtract(ctx, item.URL)

					if item.Depth >= c.maxDepth {
						continue
					}

					for _, link := range links {
						if ctx.Err() != nil {
							return
						}

						normLink, err := normalizeURL(link)
						if err != nil {
							continue
						}

						if !c.allowedURL(normLink) {
							continue
						}

						if !c.tryVisit(normLink) {
							continue
						}

						if c.matchesMode(normLink) {
							c.addFound(normLink)
						}

						nextMu.Lock()
						next = append(next, CrawlItem{
							URL:   normLink,
							Depth: item.Depth + 1,
						})
						nextMu.Unlock()
					}
				}
			}()
		}

		wg.Wait()
		current = next
	}
}

// Fetch page and extract links
func (c *Crawler) fetchAndExtract(ctx context.Context, rawURL string) []string {
	if ctx.Err() != nil {
		return nil
	}

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		rawURL,
		nil,
	)
	if err != nil {
		return nil
	}

	req.Header.Set(
		"User-Agent",
		"Mozilla/5.0 (Linux; Android 11) AppleWebKit/537.36 Chrome/120.0.0.0 Mobile Safari/537.36",
	)
	req.Header.Set(
		"Accept",
		"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
	)
	req.Header.Set("Accept-Encoding", "identity")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return nil
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if ct != "" &&
		!strings.Contains(ct, "html") &&
		!strings.Contains(ct, "xml") {
		return nil
	}

	finalURL, err := normalizeURL(resp.Request.URL.String())
	if err != nil || !c.allowedURL(finalURL) {
		return nil
	}

	if c.matchesMode(finalURL) {
		c.addFound(finalURL)
	}

	body, err := io.ReadAll(
		io.LimitReader(resp.Body, 5<<20),
	)
	if err != nil {
		return nil
	}

	return extractLinks(finalURL, string(body), c)
}

// Extract HTML links
func extractLinks(
	baseURL string,
	body string,
	c *Crawler,
) []string {
	base, err := url.Parse(baseURL)
	if err != nil {
		return nil
	}

	seen := make(map[string]bool)
	var links []string

	matches := attrRe.FindAllStringSubmatch(body, -1)

	for _, m := range matches {
		var raw string

		switch {
		case m[1] != "":
			raw = m[1]
		case m[2] != "":
			raw = m[2]
		case m[3] != "":
			raw = m[3]
		default:
			continue
		}

		raw = strings.TrimSpace(html.UnescapeString(raw))
		if raw == "" {
			continue
		}

		low := strings.ToLower(raw)
		if strings.HasPrefix(low, "#") ||
			strings.HasPrefix(low, "javascript:") ||
			strings.HasPrefix(low, "mailto:") ||
			strings.HasPrefix(low, "tel:") ||
			strings.HasPrefix(low, "data:") ||
			strings.HasPrefix(low, "ftp:") ||
			strings.HasPrefix(low, "file:") {
			continue
		}

		parsed, err := url.Parse(raw)
		if err != nil {
			continue
		}

		resolved := base.ResolveReference(parsed)
		resolved.Fragment = ""

		finalURL, err := normalizeURL(resolved.String())
		if err != nil {
			continue
		}

		if !c.allowedURL(finalURL) {
			continue
		}

		if seen[finalURL] {
			continue
		}

		seen[finalURL] = true
		links = append(links, finalURL)
	}

	return links
}

// Read URLs from a text file (one URL per line; ignores empty lines and # comments)
func loadURLList(filename string) ([]string, error) {
	f, err := os.Open(filename)
	if err != nil {
		return nil, fmt.Errorf("cannot open list file: %w", err)
	}
	defer f.Close()

	var urls []string
	seen := make(map[string]bool)

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if !seen[line] {
			seen[line] = true
			urls = append(urls, line)
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error reading list file: %w", err)
	}

	return urls, nil
}

// Save results to file
// Does not create directories.
func saveResults(filename string, results []string) error {
	if filename == "" {
		return nil
	}

	content := strings.Join(results, "\n")
	if len(results) > 0 {
		content += "\n"
	}

	if err := os.WriteFile(
		filename,
		[]byte(content),
		0644,
	); err != nil {
		return fmt.Errorf("cannot write output: %w", err)
	}

	return nil
}

func figlet() {
	pathBin, err := exec.LookPath("figlet")
	if err != nil {
		fmt.Fprintln(os.Stderr, "Crawler")
		return
	}

	cmd := exec.Command(pathBin, "-f", "slant", "Crawler")
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	_ = cmd.Run()
}

func main() {
	var (
		depth      int
		workers    int
		timeout    int
		strictHost bool
		mode       string
		output     string
		targetURL  string
		listFile   string
	)

	flag.IntVar(&depth, "d", 3, "Crawl depth")
	flag.IntVar(&depth, "depth", 3, "Crawl depth")

	flag.IntVar(&workers, "w", 20, "Number of workers")
	flag.IntVar(&workers, "workers", 20, "Number of workers")

	flag.IntVar(&timeout, "t", 10, "Request timeout")
	flag.IntVar(&timeout, "timeout", 10, "Request timeout")

	flag.BoolVar(
		&strictHost,
		"strict-host",
		false,
		"Only follow links on the initial base hostname",
	)

	flag.StringVar(
		&mode,
		"m",
		"",
		"Filter mode: sqli, xss, bac, ssrf, all (default empty = all crawled URLs)",
	)
	flag.StringVar(
		&mode,
		"mode",
		"",
		"Filter mode: sqli, xss, bac, ssrf, all (default empty = all crawled URLs)",
	)

	flag.StringVar(&targetURL, "u", "", "Target URL")
	flag.StringVar(&targetURL, "url", "", "Target URL")

	flag.StringVar(&listFile, "l", "", "File containing list of URLs (.txt)")
	flag.StringVar(&listFile, "list", "", "File containing list of URLs (.txt)")

	flag.StringVar(&output, "o", "", "Save results to file")
	flag.StringVar(&output, "output", "", "Save results to file")

	flag.Usage = func() {
		figlet()
		fmt.Println("\tBey Project")
		fmt.Fprintf(os.Stderr, `Usage:
 %s -u https://example.com
Options:
  -u, --url          Target URL
  -l, --list         File containing list of URLs
  -o, --output       Save results to file
  -d, --depth        Crawl depth (default 3)
  -w, --workers      Concurrent workers (default 20)
  -t, --timeout      Request timeout (default 10)
  -m, --mode         Filter mode: sqli, xss, bac, ssrf, all
  --strict-host      Only follow links on initial base hostname (default false)
  -h, --help         Show help
`, os.Args[0])
	}

	flag.Parse()

	normMode := strings.ToLower(strings.TrimSpace(mode))
	if normMode != "" &&
		normMode != "sqli" &&
		normMode != "xss" &&
		normMode != "bac" &&
		normMode != "ssrf" &&
		normMode != "all" {
		os.Exit(1)
	}

	var targets []string

	if targetURL != "" {
		targets = append(targets, targetURL)
	}

	if listFile != "" {
		fileURLs, err := loadURLList(listFile)
		if err != nil {
			os.Exit(1)
		}
		targets = append(targets, fileURLs...)
	}

	if len(targets) == 0 && flag.NArg() > 0 {
		targets = append(targets, flag.Arg(0))
	}

	if len(targets) == 0 {
		flag.Usage()
		os.Exit(1)
	}

	if depth < 0 {
		os.Exit(1)
	}

	c := NewCrawler(
		depth,
		workers,
		timeout,
		strictHost,
		normMode,
		true,
	)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	for _, t := range targets {
		if ctx.Err() != nil {
			break
		}
		c.Crawl(ctx, t)
	}

	results := c.Results()

	if output != "" {
		if err := saveResults(output, results); err != nil {
			os.Exit(1)
		}
	}
}
