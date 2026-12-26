## crawler

A fast, concurrent web crawler written in Go. Designed to discover URLs, extract links from HTML pages, and filter URLs based on potential SQL Injection, XSS, BAC/IDOR, and SSRF parameter names.

## Features

- Fast Crawling — Concurrent crawling using multiple workers.
- URL Extraction — Extracts "href", "src", and "action" attributes from HTML.
- Depth Control — Set the maximum crawling depth.
- URL Filtering — Filter URLs by potential vulnerability-related parameters.
- Multiple Targets — Scan a single URL or load multiple URLs from a text file.
- Strict Host — Restrict crawling to the initial hostname.
- Duplicate Detection — Prevents duplicate URLs from being processed.
- Live Output — Displays discovered URLs immediately.
- Output File — Save discovered URLs to a text file.
- Context Cancellation — Supports Ctrl+C interruption.
- Redirect Handling — Limits redirects and optionally restricts redirect hosts.

## Installation

Requirements

- Go 1.20 or newer.
- Git (optional).

Install using Go
bash'''
go install https://github.com/Bey297/crawler.git/@latest
'''
Build directly from GitHub

go build github.com/USERNAME/REPOSITORY

To build an executable with a custom name:

go build -o bey-crawler github.com/USERNAME/REPOSITORY

Run

crawler --help

Usage

crawler [options]

Basic Usage

Crawl a single target:

crawler -u https://example.com

You can also use:

crawler --url https://example.com

Load Multiple Targets

Create a text file containing URLs:

targets.txt

https://example.com
https://testphp.vulnweb.com
https://demo.testfire.net

Run:

crawler -l targets.txt

Or:

crawler --list targets.txt

You can also combine a single target with a URL list:

crawler -u https://example.com -l targets.txt

Crawl Depth

Control how deep the crawler follows discovered links.

crawler -u https://example.com -d 3

Default: "3"

Equivalent long option:

crawler -u https://example.com --depth 5

Workers

Set the number of concurrent workers.

crawler -u https://example.com -w 20

Default: "20"

Example with 50 workers:

crawler -u https://example.com --workers 50

Maximum: "100"

Request Timeout

Set the HTTP request timeout in seconds.

crawler -u https://example.com -t 15

Default: "10" seconds.

Maximum: "120" seconds.

Strict Host

Restrict crawling to the initial target hostname.

crawler -u https://example.com --strict-host

By default, the crawler can follow links to other hostnames.

Output File

Save discovered URLs to a text file.

crawler -u https://example.com -o results.txt

Long option:

crawler -u https://example.com --output results.txt

The output file contains one URL per line.

The crawler does not automatically create directories.

Filtering Modes

BEBEY Crawler supports several URL filtering modes.

1. All URLs

Find URLs containing query parameters.

crawler -u https://example.com -m all

2. SQL Injection (SQLi)

Find URLs containing potential SQLi-related parameter names.

crawler -u https://example.com -m sqli

Examples of candidate parameters:

?id=
?pid=
?uid=
?product=
?category=
?page=
?order=
?sort=

3. Cross-Site Scripting (XSS)

Find URLs containing potential XSS-related parameter names.

crawler -u https://example.com -m xss

Examples:

?q=
?search=
?name=
?message=
?comment=
?html=
?redirect=
?callback=

4. Broken Access Control (BAC / IDOR)

Find URLs containing potential BAC/IDOR-related parameter names.

crawler -u https://example.com -m bac

Examples:

?id=
?user_id=
?account_id=
?order_id=
?invoice=
?file_id=
?profile=

5. Server-Side Request Forgery (SSRF)

Find URLs containing potential SSRF-related parameter names.

crawler -u https://example.com -m ssrf

Examples:

?url=
?uri=
?redirect=
?callback=
?fetch=
?proxy=
?webhook=
?image_url=

Important: These modes only identify candidate URLs based on parameter names. They do not perform vulnerability testing or confirm that a vulnerability exists.

Advanced Examples

SQLi URLs with Output

crawler -u https://example.com -m sqli -o sqli.txt

XSS URLs with Custom Workers

bey-crawler -u https://example.com -m xss -w 30 -d 5

SSRF with Strict Host

crawler -u https://example.com -m ssrf --strict-host

Multiple Targets with Custom Configuration

crawler -l targets.txt -w 30 -d 4 -t 15 -o results.txt

Combine Multiple Options

crawler -u https://example.com \
    -d 5 \
    -w 30 \
    -t 15 \
    -m all \
    --strict-host \
    -o results.txt

Command Options

Option| Description| Default
"-u, --url"| Target URL| -
"-l, --list"| Load URLs from a text file| -
"-o, --output"| Save results to a file| -
"-d, --depth"| Maximum crawl depth| "3"
"-w, --workers"| Number of concurrent workers| "20"
"-t, --timeout"| HTTP request timeout (seconds)| "10"
"-m, --mode"| URL filtering mode| Empty
"--strict-host"| Restrict crawling to initial hostname| "false"
"-h, --help"| Display help information| -

Output Example

https://example.com/
https://example.com/products?id=1
https://example.com/search?q=test
https://example.com/user?id=10
https://example.com/page?url=https://example.org

How It Works

1. Accepts a target URL or a list of URLs.
2. Sends HTTP GET requests to the target.
3. Reads HTML responses.
4. Extracts URLs from "href", "src", and "action" attributes.
5. Resolves relative URLs into absolute URLs.
6. Filters unsupported file extensions.
7. Checks for duplicate URLs.
8. Follows discovered links according to the configured crawl depth.
9. Applies the selected URL filtering mode.
10. Displays discovered URLs and optionally saves them to a file.

Limitations

- Only extracts "href", "src", and "action" HTML attributes.
- Does not execute JavaScript.
- Does not render webpages in a browser.
- Does not test SQL Injection, XSS, IDOR, or SSRF vulnerabilities.
- Some dynamically generated URLs may not be discovered.
- URLs behind authentication may require additional support.
- Some websites may block automated HTTP requests.

Disclaimer

This tool is intended for educational purposes, authorized security testing, and web reconnaissance.

Only use crawler against websites you own or have explicit permission to test.

The developer is not responsible for misuse or unauthorized activity.

---

Developed by BEBEY

Written in Go.
