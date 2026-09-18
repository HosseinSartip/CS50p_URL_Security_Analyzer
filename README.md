# URL Security Analyzer

#### Video Demo: <UPLOAD YOUR 3-MINUTE YOUTUBE URL HERE>

#### Description:

URL Security Analyzer is a command-line Python application that parses and analyzes an absolute web URL without connecting to the destination. The goal of the project is educational: to demonstrate how Python can be used to parse URLs, classify hosts, inspect query parameters, detect selected encoding patterns, and produce a security-focused report.

The program accepts HTTP, HTTPS, WS, and WSS URLs. For each URL, it separates the scheme, hostname, port, username, password, path, query string, and fragment. It then performs additional passive checks on the hostname and query parameters. For example, it can identify localhost, loopback/private IP addresses, punycode labels, embedded credentials, non-default ports, and parameter names commonly seen in redirects, callback URLs, resource locations, or file paths.

The analyzer also reports a small set of percent-encoded patterns such as encoded NUL, line-feed, carriage-return, angle-bracket, quote, and percent characters. These patterns are deliberately treated as review signals rather than vulnerabilities. Encoding is context-dependent, and the presence of an encoded character does not prove that a target is exploitable.

A core design decision was to make the application completely passive. The program does not perform DNS lookups, HTTP requests, crawling, port scanning, payload delivery, or exploitation. This keeps the project focused on URL parsing and deterministic analysis while making it safe to run against arbitrary strings and examples. It also makes the functions easy to test because their outputs do not depend on the network or a remote server.

The project is organized into four main files:

- `project.py` contains the application logic and command-line interface.
- `test_project.py` contains automated tests for the custom functions.
- `README.md` documents the purpose, design, usage, and limitations of the project.
- `requirements.txt` documents external dependencies. This project intentionally uses only Python's standard library, so there are no third-party packages to install.

The main analysis is divided into small functions. `validate_and_parse_url()` checks that the input is an absolute supported web URL and uses `urllib.parse` to parse it. `classify_hostname()` uses the `ipaddress` module to distinguish domains, IPv4, IPv6, and local/private address categories without making network requests. `analyze_query_parameters()` parses query parameters and flags names or values that deserve manual review. `find_encoding_patterns()` searches for selected percent-encoded sequences. `analyze_url()` combines those results into one structured report, and `format_report()` turns the structured result into a readable terminal report.

Example usage:

```bash
python project.py "https://example.com/login?next=%2Fdashboard"
```

For machine-readable output:

```bash
python project.py "https://example.com/login?next=%2Fdashboard" --json
```

To run the test suite:

```bash
pytest
```

The tests cover valid and invalid URLs, host classification, query analysis, credential detection, private/loopback addresses, fragments, and report generation.

A major limitation is that URL analysis alone cannot prove security properties. For example, a parameter named `redirect` does not prove an open redirect exists; a private IP does not automatically indicate a vulnerability; a punycode label does not mean a domain is malicious; and using HTTPS does not guarantee that an application is secure. A real assessment requires application context and often additional evidence such as HTTP responses, server configuration, authentication behavior, and application code.

For the CS50P final project, this application demonstrates input validation, decomposition into reusable functions, exception handling, standard-library usage, CLI design, structured data, JSON output, documentation, and automated testing with `pytest`.
