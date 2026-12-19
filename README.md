# URL Security Analyzer

A **passive** command-line tool that parses a web URL and produces a security-focused report — without ever connecting to the target.
Built as the final project for **Harvard's CS50P: Introduction to Programming with Python**.

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen)
![Tests](https://github.com/HosseinSartip/CS50p_URL_Security_Analyzer/actions/workflows/tests.yml/badge.svg)
![License](https://img.shields.io/badge/license-MIT-green)

## Features

- Validates absolute `http`, `https`, `ws` and `wss` URLs and splits them into scheme, host, port, user-info, path, query and fragment.
- Classifies the host with `ipaddress`: domain, IPv4/IPv6, private, loopback, link-local, multicast, `localhost`, punycode (IDN) and trailing-dot names.
- Flags credentials embedded in the URL (`user:pass@host`) and non-default ports.
- Reviews query parameters: names often tied to redirects, callbacks, file paths or commands (`redirect`, `next`, `url`, `file`, `cmd`…) and values starting with `javascript:`, `data:` or `vbscript:`.
- Detects selected percent-encodings (`%00`, `%0D%0A`, `%3C`, `%22`, `%25`…), including possible double encoding.
- Human-readable report or `--json` output for scripting.
- **Fully passive:** no DNS lookups, HTTP requests, scanning or payloads. Safe to run on any string.

## Quick start

```bash
git clone https://github.com/HosseinSartip/CS50p_URL_Security_Analyzer.git
cd CS50p_URL_Security_Analyzer
python project.py "https://example.com/login?next=%2Fdashboard"
```

No packages to install — the analyzer uses only Python's standard library (3.10+).

### JSON output

```bash
python project.py "https://127.0.0.1:8443/admin?file=config.ini#debug" --json
```

## Example

```text
$ python project.py "http://alice:secret@example.com:8080/admin?redirect=https%3A%2F%2Fevil.example"
...
5. SECURITY OBSERVATIONS
--------------------------------------------------------------------
[WARN] HTTP is not encrypted like HTTPS/WSS; confidentiality and integrity depend on the surrounding environment.
[WARN] The URL contains user-info credentials. URLs with credentials can leak through browser history, logs, referrers, screenshots, or copied text.
[INFO] Non-default port detected: 8080. This is not inherently insecure.
[INFO] Query string contains 1 parameter(s).
[WARN] Potentially security-relevant parameter name(s): redirect. This is only a review signal, not proof of a vulnerability.
```

More inputs to try are in [`sample_urls.txt`](sample_urls.txt).

## How it works

| Function | Role |
|---|---|
| `validate_and_parse_url()` | Checks scheme, host and port; parses with `urllib.parse.urlsplit` |
| `classify_hostname()` | Domain / IP / local-name classification via `ipaddress` |
| `analyze_query_parameters()` | Flags sensitive parameter names and script/data-scheme values |
| `find_encoding_patterns()` | Finds selected percent-encoded byte sequences |
| `analyze_url()` | Combines everything into one structured report (`dict`) |
| `format_report()` | Renders the report for the terminal |

## Project structure

```text
├── project.py            # CLI and analysis logic
├── test_project.py       # pytest suite
├── sample_urls.txt       # example inputs
├── requirements.txt      # runtime deps (none — stdlib only)
├── requirements-dev.txt  # pytest
└── .github/workflows/    # CI: tests on Python 3.10–3.13
```

## Running the tests

```bash
pip install -r requirements-dev.txt
pytest -q
```

The suite covers valid and invalid URLs, host classification (IPv4, IPv6, private, loopback, punycode), query analysis, credential detection, encoding patterns, fragments and report rendering.

## Limitations

URL analysis alone cannot prove a vulnerability. A `redirect` parameter does not prove an open redirect, a private IP is often normal, a punycode domain is not automatically malicious, and HTTPS does not make an application secure. Treat every finding as a signal for manual, context-aware review.

## CS50P

This project demonstrates input validation, decomposition into testable functions, exception handling, standard-library usage, CLI design with `argparse`, structured JSON output and automated testing with `pytest`.

## License

[MIT](LICENSE) © 2026 Hossein Sartip
