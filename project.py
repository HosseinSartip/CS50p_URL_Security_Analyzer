"""
CS50P Final Project: URL Security Analyzer

A passive URL analysis tool that parses a web URL and reports:
- URL components
- hostname/IP classification
- explicit credentials in the authority section
- port information
- potentially security-relevant query parameters
- selected percent-encoding patterns
- observations about the URL's security posture

This program does NOT send requests to the target URL. It is a parser/analyzer,
not a vulnerability scanner.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from urllib.parse import ParseResult, parse_qsl, urlsplit


WEB_SCHEMES = {"http", "https", "ws", "wss"}

SENSITIVE_PARAMETER_NAMES = {
    "callback",
    "cmd",
    "command",
    "destination",
    "dest",
    "exec",
    "file",
    "filepath",
    "next",
    "path",
    "redirect",
    "redirect_uri",
    "return",
    "return_to",
    "returnurl",
    "target",
    "to",
    "uri",
    "url",
}

ENCODING_PATTERNS = {
    "%00": "NUL byte encoding",
    "%0a": "line-feed encoding",
    "%0d": "carriage-return encoding",
    "%09": "horizontal-tab encoding",
    "%3c": "less-than sign encoding",
    "%3e": "greater-than sign encoding",
    "%22": "double-quote encoding",
    "%27": "single-quote encoding",
    "%25": "percent-sign encoding (possible double encoding)",
}


def validate_and_parse_url(url: str) -> ParseResult:
    """Validate and parse an absolute HTTP(S)/WS(S) URL.

    Raises:
        ValueError: if the input is not a supported absolute web URL.
    """
    if not isinstance(url, str):
        raise ValueError("URL must be a string.")

    candidate = url.strip()
    if not candidate:
        raise ValueError("URL cannot be empty.")

    parsed = urlsplit(candidate)

    if not parsed.scheme:
        raise ValueError(
            "URL must include a scheme, for example https://example.com."
        )

    if parsed.scheme.lower() not in WEB_SCHEMES:
        raise ValueError(
            f"Unsupported scheme '{parsed.scheme}'. "
            f"Supported schemes: {', '.join(sorted(WEB_SCHEMES))}."
        )

    if not parsed.netloc:
        raise ValueError("URL must include a hostname.")

    try:
        hostname = parsed.hostname
    except ValueError as exc:
        raise ValueError(f"Invalid hostname: {exc}") from exc

    if not hostname:
        raise ValueError("URL must include a hostname.")

    # Accessing .port forces urllib.parse to validate malformed port values.
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port: {exc}") from exc

    return parsed


def classify_hostname(hostname: str) -> dict[str, object]:
    """Classify a hostname without performing DNS/network lookups."""
    if not hostname:
        raise ValueError("Hostname cannot be empty.")

    normalized = hostname.rstrip(".").lower()

    result: dict[str, object] = {
        "hostname": hostname,
        "normalized": normalized,
        "type": "domain",
        "is_ip": False,
        "is_private": False,
        "is_loopback": False,
        "is_link_local": False,
        "is_multicast": False,
        "is_local_name": False,
        "is_punycode": any(
            label.startswith("xn--") for label in normalized.split(".")
        ),
        "is_trailing_dot": hostname.endswith("."),
    }

    if normalized in {"localhost", "localhost.localdomain"} or normalized.endswith(
        ".localhost"
    ):
        result["type"] = "local hostname"
        result["is_local_name"] = True
        return result

    try:
        ip_obj = ipaddress.ip_address(normalized)
    except ValueError:
        return result

    result["type"] = "IPv6 address" if ip_obj.version == 6 else "IPv4 address"
    result["is_ip"] = True
    result["is_private"] = ip_obj.is_private
    result["is_loopback"] = ip_obj.is_loopback
    result["is_link_local"] = ip_obj.is_link_local
    result["is_multicast"] = ip_obj.is_multicast

    return result


def analyze_query_parameters(query: str) -> list[dict[str, object]]:
    """Analyze query parameters and flag names/patterns that deserve review."""
    parameters = parse_qsl(query, keep_blank_values=True)

    findings: list[dict[str, object]] = []

    for name, value in parameters:
        lower_name = name.strip().lower()
        lower_value = value.lower()

        finding: dict[str, object] = {
            "name": name,
            "value": value,
            "sensitive_name": lower_name in SENSITIVE_PARAMETER_NAMES,
            "empty_value": value == "",
            "suspicious_value_scheme": any(
                lower_value.startswith(prefix)
                for prefix in (
                    "javascript:",
                    "data:",
                    "vbscript:",
                )
            ),
        }

        if finding["sensitive_name"]:
            finding["note"] = (
                "Parameter name is commonly associated with redirects, "
                "resource locations, callbacks, file paths, or commands; "
                "the name alone does not prove a vulnerability."
            )
        elif finding["suspicious_value_scheme"]:
            finding["note"] = (
                "Value starts with a script/data scheme and deserves manual "
                "review in the context where the parameter is consumed."
            )
        elif finding["empty_value"]:
            finding["note"] = "Parameter has an empty value."
        else:
            finding["note"] = "No specific issue detected for this parameter."

        findings.append(finding)

    return findings


def find_encoding_patterns(url: str) -> list[dict[str, str]]:
    """Find selected percent-encoded byte patterns in the URL."""
    lowered = url.lower()
    findings: list[dict[str, str]] = []

    for encoded, description in ENCODING_PATTERNS.items():
        if encoded in lowered:
            findings.append(
                {
                    "pattern": encoded.upper(),
                    "description": description,
                }
            )

    return findings


def analyze_url(url: str) -> dict[str, object]:
    """Build a structured passive security analysis for one URL."""
    parsed = validate_and_parse_url(url)
    hostname = parsed.hostname
    if hostname is None:  # Defensive guard; validation already checks this.
        raise ValueError("Hostname could not be determined.")

    host_info = classify_hostname(hostname)
    query_info = analyze_query_parameters(parsed.query)
    encoding_info = find_encoding_patterns(url)

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port: {exc}") from exc

    default_ports = {
        "http": 80,
        "https": 443,
        "ws": 80,
        "wss": 443,
    }

    observations: list[dict[str, str]] = []

    scheme = parsed.scheme.lower()

    if scheme in {"https", "wss"}:
        observations.append(
            {
                "level": "PASS",
                "message": f"{scheme.upper()} provides transport encryption for the connection.",
            }
        )
    else:
        observations.append(
            {
                "level": "WARN",
                "message": (
                    f"{scheme.upper()} is not encrypted like HTTPS/WSS; "
                    "confidentiality and integrity depend on the surrounding environment."
                ),
            }
        )

    if parsed.username is not None or parsed.password is not None:
        observations.append(
            {
                "level": "WARN",
                "message": (
                    "The URL contains user-info credentials. URLs with credentials "
                    "can leak through browser history, logs, referrers, screenshots, "
                    "or copied text."
                ),
            }
        )

    if port is not None and port != default_ports[scheme]:
        observations.append(
            {
                "level": "INFO",
                "message": f"Non-default port detected: {port}. This is not inherently insecure.",
            }
        )

    if host_info["is_local_name"]:
        observations.append(
            {
                "level": "INFO",
                "message": (
                    "The hostname appears to refer to a local machine. "
                    "This tool does not connect to it."
                ),
            }
        )

    if host_info["is_ip"] and (
        host_info["is_private"]
        or host_info["is_loopback"]
        or host_info["is_link_local"]
    ):
        observations.append(
            {
                "level": "INFO",
                "message": (
                    "The destination is a non-public IP address. "
                    "This can be normal for internal applications but deserves "
                    "context-specific review in server-side URL fetching features."
                ),
            }
        )

    if host_info["is_punycode"]:
        observations.append(
            {
                "level": "INFO",
                "message": (
                    "The hostname contains an IDN/punycode label (xn--). "
                    "Review the displayed Unicode domain carefully when assessing "
                    "possible look-alike domains."
                ),
            }
        )

    if host_info["is_trailing_dot"]:
        observations.append(
            {
                "level": "INFO",
                "message": (
                    "The hostname has a trailing dot. This is valid DNS syntax, "
                    "but applications should normalize hostnames consistently."
                ),
            }
        )

    if query_info:
        sensitive = [
            item["name"] for item in query_info if item["sensitive_name"]
        ]
        suspicious_scheme = [
            item["name"] for item in query_info if item["suspicious_value_scheme"]
        ]

        observations.append(
            {
                "level": "INFO",
                "message": f"Query string contains {len(query_info)} parameter(s).",
            }
        )

        if sensitive:
            observations.append(
                {
                    "level": "WARN",
                    "message": (
                        "Potentially security-relevant parameter name(s): "
                        + ", ".join(map(str, sensitive))
                        + ". This is only a review signal, not proof of a vulnerability."
                    ),
                }
            )

        if suspicious_scheme:
            observations.append(
                {
                    "level": "WARN",
                    "message": (
                        "Parameter value(s) begin with a script/data scheme: "
                        + ", ".join(map(str, suspicious_scheme))
                        + ". Review how the application uses these values."
                    ),
                }
            )

    if encoding_info:
        observations.append(
            {
                "level": "INFO",
                "message": (
                    "Selected percent-encoded patterns were found. "
                    "Encoded characters are not vulnerabilities by themselves; "
                    "context and decoding behavior matter."
                ),
            }
        )

    if parsed.fragment:
        observations.append(
            {
                "level": "INFO",
                "message": (
                    "A URL fragment is present. Browsers normally do not send the "
                    "fragment to the HTTP server, but client-side JavaScript may use it."
                ),
            }
        )

    return {
        "input": url,
        "normalized_input": url.strip(),
        "valid": True,
        "components": {
            "scheme": scheme,
            "hostname": hostname,
            "port": port,
            "username_present": parsed.username is not None,
            "password_present": parsed.password is not None,
            "netloc": parsed.netloc,
            "path": parsed.path or "/",
            "query": parsed.query,
            "fragment": parsed.fragment,
        },
        "hostname_analysis": host_info,
        "query_parameters": query_info,
        "encoding_patterns": encoding_info,
        "observations": observations,
    }


def format_report(report: dict[str, object]) -> str:
    """Render a human-readable terminal report."""
    components = report["components"]
    host_info = report["hostname_analysis"]
    query_info = report["query_parameters"]
    encoding_info = report["encoding_patterns"]
    observations = report["observations"]

    assert isinstance(components, dict)
    assert isinstance(host_info, dict)
    assert isinstance(query_info, list)
    assert isinstance(encoding_info, list)
    assert isinstance(observations, list)

    lines = [
        "=" * 68,
        "URL SECURITY ANALYZER",
        "=" * 68,
        f"Target: {report['normalized_input']}",
        "",
        "1. URL COMPONENTS",
        "-" * 68,
        f"Scheme:              {components['scheme']}",
        f"Hostname:            {components['hostname']}",
        f"Port:                {components['port'] if components['port'] is not None else 'default'}",
        f"Username present:    {'yes' if components['username_present'] else 'no'}",
        f"Password present:    {'yes' if components['password_present'] else 'no'}",
        f"Path:                {components['path']}",
        f"Query:               {components['query'] or '(none)'}",
        f"Fragment:            {components['fragment'] or '(none)'}",
        "",
        "2. HOSTNAME ANALYSIS",
        "-" * 68,
        f"Type:                {host_info['type']}",
        f"Normalized:          {host_info['normalized']}",
        f"IP address:          {'yes' if host_info['is_ip'] else 'no'}",
        f"Private IP:          {'yes' if host_info['is_private'] else 'no'}",
        f"Loopback:             {'yes' if host_info['is_loopback'] else 'no'}",
        f"Link-local:           {'yes' if host_info['is_link_local'] else 'no'}",
        f"Multicast:            {'yes' if host_info['is_multicast'] else 'no'}",
        f"Local hostname:      {'yes' if host_info['is_local_name'] else 'no'}",
        f"Punycode/IDN label:  {'yes' if host_info['is_punycode'] else 'no'}",
        f"Trailing dot:        {'yes' if host_info['is_trailing_dot'] else 'no'}",
        "",
        "3. QUERY PARAMETERS",
        "-" * 68,
    ]

    if not query_info:
        lines.append("No query parameters detected.")
    else:
        for index, item in enumerate(query_info, start=1):
            lines.extend(
                [
                    f"[{index}] {item['name']}={item['value']}",
                    f"    Sensitive-name signal: {'yes' if item['sensitive_name'] else 'no'}",
                    f"    Script/data scheme:     {'yes' if item['suspicious_value_scheme'] else 'no'}",
                    f"    Note: {item['note']}",
                ]
            )

    lines.extend(
        [
            "",
            "4. ENCODING PATTERNS",
            "-" * 68,
        ]
    )

    if not encoding_info:
        lines.append("No selected percent-encoded patterns detected.")
    else:
        for item in encoding_info:
            lines.append(f"{item['pattern']}: {item['description']}")

    lines.extend(
        [
            "",
            "5. SECURITY OBSERVATIONS",
            "-" * 68,
        ]
    )

    for observation in observations:
        lines.append(f"[{observation['level']}] {observation['message']}")

    lines.extend(
        [
            "",
            "Note: Findings are indicators for review, not proof of vulnerabilities.",
            "This program performs no network requests and does not exploit targets.",
            "=" * 68,
        ]
    )

    return "\n".join(lines)


def build_argument_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Passively analyze the structure and security-relevant features of a web URL."
    )
    parser.add_argument(
        "url",
        help="Absolute HTTP(S)/WS(S) URL to analyze.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the analysis as JSON instead of a human-readable report.",
    )
    return parser


def main() -> None:
    """CLI entry point."""
    parser = build_argument_parser()
    args = parser.parse_args()

    try:
        report = analyze_url(args.url)
    except ValueError as exc:
        parser.error(str(exc))
        return

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(format_report(report))


if __name__ == "__main__":
    main()
