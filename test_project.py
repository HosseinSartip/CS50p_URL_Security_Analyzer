"""Tests for the CS50P URL Security Analyzer."""

import pytest

from project import (
    analyze_query_parameters,
    analyze_url,
    classify_hostname,
    format_report,
    validate_and_parse_url,
)


def test_validate_and_parse_url():
    parsed = validate_and_parse_url(
        "https://alice:secret@example.com:8443/admin?next=%2Fhome#section"
    )

    assert parsed.scheme == "https"
    assert parsed.hostname == "example.com"
    assert parsed.port == 8443
    assert parsed.username == "alice"
    assert parsed.password == "secret"
    assert parsed.path == "/admin"
    assert parsed.query == "next=%2Fhome"
    assert parsed.fragment == "section"


def test_validate_and_parse_url_rejects_missing_scheme():
    with pytest.raises(ValueError):
        validate_and_parse_url("example.com/path")


def test_validate_and_parse_url_rejects_unsupported_scheme():
    with pytest.raises(ValueError):
        validate_and_parse_url("ftp://example.com/file.txt")


def test_validate_and_parse_url_rejects_invalid_port():
    with pytest.raises(ValueError):
        validate_and_parse_url("https://example.com:notaport/")


def test_classify_hostname():
    private_ip = classify_hostname("192.168.1.20")
    assert private_ip["is_ip"] is True
    assert private_ip["is_private"] is True
    assert private_ip["type"] == "IPv4 address"

    local_name = classify_hostname("localhost")
    assert local_name["is_local_name"] is True
    assert local_name["type"] == "local hostname"

    punycode = classify_hostname("xn--e1afmkfd.xn--p1ai")
    assert punycode["is_punycode"] is True

    public_domain = classify_hostname("example.com")
    assert public_domain["is_ip"] is False
    assert public_domain["is_private"] is False


def test_analyze_query_parameters():
    findings = analyze_query_parameters(
        "next=https%3A%2F%2Fexample.com&name=alice&callback=javascript%3Aalert(1)"
    )

    assert len(findings) == 3
    assert findings[0]["sensitive_name"] is True
    assert findings[1]["sensitive_name"] is False
    assert findings[2]["suspicious_value_scheme"] is True


def test_analyze_url_detects_credentials_and_sensitive_parameter():
    report = analyze_url(
        "http://alice:secret@example.com/login?redirect=https%3A%2F%2Fevil.example"
    )

    observations = report["observations"]
    messages = [item["message"] for item in observations]

    assert report["valid"] is True
    assert report["components"]["username_present"] is True
    assert report["components"]["password_present"] is True
    assert any("credentials" in message.lower() for message in messages)
    assert any("redirect" in message.lower() for message in messages)


def test_analyze_url_detects_private_ip_and_fragment():
    report = analyze_url("https://127.0.0.1:8443/admin?file=config.ini#debug")

    assert report["hostname_analysis"]["is_loopback"] is True
    assert report["hostname_analysis"]["is_private"] is True
    assert report["components"]["fragment"] == "debug"
    assert len(report["query_parameters"]) == 1


def test_format_report():
    report = analyze_url("https://example.com/search?q=python")
    output = format_report(report)

    assert "URL SECURITY ANALYZER" in output
    assert "example.com" in output
    assert "QUERY PARAMETERS" in output
    assert "SECURITY OBSERVATIONS" in output


def test_find_encoding_patterns():
    from project import find_encoding_patterns

    findings = find_encoding_patterns("https://example.com/?a=%0d%0aSet-Cookie&b=%253C")
    patterns = {item["pattern"] for item in findings}

    assert {"%0D", "%0A", "%25"} <= patterns
    assert find_encoding_patterns("https://example.com/") == []


def test_classify_hostname_ipv6_loopback():
    info = classify_hostname("::1")

    assert info["type"] == "IPv6 address"
    assert info["is_loopback"] is True


def test_analyze_url_https_passes_and_http_warns():
    secure = analyze_url("https://example.com/")
    insecure = analyze_url("http://example.com/")

    assert secure["observations"][0]["level"] == "PASS"
    assert insecure["observations"][0]["level"] == "WARN"


def test_classify_hostname_rejects_empty():
    with pytest.raises(ValueError):
        classify_hostname("")
