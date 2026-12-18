import pytest
from project import (
    WEIGHTS,
    calculate_score,
    extract_indicators,
    get_verdict,
    normalize_url,
)


def no_indicators():
    return {name: False for name in WEIGHTS}


# ---------- normalize_url ----------

def test_normalize_adds_scheme():
    assert normalize_url("example.com") == "http://example.com"


def test_normalize_keeps_existing_scheme():
    assert normalize_url("https://example.com") == "https://example.com"


def test_normalize_strips_whitespace():
    assert normalize_url("  https://example.com  ") == "https://example.com"


def test_normalize_rejects_empty():
    with pytest.raises(ValueError):
        normalize_url("")
    with pytest.raises(ValueError):
        normalize_url("   ")


def test_normalize_rejects_inner_spaces():
    with pytest.raises(ValueError):
        normalize_url("http://exa mple.com")


def test_normalize_rejects_missing_host():
    with pytest.raises(ValueError):
        normalize_url("http://")


# ---------- extract_indicators ----------

def test_safe_url_has_no_indicators():
    found = extract_indicators("https://www.google.com")
    assert not any(found.values())


def test_ip_address():
    found = extract_indicators("http://192.168.1.1/login")
    assert found["ip_address"] is True
    assert found["no_https"] is True
    assert found["suspicious_keywords"] is True
    assert found["many_subdomains"] is False


def test_at_symbol():
    assert extract_indicators("http://paypal.com@evil.com")["at_symbol"] is True
    assert extract_indicators("http://evil.com/@home")["at_symbol"] is False


def test_long_url():
    assert extract_indicators("https://example.com/" + "a" * 80)["long_url"] is True
    assert extract_indicators("https://example.com/short")["long_url"] is False


def test_subdomains():
    assert extract_indicators("https://a.b.c.example.com")["many_subdomains"] is True
    assert extract_indicators("https://www.example.com")["many_subdomains"] is False


def test_keywords_case_insensitive():
    assert extract_indicators("https://example.com/LOGIN")["suspicious_keywords"] is True
    assert extract_indicators("https://example.com/home")["suspicious_keywords"] is False


def test_https_check():
    assert extract_indicators("http://example.com")["no_https"] is True
    assert extract_indicators("https://example.com")["no_https"] is False


def test_hyphens():
    assert extract_indicators("https://a-b-c.com")["hyphens"] is True
    assert extract_indicators("https://a-b.com")["hyphens"] is False


# ---------- calculate_score ----------

def test_score_zero():
    assert calculate_score(no_indicators()) == 0


def test_score_single_indicator():
    indicators = no_indicators()
    indicators["ip_address"] = True
    assert calculate_score(indicators) == 25


def test_score_multiple_indicators():
    indicators = no_indicators()
    indicators["at_symbol"] = True
    indicators["no_https"] = True
    assert calculate_score(indicators) == 30


def test_score_maximum():
    assert calculate_score({name: True for name in WEIGHTS}) == 100


# ---------- get_verdict ----------

def test_verdict_safe():
    assert get_verdict(0) == "Safe"
    assert get_verdict(29) == "Safe"


def test_verdict_suspicious():
    assert get_verdict(30) == "Suspicious"
    assert get_verdict(59) == "Suspicious"


def test_verdict_dangerous():
    assert get_verdict(60) == "Dangerous"
    assert get_verdict(100) == "Dangerous"