import re
import sys
from urllib.parse import urlparse

# Weight of each indicator (the total is 100)
WEIGHTS = {
    "ip_address": 25,
    "at_symbol": 20,
    "long_url": 10,
    "many_subdomains": 15,
    "suspicious_keywords": 15,
    "no_https": 10,
    "hyphens": 5,
}

DESCRIPTIONS = {
    "ip_address": "Host is an IP address instead of a domain name",
    "at_symbol": "URL contains an '@' symbol",
    "long_url": "URL is longer than 75 characters",
    "many_subdomains": "URL has 3 or more subdomains",
    "suspicious_keywords": "URL contains suspicious keywords",
    "no_https": "Connection is not secured with HTTPS",
    "hyphens": "Domain contains 2 or more hyphens",
}

SUSPICIOUS_KEYWORDS = ["login", "verify", "secure", "update", "account"]


def main():
    if len(sys.argv) == 2:
        raw_url = sys.argv[1]
    elif len(sys.argv) == 1:
        raw_url = input("URL: ")
    else:
        sys.exit("Usage: python project.py URL")

    try:
        url = normalize_url(raw_url)
    except ValueError as e:
        sys.exit(f"Invalid URL: {e}")

    indicators = extract_indicators(url)
    score = calculate_score(indicators)
    verdict = get_verdict(score)

    print(f"\nURL: {url}")
    print(f"Risk score: {score}/100")
    print(f"Verdict: {verdict}")

    triggered = [name for name, found in indicators.items() if found]
    if triggered:
        print("\nWarnings:")
        for name in triggered:
            print(f"- {DESCRIPTIONS[name]} (+{WEIGHTS[name]})")
    else:
        print("\nNo warning signs found.")


def normalize_url(url):
    url = url.strip()
    if not url:
        raise ValueError("URL is empty")
    if re.search(r"\s", url):
        raise ValueError("URL contains spaces")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    if not urlparse(url).hostname:
        raise ValueError("URL has no host")
    return url


def extract_indicators(url):
    parsed = urlparse(url)
    host = parsed.hostname or ""
    is_ip = bool(re.fullmatch(r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}", host))
    subdomain_count = 0 if is_ip else max(len(host.split(".")) - 2, 0)

    return {
        "ip_address": is_ip,
        "at_symbol": "@" in parsed.netloc,
        "long_url": len(url) > 75,
        "many_subdomains": subdomain_count >= 3,
        "suspicious_keywords": any(k in url.lower() for k in SUSPICIOUS_KEYWORDS),
        "no_https": parsed.scheme != "https",
        "hyphens": host.count("-") >= 2,
    }


def calculate_score(indicators):
    score = sum(WEIGHTS[name] for name, found in indicators.items() if found)
    return min(score, 100)


def get_verdict(score):
    if score < 30:
        return "Safe"
    if score < 60:
        return "Suspicious"
    return "Dangerous"


if __name__ == "__main__":
    main()