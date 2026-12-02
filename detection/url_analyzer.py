
import re
import ipaddress
from urllib.parse import urlparse, unquote


def analyze_url(url: str) -> dict:
    """
    Analyze a URL for suspicious patterns.
    This function does not visit or open the URL.
    """

    url = url.strip()

    if not url:
        return {
            "url": url,
            "is_valid": False,
            "risk_score": 0,
            "risk_level": "unknown",
            "findings": ["Empty URL"]
        }

    # Add a scheme if the user enters only a domain
    normalized_url = url if "://" in url else "https://" + url

    try:
        parsed = urlparse(normalized_url)
        hostname = parsed.hostname

        if not hostname or "." not in hostname:
            raise ValueError("Invalid hostname")

    except ValueError:
        return {
            "url": url,
            "is_valid": False,
            "risk_score": 0,
            "risk_level": "unknown",
            "findings": ["Invalid URL format"]
        }

    findings = []
    score = 0

    # 1. Check whether the URL uses an IP address
    try:
        ipaddress.ip_address(hostname)
        findings.append("Uses an IP address instead of a domain")
        score += 25
    except ValueError:
        pass

    # 2. Check for suspicious URL shorteners
    shorteners = [
        "bit.ly", "tinyurl.com", "t.co",
        "is.gd", "cutt.ly", "shorturl.at"
    ]

    if hostname.lower() in shorteners:
        findings.append("URL shortening service detected")
        score += 20

    # 3. Check for suspicious words
    suspicious_words = [
        "login", "verify", "update",
        "account", "banking", "password",
        "secure", "wallet", "claim",
        "free", "prize", "urgent"
    ]

    url_text = unquote(url).lower()

    matched_words = [
        word for word in suspicious_words
        if re.search(rf"\b{re.escape(word)}\b", url_text)
    ]

    if matched_words:
        findings.append(
            "Suspicious keywords: " + ", ".join(matched_words)
        )
        score += min(30, len(matched_words) * 10)

    # 4. Check for excessive subdomains
    if len(hostname.split(".")) > 4:
        findings.append("Unusually many subdomains")
        score += 15

    # 5. Check for misleading @ symbol
    if "@" in parsed.netloc:
        findings.append("Contains an @ symbol in the address")
        score += 20

    # 6. Check for unusually long URLs
    if len(url) > 100:
        findings.append("Unusually long URL")
        score += 10

    # 7. Check for HTTP instead of HTTPS
    if parsed.scheme.lower() == "http":
        findings.append("Uses HTTP instead of HTTPS")
        score += 10

    # Keep score within 0–100
    score = min(score, 100)

    if score >= 50:
        risk_level = "high"
    elif score >= 20:
        risk_level = "medium"
    else:
        risk_level = "low"

    if not findings:
        findings.append("No configured suspicious URL indicators found")

    return {
        "url": url,
        "is_valid": True,
        "risk_score": score,
        "risk_level": risk_level,
        "findings": findings,
        "note": "Heuristic assessment, not confirmation that a URL is malicious."
    }


if __name__ == "__main__":

    test_urls = [
        "https://www.google.com",
        "http://192.168.1.1/login",
        "http://secure-bank-login.example.com/verify",
        "https://bit.ly/example"
    ]

    for test_url in test_urls:
        print("\nURL:", test_url)
        print("Analysis:", analyze_url(test_url))
        print("-" * 60)
