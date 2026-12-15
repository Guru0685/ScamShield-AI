from backend.indicator_extractor import extract_indicators
from detection.classifier import classify_message
from detection.risk_engine import analyze_risk
from detection.url_analyzer import analyze_url


def test_extract_indicators_includes_upi_domain_phone_email_url():
    text = (
        "Send Rs.10 to refund.desk@okaxis or visit https://indiapost-kyc-verify.top/track "
        "or email help@example.com or call +91 9876501234."
    )
    indicators = extract_indicators(text)
    by_type = {(item["indicator_type"], item["normalized_value"]) for item in indicators}

    assert ("upi", "refund.desk@okaxis") in by_type
    assert ("url", "https://indiapost-kyc-verify.top/track") in by_type
    assert ("domain", "indiapost-kyc-verify.top") in by_type
    assert ("email", "help@example.com") in by_type
    assert ("phone", "919876501234") in by_type


def test_classifier_and_risk_engine_baseline():
    msg = "URGENT: Your bank account will be blocked. Verify KYC and share OTP immediately."
    ml = classify_message(msg)
    assert ml["prediction"] in {"spam", "ham"}
    assert 0.0 <= ml["confidence"] <= 1.0

    risk = analyze_risk(msg, ml["prediction"])
    assert risk["risk_score"] >= 60
    assert risk["risk_level"] == "high"


def test_url_analyzer_flags_suspicious_http_ip():
    res = analyze_url("http://192.168.1.1/login")
    assert res["is_valid"] is True
    assert res["risk_level"] in {"medium", "high"}
    assert res["risk_score"] >= 35
