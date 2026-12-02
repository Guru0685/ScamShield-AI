
import re


# Suspicious message patterns.
# These are indicators for review, not proof of fraud.

SCAM_PATTERNS = {
    "account_threat": [
        r"account.{0,30}(blocked|suspended|closed|frozen)",
        r"will be blocked",
        r"account.{0,30}deactivated",
        r"account.{0,30}(restricted|disabled)"
    ],

    "urgency": [
        r"\burgent\b",
        r"\bimmediately\b",
        r"\bact now\b",
        r"within \d+ hours",
        r"\blimited time\b",
        r"\bexpire today\b",
        r"\blast warning\b"
    ],

    "credential_request": [
        r"\bshare\b.{0,20}\botp\b",
        r"\benter\b.{0,20}\botp\b",
        r"\botp\b.{0,30}(share|send|provide|enter)",
        r"\bpassword\b",
        r"\bpin\b",
        r"\bverify\b.{0,30}\b(kyc|identity|account)\b",
        r"\bupdate\b.{0,30}\b(kyc|bank details)\b",
        r"\bcard number\b",
        r"\bcvv\b"
    ],

    "payment_request": [
        r"\bpay\b",
        r"\btransfer\b",
        r"\bsend money\b",
        r"\bprocessing fee\b",
        r"\bdeposit\b.{0,20}\b(amount|money|fee)\b",
        r"\brefund fee\b"
    ],

    "prize_bait": [
        r"\byou won\b",
        r"\bfree prize\b",
        r"\bclaim your reward\b",
        r"\blottery\b",
        r"\bcongratulations\b.{0,40}\b(selected|winner|prize)\b",
        r"\bclaim your gift\b"
    ],

    "suspicious_link": [
        r"https?://",
        r"\bwww\.",
        r"\bbit\.ly\b",
        r"\btinyurl\b",
        r"\bclick here\b",
        r"\bclick this link\b",
        r"\bopen this link\b"
    ]
}


RISK_WEIGHTS = {
    "account_threat": 25,
    "urgency": 15,
    "credential_request": 30,
    "payment_request": 25,
    "prize_bait": 15,
    "suspicious_link": 15
}


def get_recommendations(findings):
    """Return safety advice based on matched indicators."""

    recommendations = []

    if "credential_request" in findings:
        recommendations.append(
            "Never share your OTP, PIN, password, or CVV."
        )

    if "account_threat" in findings:
        recommendations.append(
            "Contact your bank through its official app or phone number."
        )

    if "payment_request" in findings:
        recommendations.append(
            "Do not transfer money or pay unexpected processing fees."
        )

    if "prize_bait" in findings:
        recommendations.append(
            "Verify prize or lottery claims directly with the official organisation."
        )

    if "suspicious_link" in findings:
        recommendations.append(
            "Avoid clicking unexpected links. Verify the website independently."
        )

    if "urgency" in findings:
        recommendations.append(
            "Do not let urgent language pressure you into taking immediate action."
        )

    if not recommendations:
        recommendations.append(
            "No configured warning indicators were found. "
            "Still verify unexpected messages independently."
        )

    return recommendations


def analyze_risk(message: str, ml_prediction: str):
    """
    Analyse a message using heuristic rules and an ML prediction.

    The risk score is an indicator for review, not a probability
    or confirmation that a message is fraudulent.
    """

    if not isinstance(message, str) or not message.strip():
        raise ValueError("Message cannot be empty")

    text = message.lower()
    prediction = str(ml_prediction).strip().lower()

    findings = []
    score = 0

    # Check each category once, even if multiple patterns match.
    for category, patterns in SCAM_PATTERNS.items():

        matched = any(
            re.search(pattern, text, flags=re.IGNORECASE)
            for pattern in patterns
        )

        if matched:
            findings.append(category)
            score += RISK_WEIGHTS[category]

    # ML prediction is supporting evidence.
    if prediction == "spam":
        findings.append("ml_spam_prediction")
        score += 15

    score = min(score, 100)

    # Determine risk level.
    if score >= 60:
        risk_level = "high"
    elif score >= 25:
        risk_level = "medium"
    else:
        risk_level = "low"

    recommendations = get_recommendations(findings)

    if findings:
        explanation = (
            "Matched indicators: " + ", ".join(findings)
        )
    else:
        explanation = (
            "No configured suspicious indicators matched. "
            "This does not guarantee that the message is safe."
        )

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "findings": findings,
        "explanation": explanation,
        "recommendations": recommendations,
        "note": (
            "Heuristic risk assessment, not confirmation "
            "that a message is malicious."
        )
    }


if __name__ == "__main__":

    examples = [
        (
            "Your bank account will be blocked. "
            "Verify your KYC immediately.",
            "ham"
        ),
        (
            "Congratulations! You won a free prize. "
            "Click this link now!",
            "spam"
        ),
        (
            "Hey, are we meeting for lunch today?",
            "ham"
        ),
        (
            "Your OTP is required. Share your OTP immediately "
            "to prevent account suspension.",
            "spam"
        )
    ]

    for message, prediction in examples:

        result = analyze_risk(message, prediction)

        print("\nMessage:", message)
        print("ML prediction:", prediction)
        print("Risk assessment:", result)
        print("-" * 60)
