
import re
from urllib.parse import urlsplit, urlunsplit

from backend.database import get_connection


# Extract URLs, domains, UPI IDs, email addresses and phone numbers
UPI_SUFFIXES = (
    "upi|ybl|oksbi|okaxis|okhdfcbank|okicici|paytm|ibl|axl|sbi|"
    "hdfcbank|icici|kotak|apl|yapl|rapl|pingpay|airtel|jio|"
    "freecharge|mobikwik|waaxis|wahdfcbank|waicici|wasbi|slice|"
    "fam|jupiteraxis|naviaxis|ptyes|ptaxis|pthdfc|ptsbi|barodampay|"
    "idfcbank|indus|federal|hsbc|citi|dbs|rbl|yesbank"
)

PATTERNS = {
    "url": re.compile(
        r"(?:https?://|www\.)[^\s<>\"']+",
        re.IGNORECASE
    ),
    "upi": re.compile(
        rf"\b[A-Za-z0-9._-]+@(?:{UPI_SUFFIXES})\b",
        re.IGNORECASE
    ),
    "email": re.compile(
        r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
        re.IGNORECASE
    ),
    "phone": re.compile(
        r"(?<!\w)\+?\d[\d\s().-]{7,}\d(?!\w)"
    )
}


def normalize_url(value):
    value = value.rstrip(".,!?;:)]}")

    if value.lower().startswith("www."):
        value = "https://" + value

    parsed = urlsplit(value)

    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()

    if netloc.startswith("www."):
        netloc = netloc[4:]

    path = parsed.path.rstrip("/")

    return urlunsplit((
        scheme,
        netloc,
        path,
        parsed.query,
        ""
    ))


def extract_indicators(content):
    extracted = []

    # Extract URLs and their domains
    for match in PATTERNS["url"].finditer(content):
        display = match.group(0).rstrip(".,!?;:)]}")
        normalized = normalize_url(display)

        extracted.append({
            "indicator_type": "url",
            "display_value": display,
            "normalized_value": normalized
        })

        hostname = urlsplit(normalized).hostname
        if hostname:
            extracted.append({
                "indicator_type": "domain",
                "display_value": hostname,
                "normalized_value": hostname.lower()
            })

    # Extract UPI IDs (handles like name@okaxis, phone@ybl)
    for match in PATTERNS["upi"].finditer(content):
        display = match.group(0)

        extracted.append({
            "indicator_type": "upi",
            "display_value": display,
            "normalized_value": display.lower()
        })

    # Extract email addresses
    for match in PATTERNS["email"].finditer(content):
        display = match.group(0)

        extracted.append({
            "indicator_type": "email",
            "display_value": display,
            "normalized_value": display.lower()
        })

    # Extract phone numbers
    for match in PATTERNS["phone"].finditer(content):
        display = match.group(0)
        digits = re.sub(r"\D", "", display)

        if 10 <= len(digits) <= 15:
            extracted.append({
                "indicator_type": "phone",
                "display_value": display,
                "normalized_value": digits
            })

    # Remove duplicate indicators
    unique = {}

    for item in extracted:
        key = (
            item["indicator_type"],
            item["normalized_value"]
        )
        unique[key] = item

    return list(unique.values())


def save_submission_indicators(submission_id, content):
    indicators = extract_indicators(content)

    connection = get_connection()

    try:
        cursor = connection.cursor()

        for item in indicators:

            cursor.execute("""
                INSERT OR IGNORE INTO indicators (
                    indicator_type,
                    normalized_value,
                    display_value
                )
                VALUES (?, ?, ?)
            """, (
                item["indicator_type"],
                item["normalized_value"],
                item["display_value"]
            ))

            cursor.execute("""
                SELECT id FROM indicators
                WHERE indicator_type = ?
                AND normalized_value = ?
            """, (
                item["indicator_type"],
                item["normalized_value"]
            ))

            indicator_row = cursor.fetchone()

            if indicator_row is None:
                continue

            indicator_id = indicator_row["id"]

            # Find earlier reports sharing this indicator
            cursor.execute("""
                SELECT submission_id
                FROM submission_indicators
                WHERE indicator_id = ?
                AND submission_id != ?
            """, (indicator_id, submission_id))

            existing_reports = cursor.fetchall()

            # Connect this indicator to the current report
            cursor.execute("""
                INSERT OR IGNORE INTO submission_indicators (
                    submission_id,
                    indicator_id
                )
                VALUES (?, ?)
            """, (submission_id, indicator_id))

            # Create relationships with earlier reports
            for existing in existing_reports:
                previous_id = existing["submission_id"]

                cursor.execute("""
                    INSERT OR IGNORE INTO relationships (
                        source_submission_id,
                        target_submission_id,
                        relationship_type,
                        evidence_summary
                    )
                    VALUES (?, ?, ?, ?)
                """, (
                    previous_id,
                    submission_id,
                    f"shared_{item['indicator_type']}",
                    f"Both reports contain {item['indicator_type']}: "
                    f"{item['display_value']}"
                ))

        connection.commit()
        return indicators

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


if __name__ == "__main__":
    sample = (
        "Your account is blocked. Visit "
        "https://secure-bank-login.example.com/verify "
        "or email support@example.com. Call +91 9876543210."
    )

    print(extract_indicators(sample))
