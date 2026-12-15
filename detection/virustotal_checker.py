
# ==========================================================
# SCAMSHIELD AI - VIRUSTOTAL REPUTATION CHECKER
# ==========================================================

import base64
import os
import re
import requests
import streamlit as st
from dotenv import load_dotenv

from urllib.parse import urlsplit

load_dotenv()


# ----------------------------------------------------------
# 1. CONFIGURATION
# ----------------------------------------------------------

VT_API_URL = "https://www.virustotal.com/api/v3/urls"

REQUEST_TIMEOUT = 20


# ----------------------------------------------------------
# 2. LOAD API KEY
# ----------------------------------------------------------

def get_api_key():

    env_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if env_key:
        return env_key

    try:
        api_key = st.secrets["VIRUSTOTAL_API_KEY"]

        if not api_key:
            return None

        return api_key.strip()

    except Exception:
        return None


# ----------------------------------------------------------
# 3. VALIDATE URL
# ----------------------------------------------------------

def validate_url(url):

    if not isinstance(url, str):
        raise ValueError("URL must be text.")

    url = url.strip()

    if not url:
        raise ValueError("Please enter a URL.")

    if len(url) > 2048:
        raise ValueError("URL is too long.")

    if re.search(r"[\x00-\x20\x7f]", url):
        raise ValueError("URL contains invalid whitespace or control characters.")

    parsed = urlsplit(url)

    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    if not parsed.hostname:
        raise ValueError("Invalid URL: hostname is missing.")

    try:
        parsed.port
    except ValueError:
        raise ValueError("Invalid URL port.")

    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials are not supported.")

    return url


# ----------------------------------------------------------
# 4. GENERATE VIRUSTOTAL URL ID
# ----------------------------------------------------------

def generate_url_id(url):

    encoded_url = base64.urlsafe_b64encode(
        url.encode("utf-8")
    ).decode("utf-8")

    # VirusTotal requires URL-safe Base64 without padding.

    return encoded_url.rstrip("=")


# ----------------------------------------------------------
# 5. CHECK URL REPUTATION
# ----------------------------------------------------------

def check_url_reputation(url):

    try:

        # Validate URL.

        url = validate_url(url)

        # Load API key.

        api_key = get_api_key()

        if not api_key:

            return {
                "success": False,
                "status": "configuration_error",
                "message": (
                    "VirusTotal API key is not configured. "
                    "Check .streamlit/secrets.toml."
                )
            }

        # Generate URL identifier.

        url_id = generate_url_id(url)

        # Prepare API request.

        endpoint = f"{VT_API_URL}/{url_id}"

        headers = {
            "x-apikey": api_key,
            "accept": "application/json"
        }

        # Retrieve existing report only.
        # This does NOT submit or scan a new URL.

        response = requests.get(
            endpoint,
            headers=headers,
            timeout=REQUEST_TIMEOUT
        )

        # --------------------------------------------------
        # 6. HANDLE API ERRORS
        # --------------------------------------------------

        if response.status_code == 404:

            return {
                "success": False,
                "status": "not_found",
                "message": (
                    "No existing VirusTotal report was found "
                    "for this URL. No URL was submitted."
                )
            }

        if response.status_code == 401:

            return {
                "success": False,
                "status": "unauthorized",
                "message": "Invalid VirusTotal API key."
            }

        if response.status_code == 403:

            return {
                "success": False,
                "status": "forbidden",
                "message": (
                    "Your VirusTotal account does not have "
                    "permission to access this report."
                )
            }

        if response.status_code == 429:

            return {
                "success": False,
                "status": "rate_limited",
                "message": (
                    "VirusTotal request limit reached. "
                    "Please wait before trying again."
                )
            }

        response.raise_for_status()

        # --------------------------------------------------
        # 7. EXTRACT REPORT DATA
        # --------------------------------------------------

        result = response.json()

        attributes = result.get(
            "data", {}
        ).get(
            "attributes", {}
        )

        stats = attributes.get(
            "last_analysis_stats", {}
        )

        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        harmless = int(stats.get("harmless", 0))
        undetected = int(stats.get("undetected", 0))
        timeout = int(stats.get("timeout", 0))

        total_engines = (
            malicious
            + suspicious
            + harmless
            + undetected
            + timeout
        )

        reputation = attributes.get("reputation", 0)

        # --------------------------------------------------
        # 8. DETERMINE REPUTATION STATUS
        # --------------------------------------------------

        if malicious > 0:

            reputation_status = "malicious"

        elif suspicious > 0:

            reputation_status = "suspicious"

        elif total_engines > 0:

            reputation_status = "no_detections"

        else:

            reputation_status = "no_analysis"

        # --------------------------------------------------
        # 9. RETURN RESULTS
        # --------------------------------------------------

        return {
            "success": True,
            "status": "completed",
            "url": url,
            "reputation_status": reputation_status,
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "timeout": timeout,
            "total_engines": total_engines,
            "reputation_score": reputation,
            "last_analysis_date": attributes.get(
                "last_analysis_date"
            ),
            "categories": attributes.get(
                "categories", {}
            ),
            "message": (
                "Existing VirusTotal report retrieved successfully."
            )
        }

    except ValueError as error:

        return {
            "success": False,
            "status": "invalid_url",
            "message": str(error)
        }

    except requests.exceptions.Timeout:

        return {
            "success": False,
            "status": "timeout",
            "message": "VirusTotal request timed out."
        }

    except requests.exceptions.ConnectionError:

        return {
            "success": False,
            "status": "connection_error",
            "message": "Could not connect to VirusTotal."
        }

    except requests.exceptions.HTTPError as error:

        return {
            "success": False,
            "status": "api_error",
            "message": f"VirusTotal HTTP error: {error}"
        }

    except requests.exceptions.RequestException as error:

        return {
            "success": False,
            "status": "request_error",
            "message": str(error)
        }

    except Exception as error:

        return {
            "success": False,
            "status": "unexpected_error",
            "message": str(error)
        }
