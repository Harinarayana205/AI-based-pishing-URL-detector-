"""
Static URL validation and feature extraction module.
Analyzes URL text strictly locally without fetching, opening, or executing any target URL.
Extracts the exact 20 features in a fixed order shared by training and inference.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from config import Config


FEATURE_NAMES: List[str] = [
    "url_length",
    "hostname_length",
    "num_dots",
    "num_hyphens",
    "num_underscores",
    "num_slashes",
    "num_question_marks",
    "num_equals",
    "num_special_chars",
    "has_https",
    "uses_ip_address",
    "num_subdomains",
    "path_length",
    "suspicious_keyword_count",
    "is_shortened_url",
    "has_at_symbol",
    "has_port_number",
    "digit_count",
    "digit_ratio",
    "unusual_pattern_count",
]

SUSPICIOUS_KEYWORDS = (
    "login",
    "signin",
    "verify",
    "update",
    "secure",
    "account",
    "banking",
    "confirm",
    "password",
    "credential",
    "wallet",
    "paypal",
    "support",
    "urgent",
    "suspend",
    "unlock",
    "billing",
    "invoice",
    "webscr",
    "auth",
    "recover",
    "security",
)

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "adf.ly",
    "bit.do",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "tiny.cc",
    "rebrand.ly",
    "clck.ru",
}

HIGH_RISK_EXTENSIONS = (".exe", ".zip", ".scr", ".apk", ".bat", ".cmd", ".ps1", ".vbs")

# Simple multi-part public suffix set to compute subdomain counts reliably without network lookups
MULTI_PART_TLDS = {
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "com.au",
    "net.au",
    "org.au",
    "co.in",
    "ac.in",
    "gov.in",
    "nic.in",
    "org.in",
    "edu.in",
    "res.in",
    "co.jp",
    "ne.jp",
    "com.br",
    "com.cn",
}

HOSTNAME_LABEL_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
CONTROL_OR_WHITESPACE_RE = re.compile(r"[\s\x00-\x1f\x7f]")
HEX_ENCODING_RE = re.compile(r"%[0-9a-fA-F]{2}")


def _is_ip_literal(hostname: str) -> bool:
    """Return True if hostname is an IPv4 or IPv6 address literal."""
    if not hostname:
        return False
    cleaned = hostname.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def _extract_registrable_domain(hostname: str) -> Tuple[str, int]:
    """
    Estimate registrable domain and subdomain count using static suffix rules.
    Returns (registrable_domain, num_subdomains).
    """
    if not hostname:
        return "", 0
    host = hostname.lower().rstrip(".")
    if _is_ip_literal(host):
        return host, 0

    parts = [p for p in host.split(".") if p]
    if len(parts) <= 1:
        return host, 0

    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_TLDS and len(parts) >= 3:
        registrable = ".".join(parts[-3:])
        subdomains = max(0, len(parts) - 3)
    else:
        registrable = ".".join(parts[-2:])
        subdomains = max(0, len(parts) - 2)
    return registrable, subdomains


def validate_url(raw_url: str) -> Tuple[bool, str, Optional[Dict[str, str]]]:
    """
    Validate a user-submitted URL string statically without performing any network request.
    Returns (is_valid, error_message_or_ok, parsed_components).
    """
    if not isinstance(raw_url, str):
        return False, "URL input must be text.", None

    url = raw_url.strip()
    if not url:
        return False, "Please enter a URL to analyze.", None

    if len(url) > Config.MAX_URL_LENGTH:
        return (
            False,
            f"URL exceeds maximum allowed length of {Config.MAX_URL_LENGTH} characters.",
            None,
        )

    if CONTROL_OR_WHITESPACE_RE.search(url):
        return False, "Invalid URL: URLs must not contain spaces or control characters.", None

    if url.startswith("//"):
        return (
            False,
            "Invalid URL: missing protocol scheme (e.g., https://example.com).",
            None,
        )

    if "://" not in url:
        # Block dangerous pseudo-schemes such as javascript:, data:, vbscript:, file:
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", url) and not re.match(
            r"^[a-zA-Z0-9.-]+:\d+(?:[/?#]|$)", url
        ):
            return (
                False,
                "Invalid URL scheme. Only standard HTTP and HTTPS web URLs are supported.",
                None,
            )
        url = f"https://{url}"

    try:
        parsed = urlsplit(url)
    except ValueError:
        return False, "Invalid URL format could not be parsed.", None

    scheme = (parsed.scheme or "").lower()
    if scheme not in Config.ALLOWED_SCHEMES:
        return (
            False,
            f"Unsupported URL scheme '{scheme}'. Only http:// and https:// URLs are supported.",
            None,
        )

    if not parsed.netloc:
        return False, "Invalid URL: missing domain or hostname.", None

    try:
        port = parsed.port
    except ValueError:
        return False, "Invalid URL: malformed port number.", None

    if port is not None and not (1 <= port <= 65535):
        return False, "Invalid URL: port number must be between 1 and 65535.", None

    hostname = (parsed.hostname or "").lower().strip()
    if not hostname:
        return False, "Invalid URL: hostname is empty.", None

    if not _is_ip_literal(hostname):
        if "." not in hostname or hostname.startswith(".") or hostname.endswith("."):
            return False, "Invalid URL: hostname must include a valid domain name.", None
        labels = hostname.split(".")
        if any(not HOSTNAME_LABEL_RE.match(label) for label in labels):
            return False, "Invalid URL: hostname contains invalid characters.", None
        tld = labels[-1]
        if len(tld) < 2 or tld.isdigit():
            return False, "Invalid URL: top-level domain is invalid.", None

    domain, _ = _extract_registrable_domain(hostname)

    # Check if @ obfuscates netloc with empty host after @
    if "@" in parsed.netloc and not parsed.netloc.split("@")[-1]:
        return False, "Invalid URL: missing destination host after '@' symbol.", None

    return (
        True,
        "",
        {
            "normalized_url": url,
            "protocol": scheme.upper(),
            "hostname": hostname,
            "domain": domain,
            "path": parsed.path or "",
            "query": parsed.query or "",
            "netloc": parsed.netloc,
            "has_port": "1" if port is not None else "0",
        },
    )


def extract_url_features(raw_url: str) -> Dict[str, Any]:
    """
    Extract all 20 URL lexical and structural features plus human-readable explanations
    and suspicious indicator statuses.

    Raises ValueError if raw_url fails validation.
    """
    is_valid, error_msg, parsed = validate_url(raw_url)
    if not is_valid or parsed is None:
        raise ValueError(error_msg)

    url = parsed["normalized_url"]
    hostname = parsed["hostname"]
    domain = parsed["domain"]
    path = parsed["path"]
    query = parsed["query"]
    protocol = parsed["protocol"]
    has_port_flag = 1 if parsed["has_port"] == "1" else 0

    url_length = len(url)
    hostname_length = len(hostname)
    num_dots = url.count(".")
    num_hyphens = url.count("-")
    num_underscores = url.count("_")
    num_slashes = url.count("/")
    num_question_marks = url.count("?")
    num_equals = url.count("=")

    special_char_set = set("@?-=.#%+$!*,&~;")
    num_special_chars = sum(1 for ch in url if ch in special_char_set)

    has_https = 1 if protocol == "HTTPS" else 0
    uses_ip_address = 1 if _is_ip_literal(hostname) else 0
    _, num_subdomains = _extract_registrable_domain(hostname)
    path_length = len(path)

    lowered_url = url.lower()
    matched_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in lowered_url]
    suspicious_keyword_count = len(matched_keywords)

    is_shortened_url = 1 if (hostname in URL_SHORTENERS or domain in URL_SHORTENERS) else 0
    has_at_symbol = 1 if "@" in url else 0
    has_port_number = has_port_flag

    digit_count = sum(1 for ch in url if ch.isdigit())
    digit_ratio = round(digit_count / url_length, 4) if url_length > 0 else 0.0

    # Unusual pattern detection
    unusual_reasons: List[str] = []
    after_scheme = url.split("://", 1)[1] if "://" in url else url
    if "//" in after_scheme:
        unusual_reasons.append("Double slash ('//') redirect pattern in URL path")
    if "xn--" in hostname:
        unusual_reasons.append("Punycode ('xn--') internationalized domain encoding")
    if HEX_ENCODING_RE.search(url):
        unusual_reasons.append("Percent/hex-encoded characters in URL")
    if hostname.count("-") >= 3:
        unusual_reasons.append("Multiple hyphens in hostname (potential brand spoofing)")
    if hostname_length > 50:
        unusual_reasons.append("Unusually long hostname (> 50 characters)")
    if any(path.lower().endswith(ext) for ext in HIGH_RISK_EXTENSIONS):
        unusual_reasons.append("Executable or archive file extension in URL path")
    subdomain_prefix = hostname[: -len(domain)].rstrip(".") if domain and hostname.endswith(domain) else ""
    if subdomain_prefix and any(kw in subdomain_prefix for kw in ("paypal", "google", "microsoft", "apple", "amazon", "bank", "login", "secure")):
        unusual_reasons.append("Trusted brand or security keyword placed inside subdomain")

    unusual_pattern_count = len(unusual_reasons)

    feature_values: Dict[str, float] = {
        "url_length": url_length,
        "hostname_length": hostname_length,
        "num_dots": num_dots,
        "num_hyphens": num_hyphens,
        "num_underscores": num_underscores,
        "num_slashes": num_slashes,
        "num_question_marks": num_question_marks,
        "num_equals": num_equals,
        "num_special_chars": num_special_chars,
        "has_https": has_https,
        "uses_ip_address": uses_ip_address,
        "num_subdomains": num_subdomains,
        "path_length": path_length,
        "suspicious_keyword_count": suspicious_keyword_count,
        "is_shortened_url": is_shortened_url,
        "has_at_symbol": has_at_symbol,
        "has_port_number": has_port_number,
        "digit_count": digit_count,
        "digit_ratio": digit_ratio,
        "unusual_pattern_count": unusual_pattern_count,
    }

    feature_vector: List[float] = [float(feature_values[name]) for name in FEATURE_NAMES]

    feature_details: List[Dict[str, Any]] = [
        {
            "key": "url_length",
            "name": "URL Length",
            "value": url_length,
            "explanation": "Total character count of the submitted URL. Phishing URLs frequently exceed 75 characters to hide deceptive paths.",
            "status": "Suspicious Indicator Detected" if url_length > 75 else "Nominal",
        },
        {
            "key": "hostname_length",
            "name": "Hostname Length",
            "value": hostname_length,
            "explanation": "Length of the domain and subdomain string. Attackers often pad hostnames to mimic legitimate organizations.",
            "status": "Suspicious Indicator Detected" if hostname_length > 35 else "Nominal",
        },
        {
            "key": "num_dots",
            "name": "Number of Dots",
            "value": num_dots,
            "explanation": "Count of '.' characters across the URL. Excess dots often indicate deep subdomain nesting.",
            "status": "Suspicious Indicator Detected" if num_dots > 4 else "Nominal",
        },
        {
            "key": "num_hyphens",
            "name": "Number of Hyphens",
            "value": num_hyphens,
            "explanation": "Count of '-' characters. Hyphens are commonly inserted to create lookalike domains (e.g., secure-bank-login.com).",
            "status": "Suspicious Indicator Detected" if num_hyphens >= 3 else "Nominal",
        },
        {
            "key": "num_underscores",
            "name": "Number of Underscores",
            "value": num_underscores,
            "explanation": "Count of '_' characters, often seen in obfuscated query strings or long tracking paths.",
            "status": "Suspicious Indicator Detected" if num_underscores >= 2 else "Nominal",
        },
        {
            "key": "num_slashes",
            "name": "Number of Slashes",
            "value": num_slashes,
            "explanation": "Count of '/' path separators. Deep folder hierarchies can obscure malicious payloads.",
            "status": "Suspicious Indicator Detected" if num_slashes > 6 else "Nominal",
        },
        {
            "key": "num_question_marks",
            "name": "Number of Question Marks",
            "value": num_question_marks,
            "explanation": "Count of '?' query delimiters. Multiple question marks can indicate chained redirects.",
            "status": "Suspicious Indicator Detected" if num_question_marks > 1 else "Nominal",
        },
        {
            "key": "num_equals",
            "name": "Number of Equals Symbols",
            "value": num_equals,
            "explanation": "Count of '=' parameter assignments in the query string.",
            "status": "Suspicious Indicator Detected" if num_equals > 3 else "Nominal",
        },
        {
            "key": "num_special_chars",
            "name": "Number of Special Characters",
            "value": num_special_chars,
            "explanation": "Combined count of punctuation and special symbols used in URL obfuscation.",
            "status": "Suspicious Indicator Detected" if num_special_chars > 14 else "Nominal",
        },
        {
            "key": "has_https",
            "name": "HTTPS Presence",
            "value": "Yes (HTTPS)" if has_https else "No (HTTP)",
            "explanation": "Indicates transport protocol only. IMPORTANT: HTTPS encryption does NOT prove that a website is legitimate or safe.",
            "status": "Informational" if has_https else "Suspicious Indicator Detected",
        },
        {
            "key": "uses_ip_address",
            "name": "IP Address Usage",
            "value": "Yes" if uses_ip_address else "No",
            "explanation": "Checks whether the host uses a raw numeric IP address instead of a registered domain name.",
            "status": "Suspicious Indicator Detected" if uses_ip_address else "Nominal",
        },
        {
            "key": "num_subdomains",
            "name": "Number of Subdomains",
            "value": num_subdomains,
            "explanation": "Number of subdomain levels preceding the registrable domain. Excess subdomains often disguise real ownership.",
            "status": "Suspicious Indicator Detected" if num_subdomains >= 3 else "Nominal",
        },
        {
            "key": "path_length",
            "name": "URL Path Length",
            "value": path_length,
            "explanation": "Character length of the path component after the domain name.",
            "status": "Suspicious Indicator Detected" if path_length > 45 else "Nominal",
        },
        {
            "key": "suspicious_keyword_count",
            "name": "Suspicious Keyword Presence",
            "value": f"{suspicious_keyword_count} ({', '.join(matched_keywords)})"
            if matched_keywords
            else "0 (None)",
            "explanation": "Matches high-frequency social engineering terms (e.g., login, verify, banking, urgent, password).",
            "status": "Suspicious Indicator Detected" if suspicious_keyword_count >= 1 else "Nominal",
        },
        {
            "key": "is_shortened_url",
            "name": "URL Shortening Indicator",
            "value": "Yes" if is_shortened_url else "No",
            "explanation": "Checks if the domain belongs to a public link-shortening service that hides the final destination URL.",
            "status": "Suspicious Indicator Detected" if is_shortened_url else "Nominal",
        },
        {
            "key": "has_at_symbol",
            "name": "'@' Symbol Presence",
            "value": "Yes" if has_at_symbol else "No",
            "explanation": "In URLs, text before '@' is treated as userinfo while the browser navigates to the host after '@'.",
            "status": "Suspicious Indicator Detected" if has_at_symbol else "Nominal",
        },
        {
            "key": "has_port_number",
            "name": "Port Number Presence",
            "value": "Yes" if has_port_number else "No",
            "explanation": "Checks whether a non-default explicit port number is embedded in the URL authority.",
            "status": "Suspicious Indicator Detected" if has_port_number else "Nominal",
        },
        {
            "key": "digit_count",
            "name": "Digit Count",
            "value": digit_count,
            "explanation": "Total number of numeric digits present across the URL.",
            "status": "Suspicious Indicator Detected" if digit_count > 12 else "Nominal",
        },
        {
            "key": "digit_ratio",
            "name": "Digit Ratio",
            "value": digit_ratio,
            "explanation": "Proportion of digits relative to total URL length. High ratios often appear in generated phishing links.",
            "status": "Suspicious Indicator Detected" if digit_ratio > 0.2 else "Nominal",
        },
        {
            "key": "unusual_pattern_count",
            "name": "Unusual URL Patterns",
            "value": f"{unusual_pattern_count} ({'; '.join(unusual_reasons)})"
            if unusual_reasons
            else "0 (None)",
            "explanation": "Detects punycode domains, hex encoding, embedded '//' redirects, suspicious subdomain impersonation, or executable paths.",
            "status": "Suspicious Indicator Detected" if unusual_pattern_count >= 1 else "Nominal",
        },
    ]

    suspicious_indicators: List[Dict[str, str]] = []
    for item in feature_details:
        if item["status"] == "Suspicious Indicator Detected":
            relevance_map = {
                "has_https": "Lack of HTTPS leaves traffic unencrypted; however, presence of HTTPS never guarantees legitimacy.",
                "uses_ip_address": "Raw IP hosts bypass domain reputation checks and are heavily associated with temporary phishing servers.",
                "has_at_symbol": "Browsers ignore credentials before '@' and load the domain after it, deceiving users.",
                "is_shortened_url": "Shorteners conceal the true landing domain until redirection occurs.",
                "suspicious_keyword_count": "Social engineering keywords urge users to log in, verify accounts, or submit credentials.",
                "unusual_pattern_count": "Structural anomalies like punycode or redirect slashes often mask spoofed destinations.",
                "num_subdomains": "Attackers place trusted brand names in subdomains under unrelated registrable domains.",
            }
            suspicious_indicators.append(
                {
                    "indicator_name": item["name"],
                    "detected_value": str(item["value"]),
                    "status": "Suspicious Indicator Detected",
                    "explanation": item["explanation"],
                    "security_relevance": relevance_map.get(
                        item["key"],
                        "Elevated structural metric frequently observed in deceptive or obfuscated URLs.",
                    ),
                }
            )

    return {
        "parsed_info": parsed,
        "feature_values": feature_values,
        "feature_vector": feature_vector,
        "feature_details": feature_details,
        "suspicious_indicators": suspicious_indicators,
    }


def compute_heuristic_structural_score(feature_values: Dict[str, float]) -> float:
    """
    Transparent, deterministic structural indicator score on a 0-100 scale.
    Documented formula:
      - IP address usage: +24
      - '@' symbol presence: +22
      - URL shortener service: +14
      - Unusual URL patterns (each, max 24): +12 per pattern
      - Suspicious keywords (each, max 24): +8 per keyword
      - Non-HTTPS scheme: +8
      - Explicit port number: +10
      - High subdomain depth (>= 3): +10
      - Excessive URL length (> 75): +8
      - High hyphen count (>= 3): +8
      - High digit ratio (> 0.2): +8
    Capped at 100.0.
    """
    score = 0.0
    if feature_values["uses_ip_address"]:
        score += 24.0
    if feature_values["has_at_symbol"]:
        score += 22.0
    if feature_values["is_shortened_url"]:
        score += 14.0
    score += min(24.0, feature_values["unusual_pattern_count"] * 12.0)
    score += min(24.0, feature_values["suspicious_keyword_count"] * 8.0)
    if not feature_values["has_https"]:
        score += 8.0
    if feature_values["has_port_number"]:
        score += 10.0
    if feature_values["num_subdomains"] >= 3:
        score += 10.0
    if feature_values["url_length"] > 75:
        score += 8.0
    if feature_values["num_hyphens"] >= 3:
        score += 8.0
    if feature_values["digit_ratio"] > 0.2:
        score += 8.0
    return round(min(100.0, score), 1)


def derive_risk_indicator(
    feature_values: Dict[str, float],
    model_probability: Optional[float] = None,
) -> Tuple[float, str]:
    """
    Calculate the UI risk indicator (0-100) and classification label using a documented method:
    - If trained ML probability P(phishing) is available:
        Risk Score = 0.70 * (P(phishing) * 100) + 0.30 * Structural Indicator Score
      Note: Uncalibrated model probability is labeled separately as Model Confidence,
      never as a verified real-world risk percentage.
    - If ML model is not trained (Demonstration Heuristic Mode):
        Risk Score = Structural Indicator Score (0-100)
    """
    structural_score = compute_heuristic_structural_score(feature_values)
    if model_probability is not None:
        combined = (0.70 * (float(model_probability) * 100.0)) + (
            0.30 * structural_score
        )
        risk_score = round(min(100.0, max(0.0, combined)), 1)
        prediction = (
            "Potentially Phishing"
            if float(model_probability) >= 0.5 or risk_score >= Config.PHISHING_THRESHOLD
            else "Lower Risk"
        )
    else:
        risk_score = structural_score
        prediction = (
            "Potentially Phishing"
            if risk_score >= Config.PHISHING_THRESHOLD
            else "Lower Risk"
        )
    return risk_score, prediction
