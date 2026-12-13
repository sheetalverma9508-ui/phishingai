"""
PhishGuard - URL Feature Extraction & Validation Module
======================================================
Extracts structural, lexical, and domain-based features from a URL string
WITHOUT ever fetching, opening, or connecting to the target website.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from urllib.parse import urlsplit

import tldextract

# Use bundled Public Suffix List snapshot so extraction is fast and works offline.
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

SHORTENING_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "tiny.cc",
    "rb.gy",
    "cutt.ly",
    "shorte.st",
    "adf.ly",
    "bit.do",
    "tr.im",
    "v.gd",
    "x.co",
    "lnkd.in",
    "surl.li",
    "rebrand.ly",
}

SUSPICIOUS_KEYWORDS = [
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "update",
    "account",
    "secure",
    "security",
    "banking",
    "confirm",
    "password",
    "credential",
    "wallet",
    "suspend",
    "suspended",
    "urgent",
    "webscr",
    "cmd=",
    "token",
    "auth",
    "recover",
    "unlock",
    "invoice",
    "billing",
    "support",
    "helpdesk",
    "refund",
    "prize",
    "claim",
]

SUSPICIOUS_TLDS = {
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "xyz",
    "top",
    "club",
    "work",
    "click",
    "link",
    "buzz",
    "rest",
    "icu",
    "cam",
    "loan",
    "win",
    "vip",
    "bid",
    "stream",
    "download",
    "racing",
    "party",
    "review",
    "date",
    "faith",
    "science",
    "monster",
    "cfd",
    "sbs",
}

TARGET_BRANDS = [
    "paypal",
    "apple",
    "icloud",
    "google",
    "gmail",
    "amazon",
    "microsoft",
    "outlook",
    "office365",
    "onedrive",
    "netflix",
    "facebook",
    "instagram",
    "whatsapp",
    "chase",
    "wellsfargo",
    "bankofamerica",
    "citibank",
    "hsbc",
    "barclays",
    "ebay",
    "dropbox",
    "binance",
    "coinbase",
    "blockchain",
    "metamask",
    "steam",
    "linkedin",
    "adobe",
    "dhl",
    "fedex",
    "ups",
    "usps",
]

EMBEDDED_TLD_PATTERN = re.compile(
    r"(?:^|[./_-])(?:com|org|net|edu|gov|co\.uk|com\.br|com\.au)(?:[./_-]|$)"
)

BLOCKED_SCHEMES = {"javascript", "data", "vbscript", "file", "ftp", "mailto", "tel"}

FEATURE_NAMES = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "has_ip_address",
    "num_dots",
    "num_hyphens_host",
    "num_hyphens_total",
    "num_underscores",
    "num_slashes",
    "num_question_marks",
    "num_equals",
    "num_at_symbols",
    "num_ampersands",
    "num_percent",
    "num_subdomains",
    "has_double_slash_redirect",
    "has_prefix_suffix_dash",
    "is_shortened_url",
    "suspicious_keyword_count",
    "has_suspicious_tld",
    "digit_count",
    "digit_ratio",
    "hostname_digit_count",
    "special_char_count",
    "hostname_entropy",
    "path_depth",
    "has_punycode",
    "has_port_in_url",
    "brand_impersonation",
    "tld_in_subdomain_or_path",
]


def _shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(
        -sum((count / length) * math.log2(count / length) for count in counts.values()),
        4,
    )


def _is_ip_address(hostname: str) -> bool:
    """Return True if hostname is a valid IPv4/IPv6 address or hex/decimal IP."""
    if not hostname:
        return False
    host_clean = hostname.strip("[]")
    try:
        ipaddress.ip_address(host_clean)
        return True
    except ValueError:
        pass
    # Detect obfuscated hex/octal IPv4 like 0x7f.0.0.1
    if re.fullmatch(r"(?:0x[0-9a-fA-F]+|\d+)(?:\.(?:0x[0-9a-fA-F]+|\d+)){3}", host_clean):
        return True
    return False


def validate_and_parse_url(raw_url: str) -> dict:
    """
    Validate and parse a raw URL string safely without making network calls.
    Raises ValueError with a clear user-facing message if invalid.
    """
    if not isinstance(raw_url, str):
        raise ValueError("URL must be a text string.")

    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("Please enter a website URL to scan.")

    if len(cleaned) > 2048:
        raise ValueError("URL is too long (maximum 2048 characters).")

    if any(ch.isspace() for ch in cleaned) or any(ord(ch) < 32 for ch in cleaned):
        raise ValueError("URL cannot contain spaces or control characters.")

    scheme_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$", cleaned)
    explicit_scheme = "none"
    url_for_parse = cleaned

    if scheme_match and "://" in cleaned[: len(scheme_match.group(1)) + 3]:
        explicit_scheme = scheme_match.group(1).lower()
        if explicit_scheme in BLOCKED_SCHEMES:
            raise ValueError(f"Unsupported or unsafe URL scheme: '{explicit_scheme}:'.")
        if explicit_scheme not in {"http", "https"}:
            raise ValueError(
                f"Only HTTP and HTTPS website URLs are supported (got '{explicit_scheme}://')."
            )
    elif scheme_match and scheme_match.group(1).lower() in BLOCKED_SCHEMES:
        raise ValueError(
            f"Unsupported or unsafe URL scheme: '{scheme_match.group(1).lower()}:'."
        )
    else:
        url_for_parse = f"http://{cleaned}"

    try:
        parsed = urlsplit(url_for_parse)
    except ValueError as exc:
        raise ValueError("The entered text is not a valid URL structure.") from exc

    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        raise ValueError("Could not find a valid domain name or IP address in the URL.")

    has_ip = _is_ip_address(hostname)
    if not has_ip:
        if "." not in hostname or hostname.startswith(".") or ".." in hostname:
            raise ValueError("Please enter a valid domain name (e.g., https://example.com).")
        # Basic RFC-like label validation (allows punycode and underscores in subdomains if seen)
        labels = hostname.split(".")
        if len(labels[-1]) < 2 or not re.fullmatch(r"[a-z0-9-]+", labels[-1]):
            raise ValueError("The URL does not have a valid top-level domain.")
        for label in labels:
            if not label or len(label) > 63:
                raise ValueError("The URL contains an invalid domain label.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("The URL contains an invalid port number.") from exc

    ext = _TLD_EXTRACTOR(hostname)
    registered_domain = (
        f"{ext.domain}.{ext.suffix}".lower() if ext.domain and ext.suffix else hostname
    )
    subdomain = (ext.subdomain or "").lower()
    tld = (ext.suffix or "").lower()

    # Normalized scheme-independent body for consistent ML feature extraction
    netloc_clean = parsed.netloc.lower()
    path = parsed.path or ""
    query = parsed.query or ""
    fragment = parsed.fragment or ""

    normalized_body = netloc_clean + path
    if query:
        normalized_body += "?" + query
    if fragment:
        normalized_body += "#" + fragment

    display_url = cleaned if explicit_scheme != "none" else f"http://{cleaned}"

    return {
        "raw_url": cleaned,
        "display_url": display_url,
        "normalized_body": normalized_body,
        "explicit_scheme": explicit_scheme,
        "uses_https": explicit_scheme == "https",
        "hostname": hostname,
        "registered_domain": registered_domain,
        "sld": (ext.domain or "").lower(),
        "subdomain": subdomain,
        "tld": tld,
        "path": path,
        "query": query,
        "port": port,
        "has_ip": has_ip,
    }


def extract_features(raw_url: str, validate: bool = True) -> tuple[dict[str, float], dict]:
    """
    Extract ML feature dictionary and human-readable security inspection details.
    """
    if validate:
        parsed = validate_and_parse_url(raw_url)
    else:
        # Fast fallback for batch dataset preprocessing after dataset-level cleaning
        parsed = validate_and_parse_url(raw_url)

    # Normalize cosmetic 'www.' prefix for ML features so bare domains like
    # google.com and www.google.com receive identical structural representations.
    hostname = parsed["hostname"]
    host_for_features = (
        hostname[4:] if hostname.startswith("www.") and len(hostname) > 4 else hostname
    )
    netloc_for_features = (
        f"{host_for_features}:{parsed['port']}" if parsed["port"] is not None else host_for_features
    )
    path = parsed["path"]
    query = parsed["query"]
    body = netloc_for_features + path + (f"?{query}" if query else "")
    body_lower = body.lower()
    subdomain = parsed["subdomain"]
    sld = parsed["sld"]
    tld = parsed["tld"]
    path_and_query = f"{path}?{query}".lower() if query else path.lower()

    url_length = len(body)
    hostname_length = len(host_for_features)
    path_length = len(path)
    query_length = len(query)
    has_ip = 1 if parsed["has_ip"] else 0

    num_dots = body.count(".")
    num_hyphens_host = host_for_features.count("-")
    num_hyphens_total = body.count("-")
    num_underscores = body.count("_")
    num_slashes = path_and_query.count("/")
    num_question_marks = body.count("?")
    num_equals = body.count("=")
    num_at_symbols = body.count("@")
    num_ampersands = body.count("&")
    num_percent = body.count("%")

    # Exclude generic 'www' prefix from subdomain depth so www.google.com == 0
    subdomain_parts = [p for p in subdomain.split(".") if p and p != "www"] if subdomain else []
    num_subdomains = len(subdomain_parts)

    has_double_slash_redirect = 1 if "//" in path_and_query else 0
    has_prefix_suffix_dash = 1 if "-" in sld else 0
    is_shortened = 1 if parsed["registered_domain"] in SHORTENING_DOMAINS else 0

    matched_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in body_lower]
    suspicious_keyword_count = len(matched_keywords)

    tld_parts = tld.split(".") if tld else []
    has_suspicious_tld = 1 if any(part in SUSPICIOUS_TLDS for part in tld_parts) else 0

    digit_count = sum(ch.isdigit() for ch in body)
    digit_ratio = round(digit_count / max(url_length, 1), 4)
    hostname_digit_count = sum(ch.isdigit() for ch in host_for_features)
    special_char_count = sum(not ch.isalnum() for ch in body)
    hostname_entropy = _shannon_entropy(host_for_features)

    path_segments = [seg for seg in path.split("/") if seg]
    path_depth = len(path_segments)
    has_punycode = 1 if "xn--" in hostname else 0
    has_port_in_url = 1 if parsed["port"] is not None else 0

    # Brand impersonation: target brand appears in subdomain or path, NOT as main domain SLD
    matched_brands = []
    sub_and_path = f"{subdomain} {path_and_query}".lower()
    for brand in TARGET_BRANDS:
        if brand in sub_and_path and brand not in sld:
            matched_brands.append(brand)
    # Also catch brand + hyphenated phishing domain like "paypal-secure-verify.com"
    if not matched_brands and "-" in sld:
        for brand in TARGET_BRANDS:
            if brand in sld and sld != brand:
                matched_brands.append(brand)

    brand_impersonation = 1 if matched_brands else 0

    sub_for_tld_check = ".".join(subdomain_parts)
    tld_in_subdomain_or_path = (
        1
        if (
            EMBEDDED_TLD_PATTERN.search(sub_for_tld_check)
            or EMBEDDED_TLD_PATTERN.search(path.lower())
        )
        else 0
    )

    features = {
        "url_length": float(url_length),
        "hostname_length": float(hostname_length),
        "path_length": float(path_length),
        "query_length": float(query_length),
        "has_ip_address": float(has_ip),
        "num_dots": float(num_dots),
        "num_hyphens_host": float(num_hyphens_host),
        "num_hyphens_total": float(num_hyphens_total),
        "num_underscores": float(num_underscores),
        "num_slashes": float(num_slashes),
        "num_question_marks": float(num_question_marks),
        "num_equals": float(num_equals),
        "num_at_symbols": float(num_at_symbols),
        "num_ampersands": float(num_ampersands),
        "num_percent": float(num_percent),
        "num_subdomains": float(num_subdomains),
        "has_double_slash_redirect": float(has_double_slash_redirect),
        "has_prefix_suffix_dash": float(has_prefix_suffix_dash),
        "is_shortened_url": float(is_shortened),
        "suspicious_keyword_count": float(suspicious_keyword_count),
        "has_suspicious_tld": float(has_suspicious_tld),
        "digit_count": float(digit_count),
        "digit_ratio": float(digit_ratio),
        "hostname_digit_count": float(hostname_digit_count),
        "special_char_count": float(special_char_count),
        "hostname_entropy": float(hostname_entropy),
        "path_depth": float(path_depth),
        "has_punycode": float(has_punycode),
        "has_port_in_url": float(has_port_in_url),
        "brand_impersonation": float(brand_impersonation),
        "tld_in_subdomain_or_path": float(tld_in_subdomain_or_path),
    }

    reasons = _build_security_reasons(
        parsed=parsed,
        features=features,
        matched_keywords=matched_keywords,
        matched_brands=matched_brands,
    )

    details = {
        **parsed,
        "matched_keywords": matched_keywords,
        "matched_brands": matched_brands,
        "reasons": reasons,
        "feature_summary": {
            "url_length": url_length,
            "uses_https": parsed["uses_https"],
            "explicit_scheme": parsed["explicit_scheme"],
            "has_ip_address": bool(has_ip),
            "num_subdomains": num_subdomains,
            "suspicious_keyword_count": suspicious_keyword_count,
            "has_suspicious_tld": bool(has_suspicious_tld),
            "is_shortened_url": bool(is_shortened),
            "brand_impersonation": bool(brand_impersonation),
            "hostname_entropy": hostname_entropy,
            "special_char_count": special_char_count,
        },
    }
    return features, details


def _build_security_reasons(
    parsed: dict,
    features: dict[str, float],
    matched_keywords: list[str],
    matched_brands: list[str],
) -> list[dict[str, str]]:
    """Build clear, non-technical + technical security findings for the UI."""
    reasons: list[dict[str, str]] = []

    if parsed["explicit_scheme"] == "https":
        reasons.append(
            {
                "severity": "safe",
                "title": "HTTPS Encryption Present",
                "detail": "The URL uses HTTPS, meaning traffic is encrypted in transit (note: phishing sites can also obtain HTTPS certificates).",
            }
        )
    elif parsed["explicit_scheme"] == "http":
        reasons.append(
            {
                "severity": "warning",
                "title": "No HTTPS Encryption (HTTP)",
                "detail": "The URL uses unencrypted HTTP, so sensitive data such as passwords or card numbers could be intercepted.",
            }
        )
    else:
        reasons.append(
            {
                "severity": "warning",
                "title": "Protocol Not Specified",
                "detail": "No https:// or http:// scheme was entered; verify the site loads over valid HTTPS before entering any data.",
            }
        )

    if features["has_ip_address"]:
        reasons.append(
            {
                "severity": "danger",
                "title": "IP Address Used Instead of Domain Name",
                "detail": f"The host '{parsed['hostname']}' is a raw IP address, a common technique used to hide attacker infrastructure.",
            }
        )

    if matched_brands:
        brands_str = ", ".join(b.title() for b in matched_brands[:3])
        reasons.append(
            {
                "severity": "danger",
                "title": f"Possible Brand Impersonation ({brands_str})",
                "detail": f"Known brand name(s) ({brands_str}) appear outside the primary registered domain '{parsed['registered_domain']}'.",
            }
        )

    if features["tld_in_subdomain_or_path"]:
        reasons.append(
            {
                "severity": "danger",
                "title": "Deceptive Domain Pattern in Subdomain or Path",
                "detail": "Another domain extension (such as .com or .org) appears inside the subdomain or path to mimic a trusted site.",
            }
        )

    if features["num_at_symbols"] > 0:
        reasons.append(
            {
                "severity": "danger",
                "title": "Contains '@' Symbol Obfuscation",
                "detail": "Browsers ignore text before '@' in URL authority sections, which attackers exploit to disguise the true destination.",
            }
        )

    if features["has_punycode"]:
        reasons.append(
            {
                "severity": "danger",
                "title": "Punycode / IDN Homograph Domain Detected",
                "detail": "The domain starts with 'xn--', which can be used to render lookalike characters mimicking legitimate brands.",
            }
        )

    if features["has_suspicious_tld"]:
        reasons.append(
            {
                "severity": "warning",
                "title": f"High-Risk Top-Level Domain (.{parsed['tld']})",
                "detail": f"The '.{parsed['tld']}' extension is frequently abused in automated phishing campaigns.",
            }
        )

    if features["is_shortened_url"]:
        reasons.append(
            {
                "severity": "warning",
                "title": "URL Shortener Detected",
                "detail": f"'{parsed['registered_domain']}' hides the true destination URL, making it harder to verify before clicking.",
            }
        )

    if matched_keywords:
        kw_preview = ", ".join(matched_keywords[:5])
        reasons.append(
            {
                "severity": "warning",
                "title": f"Suspicious Phishing Keywords ({len(matched_keywords)})",
                "detail": f"Detected urgency/credential terms in the URL: {kw_preview}.",
            }
        )

    if features["url_length"] > 75:
        reasons.append(
            {
                "severity": "warning",
                "title": f"Unusually Long URL ({int(features['url_length'])} chars)",
                "detail": "Long URLs are often used to obscure suspicious domains or pass encoded tracking/phishing payloads.",
            }
        )

    if features["num_subdomains"] >= 3:
        reasons.append(
            {
                "severity": "warning",
                "title": f"Excessive Subdomains ({int(features['num_subdomains'])})",
                "detail": "Multiple nested subdomains can be used to make a malicious domain look like an official portal.",
            }
        )

    if features["has_prefix_suffix_dash"] or features["num_hyphens_host"] >= 2:
        reasons.append(
            {
                "severity": "warning",
                "title": "Hyphenated Domain Structure",
                "detail": "Legitimate brands rarely use multiple hyphens in their main domain; attackers often add dashes like 'secure-login-brand'.",
            }
        )

    if features["has_double_slash_redirect"]:
        reasons.append(
            {
                "severity": "warning",
                "title": "Unexpected '//' Redirect in Path",
                "detail": "Double slashes after the domain often indicate open-redirect chaining or URL obfuscation.",
            }
        )

    if features["hostname_entropy"] >= 3.8 and features["hostname_length"] >= 15:
        reasons.append(
            {
                "severity": "warning",
                "title": "High Hostname Randomness",
                "detail": "The domain name exhibits high character entropy, often seen in auto-generated phishing domains.",
            }
        )

    if not any(r["severity"] in {"danger", "warning"} for r in reasons):
        reasons.append(
            {
                "severity": "safe",
                "title": "Clean Structural & Lexical Profile",
                "detail": "No suspicious symbols, IP hostnames, brand spoofing, or excessive URL obfuscation patterns were detected.",
            }
        )

    return reasons


def features_to_vector(features: dict[str, float]) -> list[float]:
    """Convert feature dict to an ordered list matching FEATURE_NAMES."""
    return [features[name] for name in FEATURE_NAMES]
