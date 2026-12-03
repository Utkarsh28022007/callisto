"""Explainable phishing detection engine combining Scikit-learn TF-IDF + Logistic Regression with static URL & linguistic inspection."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import joblib
import numpy as np

from ml.train_models import MESSAGE_MODEL_PATH, URL_MODEL_PATH, ensure_models_trained

# Multi-part public suffixes for accurate registered-domain extraction
MULTI_PART_SUFFIXES = {
    "co.in", "ac.in", "gov.in", "org.in", "net.in", "nic.in", "edu.in",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "edu.au", "gov.au", "co.jp", "ne.jp", "or.jp", "com.br", "com.sg",
}

RISKY_TLDS = {
    "top", "xyz", "tk", "ml", "ga", "cf", "gq", "icu", "buzz", "click",
    "cfd", "work", "ru", "cc", "online", "club", "info", "loan", "win", "bid",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly", "tiny.cc", "lnkd.in",
}

# Known high-target brands and their legitimate registered domains
KNOWN_BRANDS: dict[str, dict[str, Any]] = {
    "paypal": {"label": "PayPal", "domains": {"paypal.com", "paypal.me"}},
    "google": {"label": "Google", "domains": {"google.com", "google.co.in", "gmail.com", "youtube.com"}},
    "microsoft": {"label": "Microsoft", "domains": {"microsoft.com", "microsoftonline.com", "live.com", "outlook.com", "azure.com", "office.com"}},
    "apple": {"label": "Apple", "domains": {"apple.com", "icloud.com"}},
    "amazon": {"label": "Amazon", "domains": {"amazon.com", "amazon.in", "amazon.co.uk", "amzn.to"}},
    "hdfcbank": {"label": "HDFC Bank", "domains": {"hdfcbank.com"}},
    "hdfc": {"label": "HDFC Bank", "domains": {"hdfcbank.com"}},
    "sbi": {"label": "SBI", "domains": {"onlinesbi.sbi", "sbi.co.in", "sbi.bank"}},
    "icici": {"label": "ICICI Bank", "domains": {"icicibank.com"}},
    "chase": {"label": "Chase Bank", "domains": {"chase.com"}},
    "bankofamerica": {"label": "Bank of America", "domains": {"bankofamerica.com"}},
    "wellsfargo": {"label": "Wells Fargo", "domains": {"wellsfargo.com"}},
    "citibank": {"label": "Citibank", "domains": {"citi.com", "citibank.com"}},
    "hsbc": {"label": "HSBC", "domains": {"hsbc.com", "hsbc.co.uk"}},
    "paytm": {"label": "Paytm", "domains": {"paytm.com"}},
    "netflix": {"label": "Netflix", "domains": {"netflix.com"}},
    "whatsapp": {"label": "WhatsApp", "domains": {"whatsapp.com", "whatsapp.net"}},
    "instagram": {"label": "Instagram", "domains": {"instagram.com"}},
    "facebook": {"label": "Facebook", "domains": {"facebook.com", "fb.com"}},
    "linkedin": {"label": "LinkedIn", "domains": {"linkedin.com"}},
    "github": {"label": "GitHub", "domains": {"github.com"}},
    "dhl": {"label": "DHL", "domains": {"dhl.com"}},
    "fedex": {"label": "FedEx", "domains": {"fedex.com"}},
    "usps": {"label": "USPS", "domains": {"usps.com"}},
    "indiapost": {"label": "India Post", "domains": {"indiapost.gov.in"}},
    "binance": {"label": "Binance", "domains": {"binance.com"}},
    "coinbase": {"label": "Coinbase", "domains": {"coinbase.com"}},
    "irs": {"label": "IRS", "domains": {"irs.gov"}},
    "incometax": {"label": "Income Tax India", "domains": {"incometax.gov.in"}},
    "docusign": {"label": "DocuSign", "domains": {"docusign.com", "docusign.net"}},
    "dropbox": {"label": "Dropbox", "domains": {"dropbox.com"}},
    "zoom": {"label": "Zoom", "domains": {"zoom.us", "zoom.com"}},
    "steam": {"label": "Steam", "domains": {"steampowered.com", "steamcommunity.com"}},
}

TRUSTED_GENERAL_DOMAINS = {
    "python.org", "palletsprojects.com", "scikit-learn.org", "wikipedia.org",
    "mozilla.org", "stackoverflow.com", "bbc.com", "nytimes.com", "nist.gov",
    "cisa.gov", "owasp.org", "cloudflare.com", "spotify.com", "airtel.in",
    "irctc.co.in", "mit.edu", "coursera.org", "pypi.org", "npmjs.com",
    "reddit.com", "ycombinator.com", "stripe.com", "vercel.com", "tailwindcss.com",
    "sqlite.org", "who.int", "nasa.gov", "harvard.edu", "stanford.edu",
    "royalmail.com", "walmart.com", "uber.com",
}

DECEPTIVE_URL_KEYWORDS = {
    "login", "signin", "verify", "kyc", "update", "secure", "auth", "account",
    "unlock", "billing", "refund", "claim", "reward", "wallet", "password",
    "reset", "confirm", "suspend", "appeal", "portal", "webscr", "validation",
}

URL_REGEX = re.compile(
    r"(?:hxxps?://|https?://)[^\s<>\"'()]+|(?:[a-zA-Z0-9-]+\[\.\][a-zA-Z0-9.\[\]-]+(?:/[^\s<>\"'()]*)?)",
    re.IGNORECASE,
)

BARE_DOMAIN_REGEX = re.compile(
    r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|org|net|edu|gov|in|co\.in|co\.uk|top|xyz|tk|ml|ga|cf|icu|buzz|click|cfd|ru|cc|online|io|ai)(?:/[^\s<>\"'()]*)?\b",
    re.IGNORECASE,
)

# Linguistic / Behavioral cue definitions
MESSAGE_CUE_RULES: list[dict[str, Any]] = [
    {
        "id": "credential_request",
        "category": "Credential / Sensitive Data Request",
        "severity": "high",
        "weight": 26,
        "pattern": re.compile(
            r"\b(?:enter\s+(?:your\s+)?(?:otp|pin|password|cvv|card|ssn)|upi\s*pin|atm\s*pin|cvv|seed\s*phrase|backup\s*key|routing\s*number|pan\s+and\s+aadhaar|aadhaar\s+details|submit\s+your\s+ssn|corporate\s+credentials|email\s+password|netbanking\s+login|forward\s+the\s+code|share\s+(?:this|the)\s+otp)\b",
            re.IGNORECASE,
        ),
        "reason": "Requests sensitive credentials, PINs, OTP forwarding, or government/banking identifiers.",
    },
    {
        "id": "kyc_account_threat",
        "category": "Account Suspension / KYC Threat",
        "severity": "high",
        "weight": 22,
        "pattern": re.compile(
            r"\b(?:account\s+(?:has\s+been\s+|will\s+be\s+)?(?:suspended|blocked|locked|disabled|restricted|deactivated|frozen|deleted|limited|on\s+hold)|kyc\s+(?:pending|expired|expires|incomplete|update|verification)|permanently\s+freeze|account\s+termination|violated\s+copyright|arrest\s+warrant|disconnected\s+tonight)\b",
            re.IGNORECASE,
        ),
        "reason": "Threatens account suspension, disconnection, or legal penalty to trigger panic.",
    },
    {
        "id": "urgency_pressure",
        "category": "Artificial Urgency",
        "severity": "medium",
        "weight": 15,
        "pattern": re.compile(
            r"\b(?:urgent|urgently|immediately|within\s+\d+\s*(?:hours?|hrs?|minutes?|mins?)|before\s+midnight|final\s+(?:notice|reminder)|expires?\s+today|today\s+only|act\s+now|right\s+now|asap|mandatory\s+(?:mfa|kyc|verification)|last\s+chance)\b",
            re.IGNORECASE,
        ),
        "reason": "Uses high-pressure deadlines to rush you into acting before verifying.",
    },
    {
        "id": "financial_lure",
        "category": "Suspicious Fee / Payment / Gift Card",
        "severity": "medium",
        "weight": 16,
        "pattern": re.compile(
            r"\b(?:gift\s*cards?|redelivery\s+fee|customs\s+(?:fee|duty|clearance)|unpaid\s+(?:toll|shipping|bill|invoice)|processing\s+fee|tax\s+refund|wire\s+transfer|handling\s+fee|payment\s+(?:failed|declined)|retry\s+payment)\b",
            re.IGNORECASE,
        ),
        "reason": "Pressures for urgent small fees, gift cards, or fake payment/refund verification.",
    },
    {
        "id": "reward_bait",
        "category": "Too-Good-To-Be-True Reward / Job Bait",
        "severity": "medium",
        "weight": 15,
        "pattern": re.compile(
            r"\b(?:congratulations|lucky\s+(?:draw|visitor|winner)|claim\s+your\s+prize|won\s+\$|cashback|free\s+(?:iphone|data)|airdrop|part-time\s+remote|daily\s+for\s+simple|instant\s+personal\s+loan|zero\s+documents)\b",
            re.IGNORECASE,
        ),
        "reason": "Promises unexpected prizes, cashbacks, crypto airdrops, or easy high-paying tasks.",
    },
    {
        "id": "coercive_cta",
        "category": "Urgent Verification Call-to-Action",
        "severity": "low",
        "weight": 10,
        "pattern": re.compile(
            r"\b(?:verify\s+(?:immediately|now|here|your\s+identity|your\s+account|billing)|click\s+here|unlock\s+now|restore\s+access|update\s+(?:kyc|payment|card|address)|connect\s+your\s+metamask|confirm\s+your\s+(?:identity|card|student\s+id))\b",
            re.IGNORECASE,
        ),
        "reason": "Pushes an immediate verification or login action via an external link.",
    },
    {
        "id": "hinglish_scam",
        "category": "Regional Social-Engineering Cue",
        "severity": "medium",
        "weight": 16,
        "pattern": re.compile(
            r"\b(?:turant|warna|band\s+ho\s+jayega|jeeta\s+hai|daal\s+kar|aaj\s+raat|link\s+par\s+click)\b",
            re.IGNORECASE,
        ),
        "reason": "Uses urgent regional phishing phrases urging immediate link clicks or PIN entry.",
    },
]

# Genuine safety warnings inside legitimate OTP/security messages
SAFE_OTP_WARNING_REGEX = re.compile(
    r"(?:do\s+not|don't|never)\s+(?:share|disclose|forward)\s+(?:this\s+|your\s+)?(?:otp|pin|cvv|code|password)[^.!?\n]*[.!?\n]?",
    re.IGNORECASE,
)

_LOADED_MODELS: dict[str, Any] = {}


def get_models() -> tuple[Any, Any]:
    """Lazy-load trained Scikit-learn message and URL pipelines."""
    if "message" not in _LOADED_MODELS or "url" not in _LOADED_MODELS:
        ensure_models_trained()
        _LOADED_MODELS["message"] = joblib.load(MESSAGE_MODEL_PATH)
        _LOADED_MODELS["url"] = joblib.load(URL_MODEL_PATH)
    return _LOADED_MODELS["message"], _LOADED_MODELS["url"]


def _normalize_leet(text: str) -> str:
    return (
        text.lower()
        .replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("5", "s")
        .replace("rn", "m")
        .replace("vv", "w")
    )


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _has_mixed_script(text: str) -> bool:
    has_ascii = any("a" <= ch.lower() <= "z" for ch in text)
    has_non_ascii = any(ord(ch) > 127 for ch in text)
    return has_ascii and has_non_ascii


def _defang_url(raw_url: str) -> str:
    """Create a strictly non-clickable defanged representation for safe display."""
    cleaned = raw_url.strip()
    cleaned = re.sub(r"^https://", "hxxps://", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"^http://", "hxxp://", cleaned, flags=re.IGNORECASE)
    return cleaned.replace(".", "[.]")


def _refang_for_parsing(raw_url: str) -> str:
    s = raw_url.strip()
    s = re.sub(r"^hxxps://", "https://", s, flags=re.IGNORECASE)
    s = re.sub(r"^hxxp://", "http://", s, flags=re.IGNORECASE)
    s = s.replace("[.]", ".")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", s):
        s = "http://" + s
    return s


def _extract_registered_domain(host: str) -> tuple[str, str, str]:
    """Return (subdomains, registered_domain, tld) for a hostname."""
    host = host.lower().strip(".")
    if not host:
        return "", "", ""
    try:
        ipaddress.ip_address(host)
        return "", host, "IP"
    except ValueError:
        pass

    parts = [p for p in host.split(".") if p]
    if len(parts) == 1:
        return "", parts[0], ""
    last_two = ".".join(parts[-2:])
    if len(parts) >= 3 and last_two in MULTI_PART_SUFFIXES:
        reg_domain = ".".join(parts[-3:])
        subdomains = ".".join(parts[:-3])
        tld = last_two
    else:
        reg_domain = last_two
        subdomains = ".".join(parts[:-2])
        tld = parts[-1]
    return subdomains, reg_domain, tld


def parse_url_anatomy(raw_url: str) -> dict[str, Any]:
    """Statically parse a URL into anatomical components without making any network requests."""
    had_explicit_scheme = bool(re.match(r"^(?:hxxps?|https?)://", raw_url.strip(), re.IGNORECASE))
    parsed = urlparse(_refang_for_parsing(raw_url))
    scheme = parsed.scheme.lower() if had_explicit_scheme else "none"

    netloc = parsed.netloc
    has_at = "@" in netloc
    userinfo = ""
    host_port = netloc
    if has_at:
        userinfo, host_port = netloc.rsplit("@", 1)

    port = ""
    host = host_port
    if ":" in host_port and not host_port.startswith("["):
        host, port = host_port.rsplit(":", 1)

    subdomains, reg_domain, tld = _extract_registered_domain(host)
    path_query = parsed.path or "/"
    if parsed.query:
        path_query += "?" + parsed.query

    return {
        "raw": raw_url.strip(),
        "defanged": _defang_url(raw_url),
        "scheme": scheme,
        "userinfo": userinfo,
        "has_at": has_at,
        "host": host.lower(),
        "port": port,
        "subdomains": subdomains,
        "registered_domain": reg_domain,
        "tld": tld,
        "path_query": path_query,
        "length": len(raw_url.strip()),
    }


def _find_token_spans(text: str, tokens: list[str], category: str, reason: str, severity: str) -> list[dict[str, Any]]:
    spans: list[dict[str, Any]] = []
    seen_ranges: set[tuple[int, int]] = set()
    for tok in tokens:
        if not tok or len(tok) < 2:
            continue
        for match in re.finditer(re.escape(tok), text, re.IGNORECASE):
            rng = (match.start(), match.end())
            if rng not in seen_ranges:
                seen_ranges.add(rng)
                spans.append({
                    "start": match.start(),
                    "end": match.end(),
                    "text": text[match.start():match.end()],
                    "category": category,
                    "reason": reason,
                    "severity": severity,
                })
    return spans


def _merge_spans(spans: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sort and deduplicate overlapping spans, keeping higher severity first."""
    sev_rank = {"high": 3, "medium": 2, "low": 1}
    sorted_spans = sorted(
        spans,
        key=lambda s: (s["start"], -sev_rank.get(s["severity"], 0), -(s["end"] - s["start"])),
    )
    merged: list[dict[str, Any]] = []
    for sp in sorted_spans:
        if sp["start"] >= sp["end"]:
            continue
        if not merged or sp["start"] >= merged[-1]["end"]:
            merged.append(sp)
        else:
            prev = merged[-1]
            if sev_rank.get(sp["severity"], 0) > sev_rank.get(prev["severity"], 0):
                merged[-1] = sp
    return merged


def _inspect_url_heuristics(raw_url: str) -> dict[str, Any]:
    """Run deterministic structural & brand-spoofing inspection on a single URL."""
    anatomy = parse_url_anatomy(raw_url)
    host = anatomy["host"]
    reg_domain = anatomy["registered_domain"]
    subdomains = anatomy["subdomains"]
    tld = anatomy["tld"]

    findings: list[dict[str, Any]] = []
    spans: list[dict[str, Any]] = []
    bonus_points = 0

    # Check if exact trusted domain
    all_trusted = set(TRUSTED_GENERAL_DOMAINS)
    matched_brand_official = None
    for bkey, binfo in KNOWN_BRANDS.items():
        all_trusted.update(binfo["domains"])
        if reg_domain in binfo["domains"]:
            matched_brand_official = binfo["label"]

    is_trusted = reg_domain in all_trusted

    if is_trusted and not anatomy["has_at"]:
        bonus_points -= 22
        findings.append({
            "id": "trusted_domain",
            "title": f"Verified Official Domain ({reg_domain})",
            "detail": f"The registered domain '{reg_domain}' matches a known legitimate domain"
            + (f" belonging to {matched_brand_official}." if matched_brand_official else "."),
            "severity": "safe",
            "weight": -22,
        })

    # 1. IP host
    is_ip = tld == "IP"
    if is_ip:
        bonus_points += 30
        findings.append({
            "id": "ip_host",
            "title": "Raw IP Address Used Instead of Domain",
            "detail": f"Link points directly to IP '{host}' instead of a verifiable registered domain.",
            "severity": "high",
            "weight": 30,
        })
        spans.extend(_find_token_spans(raw_url, [host], "IP Host", "Raw IP address hides true website identity.", "high"))

    # 2. @ credential trick
    if anatomy["has_at"]:
        bonus_points += 28
        findings.append({
            "id": "at_symbol",
            "title": "'@' Credential-Masking Trick",
            "detail": f"Browsers ignore everything before '@' ('{anatomy['userinfo']}@') and actually navigate to '{host}'.",
            "severity": "high",
            "weight": 28,
        })
        spans.extend(_find_token_spans(raw_url, [f"{anatomy['userinfo']}@"], "URL Obfuscation", "Browsers ignore text before '@' and open the domain after it.", "high"))

    # 3. Missing HTTPS
    if anatomy["scheme"] == "http":
        bonus_points += 12 if not is_trusted else 4
        findings.append({
            "id": "no_https",
            "title": "Unencrypted HTTP Connection",
            "detail": "Uses plain 'http://' instead of encrypted 'https://', exposing any submitted data.",
            "severity": "medium",
            "weight": 12,
        })
        spans.extend(_find_token_spans(raw_url, ["http://", "hxxp://"], "Insecure Protocol", "Unencrypted HTTP lacks TLS verification.", "medium"))

    # 4. Punycode / Mixed script homoglyphs
    if "xn--" in host:
        bonus_points += 26
        findings.append({
            "id": "punycode",
            "title": "Punycode / Internationalized Lookalike Domain",
            "detail": f"Hostname '{host}' contains 'xn--' Punycode encoding, often used for lookalike homograph attacks.",
            "severity": "high",
            "weight": 26,
        })
        spans.extend(_find_token_spans(raw_url, [host], "Punycode Homograph", "Punycode domain can visually mimic trusted brand characters.", "high"))
    elif _has_mixed_script(host):
        bonus_points += 28
        findings.append({
            "id": "mixed_script",
            "title": "Mixed-Script Homoglyph Characters",
            "detail": f"Hostname '{host}' mixes non-ASCII characters with Latin letters to impersonate a domain.",
            "severity": "high",
            "weight": 28,
        })
        spans.extend(_find_token_spans(raw_url, [host], "Homoglyph Spoofing", "Contains non-Latin lookalike characters.", "high"))

    # 5. URL Shortener
    if reg_domain in URL_SHORTENERS:
        bonus_points += 20
        findings.append({
            "id": "url_shortener",
            "title": f"Obscured Destination via Shortener ({reg_domain})",
            "detail": "URL shorteners mask the true final landing page, making destination verification impossible at a glance.",
            "severity": "medium",
            "weight": 20,
        })
        spans.extend(_find_token_spans(raw_url, [reg_domain], "URL Shortener", "Hides the true destination domain.", "medium"))

    # 6. Risky TLD
    if tld in RISKY_TLDS and not is_trusted:
        bonus_points += 18
        findings.append({
            "id": "risky_tld",
            "title": f"High-Risk Top-Level Domain (.{tld})",
            "detail": f"The '.{tld}' extension is disproportionately abused in disposable phishing campaigns.",
            "severity": "medium",
            "weight": 18,
        })
        spans.extend(_find_token_spans(raw_url, [f".{tld}", f"[.]{tld}"], "Risky TLD", f"'.{tld}' is frequently abused by phishing kits.", "medium"))

    # 7. Brand in subdomain or lookalike domain (only if not official domain)
    if not is_trusted and not is_ip:
        reg_label = reg_domain.split(".")[0] if reg_domain else ""
        norm_reg = _normalize_leet(reg_label.replace("-", ""))
        sub_norm = _normalize_leet(subdomains)
        matched_spoof = False

        for bkey, binfo in KNOWN_BRANDS.items():
            if len(bkey) < 3:
                continue
            # Brand stuffed into subdomain (e.g., sbi.co.in.verify-kyc.xyz)
            if bkey in sub_norm:
                bonus_points += 30
                findings.append({
                    "id": "brand_subdomain",
                    "title": f"Brand Impersonation in Subdomain ({binfo['label']})",
                    "detail": f"'{binfo['label']}' appears in the subdomain ('{subdomains}'), while the real owner is '{reg_domain}'.",
                    "severity": "high",
                    "weight": 30,
                })
                spans.extend(_find_token_spans(raw_url, [subdomains], "Subdomain Spoofing", f"Abuses '{binfo['label']}' in subdomain; true domain is '{reg_domain}'.", "high"))
                matched_spoof = True
                break

            # Lookalike or brand-plus-words in registered domain (e.g., paypa1-secure.com, hdfc-kyc-update.top)
            if bkey in norm_reg or (
                len(reg_label) >= 4
                and _levenshtein(norm_reg, bkey) <= (1 if len(bkey) <= 5 else 2)
            ):
                bonus_points += 28
                findings.append({
                    "id": "brand_lookalike",
                    "title": f"Brand Lookalike / Typosquatting ({binfo['label']})",
                    "detail": f"Registered domain '{reg_domain}' mimics '{binfo['label']}' using extra keywords or lookalike characters.",
                    "severity": "high",
                    "weight": 28,
                })
                spans.extend(_find_token_spans(raw_url, [reg_label], "Brand Lookalike", f"Mimics official '{binfo['label']}' domain.", "high"))
                matched_spoof = True
                break

        # 8. Deceptive keywords inside untrusted domain
        host_tokens = re.findall(r"[a-zA-Z0-9]+", host)
        found_kw = [t for t in host_tokens if t.lower() in DECEPTIVE_URL_KEYWORDS]
        if found_kw:
            unique_kw = list(dict.fromkeys(found_kw))
            pts = 16 if not matched_spoof else 8
            bonus_points += pts
            findings.append({
                "id": "deceptive_host_keywords",
                "title": f"Deceptive Security Keywords in Hostname ({', '.join(unique_kw[:4])})",
                "detail": f"Untrusted domain contains lure terms ({', '.join(unique_kw[:4])}) designed to appear official.",
                "severity": "medium",
                "weight": pts,
            })
            spans.extend(_find_token_spans(raw_url, unique_kw, "Deceptive Domain Keyword", "Security/action word placed inside an untrusted hostname.", "medium"))

    # 9. Excessive subdomains / hyphens / length
    sub_labels = [s for s in subdomains.split(".") if s] if subdomains else []
    if len(sub_labels) >= 3 and not is_trusted:
        bonus_points += 12
        findings.append({
            "id": "excessive_subdomains",
            "title": f"Deep Subdomain Nesting ({len(sub_labels)} levels)",
            "detail": "Multiple subdomains push the real registered domain out of view on mobile screens.",
            "severity": "medium",
            "weight": 12,
        })

    if host.count("-") >= 3 and not is_trusted:
        bonus_points += 10
        findings.append({
            "id": "excessive_hyphens",
            "title": f"Excessive Hyphens in Domain ({host.count('-')})",
            "detail": "Legitimate brands rarely use many hyphens in their primary login domain.",
            "severity": "low",
            "weight": 10,
        })

    if anatomy["length"] > 80 and not is_trusted:
        bonus_points += 8
        findings.append({
            "id": "long_url",
            "title": f"Unusually Long URL ({anatomy['length']} chars)",
            "detail": "Long URLs are often used to obscure suspicious domains or pass tracking/phishing payloads.",
            "severity": "low",
            "weight": 8,
        })

    return {
        "anatomy": anatomy,
        "findings": findings,
        "spans": _merge_spans(spans),
        "bonus_points": bonus_points,
        "is_trusted": is_trusted,
    }


def _extract_top_message_features(model: Any, text: str, top_n: int = 6) -> list[dict[str, Any]]:
    """Extract real local TF-IDF * LogisticRegression coefficient attributions for a message."""
    tfidf = model.named_steps["tfidf"]
    clf = model.named_steps["clf"]
    vec = tfidf.transform([text])
    feature_names = tfidf.get_feature_names_out()
    coefs = clf.coef_[0]

    contributions = []
    for idx, val in zip(vec.indices, vec.data):
        score = float(val * coefs[idx])
        contributions.append((feature_names[idx], score))

    contributions.sort(key=lambda x: x[1], reverse=True)
    positive = [
        {"feature": f, "contribution": round(s, 3), "direction": "phishing"}
        for f, s in contributions[:top_n]
        if s > 0.05
    ]
    negative = [
        {"feature": f, "contribution": round(s, 3), "direction": "safe"}
        for f, s in sorted(contributions, key=lambda x: x[1])[:3]
        if s < -0.05
    ]
    return positive + negative


def _extract_top_url_features(model: Any, url_text: str, top_n: int = 6) -> list[dict[str, Any]]:
    """Extract top TF-IDF * LogisticRegression token & n-gram contributions for a URL."""
    union = model.named_steps["features"]
    clf = model.named_steps["clf"]
    vec = union.transform([url_text])

    tok_names = [f"token:{n}" for n in union.named_transformers["tok"].get_feature_names_out()]
    char_names = [f"pattern:{n.strip()}" for n in union.named_transformers["char"].get_feature_names_out()]
    all_names = tok_names + char_names
    coefs = clf.coef_[0]

    contributions = []
    for idx, val in zip(vec.indices, vec.data):
        score = float(val * coefs[idx])
        contributions.append((all_names[idx], score))

    contributions.sort(key=lambda x: x[1], reverse=True)
    results = []
    seen_clean = set()
    for name, score in contributions:
        clean = name.split(":", 1)[1]
        if score > 0.05 and clean not in seen_clean and len(clean) >= 2:
            seen_clean.add(clean)
            results.append({"feature": clean, "contribution": round(score, 3), "direction": "phishing"})
        if len(results) >= top_n:
            break
    if not results:
        for name, score in sorted(contributions, key=lambda x: x[1])[:4]:
            clean = name.split(":", 1)[1]
            if score < -0.05 and clean not in seen_clean:
                seen_clean.add(clean)
                results.append({"feature": clean, "contribution": round(score, 3), "direction": "safe"})
    return results


def _classify_risk(score: int) -> tuple[str, str, str]:
    """Map numeric risk score (0-100) to (risk_level, detection_result, risk_color)."""
    if score >= 60:
        return "High Risk", "Phishing Threat Detected", "red"
    if score >= 30:
        return "Medium Risk", "Suspicious Content", "yellow"
    return "Low Risk", "Likely Safe", "green"


def _build_recommendations(risk_level: str, input_type: str, finding_ids: set[str]) -> list[str]:
    if risk_level == "High Risk":
        recs = [
            "Do NOT click any links, download attachments, or reply to this sender.",
            "Never enter passwords, OTPs, PINs, card CVVs, or KYC details from a link received via SMS, WhatsApp, or email.",
            "If this claims to be from your bank, courier, or workplace, open their official app or type their verified domain manually.",
            "Block the sender and report the message/link to your IT security team or national cybercrime portal.",
        ]
        if "credential_request" in finding_ids:
            recs.insert(1, "If you already entered credentials or an OTP, immediately change your password and contact your bank/IT desk.")
        return recs
    if risk_level == "Medium Risk":
        recs = [
            "Treat this content with caution—it contains patterns commonly seen in social engineering or obscured links.",
            "Verify the sender's identity through an independent, trusted channel (e.g., official phone number or saved app).",
        ]
        if "url_shortener" in finding_ids:
            recs.append("Avoid blindly opening shortened links; ask the sender for the full destination domain.")
        if input_type == "url":
            recs.append("Inspect the registered domain carefully before signing in or entering any personal details.")
        return recs
    return [
        "No strong phishing indicators were detected by PhishGuard AI, but always stay vigilant.",
        "Verify the sender address and avoid sharing OTPs, PINs, or passwords with anyone.",
        "For financial or account actions, prefer navigating directly through official bookmarks or apps.",
    ]


def _extract_urls_from_message(text: str) -> list[tuple[int, int, str]]:
    """Find explicit or defanged URLs and bare domains inside message text."""
    found: list[tuple[int, int, str]] = []
    for match in URL_REGEX.finditer(text):
        raw = match.group(0).rstrip(".,!?;:)'\"")
        found.append((match.start(), match.start() + len(raw), raw))
    for match in BARE_DOMAIN_REGEX.finditer(text):
        start, end = match.start(), match.end()
        if any(s <= start and end <= e for s, e, _ in found):
            continue
        raw = match.group(0).rstrip(".,!?;:)'\"")
        found.append((start, start + len(raw), raw))
    found.sort(key=lambda x: x[0])
    return found


def analyse_url(raw_url: str) -> dict[str, Any]:
    """Perform ML + static structural phishing analysis on a URL without ever opening it."""
    cleaned_url = raw_url.strip()
    _, url_model = get_models()

    # Real Scikit-learn TF-IDF + Logistic Regression prediction
    refanged = _refang_for_parsing(cleaned_url)
    ml_prob = float(url_model.predict_proba([refanged])[0][1])
    ml_features = _extract_top_url_features(url_model, refanged)

    heuristics = _inspect_url_heuristics(cleaned_url)
    ml_points = ml_prob * 65.0
    combined_raw = ml_points + heuristics["bonus_points"]

    # Guardrails for high-confidence static red flags or verified trusted domains
    finding_ids = {f["id"] for f in heuristics["findings"]}
    if heuristics["is_trusted"] and not (finding_ids & {"at_symbol", "punycode", "mixed_script"}):
        risk_score = int(max(2, min(22, round(ml_prob * 25))))
    elif finding_ids & {"ip_host", "at_symbol", "brand_subdomain", "brand_lookalike", "punycode", "mixed_script"}:
        risk_score = int(max(65, min(99, round(combined_raw))))
    else:
        risk_score = int(max(0, min(100, round(combined_raw))))

    risk_level, detection_result, risk_color = _classify_risk(risk_score)

    # Highlight ML suspicious tokens if not trusted
    spans = list(heuristics["spans"])
    if not heuristics["is_trusted"] and risk_score >= 30:
        ml_tokens = [f["feature"] for f in ml_features if f["direction"] == "phishing" and len(f["feature"]) >= 3]
        spans.extend(
            _find_token_spans(
                cleaned_url,
                ml_tokens[:4],
                "ML High-Weight Token",
                "TF-IDF + Logistic Regression flagged this token as strongly associated with phishing URLs.",
                "medium" if risk_score < 60 else "high",
            )
        )
    spans = _merge_spans(spans)

    reasons = [f["detail"] for f in heuristics["findings"] if f["severity"] != "safe"]
    if ml_prob >= 0.55:
        reasons.insert(
            0,
            f"Scikit-learn TF-IDF + Logistic Regression model estimates {round(ml_prob * 100, 1)}% phishing probability based on URL character and token patterns.",
        )
    elif not reasons:
        reasons.append(
            f"ML classifier predicts low phishing probability ({round(ml_prob * 100, 1)}%) and static inspection found no structural deception."
        )

    suspicious_elements = [f["title"] for f in heuristics["findings"] if f["severity"] != "safe"]
    if not suspicious_elements and risk_score >= 30:
        suspicious_elements.append("Anomalous URL token/character pattern flagged by ML classifier")

    explanation = (
        f"Static inspection (zero-click, never opened) combined with our TF-IDF + Logistic Regression model "
        f"classified this URL as {risk_level} ({risk_score}/100). "
        f"The true registered domain is '{heuristics['anatomy']['registered_domain'] or heuristics['anatomy']['host']}'."
    )

    return {
        "input_type": "url",
        "input_text": cleaned_url,
        "defanged_input": heuristics["anatomy"]["defanged"],
        "risk_score": risk_score,
        "risk_level": risk_level,
        "detection_result": detection_result,
        "risk_color": risk_color,
        "ml_probability": round(ml_prob * 100, 1),
        "ml_top_features": ml_features,
        "suspicious_elements": suspicious_elements,
        "reasons": reasons,
        "findings": heuristics["findings"],
        "highlights": spans,
        "url_anatomy": heuristics["anatomy"],
        "recommendations": _build_recommendations(risk_level, "url", finding_ids),
        "explanation": explanation,
    }


def analyse_message(text: str, channel: str = "auto") -> dict[str, Any]:
    """Perform ML + explainable linguistic + embedded-URL phishing analysis on SMS/WhatsApp/Email."""
    cleaned_text = text.strip()
    msg_model, url_model = get_models()

    # Real Scikit-learn TF-IDF + Logistic Regression prediction
    ml_prob = float(msg_model.predict_proba([cleaned_text])[0][1])
    ml_features = _extract_top_message_features(msg_model, cleaned_text)

    # Mask genuine safety warnings (e.g. "Do not share this OTP with anyone") before cue scanning
    masked_text = SAFE_OTP_WARNING_REGEX.sub(lambda m: " " * len(m.group(0)), cleaned_text)

    findings: list[dict[str, Any]] = []
    spans: list[dict[str, Any]] = []
    heuristic_points = 0

    for rule in MESSAGE_CUE_RULES:
        matches = list(rule["pattern"].finditer(masked_text))
        if matches:
            heuristic_points += rule["weight"]
            matched_phrases = list(dict.fromkeys(m.group(0) for m in matches))
            findings.append({
                "id": rule["id"],
                "title": f"{rule['category']}: \"{matched_phrases[0]}\"",
                "detail": rule["reason"],
                "severity": rule["severity"],
                "weight": rule["weight"],
            })
            for m in matches:
                spans.append({
                    "start": m.start(),
                    "end": m.end(),
                    "text": cleaned_text[m.start():m.end()],
                    "category": rule["category"],
                    "reason": rule["reason"],
                    "severity": rule["severity"],
                })

    # Inspect embedded URLs inside the message
    embedded_urls = _extract_urls_from_message(cleaned_text)
    url_analyses: list[dict[str, Any]] = []
    max_url_score = 0
    any_trusted_url = False

    for u_start, u_end, raw_u in embedded_urls:
        u_res = analyse_url(raw_u)
        url_analyses.append(u_res)
        max_url_score = max(max_url_score, u_res["risk_score"])
        if u_res["risk_score"] < 25 and any(f["id"] == "trusted_domain" for f in u_res["findings"]):
            any_trusted_url = True
        if u_res["risk_score"] >= 30:
            sev = "high" if u_res["risk_score"] >= 60 else "medium"
            spans.append({
                "start": u_start,
                "end": u_end,
                "text": cleaned_text[u_start:u_end],
                "category": "Suspicious Embedded Link",
                "reason": f"Link scored {u_res['risk_score']}/100 ({u_res['risk_level']}): {u_res['url_anatomy']['registered_domain']}",
                "severity": sev,
            })
            for f in u_res["findings"]:
                if f["severity"] != "safe":
                    findings.append(f)

    # Highlight genuine OTP safety-warning context when no suspicious URL exists
    has_safe_warning = bool(SAFE_OTP_WARNING_REGEX.search(cleaned_text))
    if has_safe_warning and max_url_score < 30:
        heuristic_points -= 18
        findings.append({
            "id": "safe_otp_warning",
            "title": "Legitimate Security Advisory Detected",
            "detail": "Message explicitly warns you NOT to share your OTP/PIN, typical of genuine alerts.",
            "severity": "safe",
            "weight": -18,
        })

    if not embedded_urls and "credential_request" not in {f["id"] for f in findings}:
        heuristic_points -= 8

    # Highlight ML-weighted phishing words in text if risk is elevated
    finding_ids = {f["id"] for f in findings}
    ml_points = ml_prob * 52.0
    url_boost = max_url_score * 0.45 if max_url_score >= 30 else 0.0
    combined = ml_points + min(48.0, heuristic_points) + url_boost

    # Calibrate bounds cleanly
    if has_safe_warning and not embedded_urls and "credential_request" not in finding_ids:
        risk_score = int(max(3, min(24, round(ml_prob * 25))))
    elif any_trusted_url and max_url_score < 20 and len(finding_ids & {"credential_request", "kyc_account_threat"}) == 0:
        risk_score = int(max(4, min(26, round(ml_prob * 28))))
    else:
        risk_score = int(max(0, min(100, round(combined))))

    risk_level, detection_result, risk_color = _classify_risk(risk_score)

    if risk_score >= 30:
        ml_pos_words = [
            f["feature"] for f in ml_features
            if f["direction"] == "phishing" and " " not in f["feature"] and len(f["feature"]) >= 3
        ]
        spans.extend(
            _find_token_spans(
                cleaned_text,
                ml_pos_words[:5],
                "ML Phishing Indicator",
                "TF-IDF + Logistic Regression identified this term as strongly predictive of phishing.",
                "medium" if risk_score < 60 else "high",
            )
        )

    spans = _merge_spans(spans)

    reasons = [f["detail"] for f in findings if f["severity"] != "safe"]
    # Deduplicate reasons preserving order
    reasons = list(dict.fromkeys(reasons))
    if ml_prob >= 0.50:
        reasons.insert(
            0,
            f"Scikit-learn TF-IDF + Logistic Regression model predicts {round(ml_prob * 100, 1)}% phishing probability from message phrasing and vocabulary.",
        )
    elif not reasons:
        reasons.append(
            f"ML model indicates low phishing likelihood ({round(ml_prob * 100, 1)}%) with no credential-theft or deceptive link cues."
        )

    suspicious_elements = list(dict.fromkeys(f["title"] for f in findings if f["severity"] != "safe"))
    if not suspicious_elements and risk_score >= 30:
        suspicious_elements.append("Suspicious phrasing pattern identified by TF-IDF Logistic Regression classifier")

    channel_label = channel.upper() if channel and channel.lower() != "auto" else "Message"
    explanation = (
        f"PhishGuard AI analysed this {channel_label} using TF-IDF + Logistic Regression (ML confidence: {round(ml_prob * 100, 1)}%) "
        f"alongside linguistic cue and static link inspection, producing a {risk_level} score of {risk_score}/100."
    )

    return {
        "input_type": "message",
        "channel": channel or "auto",
        "input_text": cleaned_text,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "detection_result": detection_result,
        "risk_color": risk_color,
        "ml_probability": round(ml_prob * 100, 1),
        "ml_top_features": ml_features,
        "suspicious_elements": suspicious_elements,
        "reasons": reasons,
        "findings": findings,
        "highlights": spans,
        "embedded_urls": [
            {
                "defanged": u["defanged_input"],
                "registered_domain": u["url_anatomy"]["registered_domain"],
                "risk_score": u["risk_score"],
                "risk_level": u["risk_level"],
                "anatomy": u["url_anatomy"],
            }
            for u in url_analyses
        ],
        "recommendations": _build_recommendations(risk_level, "message", finding_ids),
        "explanation": explanation,
    }
