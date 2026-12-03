"""
CyberGuard Threat Intelligence Dashboard
Module 1: URL Feature Engineering (url_features.py)
Author: Member 1 - URL Threat Engine (Tabular ML)

Extracts 20 lexical, structural, and behavioral features from a given URL
to feed into Random Forest / XGBoost classifiers.
"""

import re
import math
from urllib.parse import urlparse
import ipaddress

# Phishing, credential & identity harvesting keywords in URLs
SUSPICIOUS_KEYWORDS = [
    'login', 'signin', 'verify', 'verification', 'update', 'account', 'banking',
    'secure', 'security', 'wallet', 'confirm', 'password', 'credential', 'auth',
    'support', 'service', 'billing', 'invoice', 'recover',
    'suspended', 'limited', 'unusual', 'action-required',
    'cnic', 'sims', 'sim', 'nadra', 'tracker', 'tracking', 'biometric'
]

# Major brands often impersonated by phishing sites
TARGET_BRANDS = [
    'ebay', 'paypal', 'amazon', 'apple', 'microsoft', 'google', 'netflix',
    'wellsfargo', 'chase', 'bankofamerica', 'binance', 'coinbase', 'metamask',
    'facebook', 'instagram', 'whatsapp', 'linkedin', 'docusign', 'dropbox'
]

# Top globally trusted legitimate root domains (Whitelist / High Reputation)
TRUSTED_ROOT_DOMAINS = {
    'google.com', 'google.co.uk', 'google.co.in', 'google.ca', 'google.com.au',
    'github.com', 'github.io', 'gitlab.com', 'microsoft.com', 'azure.com', 'live.com',
    'apple.com', 'icloud.com', 'amazon.com', 'aws.amazon.com', 'wikipedia.org',
    'youtube.com', 'linkedin.com', 'reddit.com', 'stackoverflow.com', 'python.org',
    'kaggle.com', 'colab.research.google.com', 'cloudflare.com', 'stripe.com',
    'dropbox.com', 'slack.com', 'zoom.us', 'spotify.com', 'medium.com',
    'nytimes.com', 'bbc.com', 'cnn.com', 'harvard.edu', 'mit.edu', 'stanford.edu'
}

# TLDs frequently abused by malicious actors in phishing campaigns
SUSPICIOUS_TLDS = {
    'xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'buzz', 'icu', 'club',
    'work', 'click', 'link', 'surf', 'cam', 'rest', 'fit', 'live', 'download'
}

FEATURE_COLUMNS = [
    'url_length',
    'hostname_length',
    'path_length',
    'count_dots',
    'count_hyphens',
    'count_at',
    'count_question',
    'count_percentage',
    'count_equal',
    'count_slash',
    'count_digits',
    'digit_ratio',
    'is_ip',
    'is_https',
    'num_subdomains',
    'has_suspicious_words',
    'shannon_entropy',
    'has_punycode',
    'suspicious_tld',
    'hyphen_in_domain'
]


def calculate_entropy(text: str) -> float:
    """Calculate Shannon entropy to detect randomness / obfuscation / DGA domains."""
    if not text:
        return 0.0
    from collections import Counter
    length = len(text)
    counts = Counter(text)
    entropy = -sum((c / length) * math.log2(c / length) for c in counts.values())
    return round(entropy, 4)


def is_ip_address(hostname: str) -> int:
    """Check if host is an IPv4 or IPv6 address."""
    if not hostname:
        return 0
    # Strip port if present
    host = hostname.split(':')[0]
    try:
        ipaddress.ip_address(host)
        return 1
    except ValueError:
        return 0


def is_trusted_domain(hostname: str) -> bool:
    """Checks if hostname belongs to a recognized globally trusted root domain."""
    if not hostname:
        return False
    host = hostname.lower()
    for trusted in TRUSTED_ROOT_DOMAINS:
        if host == trusted or host.endswith('.' + trusted):
            return True
    return False


def get_brand_impersonation(hostname: str, full_url: str) -> list:
    """
    Detects if a known brand name is used in a spoofed third-party domain or URL
    when the hostname does NOT authentically belong to that brand.
    """
    host = hostname.lower()
    url_lower = full_url.lower()
    impersonated = []

    for brand in TARGET_BRANDS:
        # If the actual authentic domain matches the brand, it's not impersonation
        if host == f"{brand}.com" or host.endswith(f".{brand}.com") or host == f"{brand}.org" or host.endswith(f".{brand}.org"):
            continue
        # Otherwise, if the brand appears in hostname or suspicious path, flag it
        if brand in host or (brand in url_lower and ('login' in url_lower or 'verify' in url_lower or 'secure' in url_lower)):
            impersonated.append(brand)

    return impersonated


def count_subdomains(hostname: str) -> int:
    """Count number of subdomains in hostname."""
    if not hostname or is_ip_address(hostname):
        return 0
    parts = hostname.split('.')
    # e.g., 'sub.domain.com' has 3 parts -> 1 subdomain
    return max(0, len(parts) - 2)


def extract_features(raw_url: str) -> dict:
    """
    Extracts 20 lexical & structural security features from a URL.
    Returns a dictionary of feature names and numeric values.
    """
    url = str(raw_url).strip()
    if not url.startswith(('http://', 'https://')):
        # Default to http:// if no scheme is provided for parsing
        parse_target = 'http://' + url
    else:
        parse_target = url

    try:
        parsed = urlparse(parse_target)
        hostname = (parsed.hostname or '').lower()
        path = parsed.path or ''
    except Exception:
        hostname = ''
        path = ''

    url_lower = url.lower()

    # 1. Lengths
    url_length = len(url)
    hostname_length = len(hostname)
    path_length = len(path)

    # 2. Character counts
    count_dots = url.count('.')
    count_hyphens = url.count('-')
    count_at = url.count('@')
    count_question = url.count('?')
    count_percentage = url.count('%')
    count_equal = url.count('=')
    count_slash = url.count('/')

    # 3. Digit metrics
    digits = sum(c.isdigit() for c in url)
    count_digits = digits
    digit_ratio = round(digits / url_length, 4) if url_length > 0 else 0.0

    # 4. Host characteristics
    is_ip = is_ip_address(hostname)
    is_https = 1 if url_lower.startswith('https://') else 0
    num_subdomains = count_subdomains(hostname)
    hyphen_in_domain = 1 if '-' in hostname else 0

    # 5. Suspicious keywords count (generic auth keywords + unauthorized brand names)
    suspicious_count = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in url_lower)
    impersonated = get_brand_impersonation(hostname, url_lower)
    suspicious_count += len(impersonated)
    has_suspicious_words = min(suspicious_count, 5)

    # 6. Entropy & Obfuscation
    shannon_entropy = calculate_entropy(url)
    has_punycode = 1 if 'xn--' in hostname else 0

    # 7. Suspicious TLD check
    tld = hostname.split('.')[-1] if '.' in hostname else ''
    suspicious_tld = 1 if tld in SUSPICIOUS_TLDS else 0

    return {
        'url_length': url_length,
        'hostname_length': hostname_length,
        'path_length': path_length,
        'count_dots': count_dots,
        'count_hyphens': count_hyphens,
        'count_at': count_at,
        'count_question': count_question,
        'count_percentage': count_percentage,
        'count_equal': count_equal,
        'count_slash': count_slash,
        'count_digits': count_digits,
        'digit_ratio': digit_ratio,
        'is_ip': is_ip,
        'is_https': is_https,
        'num_subdomains': num_subdomains,
        'has_suspicious_words': has_suspicious_words,
        'shannon_entropy': shannon_entropy,
        'has_punycode': has_punycode,
        'suspicious_tld': suspicious_tld,
        'hyphen_in_domain': hyphen_in_domain
    }


def explain_url_features(features: dict, raw_url: str) -> list:
    """
    Generate human-readable risk indicators based on extracted features.
    """
    flags = []
    parsed_host = ''
    try:
        from urllib.parse import urlparse
        target = raw_url if raw_url.startswith(('http://', 'https://')) else 'http://' + raw_url
        parsed_host = urlparse(target).hostname or ''
    except Exception:
        pass

    is_trusted = is_trusted_domain(parsed_host)
    if is_trusted:
        flags.append({
            'severity': 'low',
            'rule': 'Verified Trusted Domain',
            'desc': f'Domain ({parsed_host}) is cataloged on the globally trusted high-reputation whitelist.'
        })
        return flags

    if features['is_ip'] == 1:
        flags.append({
            'severity': 'high',
            'rule': 'IP Address in Hostname',
            'desc': 'URL directly points to an IP address instead of a trusted domain name.'
        })

    impersonated = get_brand_impersonation(parsed_host, raw_url)
    if impersonated:
        flags.append({
            'severity': 'high',
            'rule': 'Brand Impersonation Detected',
            'desc': f"URL mimics legitimate brand(s): {', '.join(impersonated).title()} on an unverified domain."
        })

    if features['count_at'] > 0:
        flags.append({
            'severity': 'high',
            'rule': 'Credential Delimiter (@) Detected',
            'desc': 'Presence of "@" symbol can be used to disguise the real destination host.'
        })

    if features['has_punycode'] == 1:
        flags.append({
            'severity': 'high',
            'rule': 'Punycode / Homograph Attack',
            'desc': 'Internationalized domain name (xn--) detected, often used to mimic trusted brands.'
        })

    if features['suspicious_tld'] == 1:
        flags.append({
            'severity': 'medium',
            'rule': 'High-Risk TLD',
            'desc': 'Domain uses a top-level domain frequently associated with spam or phishing campaigns.'
        })

    if any(k in raw_url.lower() for k in ['cnic', 'sims', 'paksim', 'nadra', 'tracker']):
        flags.append({
            'severity': 'medium',
            'rule': 'Identity / SIM Tracking Lure',
            'desc': 'URL references sensitive national identity or SIM tracking databases (CNIC / SIM data).'
        })

    if features['has_suspicious_words'] > 0:
        flags.append({
            'severity': 'medium',
            'rule': 'Security/Auth Keywords',
            'desc': f"URL contains {features['has_suspicious_words']} suspicious login/credential keyword(s)."
        })

    if features['num_subdomains'] >= 3:
        flags.append({
            'severity': 'medium',
            'rule': 'Excessive Subdomains',
            'desc': f"Detected {features['num_subdomains']} subdomains, a pattern common in malicious domain spoofing."
        })

    if features['is_https'] == 0:
        flags.append({
            'severity': 'low',
            'rule': 'Unencrypted Protocol (HTTP)',
            'desc': 'Connection is not secured with SSL/TLS encryption.'
        })

    if features['url_length'] > 85:
        flags.append({
            'severity': 'low',
            'rule': 'Abnormally Long URL',
            'desc': f"URL length is {features['url_length']} characters, indicating possible token stuffing or redirection."
        })

    if features['shannon_entropy'] > 4.6:
        flags.append({
            'severity': 'medium',
            'rule': 'High Character Randomness / Entropy',
            'desc': f"High entropy ({features['shannon_entropy']}) indicates randomized or obfuscated URL components."
        })

    if features['hyphen_in_domain'] == 1 and features['has_suspicious_words'] > 0:
        flags.append({
            'severity': 'high',
            'rule': 'Brand Impersonation Domain',
            'desc': 'Domain combines hyphens with brand/security terms (e.g. paypal-update-account.com).'
        })

    return flags


if __name__ == '__main__':
    test_urls = [
        "https://www.google.com/search?q=cyberguard",
        "http://192.168.1.100/paypal/login-verify-account.php?token=xyz992384729384",
        "https://secure-banking-alert.xyz/update-credential/login"
    ]
    print("Testing URL Feature Extraction:")
    for u in test_urls:
        feats = extract_features(u)
        print(f"\nURL: {u}")
        print("Features:", feats)
        print("Flags:", explain_url_features(feats, u))
