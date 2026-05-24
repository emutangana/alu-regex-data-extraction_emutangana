"""
=============================================================
  ALU Regex Data Extraction & Secure Validation
  Author: Junior Frontend Developer Assignment
  Description:
    Reads a raw text file, extracts structured data using
    regex, validates it for safety, and outputs clean JSON.
=============================================================
"""

import re
import json
import os

# ── Load input ────────────────────────────────────────────
BASE_DIR    = os.path.dirname(os.path.abspath(__file__))
INPUT_FILE  = os.path.join(BASE_DIR, "../input/raw-text.txt")
OUTPUT_FILE = os.path.join(BASE_DIR, "../output/sample-output.json")

with open(INPUT_FILE, "r", encoding="utf-8") as f:
    raw_text = f.read()


# ═══════════════════════════════════════════════════════════
#  SECURITY HELPERS
# ═══════════════════════════════════════════════════════════

DANGEROUS_PATTERNS = re.compile(
    r"(<script|</script|alert\(|javascript:|--|'.*OR.*'|"
    r"DROP\s+TABLE|SELECT\s+\*|UNION\s+SELECT)",
    re.IGNORECASE
)

def is_safe(value: str) -> bool:
    return not bool(DANGEROUS_PATTERNS.search(value))

def mask_card(card_number: str) -> str:
    digits_only = re.sub(r"\D", "", card_number)
    if len(digits_only) < 4:
        return "****"
    masked = "*" * (len(digits_only) - 4) + digits_only[-4:]
    return " ".join(masked[i:i+4] for i in range(0, len(masked), 4))

def mask_email(email: str) -> str:
    if "@" not in email:
        return email
    local, domain = email.split("@", 1)
    if len(local) <= 2:
        return f"{'*' * len(local)}@{domain}"
    return f"{local[:2]}{'*' * (len(local) - 2)}@{domain}"


# ═══════════════════════════════════════════════════════════
#  REGEX PATTERNS
# ═══════════════════════════════════════════════════════════

EMAIL_PATTERN = re.compile(
    r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,10}\b"
)

ALU_OFFICIAL_PATTERN = re.compile(r"\b[a-zA-Z0-9._%+\-]+@alueducation\.com\b")
ALU_ALUMNI_PATTERN   = re.compile(r"\b[a-zA-Z0-9._%+\-]+@alumni\.alueducation\.com\b")
ALU_SI_PATTERN       = re.compile(r"\b[a-zA-Z0-9._%+\-]+@si\.alueducation\.com\b")

URL_PATTERN = re.compile(
    r"https?://[a-zA-Z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+"
)

PHONE_PATTERN = re.compile(
    r"\b\+?\d{1,3}[\s\-]?\(?\d{1,4}\)?[\s\-]?\d{3,4}[\s\-]?\d{3,4}\b"
)

CARD_PATTERN = re.compile(
    r"\b(?:"
    r"4\d{3}[\s\-]\d{4}[\s\-]\d{4}[\s\-]\d{4}"
    r"|5\d{3}[\s\-]\d{4}[\s\-]\d{4}[\s\-]\d{4}"
    r"|3[47]\d{2}[\s]\d{6}[\s]\d{5}"
    r")\b"
)

def luhn_check(card_str: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", card_str)]
    digits.reverse()
    total = 0
    for i, digit in enumerate(digits):
        if i % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0

# 12-hour pattern checked first, then 24-hour to avoid overlap
TIME_PATTERN = re.compile(
    r"\b(?:"
    r"(?:0?[1-9]|1[0-2]):[0-5]\d\s?[APap][Mm]"
    r"|(?:[01]?\d|2[0-3]):[0-5]\d"
    r")\b"
)

HTML_TAG_PATTERN = re.compile(
    r"</?[a-zA-Z][a-zA-Z0-9]*(?:\s[^<>]*)?\s*/?>"
)

HASHTAG_PATTERN = re.compile(r"#[a-zA-Z0-9_]+")

CURRENCY_PATTERN = re.compile(
    r"(?:\$\d{1,3}(?:,\d{3})*(?:\.\d{2})?|RWF\s?\d{1,3}(?:,\d{3})*)"
)


# ═══════════════════════════════════════════════════════════
#  EXTRACTION FUNCTIONS
# ═══════════════════════════════════════════════════════════

def extract_emails(text):
    raw = EMAIL_PATTERN.findall(text)
    seen = set()
    results = {"all": [], "alu_official": [], "alu_alumni": [], "alu_si": []}

    for email in raw:
        if email in seen:
            continue
        seen.add(email)

        if not is_safe(email):
            print(f"  [BLOCKED - unsafe email]: {email}")
            continue

        masked = mask_email(email)
        results["all"].append(masked)

        if ALU_SI_PATTERN.match(email):
            results["alu_si"].append(masked)
        elif ALU_ALUMNI_PATTERN.match(email):
            results["alu_alumni"].append(masked)
        elif ALU_OFFICIAL_PATTERN.match(email):
            results["alu_official"].append(masked)

    return results


def extract_urls(text):
    raw = URL_PATTERN.findall(text)
    seen = set()
    safe_urls = []
    for url in raw:
        if url in seen:
            continue
        seen.add(url)
        if not is_safe(url):
            print(f"  [BLOCKED - unsafe URL]: {url}")
            continue
        safe_urls.append(url)
    return safe_urls


def extract_phones(text):
    raw = PHONE_PATTERN.findall(text)
    seen = set()
    valid = []
    for phone in raw:
        phone = phone.strip()
        if phone in seen:
            continue
        seen.add(phone)
        digit_count = len(re.sub(r"\D", "", phone))
        if digit_count >= 7:
            valid.append(phone)
    return valid


def extract_cards(text):
    raw = CARD_PATTERN.findall(text)
    seen = set()
    valid_cards = []
    for card in raw:
        if card in seen:
            continue
        seen.add(card)
        if not is_safe(card):
            print(f"  [BLOCKED - unsafe card input]")
            continue
        if luhn_check(card):
            valid_cards.append(mask_card(card))
        else:
            print(f"  [INVALID - failed Luhn check]: {mask_card(card)}")
    return valid_cards


def extract_times(text):
    raw = TIME_PATTERN.findall(text)
    return list(dict.fromkeys(raw))


def extract_html_tags(text):
    raw = HTML_TAG_PATTERN.findall(text)
    safe_tags = []
    seen = set()
    for tag in raw:
        if tag in seen:
            continue
        seen.add(tag)
        if not is_safe(tag):
            print(f"  [BLOCKED - unsafe HTML tag]: {tag}")
            continue
        safe_tags.append(tag)
    return safe_tags


def extract_hashtags(text):
    raw = HASHTAG_PATTERN.findall(text)
    return list(dict.fromkeys(raw))


def extract_currency(text):
    raw = CURRENCY_PATTERN.findall(text)
    return list(dict.fromkeys(raw))


# ═══════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════

if __name__ == "__main__":
    print("=" * 55)
    print("  ALU Regex Data Extractor — running...")
    print("=" * 55)

    results = {
        "emails":        extract_emails(raw_text),
        "urls":          extract_urls(raw_text),
        "phone_numbers": extract_phones(raw_text),
        "credit_cards":  extract_cards(raw_text),
        "times":         extract_times(raw_text),
        "html_tags":     extract_html_tags(raw_text),
        "hashtags":      extract_hashtags(raw_text),
        "currency":      extract_currency(raw_text),
    }

    os.makedirs(os.path.dirname(OUTPUT_FILE), exist_ok=True)
    with open(OUTPUT_FILE, "w", encoding="utf-8") as out:
        json.dump(results, out, indent=2)

    print("\n✔  Extraction complete.")
    print(f"✔  Output written to: {OUTPUT_FILE}\n")

    print("── Summary ──────────────────────────────────────")
    for key, value in results.items():
        if isinstance(value, dict):
            print(f"  {key}:")
            for sub_key, sub_val in value.items():
                print(f"      {sub_key}: {len(sub_val)} found")
        else:
            print(f"  {key}: {len(value)} found")
    print("─────────────────────────────────────────────────")
