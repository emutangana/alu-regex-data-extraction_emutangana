# ALU Regex Data Extraction & Secure Validation

A Python program that reads a realistic raw-text file (simulating API output),
extracts eight types of structured data using regex, validates safety, and
writes clean JSON output.

---

## How to Run

```bash
# From the project root
python3 src/main.py
```

Output is written to `output/sample-output.json` and a summary is printed to the console.

**Requirements:** Python 3.6+, no external libraries needed.

---

## Project Structure

```
alu-regex-data-extraction/
├── input/
│   └── raw-text.txt          ← Realistic sample input (newsletter-style text)
├── src/
│   └── main.py               ← All regex patterns, validation logic, extraction
├── output/
│   └── sample-output.json    ← Auto-generated clean results
└── README.md
```

---

## What It Extracts

| # | Data Type       | Notes |
|---|-----------------|-------|
| 1 | **Emails**      | All valid emails + ALU sub-categories (official / alumni / SI) |
| 2 | **URLs**        | HTTP/HTTPS only — rejects `javascript:` scheme |
| 3 | **Phone numbers** | International formats (+250, +1, +230) |
| 4 | **Credit cards** | Visa, Mastercard, Amex — validated with Luhn algorithm |
| 5 | **Times**       | 12-hour (AM/PM) and 24-hour formats |
| 6 | **HTML tags**   | Opening, closing, and self-closing tags |
| 7 | **Hashtags**    | Standard `#word` format |
| 8 | **Currency**    | USD ($) and Rwandan Franc (RWF) |

---

## ALU Email Validation

Three specific domain patterns are checked:

- `@alueducation.com` — official staff/system accounts
- `@alumni.alueducation.com` — alumni accounts
- `@si.alueducation.com` — student innovation accounts

The most specific domain is matched first (SI > alumni > official) to avoid
mis-classifying an alumni address as a general official one.

---

## Security Features

### 1. Injection Detection
A `is_safe()` function scans every extracted value for signs of:
- XSS: `<script>`, `alert(`, `javascript:`
- SQL injection: `' OR '1'='1`, `--`, `DROP TABLE`, `UNION SELECT`

Any value that matches is **silently discarded** and flagged in the console.

### 2. Credit Card Masking
Full card numbers are **never stored or logged**. Before going into the output,
every card is masked: `4111 1111 1111 1111` → `**** **** **** 1111`.

### 3. Luhn Validation
Cards are checked against the Luhn algorithm (industry checksum standard).
Made-up or mistyped numbers fail this check and are excluded.

### 4. Email Masking
Email local-parts are partially masked in output:
`registrar@alueducation.com` → `re*******@alueducation.com`

### 5. URL Scheme Whitelist
Only `http://` and `https://` URLs are matched. The `javascript:` pseudo-protocol
(common in XSS attacks) is not matched by the URL pattern and is further
blocked by `is_safe()`.

---

## Sample Output (excerpt)

```json
{
  "emails": {
    "alu_official": ["su*****@alueducation.com", "re*******@alueducation.com"],
    "alu_alumni":   ["ca*****@alumni.alueducation.com"],
    "alu_si":       ["in********@si.alueducation.com"]
  },
  "credit_cards": ["**** **** **** 1111", "**** **** **** 0004"],
  "times": ["09:00 AM", "11:59 PM", "06:30 PM"],
  "currency": ["$150.00", "$25.50", "RWF 200,000"]
}
```
