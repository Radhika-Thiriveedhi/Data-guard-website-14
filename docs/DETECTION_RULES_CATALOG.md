# Detection Rules Catalog

Built-in deterministic detectors screen structured and unstructured inputs across 5 categories: Email, Phone, Structured IDs/Tokens (Luhn cards, SSN, PAN, Aadhaar, AWS/API tokens, JWTs), Credential Keywords, and Custom Regex rules.

## Severity Scoring

Scores range 0-100 across `Clean` (0), `Low` (<30), `Medium` (30-59), and `High` (>=60 or >=3 High findings).
