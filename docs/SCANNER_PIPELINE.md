# DataGuard Scanner Pipeline

DataGuard executes five sequential stages: ingestion, pattern matching, column sensitivity scoring, masking/fingerprinting, and audit export.

## Masking Guarantees

All raw sensitive tokens are masked before database persistence. Duplicate detection compares HMAC-SHA256 digests so raw secrets never enter SQLite.
