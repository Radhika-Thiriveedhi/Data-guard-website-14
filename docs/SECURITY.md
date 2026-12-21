# Security Posture

- Response headers enforce `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Cross-Origin-Opener-Policy: same-origin`.
- All state-changing POST endpoints require valid session CSRF tokens.
