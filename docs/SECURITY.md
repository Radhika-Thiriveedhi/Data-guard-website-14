# Security Posture

- Response headers enforce `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Cross-Origin-Opener-Policy: same-origin`.
- All state-changing POST endpoints require valid session CSRF tokens.

## Data Protection

- Uploaded raw files default to immediate deletion after screening.
- CSV exports escape leading `=`, `+`, `-`, and `@` cells to neutralize spreadsheet injection.
- UI scripts avoid `.innerHTML` writes in favor of strict `textContent` nodes.
