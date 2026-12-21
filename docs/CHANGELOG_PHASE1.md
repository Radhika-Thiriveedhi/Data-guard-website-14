# Phase 1 Changelog

- Hardened HTTP headers with `Cross-Origin-Opener-Policy: same-origin` and strict redirect guards.
- Eliminated unsafe `.innerHTML` writes in `static/js/dashboard.js`.
- Extracted reusable Jinja macros in `templates/_macros.html`.
