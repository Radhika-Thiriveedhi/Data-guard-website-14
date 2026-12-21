# Redaction & Retention Guide

Choose between `partial` masking (retaining masked structural cues) and `redacted` full category tokens (`[REDACTED_EMAIL]`, `[REDACTED_ID]`).

## Retention Modes

- `delete_immediately`: purges the uploaded file right after scan execution.
- `stage_15m`: allows manual verification purge before automatic cleanup.
