# Operations Runbook

## Staging Cleanup

DataGuard automatically clears temporary files older than `STAGING_RETENTION_MINUTES` (15 min default) on upload routes.

## Health Probe

Poll `GET /api/health` after startup to confirm SQLite connectivity and `csrf_enabled` status.
